//! The Tokio driver, behind the `tokio` feature.
//!
//! The runtime must have its time driver enabled, and for processes its I/O
//! driver.
//!
//! A future can be dropped at any point. The session stays usable: the next
//! operation first waits for what the dropped one had sent, closes its files
//! and removes its temporary file. A request that changes something may have
//! been carried out all the same.

use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Instant;

use ::tokio::io::{AsyncRead, AsyncSeekExt, AsyncWrite, ReadBuf};
use ::tokio::process::Child;
use ::tokio::time::{Sleep, sleep_until};

use crate::api::shared_methods;
use crate::client::Client;
use crate::error::{Error, Failure, PipeFailure, Result};
use crate::local_resume::LocalResume;
use crate::session::Session;
use crate::ssh::{SshConfig, Tail, ValidatedSshConfig};
use crate::transport::{Sink, Source, StepError, Transport};
use crate::types::{
    DownloadCheckpoint, DownloadOptions, SessionOptions, UploadCheckpoint, UploadOptions,
};

type OpenLocalFile = Pin<Box<dyn Future<Output = io::Result<::tokio::fs::File>> + Send>>;

struct LocalFile {
    opening: OpenLocalFile,
    file: Option<::tokio::fs::File>,
    pending_write: Option<usize>,
}

impl LocalFile {
    fn poll_file(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<&mut ::tokio::fs::File>> {
        if self.file.is_none() {
            self.file = Some(ready!(self.opening.as_mut().poll(cx))?);
        }
        Poll::Ready(self.file.as_mut().ok_or(io::ErrorKind::NotFound.into()))
    }
}

impl Sink for LocalFile {
    fn poll_write(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        if self.pending_write.is_none() {
            let file = ready!(self.poll_file(cx))?;
            self.pending_write = Some(ready!(Pin::new(file).poll_write(cx, data))?);
        }
        // Tokio can acknowledge the in-memory copy while its file write is
        // still pending. Advance the checkpoint only after the write completes.
        let file = ready!(self.poll_file(cx))?;
        ready!(Pin::new(file).poll_flush(cx))?;
        Poll::Ready(
            self.pending_write
                .take()
                .ok_or(io::ErrorKind::WriteZero.into()),
        )
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(ready!(self.poll_file(cx))?).poll_flush(cx)
    }
}

async fn open_download(path: PathBuf, offset: u64) -> io::Result<::tokio::fs::File> {
    let resume = LocalResume { offset };
    let mut file = ::tokio::fs::OpenOptions::new()
        .write(true)
        .create(resume.create_download())
        .truncate(false)
        .open(path)
        .await?;
    let seek = resume.checked_seek(file.metadata().await?.len())?;
    file.set_len(resume.offset).await?;
    file.seek(seek).await?;
    Ok(file)
}

struct Process {
    child: Child,
    host_key_log: Option<Arc<crate::ssh::HostKeyLog>>,
    stderr: Arc<Mutex<Tail>>,
    stderr_task: ::tokio::task::JoinHandle<()>,
}

impl Drop for Process {
    fn drop(&mut self) {
        self.stderr_task.abort();
    }
}

struct Pipes {
    clock: fn() -> Instant,
    /// Both are dropped when the session ends, which closes them.
    read: Option<Pin<Box<dyn AsyncRead + Send>>>,
    write: Option<Pin<Box<dyn AsyncWrite + Send>>>,
    process: Option<Process>,
    sleep: Option<(Instant, Pin<Box<Sleep>>)>,
    buf: Vec<u8>,
    written: u64,
    /// What `written` was when `poll_step` last returned.
    reported: u64,
    unflushed: bool,
    write_failed: bool,
    failure: Option<PipeFailure>,
}

impl Pipes {
    /// Write until there is nothing left or the pipe is full. Ready when all
    /// is written and flushed, or cannot be.
    fn poll_output(&mut self, cx: &mut Context<'_>, session: &mut Session) -> Poll<()> {
        let Some(write) = &mut self.write else {
            return Poll::Ready(());
        };
        while !self.write_failed && !session.output().is_empty() {
            let output = session.output();
            let chunk = &output[..output.len().min(crate::limits::IO_BUFFER)];
            match ready!(write.as_mut().poll_write(cx, chunk)) {
                Ok(count) if count > 0 => {
                    session.consume_output(count);
                    self.written += count as u64;
                    self.unflushed = true;
                }
                // Replies to earlier requests may still come, and then the end
                // of the other pipe.
                Err(error) => {
                    self.failure
                        .get_or_insert(PipeFailure::new("writing SFTP input", &error));
                    self.write_failed = true;
                }
                Ok(_) => self.write_failed = true,
            }
        }
        if self.unflushed && !self.write_failed {
            if let Err(error) = ready!(write.as_mut().poll_flush(cx)) {
                self.failure
                    .get_or_insert(PipeFailure::new("flushing SFTP input", &error));
                self.write_failed = true;
            }
            self.unflushed = false;
        }
        Poll::Ready(())
    }
}

impl Transport for Pipes {
    fn poll_step(
        &mut self,
        cx: &mut Context<'_>,
        session: &mut Session,
        deadline: Instant,
    ) -> Poll<std::result::Result<(), StepError>> {
        if (self.clock)() >= deadline {
            return Poll::Ready(Err(StepError::Deadline));
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the write side's progress is read from `written`, not from this poll"
        )]
        let _ = self.poll_output(cx, session);
        let wrote = std::mem::replace(&mut self.reported, self.written) != self.written;
        let Some(read) = &mut self.read else {
            return Poll::Ready(Err(Error::Closed(Failure::default()).into()));
        };
        let mut buf = ReadBuf::new(&mut self.buf);
        match read.as_mut().poll_read(cx, &mut buf) {
            Poll::Ready(Ok(())) if !buf.filled().is_empty() => {
                return Poll::Ready(session.receive(buf.filled()).map_err(Into::into));
            }
            Poll::Ready(Err(error)) => {
                self.failure
                    .get_or_insert(PipeFailure::new("reading SFTP output", &error));
                return Poll::Ready(Err(Error::Closed(Failure::default()).into()));
            }
            Poll::Ready(Ok(())) => {
                return Poll::Ready(Err(Error::Closed(Failure::default()).into()));
            }
            Poll::Pending => {}
        }
        if wrote {
            return Poll::Ready(Ok(()));
        }
        ready!(self.poll_deadline(cx, deadline));
        Poll::Ready(Err(StepError::Deadline))
    }

    fn pump(&mut self, cx: &mut Context<'_>, session: &mut Session) -> Result<()> {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the write side's progress is read from `written`, not from this poll"
        )]
        let _ = self.poll_output(cx, session);
        // Ends soon: there are only so many replies to wait for, and one too
        // many is an error.
        while let Some(read) = &mut self.read {
            let mut buf = ReadBuf::new(&mut self.buf);
            match read.as_mut().poll_read(cx, &mut buf) {
                Poll::Ready(Ok(())) if !buf.filled().is_empty() => session.receive(buf.filled())?,
                Poll::Ready(Err(error)) => {
                    self.failure
                        .get_or_insert(PipeFailure::new("reading SFTP output", &error));
                    return Err(Error::Closed(Failure {
                        io: self.failure,
                        ..Failure::default()
                    }));
                }
                Poll::Ready(Ok(())) => {
                    return Err(Error::Closed(Failure {
                        io: self.failure,
                        ..Failure::default()
                    }));
                }
                Poll::Pending => break,
            }
        }
        Ok(())
    }

    fn poll_deadline(&mut self, cx: &mut Context<'_>, deadline: Instant) -> Poll<()> {
        if (self.clock)() >= deadline {
            return Poll::Ready(());
        }
        let left = deadline.saturating_duration_since((self.clock)());
        let wake = ::tokio::time::Instant::now() + left;
        let (scheduled, sleep) = self
            .sleep
            .get_or_insert_with(|| (deadline, Box::pin(sleep_until(wake))));
        if *scheduled != deadline {
            *scheduled = deadline;
            sleep.as_mut().reset(wake);
        }
        if sleep.as_mut().poll(cx).is_ready() {
            if (self.clock)() >= deadline {
                return Poll::Ready(());
            }
            // The injected clock may advance independently of Tokio's clock.
            sleep.as_mut().reset(wake);
            return sleep.as_mut().poll(cx);
        }
        Poll::Pending
    }

    fn bytes_written(&self) -> u64 {
        self.reported
    }

    fn poll_failure(&mut self, cx: &mut Context<'_>, deadline: Instant) -> Poll<Failure> {
        let late = self.poll_deadline(cx, deadline).is_ready();
        let Some(process) = &mut self.process else {
            return Poll::Ready(Failure {
                io: self.failure,
                ..Failure::default()
            });
        };
        let exit = match std::pin::pin!(process.child.wait()).poll(cx) {
            Poll::Ready(Ok(exit)) => Some(exit.to_string().into()),
            Poll::Ready(Err(error)) => {
                self.failure
                    .get_or_insert(PipeFailure::new("waiting for the SFTP process", &error));
                None
            }
            Poll::Pending if late => None,
            Poll::Pending => return Poll::Pending,
        };
        let mut tail = process
            .stderr
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if tail.ended || late {
            let mut failure = tail.failure(exit);
            failure.io = self.failure.or(failure.io);
            return Poll::Ready(failure);
        }
        tail.waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_close(
        &mut self,
        cx: &mut Context<'_>,
        session: &mut Session,
        deadline: Instant,
    ) -> Poll<()> {
        if self.poll_deadline(cx, deadline).is_ready() {
            return Poll::Ready(());
        }
        ready!(self.poll_output(cx, session));
        if let Some(write) = &mut self.write {
            drop(ready!(write.as_mut().poll_shutdown(cx)));
            self.write = None;
        }
        if let Some(process) = &mut self.process {
            drop(ready!(std::pin::pin!(process.child.wait()).poll(cx)));
        }
        Poll::Ready(())
    }

    fn abort(&mut self) {
        self.read = None;
        self.write = None;
        if let Some(mut process) = self.process.take() {
            // Dropping the process also cancels the stderr task. Tokio reaps
            // the child even when the caller retains a disconnected session.
            straumr_diagnostics::report!(straumr_diagnostics::Event::SftpProcessStopRequested);
            if let Err(error) = process.child.start_kill() {
                straumr_diagnostics::report!(straumr_diagnostics::Event::SftpProcessStopFailed {
                    kind: error.kind()
                });
            }
            if process.host_key_log.is_some() {
                drop(::tokio::spawn(async move {
                    drop(process.child.wait().await);
                    drop(process);
                }));
            }
        }
    }
}

struct Async<T>(T);

impl<T: AsyncRead + Unpin> Source for Async<T> {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut buf = ReadBuf::new(buf);
        ready!(Pin::new(&mut self.0).poll_read(cx, &mut buf))?;
        Poll::Ready(Ok(buf.filled().len()))
    }
}

impl<T: AsyncWrite + Unpin> Sink for Async<T> {
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
}

macro_rules! wait {
    (method $operation:expr) => {
        $operation.await
    };
    ($operation:expr) => {
        $operation.await
    };
}

/// An SFTP session on a Tokio runtime.
///
/// Dropping it ends the connection at once. Use [`Sftp::close`] to let the
/// server finish.
pub struct Sftp {
    client: Client<Pipes>,
}

impl Sftp {
    /// Supplies cryptographically secure bytes for unique atomic-upload names.
    #[must_use]
    pub fn with_entropy(
        mut self,
        fill: impl Fn(&mut [u8]) -> Result<()> + Send + Sync + 'static,
    ) -> Self {
        self.client.entropy = Box::new(fill);
        self
    }

    /// Connect with `ssh` and the default options.
    pub async fn connect(config: &SshConfig) -> Result<Self> {
        Self::connect_with(config, SessionOptions::default()).await
    }

    /// Connect with `ssh`.
    pub async fn connect_with(config: &SshConfig, options: SessionOptions) -> Result<Self> {
        let deadline = options.validate((options.clock)())?;
        let (command, log) = config.command(options.connect_timeout)?.for_driver();
        let result = Self::from_process(command, options, true, deadline, log.clone()).await;
        match log {
            Some(log) => log.finish(result),
            None => result,
        }
    }

    /// Connect using settings resolved by [`SshConfig::validate`].
    pub async fn connect_validated(
        config: &ValidatedSshConfig,
        options: SessionOptions,
    ) -> Result<Self> {
        let deadline = options.validate((options.clock)())?;
        let (command, log) = config.command(options.connect_timeout)?.for_driver();
        let result = Self::from_process(command, options, true, deadline, log.clone()).await;
        match log {
            Some(log) => log.finish(result),
            None => result,
        }
    }

    /// Run `command` and speak SFTP over its standard input and output, as
    /// with a local `sftp-server`.
    pub async fn from_command(command: Command, options: SessionOptions) -> Result<Self> {
        let deadline = options.validate((options.clock)())?;
        Self::from_process(command, options, false, deadline, None).await
    }

    async fn from_process(
        mut command: Command,
        options: SessionOptions,
        is_ssh: bool,
        deadline: Instant,
        host_key_log: Option<Arc<crate::ssh::HostKeyLog>>,
    ) -> Result<Self> {
        let spawn_error = crate::ssh::prepare_process(&mut command);
        #[cfg(windows)]
        let mut stderr = {
            // Tokio's Windows process stderr uses a blocking thread. Own
            // the parent pipe directly so the reader can be cancelled.
            let (reader, writer) = std::io::pipe().map_err(&spawn_error)?;
            command.stderr(writer);
            crate::windows_pipe::ProcessStderr(std::fs::File::from(
                std::os::windows::io::OwnedHandle::from(reader),
            ))
        };
        let mut child = ::tokio::process::Command::from(command)
            .kill_on_drop(true)
            .spawn()
            .map_err(&spawn_error)?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            return Err(spawn_error(io::Error::other("the pipes are missing")));
        };
        #[cfg(not(windows))]
        let Some(mut stderr) = child.stderr.take() else {
            return Err(spawn_error(io::Error::other("the stderr pipe is missing")));
        };
        let tail = Arc::new(Mutex::new(Tail::default()));
        let reader_tail = Arc::clone(&tail);
        let stderr_task = ::tokio::spawn(async move {
            let mut buf = [0; crate::limits::STDERR_BUFFER];
            loop {
                #[cfg(not(windows))]
                let read = ::tokio::io::AsyncReadExt::read(&mut stderr, &mut buf).await;
                #[cfg(windows)]
                let read = stderr.read_async(&mut buf).await;
                if reader_tail
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .record_read(&buf, read)
                {
                    return;
                }
            }
        });
        Self::start(
            Box::pin(stdout),
            Box::pin(stdin),
            Some(Process {
                child,
                host_key_log,
                stderr: tail,
                stderr_task,
            }),
            options,
            deadline,
            is_ssh,
        )
        .await
    }

    /// Speak SFTP over a reader and a writer that are already connected to a
    /// server. Both are dropped when the session ends.
    pub async fn from_io(
        read: impl AsyncRead + Send + 'static,
        write: impl AsyncWrite + Send + 'static,
        options: SessionOptions,
    ) -> Result<Self> {
        let deadline = options.validate((options.clock)())?;
        Self::start(
            Box::pin(read),
            Box::pin(write),
            None,
            options,
            deadline,
            false,
        )
        .await
    }

    async fn start(
        read: Pin<Box<dyn AsyncRead + Send>>,
        write: Pin<Box<dyn AsyncWrite + Send>>,
        process: Option<Process>,
        options: SessionOptions,
        deadline: Instant,
        is_ssh: bool,
    ) -> Result<Self> {
        let pipes = Pipes {
            clock: options.clock,
            read: Some(read),
            write: Some(write),
            process,
            sleep: None,
            buf: vec![0; crate::limits::IO_BUFFER],
            written: 0,
            reported: 0,
            unflushed: false,
            write_failed: false,
            failure: None,
        };
        let client = Client::start(pipes, options, deadline, is_ssh).await?;
        Ok(Self { client })
    }

    /// Download into a local file, from the start or from `checkpoint`.
    ///
    /// The local file is opened only after the remote file passes validation.
    /// A resumed file is truncated to the checkpoint before writing.
    pub async fn download_file(
        &mut self,
        path: impl AsRef<[u8]>,
        local: impl AsRef<Path>,
        options: &DownloadOptions,
        checkpoint: &mut DownloadCheckpoint,
    ) -> Result<u64> {
        let local = local.as_ref();
        let mut sink = LocalFile {
            opening: Box::pin(open_download(local.to_owned(), checkpoint.offset)),
            file: None,
            pending_write: None,
        };
        self.client
            .download(path.as_ref(), &mut sink, options, checkpoint)
            .await
            .map_err(|error| error.with_local_path(local))
    }

    /// Upload a local file, from the start or from `checkpoint`.
    pub async fn upload_file(
        &mut self,
        local: impl AsRef<Path>,
        path: impl AsRef<[u8]>,
        options: &UploadOptions,
        checkpoint: &mut UploadCheckpoint,
    ) -> Result<u64> {
        let local = local.as_ref();
        let result = async {
            let mut file = ::tokio::fs::File::open(local).await.map_err(Error::Local)?;
            let resume = LocalResume {
                offset: checkpoint.offset,
            };
            let len = file.metadata().await.map_err(Error::Local)?.len();
            let seek = resume.checked_seek(len).map_err(Error::Local)?;
            file.seek(seek).await.map_err(Error::Local)?;
            self.upload_with(path, file, options, checkpoint).await
        }
        .await;
        result.map_err(|error| error.with_local_path(local))
    }

    shared_methods!(
        wait,
        Async,
        [AsyncRead + Unpin],
        [AsyncWrite + Unpin],
        async
    );
}

impl Drop for Sftp {
    fn drop(&mut self) {
        self.client.abort();
    }
}

impl std::fmt::Debug for Sftp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sftp")
            .field("usable", &self.is_usable())
            .finish_non_exhaustive()
    }
}
