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
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Instant;

use ::tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use ::tokio::process::Child;
use ::tokio::time::{Sleep, sleep_until};

use crate::api::shared_methods;
use crate::client::Client;
use crate::error::{Error, Failure, PipeFailure, Result};
use crate::session::Session;
use crate::ssh::{SshConfig, Tail, classify};
use crate::transport::{Sink, Source, Transport};
use crate::types::{
    DownloadCheckpoint, DownloadOptions, SessionOptions, UploadCheckpoint, UploadOptions,
};

struct Process {
    child: Child,
    stderr: Arc<Mutex<Tail>>,
    is_ssh: bool,
}

struct Pipes {
    clock: fn() -> Instant,
    /// Both are dropped when the session ends, which closes them.
    read: Option<Pin<Box<dyn AsyncRead + Send>>>,
    write: Option<Pin<Box<dyn AsyncWrite + Send>>>,
    process: Option<Process>,
    sleep: Option<Pin<Box<Sleep>>>,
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
            match ready!(write.as_mut().poll_write(cx, session.output())) {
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
    ) -> Poll<Result<()>> {
        if (self.clock)() >= deadline {
            return Poll::Ready(Err(Error::TimedOut("")));
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the write side's progress is read from `written`, not from this poll"
        )]
        let _ = self.poll_output(cx, session);
        let wrote = std::mem::replace(&mut self.reported, self.written) != self.written;
        let Some(read) = &mut self.read else {
            return Poll::Ready(Err(Error::Closed(Failure::default())));
        };
        let mut buf = ReadBuf::new(&mut self.buf);
        match read.as_mut().poll_read(cx, &mut buf) {
            Poll::Ready(Ok(())) if !buf.filled().is_empty() => {
                return Poll::Ready(session.receive(buf.filled()));
            }
            Poll::Ready(Err(error)) => {
                self.failure
                    .get_or_insert(PipeFailure::new("reading SFTP output", &error));
                return Poll::Ready(Err(Error::Closed(Failure::default())));
            }
            Poll::Ready(Ok(())) => return Poll::Ready(Err(Error::Closed(Failure::default()))),
            Poll::Pending => {}
        }
        if wrote {
            return Poll::Ready(Ok(()));
        }
        ready!(self.poll_deadline(cx, deadline));
        Poll::Ready(Err(Error::TimedOut("")))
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
        let deadline = deadline.into();
        let sleep = self
            .sleep
            .get_or_insert_with(|| Box::pin(sleep_until(deadline)));
        if sleep.deadline() != deadline {
            sleep.as_mut().reset(deadline);
        }
        sleep.as_mut().poll(cx)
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
                    .get_or_insert(PipeFailure::new("waiting for ssh", &error));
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
            failure.io = self.failure;
            return Poll::Ready(failure);
        }
        tail.waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn startup_error(&self, failure: Failure) -> Error {
        match &self.process {
            Some(process) if process.is_ssh => classify(failure),
            _ => Error::Connect(failure),
        }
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
        if let Some(process) = &mut self.process {
            // Tokio reaps a killed child that is dropped.
            straumr_diagnostics::report!(straumr_diagnostics::Event::SftpProcessStopRequested);
            if let Err(error) = process.child.start_kill() {
                straumr_diagnostics::report!(straumr_diagnostics::Event::SftpProcessStopFailed {
                    kind: error.kind()
                });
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
        let started = (options.clock)();
        let command = config.command(options.connect_timeout)?;
        Self::from_process(command, options, true, started).await
    }

    /// Run `command` and speak SFTP over its standard input and output, as
    /// with a local `sftp-server`.
    pub async fn from_command(command: Command, options: SessionOptions) -> Result<Self> {
        let started = (options.clock)();
        Self::from_process(command, options, false, started).await
    }

    async fn from_process(
        mut command: Command,
        options: SessionOptions,
        is_ssh: bool,
        started: Instant,
    ) -> Result<Self> {
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = ::tokio::process::Command::from(command)
            .kill_on_drop(true)
            .spawn()
            .map_err(Error::Spawn)?;
        let (Some(stdin), Some(stdout), Some(mut stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            return Err(Error::Spawn(io::Error::other("the pipes are missing")));
        };
        let tail = Arc::new(Mutex::new(Tail::default()));
        let process = Process {
            child,
            stderr: Arc::clone(&tail),
            is_ssh,
        };
        // Ends with the pipe, which is when the process is gone.
        ::tokio::spawn(async move {
            let mut buf = [0; 4096];
            loop {
                let count = stderr.read(&mut buf).await.unwrap_or_else(|error| {
                    straumr_diagnostics::report!(straumr_diagnostics::Event::SftpReadFailed {
                        stderr: true,
                        kind: error.kind(),
                    });
                    0
                });
                let mut tail = tail.lock().unwrap_or_else(PoisonError::into_inner);
                tail.push(&buf[..count]);
                tail.ended = count == 0;
                if tail.ended {
                    if let Some(waker) = tail.waker.take() {
                        waker.wake();
                    }
                    return;
                }
            }
        });
        Self::start(
            Box::pin(stdout),
            Box::pin(stdin),
            Some(process),
            options,
            started,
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
        let started = (options.clock)();
        Self::start(Box::pin(read), Box::pin(write), None, options, started).await
    }

    async fn start(
        read: Pin<Box<dyn AsyncRead + Send>>,
        write: Pin<Box<dyn AsyncWrite + Send>>,
        process: Option<Process>,
        options: SessionOptions,
        started: Instant,
    ) -> Result<Self> {
        let pipes = Pipes {
            clock: options.clock,
            read: Some(read),
            write: Some(write),
            process,
            sleep: None,
            buf: vec![0; 64 * 1024],
            written: 0,
            reported: 0,
            unflushed: false,
            write_failed: false,
            failure: None,
        };
        let client = Client::start(pipes, options, started).await?;
        Ok(Self { client })
    }

    shared_methods!(wait async);

    /// Copy a remote file to `sink` and return its size. The sink is flushed.
    ///
    /// On an error the sink has received part of the file.
    pub async fn download(
        &mut self,
        path: impl AsRef<[u8]>,
        sink: impl AsyncWrite + Unpin,
    ) -> Result<u64> {
        let mut checkpoint = DownloadCheckpoint::default();
        self.download_with(path, sink, &DownloadOptions::default(), &mut checkpoint)
            .await
    }

    /// As [`Sftp::download`], with options, starting at `checkpoint` and
    /// keeping it up to date, also when this future is dropped. See
    /// [`DownloadCheckpoint`] for how to resume. Returns the size of the file,
    /// including what came before the resume.
    pub async fn download_with(
        &mut self,
        path: impl AsRef<[u8]>,
        sink: impl AsyncWrite + Unpin,
        options: &DownloadOptions,
        checkpoint: &mut DownloadCheckpoint,
    ) -> Result<u64> {
        let mut sink = Async(sink);
        self.client
            .download(path.as_ref(), &mut sink, options, checkpoint)
            .await
    }

    /// Read a whole remote file of at most `max_size` bytes.
    pub async fn read(&mut self, path: impl AsRef<[u8]>, max_size: u64) -> Result<Vec<u8>> {
        let mut data = Vec::new();
        let options = DownloadOptions {
            max_size: Some(max_size),
            ..DownloadOptions::default()
        };
        let mut checkpoint = DownloadCheckpoint::default();
        self.download_with(path, &mut data, &options, &mut checkpoint)
            .await?;
        Ok(data)
    }

    /// Copy `source` to a remote file, created or replaced, and return the
    /// number of bytes. Readers can see the file grow; see
    /// [`Sftp::upload_atomic`].
    pub async fn upload(
        &mut self,
        path: impl AsRef<[u8]>,
        source: impl AsyncRead + Unpin,
    ) -> Result<u64> {
        let mut checkpoint = UploadCheckpoint::default();
        self.upload_with(path, source, &UploadOptions::default(), &mut checkpoint)
            .await
    }

    /// As [`Sftp::upload`], with options, starting at `checkpoint` and keeping
    /// it up to date, also when this future is dropped. See
    /// [`UploadCheckpoint`] for how to resume; the source will have been read
    /// further than the checkpoint. Returns the size of the file, including
    /// what came before the resume.
    pub async fn upload_with(
        &mut self,
        path: impl AsRef<[u8]>,
        source: impl AsyncRead + Unpin,
        options: &UploadOptions,
        checkpoint: &mut UploadCheckpoint,
    ) -> Result<u64> {
        let mut source = Async(source);
        self.client
            .upload(path.as_ref(), &mut source, options, checkpoint)
            .await
    }

    /// Upload to a temporary name in the same directory and then rename it to
    /// `path`, so that nobody sees part of the file.
    ///
    /// Replaces `path`, or with [`UploadOptions::exclusive`] fails if it
    /// exists. The latter uses the protocol's plain rename. OpenSSH checks and
    /// renames in one step; another server may let two uploads race.
    ///
    /// With [`UploadOptions::mode`] the file is private until it is complete.
    /// Without it the server's default permissions hold from the start. On failure the temporary file is removed if possible, and after
    /// a dropped future by the next operation. [`Sftp::interrupted_upload`]
    /// tells what is left. If the connection is lost during the rename the
    /// error is [`Error::CommitUnknown`].
    pub async fn upload_atomic(
        &mut self,
        path: impl AsRef<[u8]>,
        source: impl AsyncRead + Unpin,
        options: &UploadOptions,
    ) -> Result<u64> {
        let mut source = Async(source);
        self.client
            .upload_atomic(path.as_ref(), &mut source, options)
            .await
    }

    /// Wait until the server has answered everything, then close the
    /// connection and let the process end. If it does not within the idle
    /// timeout it is killed.
    pub async fn close(mut self) -> Result<()> {
        self.client.close().await
    }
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
