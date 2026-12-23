//! The Tokio driver, behind the `tokio` feature.
//!
//! The runtime must have its time driver enabled, and for processes its I/O
//! driver. Unless [`SessionOptions::clock`] says otherwise, the limits of a
//! session run on the time of the runtime in which connecting began, paused or
//! not. That runtime has to be running for a limit to end a wait.
//!
//! A future can be dropped at any point. The session stays usable unless it was
//! ending already. The next one that has something to ask of the server first
//! waits for what the dropped one had sent, closes its files and removes its
//! temporary file. A request that changes something may have been carried out
//! all the same. [`Sftp::take_dropped_changes`] says whether it was.
//!
//! With a named local file it is the same: see [`local_file_at_rest`].

use std::future::Future;
use std::io;
use std::path::Path;
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Instant;

use ::tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use ::tokio::process::Child;
use straumr_time::Deadline;
pub use straumr_time::TokioClock;

use super::Timer;
use crate::api::shared_methods;
use crate::client::Client;
use crate::error::{Error, Failure, PipeFailure, PipeOp, Result};
use crate::local::{TokioFile, open_tokio_upload};
use crate::process::ProcessFailure;
use crate::session::Session;
use crate::ssh::{SshConfig, Startup, ValidatedSshConfig};
use crate::transport::{Sink, Source, StepError, Transport};
use crate::types::{
    DownloadCheckpoint, DownloadOptions, SessionOptions, UploadCheckpoint, UploadOptions,
};

struct Process {
    child: Child,
    _host_key_log: Option<Arc<crate::process::HostKeyLog>>,
    stderr: Arc<Mutex<ProcessFailure>>,
    /// Reads standard error, unless that goes to a file of the caller.
    stderr_task: Option<::tokio::task::JoinHandle<()>>,
    runtime: ::tokio::runtime::Handle,
}

impl Drop for Process {
    fn drop(&mut self) {
        self.stop_collecting();
    }
}

impl Process {
    fn stop_collecting(&self) {
        if let Some(task) = &self.stderr_task {
            task.abort();
        }
    }
}

struct Pipes {
    timer: Timer,
    /// Both are dropped when the session ends, which closes them, and the writer
    /// as soon as it fails.
    read: Option<Pin<Box<dyn AsyncRead + Send>>>,
    write: Option<Pin<Box<dyn AsyncWrite + Send>>>,
    process: Option<Process>,
    buf: Vec<u8>,
    written: u64,
    /// What `written` was when `poll_step` last returned.
    reported: u64,
    unflushed: bool,
    /// All output is flushed, and the rest is closing.
    finished: bool,
    failure: Option<PipeFailure>,
}

/// Retry an interrupted operation on the next poll so even repeated
/// interruptions give the session clock a turn.
fn retry<T>(result: Poll<io::Result<T>>, cx: &Context<'_>) -> Poll<io::Result<T>> {
    match result {
        Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
        other => other,
    }
}

impl Pipes {
    /// Write until there is nothing left or the pipe is full. Ready when all
    /// is written and flushed, or cannot be.
    fn poll_output(&mut self, cx: &mut Context<'_>, session: &mut Session) -> Poll<()> {
        while let Some(write) = &mut self.write
            && !session.output().is_empty()
        {
            let output = session.output();
            let chunk = &output[..output.len().min(crate::limits::IO_BUFFER)];
            let result = ready!(retry(write.as_mut().poll_write(cx, chunk), cx));
            match result.and_then(|n| crate::transport::checked_write(n, chunk.len())) {
                Ok(count) => {
                    session.consume_output(count);
                    self.written += count as u64;
                    self.unflushed = true;
                }
                // Replies to earlier requests may still come, and then the end
                // of the other pipe. Closing this one lets the server get there.
                Err(error) => {
                    self.failure
                        .get_or_insert(PipeFailure::new(PipeOp::WriteInput, error));
                    self.write = None;
                }
            }
        }
        if let Some(write) = &mut self.write
            && self.unflushed
        {
            if let Err(error) = ready!(retry(write.as_mut().poll_flush(cx), cx)) {
                self.failure
                    .get_or_insert(PipeFailure::new(PipeOp::FlushInput, error));
                self.write = None;
            }
            self.unflushed = false;
        }
        Poll::Ready(())
    }
}

impl Transport for Pipes {
    fn now(&self) -> Instant {
        self.timer.now()
    }

    fn disarm(&mut self) {
        self.timer.disarm();
    }

    fn poll_step(
        &mut self,
        cx: &mut Context<'_>,
        session: &mut Session,
        deadline: Deadline,
    ) -> Poll<std::result::Result<(), StepError>> {
        if deadline.passed(self.now()) {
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
        match retry(read.as_mut().poll_read(cx, &mut buf), cx) {
            Poll::Ready(Ok(())) if !buf.filled().is_empty() => {
                return Poll::Ready(session.receive(buf.filled()).map_err(Into::into));
            }
            Poll::Ready(Err(error)) => {
                self.failure
                    .get_or_insert(PipeFailure::new(PipeOp::ReadOutput, error));
                return Poll::Ready(Err(Error::Closed(Failure::default()).into()));
            }
            Poll::Ready(Ok(())) => {
                return Poll::Ready(Err(Error::Closed(Failure::default()).into()));
            }
            Poll::Pending => {}
        }
        if self.is_over(session) {
            return Poll::Ready(Err(Error::Closed(Failure::default()).into()));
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
            match retry(read.as_mut().poll_read(cx, &mut buf), cx) {
                Poll::Ready(Ok(())) if !buf.filled().is_empty() => session.receive(buf.filled())?,
                Poll::Ready(Err(error)) => {
                    self.failure
                        .get_or_insert(PipeFailure::new(PipeOp::ReadOutput, error));
                    return Err(Error::Closed(Failure {
                        io: self.failure.clone(),
                        ..Failure::default()
                    }));
                }
                Poll::Ready(Ok(())) => {
                    return Err(Error::Closed(Failure {
                        io: self.failure.clone(),
                        ..Failure::default()
                    }));
                }
                Poll::Pending => break,
            }
        }
        if self.is_over(session) {
            return Err(Error::Closed(Failure::default()));
        }
        Ok(())
    }

    fn poll_deadline(&mut self, cx: &mut Context<'_>, deadline: Deadline) -> Poll<()> {
        self.timer.poll(cx, deadline)
    }

    fn stop_output(&mut self, _: &mut Session) {
        self.write = None;
    }

    fn is_broken(&self) -> bool {
        self.write.is_none()
    }

    fn is_over(&self, session: &mut Session) -> bool {
        self.is_broken() && !session.awaits_reply()
    }

    fn bytes_written(&self) -> u64 {
        self.written
    }

    fn known_failure(&mut self) -> Failure {
        let mut failure = Failure::default();
        if let Some(process) = &mut self.process {
            let exit = process.child.try_wait();
            let mut state = process
                .stderr
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            state.observe_wait(exit);
            failure = state.failure();
        }
        failure.io = self.failure.clone().or(failure.io);
        failure.cleanup = self.stop();
        failure
    }

    fn poll_failure(&mut self, cx: &mut Context<'_>, deadline: Deadline) -> Poll<Failure> {
        let late = self.poll_deadline(cx, deadline).is_ready();
        if let Some(process) = &mut self.process
            && !late
        {
            let exit = std::pin::pin!(process.child.wait()).poll(cx);
            // A waker is somebody else's code. It is cloned and dropped outside
            // the lock.
            let waker = cx.waker().clone();
            let mut state = process
                .stderr
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Poll::Ready(result) = exit {
                state.observe_wait(result.map(Some));
            }
            if !state.is_complete() {
                let old = state.waker.replace(waker);
                drop(state);
                drop(old);
                return Poll::Pending;
            }
        }
        Poll::Ready(self.known_failure())
    }

    fn poll_close(
        &mut self,
        cx: &mut Context<'_>,
        session: &mut Session,
        deadline: Deadline,
    ) -> Poll<Result<()>> {
        if self.poll_deadline(cx, deadline).is_ready() {
            return Poll::Ready(Ok(()));
        }
        ready!(self.poll_output(cx, session));
        if self.write.is_none() && !self.finished {
            return Poll::Ready(Err(Error::Closed(Failure::default())));
        }
        self.finished = true;
        if let Some(write) = &mut self.write {
            if let Err(error) = ready!(retry(write.as_mut().poll_shutdown(cx), cx)) {
                self.failure
                    .get_or_insert(PipeFailure::new(PipeOp::ShutdownInput, error));
                self.write = None;
                return Poll::Ready(Err(Error::Closed(Failure::default())));
            }
            self.write = None;
        }
        if let Some(process) = &mut self.process {
            drop(ready!(std::pin::pin!(process.child.wait()).poll(cx)));
        }
        Poll::Ready(Ok(()))
    }

    fn abort(&mut self) {
        self.stop();
    }
}

impl Pipes {
    fn stop(&mut self) -> Option<PipeFailure> {
        self.timer.disarm();
        self.read = None;
        self.write = None;
        let mut process = self.process.take()?;
        process.stop_collecting();
        let (reap, failure) =
            crate::process::stop(&mut process.child, Child::try_wait, Child::start_kill);
        if reap {
            drop(process.runtime.clone().spawn(async move {
                if let Err(error) = process.child.wait().await {
                    crate::process::report_stop_failure(&error);
                }
                drop(process);
            }));
        }
        failure
    }
}

impl Drop for Pipes {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The clock of a new session and the end of its connect timeout, from before
/// anything else is done.
fn begin(options: &SessionOptions) -> (Timer, Deadline) {
    let clock = options
        .clock
        .clone()
        .unwrap_or_else(|| Arc::new(TokioClock::current()));
    let timer = Timer::new(clock);
    let deadline = Deadline::after(timer.now(), options.connect_timeout.get());
    (timer, deadline)
}

struct Async<T>(T);

impl<T: AsyncRead + Unpin> Source for Async<T> {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut buf = ReadBuf::new(buf);
        ready!(retry(Pin::new(&mut self.0).poll_read(cx, &mut buf), cx))?;
        Poll::Ready(Ok(buf.filled().len()))
    }
}

impl<T: AsyncWrite + Unpin> Sink for Async<T> {
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        retry(Pin::new(&mut self.0).poll_write(cx, buf), cx)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        retry(Pin::new(&mut self.0).poll_flush(cx), cx)
    }
}

macro_rules! wait {
    ($client:expr, $method:ident($($argument:expr),*)) => {{
        $client.begin();
        let result = $client.$method($($argument),*).await;
        $client.deliver(result)
    }};
}

/// Wait until no [`Sftp::download_file`] that was dropped before this, or returned
/// because its time ran out, can change the file at `path` any more, or make it.
///
/// Such a call leaves at most one step going on, which is opening the file or a
/// write, on a thread where nothing can stop it. `download_file` and `upload_file`,
/// also those of the blocking driver, let it end before they open the same file,
/// whatever session and checkpoint they are given. Before you do something else
/// with the file, such as renaming, reading or removing it, wait for this.
///
/// The same file means the same path. A relative one counts from the working
/// directory when the call begins to run. Another name of the file, by a link or in
/// other letters where case makes no difference, is not recognised. A call whose
/// future still exists goes on after this, even if you have given up on it.
/// Nothing is said about whether the data is on the disk.
///
/// There is no time limit: a step can hang if the file system does. It is an
/// error if the path is empty or the working directory cannot be found out.
pub async fn local_file_at_rest(path: impl AsRef<Path>) -> io::Result<()> {
    crate::local::at_rest(path.as_ref()).await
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
        let (timer, deadline) = begin(&options);
        let launch = config.command(options.connect_timeout)?.launch();
        Self::from_process(
            launch.command,
            None,
            options,
            timer,
            deadline,
            Some(&launch.startup),
        )
        .await
    }

    /// Connect using settings resolved by [`SshConfig::validate`].
    pub async fn connect_validated(
        config: &ValidatedSshConfig,
        options: SessionOptions,
    ) -> Result<Self> {
        let (timer, deadline) = begin(&options);
        let launch = config.command(options.connect_timeout).launch();
        Self::from_process(
            launch.command,
            None,
            options,
            timer,
            deadline,
            Some(&launch.startup),
        )
        .await
    }

    /// Run `command` and speak SFTP over its standard input and output, as
    /// with a local `sftp-server`.
    pub async fn from_command(command: Command, options: SessionOptions) -> Result<Self> {
        let (timer, deadline) = begin(&options);
        Self::from_process(command, None, options, timer, deadline, None).await
    }

    /// As [`Sftp::from_command`], with the standard error of the process going to
    /// `stderr`, such as a log of your own, and not to this session.
    ///
    /// The process writes to the file itself. Nothing of that is held back, cut
    /// off or kept here, so [`Failure::message`] is empty, and nobody reports a
    /// write that fails. What the process has started can go on writing after the
    /// session has ended. To read the file afterwards, open it again, or keep a
    /// handle of your own, which shares its position with that of the process.
    ///
    /// If `stderr` is really a pipe, somebody has to read from it: a process that
    /// blocks on it answers no more.
    pub async fn from_command_with_stderr(
        command: Command,
        stderr: std::fs::File,
        options: SessionOptions,
    ) -> Result<Self> {
        let (timer, deadline) = begin(&options);
        Self::from_process(command, Some(stderr), options, timer, deadline, None).await
    }

    async fn from_process(
        mut command: Command,
        stderr: Option<std::fs::File>,
        options: SessionOptions,
        timer: Timer,
        deadline: Deadline,
        startup: Option<&Startup>,
    ) -> Result<Self> {
        let collects = stderr.is_none();
        let spawn_error = crate::process::prepare_process(&mut command, stderr);
        #[cfg(windows)]
        let stderr = if collects {
            // Tokio's Windows process stderr uses a blocking thread. Own
            // the parent pipe directly so the reader can be cancelled.
            let (reader, writer) = std::io::pipe().map_err(&spawn_error)?;
            command.stderr(writer);
            Some(crate::windows_pipe::ProcessStderr(std::fs::File::from(
                std::os::windows::io::OwnedHandle::from(reader),
            )))
        } else {
            None
        };
        let mut child = ::tokio::process::Command::from(command)
            .kill_on_drop(true)
            .spawn()
            .map_err(&spawn_error)?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            return Err(spawn_error(io::Error::other("the pipes are missing")));
        };
        #[cfg(not(windows))]
        let stderr = child.stderr.take();
        if collects != stderr.is_some() {
            return Err(spawn_error(io::Error::other("the stderr pipe is missing")));
        }
        let tail = Arc::new(Mutex::new(ProcessFailure::new(collects)));
        let stderr_task = stderr.map(|mut stderr| {
            let tail = Arc::clone(&tail);
            ::tokio::spawn(async move {
                let mut buf = [0; crate::limits::STDERR_BUFFER];
                loop {
                    #[cfg(not(windows))]
                    let read = ::tokio::io::AsyncReadExt::read(&mut stderr, &mut buf).await;
                    #[cfg(windows)]
                    let read = stderr.read_async(&mut buf).await;
                    if matches!(&read, Err(e) if e.kind() == io::ErrorKind::Interrupted) {
                        ::tokio::task::yield_now().await;
                        continue;
                    }
                    let mut tail = tail.lock().unwrap_or_else(PoisonError::into_inner);
                    if tail.record_read(&buf, read) {
                        let waker = tail.waker.take();
                        drop(tail);
                        if let Some(waker) = waker {
                            waker.wake();
                        }
                        return;
                    }
                }
            })
        });
        Self::start(
            Box::pin(stdout),
            Box::pin(stdin),
            Some(Process {
                child,
                _host_key_log: startup.and_then(|startup| startup.log.clone()),
                stderr: tail,
                stderr_task,
                runtime: ::tokio::runtime::Handle::current(),
            }),
            options,
            timer,
            deadline,
            startup,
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
        let (timer, deadline) = begin(&options);
        Self::start(
            Box::pin(read),
            Box::pin(write),
            None,
            options,
            timer,
            deadline,
            None,
        )
        .await
    }

    async fn start(
        read: Pin<Box<dyn AsyncRead + Send>>,
        write: Pin<Box<dyn AsyncWrite + Send>>,
        process: Option<Process>,
        options: SessionOptions,
        timer: Timer,
        deadline: Deadline,
        startup: Option<&Startup>,
    ) -> Result<Self> {
        let pipes = Pipes {
            timer,
            read: Some(read),
            write: Some(write),
            process,
            buf: vec![0; crate::limits::IO_BUFFER],
            written: 0,
            reported: 0,
            unflushed: false,
            finished: false,
            failure: None,
        };
        let client = Client::start(pipes, options, deadline, startup).await?;
        Ok(Self { client })
    }

    /// Close an open file. For a file that was written, an error here can
    /// be the only sign that the data was not stored.
    ///
    /// The file is closed even if the future is never polled. If it was opened
    /// for writing, [`Sftp::take_dropped_changes`] says how that went.
    pub fn close_file(
        &mut self,
        file: crate::RemoteFile,
    ) -> impl Future<Output = Result<()>> + Send + use<'_> {
        let id = self.client.begin_close(file);
        async move {
            let result = self.client.finish_close(id).await;
            self.client.deliver(result)
        }
    }

    /// Download into a local file, from the start or from `checkpoint`.
    ///
    /// A fresh checkpoint creates or empties the file. Otherwise the file is
    /// cut back to the checkpoint and continued; it must be the one written
    /// before. It is not touched until the remote file is open and has passed
    /// the checks. The data is not synced to disk.
    ///
    /// If the future is dropped, or this returns because time ran out, one step can still be going
    /// on that changes the file. Calling this again with the same path is fine, on
    /// any session. For anything else see [`local_file_at_rest`].
    pub async fn download_file(
        &mut self,
        path: impl std::borrow::Borrow<crate::RemotePath>,
        local: impl AsRef<Path>,
        options: &DownloadOptions,
        checkpoint: &mut DownloadCheckpoint,
    ) -> Result<u64> {
        let local = local.as_ref();
        let mut sink = TokioFile::new(local, checkpoint.offset);
        wait!(
            self.client,
            download(path.borrow(), &mut sink, options, checkpoint)
        )
        .map_err(|error| error.with_local_path(local))
    }

    /// Upload a local file, from the start or from `checkpoint`.
    pub async fn upload_file(
        &mut self,
        local: impl AsRef<Path>,
        path: impl std::borrow::Borrow<crate::RemotePath>,
        options: &UploadOptions,
        checkpoint: &mut UploadCheckpoint,
    ) -> Result<u64> {
        let local = local.as_ref();
        let mut opening = std::pin::pin!(open_tokio_upload(local.to_owned(), checkpoint.offset()));
        let open = |cx: &mut Context<'_>| opening.as_mut().poll(cx);
        wait!(
            self.client,
            upload_file(open, Async, path.borrow(), options, checkpoint)
        )
        .map_err(|error| error.with_local_path(local))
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
