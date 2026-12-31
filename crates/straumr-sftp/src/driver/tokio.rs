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

#[cfg(test)]
use std::time::Duration;
mod child;
mod stderr;

use crate::locks::KnownLock;
use crate::{PipeStage, Stream};
use std::future::Future;
use std::io;
use std::path::Path;
use std::pin::Pin;
use std::process::Command;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use straumr_base::wakers::CallerWaker;

use ::tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use ::tokio::process::{ChildStdin, ChildStdout};
use straumr_base::time::{Alarm, Deadline};
pub use straumr_host::TokioClock;
use straumr_host::poll_again;

use super::{Launch, Prepared, connect_expired};
use crate::api::shared_methods;
use crate::client::Client;
use crate::error::{Failure, PipeFailure, PipeOp, Result, StopFailure};
use crate::local::{TokioFile, open_tokio_upload};
use crate::process::ProcessFailure;
use crate::process::ProcessLink;
use crate::session::Managed as Session;
use crate::ssh::{SshConfig, ValidatedSshConfig};
use crate::transport::{Sink, Source, StepError, Transport, TransportEnd};
use crate::{DownloadCheckpoint, DownloadOptions, SessionOptions, UploadCheckpoint, UploadOptions};

struct Process {
    /// Killed when this is dropped, unless it is gone.
    child: child::Child,
    stderr: Arc<KnownLock<ProcessFailure>>,
    /// Reads standard error, unless that goes to a file of the caller.
    stderr_task: Option<::tokio::task::JoinHandle<()>>,
}

impl Drop for Process {
    fn drop(&mut self) {
        crate::process::retire(&self.stderr);
        self.stop_collecting();
    }
}

impl Process {
    fn stop_collecting(&mut self) {
        if let Some(task) = self.stderr_task.take() {
            task.abort();
        }
    }

    /// Wait until `enough` is known of the process.
    fn poll_end(
        &mut self,
        cx: &mut Context<'_>,
        wait: crate::process::WaitFor,
        late: Poll<()>,
    ) -> Poll<crate::transport::Close> {
        // A waker is somebody else's code. It is cloned and dropped outside
        // the lock.
        let waker = CallerWaker::new(cx.waker());
        let mut state = crate::process::observe(&self.stderr, || self.child.observe());
        if let Some(outcome) = wait.observed(&state).outcome(late) {
            return Poll::Ready(outcome);
        }
        let runs = !state.has_ended();
        let old = state.waker.replace(waker);
        drop(state);
        drop(old);
        if runs {
            self.child.watch(&self.stderr);
        }
        Poll::Pending
    }
}

type Output = Pin<Box<dyn AsyncWrite + Send>>;
enum Writer {
    Open { stream: Output, dirty: bool },
    Closing(Output),
    Finished,
    Stopped,
}

struct Pipes {
    /// The number of the session.
    session: crate::session::SessionId,
    timer: Alarm,
    /// Both are dropped when the session ends, which closes them, and the writer
    /// as soon as it fails.
    read: Option<Pin<Box<dyn AsyncRead + Send>>>,
    write: Writer,
    process: Option<Process>,
    messages: Option<Arc<KnownLock<ProcessFailure>>>,
    buf: Vec<u8>,
    /// So many bytes at the front of `buf` came before anybody had asked for them, and the session
    /// has yet to get them.
    unread: usize,
    written: crate::session::OutputPosition,
    /// What `written` was when `poll_step` last returned.
    reported: crate::session::OutputPosition,
    failure: Option<PipeFailure>,
    /// The last words, while the observer still hears of what is in them. The process is gone
    /// by then, so nobody could ask for them again.
    untold: Option<Failure>,
}

impl Pipes {
    /// Reads once, if nothing is left of the last read. Whatever ends the input ends it for good.
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<(), TransportEnd>> {
        if self.unread > 0 {
            return Poll::Ready(Ok(()));
        }
        let Some(read) = &mut self.read else {
            return Poll::Ready(Err(TransportEnd::Ended));
        };
        let mut buf = ReadBuf::new(&mut self.buf);
        match ready!(poll_again(read.as_mut().poll_read(cx, &mut buf), cx)) {
            Ok(()) if !buf.filled().is_empty() => {
                self.unread = buf.filled().len();
                return Poll::Ready(Ok(()));
            }
            Ok(()) => {}
            Err(error) => {
                drop(PipeFailure::record(
                    &mut self.failure,
                    Some(PipeFailure::new(self.session, PipeOp::ReadOutput, error)),
                ));
            }
        }
        self.read = None;
        Poll::Ready(Err(TransportEnd::Ended))
    }

    fn deliver(&mut self, session: &mut Session) -> std::result::Result<(), TransportEnd> {
        let bytes = &self.buf[..std::mem::take(&mut self.unread)];
        session.receive_input(bytes).map_err(Into::into)
    }

    fn poll_input(
        &mut self,
        cx: &mut Context<'_>,
        session: &mut Session,
    ) -> Poll<std::result::Result<(), TransportEnd>> {
        ready!(self.poll_fill(cx))?;
        Poll::Ready(self.deliver(session))
    }

    /// Try one write so the caller can check its deadline between short writes.
    /// Ready when all is written and flushed, or cannot be.
    fn poll_output(&mut self, cx: &mut Context<'_>, session: &mut Session) -> Poll<()> {
        if let Writer::Open {
            stream: write,
            dirty,
        } = &mut self.write
            && !session.output().is_empty()
        {
            let output = session.output();
            let chunk = &output[..output.len().min(crate::limits::IO_BUFFER)];
            let result = ready!(poll_again(write.as_mut().poll_write(cx, chunk), cx));
            match result
                .map_err(crate::LocalFault::transport)
                .and_then(|n| crate::transport::checked_write(n, chunk.len()))
            {
                Ok(count) => {
                    session.advance_output(crate::model::OutputBytes::new(count));
                    self.written = self.written.after(count);
                    *dirty = true;
                    if !session.output().is_empty() {
                        // Neither a ready writer nor a pending local source has
                        // promised to wake us for the rest of this output.
                        return straumr_host::come_again(cx);
                    }
                }
                // Replies to earlier requests may still come, and then the end
                // of the other pipe. Closing this one lets the server get there.
                Err(error) => {
                    drop(PipeFailure::record(
                        &mut self.failure,
                        Some({
                            let failure = PipeFailure::from_fault(PipeOp::WriteInput, error);
                            crate::reports::Report::begin(&failure, self.session).tell();
                            failure
                        }),
                    ));
                    self.write = Writer::Stopped;
                }
            }
        }
        if let Writer::Open {
            stream: write,
            dirty,
        } = &mut self.write
            && *dirty
        {
            if let Err(error) = ready!(poll_again(write.as_mut().poll_flush(cx), cx)) {
                drop(PipeFailure::record(
                    &mut self.failure,
                    Some(PipeFailure::new(self.session, PipeOp::FlushInput, error)),
                ));
                self.write = Writer::Stopped;
            } else {
                *dirty = false;
            }
        }
        Poll::Ready(())
    }
}

impl Transport for Pipes {
    fn messages(&self) -> crate::ForeignText {
        self.messages
            .as_ref()
            .map(|tail| tail.lock().messages())
            .unwrap_or_default()
    }

    fn now(&self) -> straumr_base::time::Reading {
        self.timer.reading()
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
        if deadline.passed(self.now()).expect("one transport clock") {
            return Poll::Ready(Err(StepError::Deadline));
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the write side's progress is read from `written`, not from this poll"
        )]
        let _ = self.poll_output(cx, session);
        let wrote = std::mem::replace(&mut self.reported, self.written) != self.written;
        if let Poll::Ready(result) = self.poll_input(cx, session) {
            return Poll::Ready(result.map_err(StepError::End));
        }
        if self.is_over(session) {
            return Poll::Ready(Err(StepError::End(TransportEnd::Ended)));
        }
        if wrote {
            return Poll::Ready(Ok(()));
        }
        ready!(self.poll_deadline(cx, deadline));
        Poll::Ready(Err(StepError::Deadline))
    }

    fn pump(
        &mut self,
        cx: &mut Context<'_>,
        session: &mut Session,
    ) -> std::result::Result<(), TransportEnd> {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the write side's progress is read from `written`, not from this poll"
        )]
        let _ = self.poll_output(cx, session);
        // Ends soon: there are only so many replies to wait for, and one too
        // many is an error.
        while let Poll::Ready(read) = self.poll_input(cx, session) {
            read?;
        }
        if self.is_over(session) {
            return Err(TransportEnd::Ended);
        }
        Ok(())
    }

    fn poll_deadline(&mut self, cx: &mut Context<'_>, deadline: Deadline) -> Poll<()> {
        self.timer.poll_until(cx, deadline)
    }

    fn stop_output(&mut self, _: &mut Session) {
        self.write = Writer::Stopped;
    }

    fn is_broken(&self) -> bool {
        self.read.is_none() || matches!(self.write, Writer::Stopped | Writer::Finished)
    }

    fn take_end(&mut self, session: &mut Session) -> Option<TransportEnd> {
        self.is_over(session).then_some(TransportEnd::Ended)
    }

    /// Nothing reads between two calls. A server can have closed its output and go on taking
    /// changes, which nobody would confirm.
    fn look_ahead(&mut self, session: &mut Session) -> Option<TransportEnd> {
        if let Some(end) = self.take_end(session) {
            return Some(end);
        }
        let mut cx = Context::from_waker(std::task::Waker::noop());
        while let Poll::Ready(filled) = self.poll_fill(&mut cx) {
            if let Err(end) = filled {
                return Some(end);
            }
            // What answers nothing that was sent waits for the next read, which judges it.
            if !session.awaits_reply() {
                break;
            }
            if let Err(end) = self.deliver(session) {
                return Some(end);
            }
        }
        None
    }

    fn bytes_written(&self) -> crate::session::OutputPosition {
        self.written
    }

    fn known_failure(&mut self) -> Failure {
        self.untold.take().unwrap_or_else(|| self.last_words())
    }

    fn poll_told(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        crate::reports::poll_told(self.session, cx)
    }

    fn poll_failure(&mut self, cx: &mut Context<'_>, deadline: Deadline) -> Poll<Failure> {
        if self.untold.is_none() {
            let late = self.poll_deadline(cx, deadline);
            if let Some(process) = &mut self.process {
                let _outcome =
                    ready!(process.poll_end(cx, crate::process::WaitFor::Complete, late));
            }
            self.untold = Some(self.last_words());
        }
        ready!(self.poll_told(cx));
        Poll::Ready(self.known_failure())
    }

    fn poll_close(
        &mut self,
        cx: &mut Context<'_>,
        session: &mut Session,
        deadline: Deadline,
    ) -> Poll<std::result::Result<crate::transport::Close, TransportEnd>> {
        let late = self.poll_deadline(cx, deadline);
        use crate::transport::Output as Status;
        let status = match self.write {
            Writer::Stopped => Status::Failed,
            Writer::Finished => Status::Finished,
            Writer::Open { .. } | Writer::Closing(_) => Status::Pending,
        };
        if status.check(late)?.is_break() {
            return Poll::Ready(Ok(crate::transport::Close::Expired));
        }
        ready!(self.poll_output(cx, session));
        self.write = match std::mem::replace(&mut self.write, Writer::Stopped) {
            Writer::Stopped => return Poll::Ready(Err(TransportEnd::Ended)),
            Writer::Open { stream, .. } => Writer::Closing(stream),
            other => other,
        };
        if let Writer::Closing(write) = &mut self.write {
            if let Err(error) = ready!(poll_again(write.as_mut().poll_shutdown(cx), cx)) {
                drop(PipeFailure::record(
                    &mut self.failure,
                    Some(PipeFailure::new(self.session, PipeOp::ShutdownInput, error)),
                ));
                self.write = Writer::Stopped;
                return Poll::Ready(Err(TransportEnd::Ended));
            }
            self.write = Writer::Finished;
        }
        if let Some(process) = &mut self.process {
            return process
                .poll_end(cx, crate::process::WaitFor::Exit, late)
                .map(Ok);
        }
        Poll::Ready(Ok(crate::transport::Close::Finished))
    }

    fn abort(&mut self) {
        self.stop();
    }
}

impl Pipes {
    /// Whether nothing can be sent any more and nothing is unanswered.
    fn is_over(&self, session: &Session) -> bool {
        // Output that `poll_close` has closed has not failed.
        matches!(self.write, Writer::Stopped) && !session.awaits_reply()
    }
}

impl ProcessLink for Pipes {
    fn diagnostics(&self) -> Option<&KnownLock<ProcessFailure>> {
        self.process.as_ref().map(|process| process.stderr.as_ref())
    }
    fn snapshot(&mut self) -> Failure {
        match &mut self.process {
            Some(process) => {
                crate::process::observe(&process.stderr, || process.child.observe()).last_words()
            }
            None => Failure::of(self.session),
        }
    }
    fn pipe_failure(&self) -> Option<PipeFailure> {
        self.failure.clone()
    }
    fn interrupt(&mut self) {
        self.timer.disarm();
        self.read = None;
        self.write = Writer::Stopped;
        if let Some(process) = &mut self.process {
            process.stop_collecting();
        }
    }
    fn reap(&mut self) -> Option<StopFailure> {
        self.process.take()?.child.stop()
    }
}

impl Drop for Pipes {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Resolution and spawning share the same bound, including work left
/// behind after cancellation. Only spawning belongs to a numbered attempt.
async fn launch_step<T: Send + 'static>(
    timer: &mut Alarm,
    deadline: Deadline,
    timeout: crate::SessionTimeout,
    session: Option<crate::session::SessionId>,
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    static STARTS: ::tokio::sync::Semaphore = ::tokio::sync::Semaphore::const_new(32);
    ::tokio::runtime::Handle::try_current()
        .map_err(|e| PipeStage::Launch.error(io::Error::other(e)))?;
    let start = async move {
        let permit = STARTS
            .acquire()
            .await
            .map_err(|e| PipeStage::Launch.error(io::Error::other(e)))?;
        ::tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work()
        })
        .await
        .map_err(|e| PipeStage::Launch.error(io::Error::other(e)))?
    };
    let mut start = std::pin::pin!(start);
    let result = std::future::poll_fn(|cx| {
        if let Poll::Ready(done) = start.as_mut().poll(cx) {
            return Poll::Ready(done);
        }
        timer
            .poll_until(cx, deadline)
            .map(|()| Err(connect_expired(session, timeout)))
    })
    .await;
    timer.disarm();
    result
}

/// The clock of a new session and the end of its connect timeout, from before
/// anything else is done.
fn begin(options: &SessionOptions) -> Result<(Alarm, Deadline)> {
    let clock = match &options.clock {
        Some(clock) => Arc::clone(clock),
        None => Arc::new(TokioClock::try_current().map_err(|e| PipeStage::Launch.error(e))?),
    };
    let timer = Alarm::off(clock);
    let deadline = Deadline::after(timer.reading(), options.connect_timeout.get());
    Ok((timer, deadline))
}

struct Async<T>(T);

impl<T: AsyncRead + Unpin> Source for Async<T> {
    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<crate::local::LocalResult<usize>> {
        let mut buf = ReadBuf::new(buf);
        ready!(poll_again(
            Pin::new(&mut self.0).poll_read(cx, &mut buf),
            cx
        ))
        .map_err(crate::local::at(crate::LocalOp::ReadSource))?;
        Poll::Ready(Ok(buf.filled().len()))
    }
}

impl<T: AsyncWrite + Unpin> Sink for Async<T> {
    fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<crate::local::LocalResult<usize>> {
        poll_again(Pin::new(&mut self.0).poll_write(cx, buf), cx)
            .map_err(crate::local::at(crate::LocalOp::WriteSink))
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<crate::local::LocalResult<()>> {
        poll_again(Pin::new(&mut self.0).poll_flush(cx), cx)
            .map_err(crate::local::at(crate::LocalOp::FlushSink))
    }
}

macro_rules! wait {
    ($client:expr, close()) => {
        wait!(@ $client.begin_last(), close())
    };
    ($client:expr, $method:ident($($argument:expr),*)) => {
        wait!(@ $client.begin(), $method($($argument),*))
    };
    (@ $operation:expr, $method:ident($($argument:expr),*)) => {{
        let operation = $operation;
        let result = operation.client.$method($($argument),*).await;
        operation.deliver(result)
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
    /// Snapshot the bounded tail of process stderr collected so far. It may
    /// contain server-controlled text. An external stderr file yields empty text.
    pub fn messages(&self) -> crate::ForeignText {
        self.client.messages()
    }

    /// Connect with `ssh` and the default options.
    pub async fn connect(config: &SshConfig) -> Result<Self> {
        Self::connect_with(config, SessionOptions::default()).await
    }

    /// Connect with `ssh`.
    pub async fn connect_with(config: &SshConfig, options: SessionOptions) -> Result<Self> {
        let (mut timer, deadline) = begin(&options)?;
        let config = config.clone();
        let timeout = options.connect_timeout;
        let launch = launch_step(&mut timer, deadline, timeout, None, move || {
            Launch::resolve(&config, timeout)
        })
        .await?;
        Self::from_process(launch, options, timer, deadline).await
    }

    /// Connect using settings resolved by [`SshConfig::validate`].
    pub async fn connect_validated(
        config: &ValidatedSshConfig,
        options: SessionOptions,
    ) -> Result<Self> {
        let (timer, deadline) = begin(&options)?;
        let command = config.command(options.connect_timeout);
        Self::from_process(Launch::Ssh(command.launch()), options, timer, deadline).await
    }

    /// Run `command` and speak SFTP over its standard input and output, as
    /// with a local `sftp-server`.
    ///
    /// When the session ends or does not come about, the process is killed, but not
    /// what it has started.
    pub async fn from_command(command: Command, options: SessionOptions) -> Result<Self> {
        let (timer, deadline) = begin(&options)?;
        Self::from_process(Launch::Custom(command, None), options, timer, deadline).await
    }

    /// As [`Sftp::from_command`], with the standard error of the process going to
    /// `stderr`, such as a log of your own, and not to this session.
    ///
    /// For bounded collection, use Sftp::from_command and copy the retained
    /// tail with Failure::write_diagnostics after failure or close_with_report.
    /// Redirection instead transfers the handle directly to the child.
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
        let (timer, deadline) = begin(&options)?;
        Self::from_process(
            Launch::Custom(command, Some(stderr)),
            options,
            timer,
            deadline,
        )
        .await
    }

    async fn from_process(
        launch: Launch,
        options: SessionOptions,
        timer: Alarm,
        deadline: Deadline,
    ) -> Result<Self> {
        let attempt = super::Attempt::new(deadline, options.connect_timeout);
        let session = attempt.id();
        let mut timer = timer;
        let setup = Self::prepare_process(
            launch,
            options.connect_timeout,
            &mut timer,
            deadline,
            session,
        )
        .await;
        let ((stdout, stdin, process), attempt) = attempt.ready(setup)?;
        Self::start(
            Box::pin(stdout),
            Box::pin(stdin),
            Some(process),
            options,
            timer,
            attempt,
        )
        .await
    }

    async fn prepare_process(
        launch: Launch,
        timeout: crate::SessionTimeout,
        timer: &mut Alarm,
        deadline: Deadline,
        session: crate::session::SessionId,
    ) -> Result<(ChildStdout, ChildStdin, Process)> {
        let clock = Arc::clone(timer.cutoff().clock());
        let interested = Arc::new(());
        let caller = Arc::downgrade(&interested);
        let spawn = move || {
            let Prepared {
                command,
                diagnostics,
                program_choice,
            } = launch.prepare();
            let reaper = crate::process::reaper()?;
            #[cfg(windows)]
            let mut command = command;
            #[cfg(windows)]
            let stderr = if diagnostics.collects() {
                // Tokio's Windows process stderr uses a blocking thread. Own
                // the parent pipe directly so the reader can be cancelled.
                let (reader, writer) = straumr_host::process::ProcessStderr::pair()
                    .map_err(|e| PipeStage::Create(Stream::Stderr).error(e))?;
                command.stderr(writer);
                Some(stderr::Polled::new(reader))
            } else {
                None
            };

            if caller.strong_count() == 0
                || deadline
                    .passed(straumr_base::time::now(clock.as_ref()))
                    .expect("one transport clock")
            {
                return Err(connect_expired(Some(session), timeout));
            }
            let (child, stdio) = child::Child::spawn(reaper, command, session)
                .map_err(|source| crate::process::spawn_error(source, program_choice))?;
            #[cfg(not(windows))]
            let stderr = ();
            Ok((child, stdio, diagnostics, stderr))
        };
        let (child, stdio, diagnostics, stderr) =
            launch_step(timer, deadline, timeout, Some(session), spawn).await?;
        #[cfg(not(windows))]
        let () = stderr;
        #[cfg(test)]
        child::faults::started();
        let (stdin, stdout) = crate::process::streams(stdio.stdin, stdio.stdout)?;
        let stdin = TokioClock::register(|| ChildStdin::from_std(stdin))
            .map_err(|e| PipeStage::Register(Stream::Stdin).error(e))?;
        let stdout = TokioClock::register(|| ChildStdout::from_std(stdout))
            .map_err(|e| PipeStage::Register(Stream::Stdout).error(e))?;
        #[cfg(not(windows))]
        let stderr = stdio
            .stderr
            .map(|pipe| TokioClock::register(|| ::tokio::process::ChildStderr::from_std(pipe)))
            .transpose()
            .map_err(|e| PipeStage::Register(Stream::Stderr).error(e))?;
        crate::process::check_stderr(diagnostics.collects(), stderr.is_some())?;
        let state = ProcessFailure::new(session, diagnostics.bind(stdio.pid));
        let tail = Arc::new(KnownLock::new(state));
        let stderr_task = stderr.map(|stderr| {
            let state = Arc::clone(&tail);
            let guard = crate::process::Worker::Collector(Arc::clone(&tail));
            ::tokio::spawn(async move {
                let _guard = guard;
                stderr::collect(stderr, state).await;
            })
        });
        Ok((
            stdout,
            stdin,
            Process {
                child,
                stderr: tail,
                stderr_task,
            },
        ))
    }

    /// Speak SFTP over a reader and a writer that are already connected to a
    /// server. Both are dropped when the session ends.
    pub async fn from_io(
        read: impl AsyncRead + Send + 'static,
        write: impl AsyncWrite + Send + 'static,
        options: SessionOptions,
    ) -> Result<Self> {
        let (timer, deadline) = begin(&options)?;
        let attempt = super::Attempt::new(deadline, options.connect_timeout);
        Self::start(
            Box::pin(read),
            Box::pin(write),
            None,
            options,
            timer,
            attempt,
        )
        .await
    }

    async fn start(
        read: Pin<Box<dyn AsyncRead + Send>>,
        write: Pin<Box<dyn AsyncWrite + Send>>,
        process: Option<Process>,
        options: SessionOptions,
        timer: Alarm,
        attempt: super::Attempt,
    ) -> Result<Self> {
        let session = attempt.id();
        let pipes = Pipes {
            session,
            timer,
            read: Some(read),
            write: Writer::Open {
                stream: write,
                dirty: false,
            },
            messages: process.as_ref().map(|child| Arc::clone(&child.stderr)),
            process,
            buf: vec![0; crate::limits::IO_BUFFER],
            unread: 0,
            written: Default::default(),
            reported: Default::default(),
            failure: None,
            untold: None,
        };
        let client = Client::start(pipes, options, attempt).await?;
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
        let operation = self.client.begin();
        let id = operation.client.begin_close(file);
        async move {
            let result = operation.client.finish_close(id).await;
            operation.deliver(result)
        }
    }

    /// Download into a regular local file, from the start or from `checkpoint`.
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
    ) -> Result<crate::ByteCount> {
        let local = local.as_ref();
        let mut sink = TokioFile::new(local, checkpoint.offset())
            .map_err(|source| crate::Error::target_error(source, local))?;
        wait!(
            self.client,
            download(path.borrow(), &mut sink, options, checkpoint)
        )
        .map_err(|error| error.with_local_path(local))
    }

    /// Upload a regular local file, from the start or from `checkpoint`.
    pub async fn upload_file(
        &mut self,
        local: impl AsRef<Path>,
        path: impl std::borrow::Borrow<crate::RemotePath>,
        options: &UploadOptions,
        checkpoint: &mut UploadCheckpoint,
    ) -> Result<crate::ByteCount> {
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

impl std::fmt::Debug for Sftp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sftp")
            .field("session", &self.session())
            .field("usable", &self.is_usable())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Error, RemotePath};
    use ::tokio::io::AsyncWriteExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use straumr_test_support::HandClock;

    #[::tokio::test]
    async fn shutdown_observations_at_the_deadline() {
        use crate::transport::Close;
        let clock = HandClock::new();
        let deadline = Deadline::after(clock.time(), Duration::ZERO);
        let mut session = Session::new();
        session.take_output();
        let mut pipes = Pipes {
            session: session.id(),
            timer: Alarm::off(clock.handle()),
            read: None,
            write: Writer::Open {
                stream: Box::pin(::tokio::io::sink()),
                dirty: false,
            },
            process: None,
            messages: None,
            buf: Vec::new(),
            unread: 0,
            written: Default::default(),
            reported: Default::default(),
            failure: None,
            untold: None,
        };
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            pipes.poll_close(&mut cx, &mut session, deadline),
            Poll::Ready(Ok(Close::Expired))
        ));
        pipes.write = Writer::Finished;
        assert!(matches!(
            pipes.poll_close(&mut cx, &mut session, deadline),
            Poll::Ready(Ok(Close::Finished))
        ));
        pipes.write = Writer::Stopped;
        assert!(matches!(
            pipes.poll_close(&mut cx, &mut session, deadline),
            Poll::Ready(Err(TransportEnd::Ended))
        ));
    }

    #[::tokio::test]
    async fn expired_preparation_does_not_attempt_to_spawn() {
        let clock = HandClock::new();
        let options = SessionOptions {
            clock: Some(clock.handle()),
            ..SessionOptions::default()
        };
        let (mut timer, deadline) = begin(&options).unwrap();
        let budget = options.connect_timeout.get();
        let polling = std::thread::current().id();
        let timeout = options.connect_timeout;
        let launch = launch_step(&mut timer, deadline, timeout, None, move || {
            assert_ne!(polling, std::thread::current().id());
            clock.advance(budget + Duration::from_secs(1));
            Ok(Launch::Custom(Command::new(""), None))
        })
        .await;
        let result = match launch {
            Ok(launch) => Sftp::from_process(launch, options, timer, deadline).await,
            Err(error) => Err(error),
        };
        assert!(
            matches!(
                result,
                Err(Error::TimedOut {
                    limit: crate::Expired::Connect(_),
                    ..
                })
            ),
            "{result:?}"
        );
    }

    /// The observer hears of a failure on another thread, and returns only when a task of this
    /// runtime lets it. The session waits for that without its thread, whether its process
    /// ended or its time, and whoever asks again after a dropped call waits too.
    #[cfg(unix)]
    #[test]
    fn a_slow_observer_does_not_stop_the_runtime() {
        use std::sync::{atomic::AtomicBool, mpsc};
        use straumr_test_support::{eventually_async, patience, watched, when_woken};

        async fn case(expires: bool, dropped: bool) {
            // The end comes with the first byte behind INIT.
            const SERVER: &str = r"dd bs=1 count=9 >/dev/null 2>&1
                printf '\000\000\000\005\002\000\000\000\003'
                dd bs=1 count=1 >/dev/null 2>&1";
            let mut command = straumr_test_support::HostTool::Sh.command();
            command.args(["-c", SERVER]);
            let options = SessionOptions::default();
            let (mut timer, deadline) = begin(&options).unwrap();
            let timeout = options.connect_timeout;
            let attempt = crate::driver::Attempt::new(deadline, timeout);
            let session = attempt.id();
            let launch = Launch::Custom(command, None);
            let (stdout, stdin, process) =
                Sftp::prepare_process(launch, timeout, &mut timer, deadline, session)
                    .await
                    .unwrap();
            let state = Arc::clone(&process.stderr);
            let (stdout, stdin) = (Box::pin(stdout), Box::pin(stdin));
            let mut sftp = Sftp::start(stdout, stdin, Some(process), options, timer, attempt)
                .await
                .unwrap();

            let (called, call) = mpsc::channel();
            let (go, wait) = mpsc::channel::<()>();
            let heard = Arc::new(AtomicBool::new(false));
            let hears = Arc::clone(&heard);
            let teller = std::thread::spawn(move || {
                let observer = move |_| {
                    called.send(()).unwrap();
                    wait.recv().unwrap();
                    hears.store(true, Ordering::SeqCst);
                };
                straumr_test_support::observe(observer, || {
                    let error = io::ErrorKind::InvalidData;
                    crate::process::record(&state, &[], Err(error.into()));
                });
            });
            call.recv().unwrap();

            if expires {
                sftp.set_deadline(Duration::ZERO);
            }
            let path = RemotePath::new("/file").unwrap();
            let result = {
                let mut asked = Box::pin(sftp.stat(path.clone()));
                let waits = eventually_async("the session to wait for the observer", async || {
                    crate::reports::awaited(session)
                });
                ::tokio::select! {
                    result = when_woken(asked.as_mut()) => panic!("{result:?}"),
                    () = waits => {}
                }
                if dropped {
                    None
                } else {
                    go.send(()).unwrap();
                    Some(asked.await)
                }
            };
            let result = match result {
                Some(result) => result,
                None => {
                    go.send(()).unwrap();
                    sftp.stat(path).await
                }
            };
            assert!(heard.load(Ordering::SeqCst));
            let failure = match (result, expires) {
                (Err(Error::Closed(failure)), false)
                | (Err(Error::TimedOut { failure, .. }), true) => failure,
                (other, _) => panic!("{other:?}"),
            };
            assert_eq!(failure.io().unwrap().operation, PipeOp::ReadStderr);
            straumr_test_support::joined("the observer", patience(), teller);
        }

        for (expires, dropped) in [(false, false), (false, true), (true, false), (true, true)] {
            watched(patience(), move || {
                ::tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(case(expires, dropped));
            });
        }
    }

    #[::tokio::test]
    async fn an_idle_eof_prevents_the_next_change() {
        let (reader, mut server) = ::tokio::io::duplex(32);
        let (writer, mut requests) = ::tokio::io::duplex(64);
        server.write_all(crate::driver::VERSION).await.unwrap();
        let mut sftp = Sftp::from_io(reader, writer, SessionOptions::default())
            .await
            .unwrap();
        drop(server);
        let result = sftp.remove_file(RemotePath::new("/file").unwrap()).await;
        assert!(matches!(result, Err(Error::Closed(_))), "{result:?}");
        drop(sftp);
        let mut bytes = Vec::new();
        ::tokio::io::AsyncReadExt::read_to_end(&mut requests, &mut bytes)
            .await
            .unwrap();
        assert_eq!(bytes.len(), 9); // INIT only
    }

    /// The reply counts, and the end behind it is seen before the next change goes out.
    #[::tokio::test]
    async fn an_eof_behind_the_reply_to_a_dropped_call_prevents_the_next_change() {
        let (reader, mut server) = ::tokio::io::duplex(64);
        let (writer, mut requests) = ::tokio::io::duplex(64);
        server.write_all(crate::driver::VERSION).await.unwrap();
        let mut sftp = Sftp::from_io(reader, writer, SessionOptions::default())
            .await
            .unwrap();
        {
            let first = std::pin::pin!(sftp.remove_file(RemotePath::new("/a").unwrap()));
            let mut cx = Context::from_waker(std::task::Waker::noop());
            assert!(first.poll(&mut cx).is_pending());
        }
        let mut done = [0; 21];
        (done[3], done[4]) = (17, 101); // STATUS of request 0: OK
        server.write_all(&done).await.unwrap();
        drop(server);
        let result = sftp.remove_file(RemotePath::new("/b").unwrap()).await;
        assert!(matches!(result, Err(Error::Closed(_))), "{result:?}");
        let dropped = sftp.take_dropped_changes().changes;
        assert!(matches!(&dropped[..], [change] if change.outcome() == &crate::Outcome::Done));
        drop(sftp);
        let mut bytes = Vec::new();
        ::tokio::io::AsyncReadExt::read_to_end(&mut requests, &mut bytes)
            .await
            .unwrap();
        assert_eq!(bytes.len(), 9 + 15); // INIT and the first REMOVE
    }

    /// Accept INIT in full, then take a second for each byte of REMOVE.
    struct SlowWriter {
        clock: Arc<HandClock>,
        writes: Arc<AtomicUsize>,
    }

    impl AsyncWrite for SlowWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.writes.fetch_add(1, Ordering::Relaxed) == 0 {
                return Poll::Ready(Ok(buf.len()));
            }
            self.clock.slip(Duration::from_secs(1));
            Poll::Ready(Ok(1))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[::tokio::test]
    async fn a_short_write_does_not_send_the_rest_after_the_deadline() {
        let clock = HandClock::new();
        let options = SessionOptions {
            clock: Some(clock.handle()),
            ..SessionOptions::default()
        };
        let writes = Arc::new(AtomicUsize::new(0));
        let writer = SlowWriter {
            clock,
            writes: Arc::clone(&writes),
        };
        let (reader, mut server) = ::tokio::io::duplex(32);
        server.write_all(crate::driver::VERSION).await.unwrap();
        let mut sftp = Sftp::from_io(reader, writer, options).await.unwrap();
        sftp.set_deadline(Duration::from_secs(1));
        let result = sftp.remove_file(RemotePath::new("/file").unwrap()).await;
        assert_eq!(writes.load(Ordering::Relaxed), 2);
        assert!(matches!(
            result,
            Err(Error::TimedOut {
                limit: crate::Expired::Deadline,
                ..
            })
        ));
    }
}
