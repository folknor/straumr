//! The Tokio driver, behind the `tokio` feature.
//!
//! Unless [`SessionOptions::clock`] says otherwise, the limits of a session run on the time
//! of the runtime in which connecting began, paused or not. That runtime must have its time
//! driver enabled, and has to be running for a limit to end a wait.
//!
//! A process needs the runtime as well, with its I/O driver, and so do local files.
//! [`Sftp::from_io`] with a clock of your own needs no runtime at all: any executor can poll
//! the futures of such a session, as far as its reader and writer allow that.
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
use crate::process::{PipeStage, Stream};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use straumr_base::wakers::CallerWaker;

use ::tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use ::tokio::process::{ChildStdin, ChildStdout};
use straumr_base::time::{Alarm, Deadline};
pub use straumr_host::TokioClock;
use straumr_host::stream::poll_again;

use super::{Launch, Program, connect_expired};
use crate::api::{shared_debug, shared_methods};
use crate::client::Client;
use crate::client::Error;
use crate::client::Opening;
use crate::client::Result;
use crate::client::{DownloadCheckpoint, DownloadOptions, UploadCheckpoint, UploadOptions};
use crate::local::{LocalFault, Sink, Source};
use crate::local::{TokioFile, open_tokio_upload};
use crate::model::OutputBytes;
use crate::model::PipeOp;
use crate::process::ProcessRecord;
use crate::process::{Failure, PipeFailure, StopFailure};
use crate::process::{ProcessLink, Wait, WaitFor};
use crate::session::{Arrival, Link, OutputLog, OutputPosition};
use crate::settings::SessionOptions;
use crate::ssh::SshConfig;
use crate::transport::{StepError, Transport, TransportEnd};

struct Process {
    /// Killed when this is dropped, unless it is gone.
    child: child::Child,
    stderr: Arc<KnownLock<ProcessRecord>>,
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
    fn poll_end(&mut self, cx: &mut Context<'_>, wait: WaitFor, late: Poll<()>) -> Poll<Wait> {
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
    messages: Option<Arc<KnownLock<ProcessRecord>>>,
    buf: Vec<u8>,
    /// So many bytes at the front of `buf` are still to be given to the session, and came when
    /// the writer had done this. They can have waited there since before the next request was
    /// made, and are no answer to that then.
    unread: Option<(usize, Arrival)>,
    /// The account of the writer, which each write goes through.
    log: OutputLog,
    /// What was written when `poll_step` last returned.
    reported: OutputPosition,
    failure: Option<PipeFailure>,
    /// The last words, while the observer still hears of what is in them. The process is gone
    /// by then, so nobody could ask for them again.
    untold: Option<Failure>,
}

impl Pipes {
    /// Reads once, if nothing is left of the last read. Whatever ends the input ends it for good.
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), TransportEnd>> {
        if self.unread.is_some() {
            return Poll::Ready(Ok(()));
        }
        let Some(read) = &mut self.read else {
            return Poll::Ready(Err(TransportEnd::Ended));
        };
        let mut buf = ReadBuf::new(&mut self.buf);
        match ready!(poll_again(read.as_mut().poll_read(cx, &mut buf), cx)) {
            Ok(()) if !buf.filled().is_empty() => {
                self.unread = Some((buf.filled().len(), self.log.arrival()));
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

    fn deliver(&mut self, session: &mut Link<'_>) -> Result<(), TransportEnd> {
        let Some((count, arrival)) = self.unread.take() else {
            return Ok(());
        };
        // No write is under way between two polls, so all of it is used.
        session.receive(&mut &self.buf[..count], &arrival)?;
        Ok(())
    }

    fn poll_input(
        &mut self,
        cx: &mut Context<'_>,
        session: &mut Link<'_>,
    ) -> Poll<Result<(), TransportEnd>> {
        ready!(self.poll_fill(cx))?;
        Poll::Ready(self.deliver(session))
    }

    /// Nothing more is written, so what the session says of its requests is final.
    fn stop_writing(&mut self, session: &mut Link<'_>) {
        self.write = Writer::Stopped;
        session.end_output(&mut self.log);
    }

    /// Try one write so the caller can check its deadline between short writes.
    /// Ready when all is written and flushed, or cannot be.
    fn poll_output(&mut self, cx: &mut Context<'_>, session: &mut Link<'_>) -> Poll<()> {
        if let Writer::Open {
            stream: write,
            dirty,
        } = &mut self.write
            && !session.output().is_empty()
        {
            let output = session.output();
            let chunk = &output[..output.len().min(crate::limits::IO_BUFFER)];
            let offered = chunk.len();
            self.log
                .offer(OutputBytes::new(offered))
                .expect("each write is settled in the poll that made it");
            let result = poll_again(write.as_mut().poll_write(cx, chunk), cx);
            // A writer that is not ready, or fails, has taken nothing: that is what
            // `AsyncWrite` promises. Of one that claims the impossible nothing is known any more.
            let taken = match &result {
                Poll::Ready(Ok(taken)) => *taken,
                Poll::Ready(Err(_)) | Poll::Pending => 0,
            };
            if self.log.settle(OutputBytes::new(taken)).is_err() {
                self.log.lose();
            }
            match ready!(result)
                .map_err(LocalFault::transport)
                .and_then(|n| crate::local::checked_write(n, offered))
            {
                Ok(count) => {
                    session.consume(count);
                    *dirty = true;
                    if !session.output().is_empty() {
                        // Neither a ready writer nor a pending local source has
                        // promised to wake us for the rest of this output.
                        return straumr_host::stream::come_again(cx);
                    }
                }
                // Replies to earlier requests may still come, and then the end
                // of the other pipe. Closing this one lets the server get there.
                Err(error) => {
                    drop(PipeFailure::record(
                        &mut self.failure,
                        Some({
                            let failure = PipeFailure::from_fault(PipeOp::WriteInput, error);
                            crate::process::reports::Report::begin(&failure, self.session).tell();
                            failure
                        }),
                    ));
                    self.stop_writing(session);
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
                self.stop_writing(session);
            } else {
                *dirty = false;
            }
        }
        Poll::Ready(())
    }
}

impl Transport for Pipes {
    fn messages(&self) -> crate::text::ForeignText {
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
        session: &mut Link<'_>,
        deadline: Deadline,
    ) -> Poll<Result<(), StepError>> {
        if deadline.passed(self.now()).expect("one transport clock") {
            return Poll::Ready(Err(StepError::Deadline));
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the write side's progress is read from the log, not from this poll"
        )]
        let _ = self.poll_output(cx, session);
        let written = self.log.confirmed();
        let wrote = std::mem::replace(&mut self.reported, written) != written;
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

    fn pump(&mut self, cx: &mut Context<'_>, session: &mut Link<'_>) -> Result<(), TransportEnd> {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the write side's progress is read from the log, not from this poll"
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

    fn stop_output(&mut self, session: &mut Link<'_>) {
        self.stop_writing(session);
    }

    fn is_broken(&self) -> bool {
        self.read.is_none() || matches!(self.write, Writer::Stopped | Writer::Finished)
    }

    fn take_end(&mut self, session: &mut Link<'_>) -> Option<TransportEnd> {
        self.is_over(session).then_some(TransportEnd::Ended)
    }

    /// Nothing reads between two calls. A server can have closed its output and go on taking
    /// changes, which nobody would confirm.
    fn look_ahead(&mut self, session: &mut Link<'_>) -> Option<TransportEnd> {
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

    fn bytes_written(&self) -> OutputPosition {
        self.log.confirmed()
    }

    fn known_failure(&mut self) -> Failure {
        self.untold.take().unwrap_or_else(|| self.last_words())
    }

    fn poll_told(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        crate::process::reports::poll_told(self.session, cx)
    }

    fn poll_failure(&mut self, cx: &mut Context<'_>, deadline: Deadline) -> Poll<Failure> {
        if self.untold.is_none() {
            let late = self.poll_deadline(cx, deadline);
            if let Some(process) = &mut self.process {
                let _outcome = ready!(process.poll_end(cx, WaitFor::Complete, late));
            }
            self.untold = Some(self.last_words());
        }
        ready!(self.poll_told(cx));
        Poll::Ready(self.known_failure())
    }

    fn poll_close(
        &mut self,
        cx: &mut Context<'_>,
        session: &mut Link<'_>,
        deadline: Deadline,
    ) -> Poll<Result<Wait, TransportEnd>> {
        let late = self.poll_deadline(cx, deadline);
        use crate::transport::Output as Status;
        let status = match self.write {
            Writer::Stopped => Status::Failed,
            Writer::Finished => Status::Finished,
            Writer::Open { .. } | Writer::Closing(_) => Status::Pending,
        };
        if status.check(late)?.is_break() {
            return Poll::Ready(Ok(Wait::Expired));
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
                self.stop_writing(session);
                return Poll::Ready(Err(TransportEnd::Ended));
            }
            self.write = Writer::Finished;
        }
        if let Some(process) = &mut self.process {
            return process.poll_end(cx, WaitFor::Exit, late).map(Ok);
        }
        Poll::Ready(Ok(Wait::Done))
    }

    fn abort(&mut self) {
        self.stop();
    }
}

impl Pipes {
    /// Whether nothing can be sent any more and nothing is unanswered.
    fn is_over(&self, session: &Link<'_>) -> bool {
        // Output that `poll_close` has closed has not failed.
        matches!(self.write, Writer::Stopped) && !session.awaits_reply()
    }
}

impl ProcessLink for Pipes {
    fn diagnostics(&self) -> Option<&KnownLock<ProcessRecord>> {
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
async fn launch_step<T: Send + 'static, E: Into<Error> + Send + 'static>(
    timer: &mut Alarm,
    deadline: Deadline,
    timeout: crate::settings::SessionTimeout,
    session: Option<crate::session::SessionId>,
    work: impl FnOnce() -> Result<T, E> + Send + 'static,
) -> Result<T> {
    static STARTS: ::tokio::sync::Semaphore =
        ::tokio::sync::Semaphore::const_new(crate::limits::STARTS);
    ::tokio::runtime::Handle::try_current()
        .map_err(|e| PipeStage::Launch.error(io::Error::other(e)))?;
    let start = async move {
        let failed = |error| PipeStage::Launch.error(error);
        let permit = STARTS
            .acquire()
            .await
            .map_err(|e| failed(io::Error::other(e)))?;
        ::tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work()
        })
        .await
        .map_err(|e| failed(io::Error::other(e)))?
        .map_err(Into::into)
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
        Some(clock) => clock.clone(),
        None => straumr_base::Shared::<dyn straumr_base::time::Clock>::new(Arc::new(
            TokioClock::try_current().map_err(|e| PipeStage::Launch.error(e.into()))?,
        )),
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
        .map_err(crate::local::at(crate::local::LocalOp::ReadSource))?;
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
            .map_err(crate::local::at(crate::local::LocalOp::WriteSink))
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<crate::local::LocalResult<()>> {
        poll_again(Pin::new(&mut self.0).poll_flush(cx), cx)
            .map_err(crate::local::at(crate::local::LocalOp::FlushSink))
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
/// The same file means the same [`LocalPath`](crate::LocalPath). Another name of the file, by a link or in
/// other letters where case makes no difference, is not recognised. A call whose
/// future still exists goes on after this, even if you have given up on it.
/// Nothing is said about whether the data is on the disk.
///
/// There is no time limit: a step can hang if the file system does.
pub async fn local_file_at_rest(path: &crate::local::LocalPath) {
    crate::local::at_rest(path).await;
}

/// An SFTP session on a Tokio runtime.
///
/// Dropping it ends the connection at once. Use [`Sftp::close`] to let the
/// server finish.
pub struct Sftp {
    client: Client,
}

impl Sftp {
    /// Authenticate the intended server over a connected duplex stream.
    /// The connect budget includes SSH, subsystem acceptance and SFTP negotiation.
    pub async fn over_ssh(
        stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        settings: straumr_ssh::settings::Settings<
            straumr_ssh::trust::HostTrust,
            straumr_ssh::login::Identity,
        >,
        options: SessionOptions,
    ) -> Result<Self> {
        let (timer, deadline) = begin(&options)?;
        let (attempt, log) = Opening::new(deadline, options.connect_timeout);
        let id = attempt.id();
        let clock = timer.cutoff().clock().clone();
        let setup = async move {
            let mut ssh = straumr_ssh::tokio::Client::tracked(
                stream,
                clock,
                &settings.trust,
                &settings.server,
                deadline,
                straumr_base::entropy::OsRng,
                log,
            )?;
            ssh.handshake().await?;
            ssh.login(settings.login)?;
            while !ssh
                .channel()
                .is_some_and(straumr_ssh::channel::Channel::ready)
            {
                ssh.maintain(Deadline::Never).await?;
            }
            Ok::<_, straumr_ssh::blocking::Error>(ssh)
        };
        let (port, attempt) = attempt.ready(
            setup
                .await
                .map_err(|e| super::subsystem::opening(e, id, options.connect_timeout)),
        )?;
        let transport =
            super::subsystem::Stream::new(port, timer, id, options.last_words_timeout.get());
        let client = Client::start(Box::new(transport), options, attempt).await?;
        Ok(Self { client })
    }

    shared_methods! {
        run: wait,
        adapter: Async,
        file: TokioFile,
        read: [AsyncRead + Unpin],
        write: [AsyncWrite + Unpin],
        async: [async],
        await: [.await],
        from_command: {},
        download_file: {
            ///
            /// If the future is dropped, or this returns because time ran out, one step can
            /// still be going on that changes the file. Calling this again with the same path is
            /// fine, on any session. For anything else see [`local_file_at_rest`].
        },
    }

    async fn resolve(
        config: &SshConfig,
        timeout: crate::settings::SessionTimeout,
        timer: &mut Alarm,
        deadline: Deadline,
    ) -> Result<Launch> {
        let config = config.clone();
        launch_step(timer, deadline, timeout, None, move || {
            Launch::resolve(&config, timeout)
        })
        .await
    }

    fn open_upload(
        local: &crate::local::LocalPath,
        offset: crate::model::Offset,
    ) -> impl FnMut(&mut Context<'_>) -> Poll<crate::local::LocalResult<::tokio::fs::File>> + Send + use<>
    {
        let mut opening = Box::pin(open_tokio_upload(local.clone(), offset));
        move |cx| opening.as_mut().poll(cx)
    }

    async fn from_process(
        launch: Launch,
        options: SessionOptions,
        timer: Alarm,
        deadline: Deadline,
    ) -> Result<Self> {
        let (attempt, log) = Opening::new(deadline, options.connect_timeout);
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
            log,
        )
        .await
    }

    async fn prepare_process(
        launch: Launch,
        timeout: crate::settings::SessionTimeout,
        timer: &mut Alarm,
        deadline: Deadline,
        session: crate::session::SessionId,
    ) -> Result<(ChildStdout, ChildStdin, Process)> {
        let clock = timer.cutoff().clock().clone();
        let interested = Arc::new(());
        let caller = Arc::downgrade(&interested);
        let spawn = move || {
            let Program {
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
            .unwrap_or_else(|error| Err(error.into()))
            .map_err(|e| PipeStage::Register(Stream::Stdin).error(e))?;
        let stdout = TokioClock::register(|| ChildStdout::from_std(stdout))
            .unwrap_or_else(|error| Err(error.into()))
            .map_err(|e| PipeStage::Register(Stream::Stdout).error(e))?;
        #[cfg(not(windows))]
        let stderr = stdio
            .stderr
            .map(|pipe| {
                TokioClock::register(|| ::tokio::process::ChildStderr::from_std(pipe))
                    .unwrap_or_else(|error| Err(error.into()))
            })
            .transpose()
            .map_err(|e| PipeStage::Register(Stream::Stderr).error(e))?;
        crate::process::check_stderr(diagnostics.collects(), stderr.is_some())?;
        let state = ProcessRecord::new(session, diagnostics.bind(stdio.pid));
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
        let (attempt, log) = Opening::new(deadline, options.connect_timeout);
        Self::start(
            Box::pin(read),
            Box::pin(write),
            None,
            options,
            timer,
            attempt,
            log,
        )
        .await
    }

    async fn start(
        read: Pin<Box<dyn AsyncRead + Send>>,
        write: Pin<Box<dyn AsyncWrite + Send>>,
        process: Option<Process>,
        options: SessionOptions,
        timer: Alarm,
        attempt: Opening,
        log: OutputLog,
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
            unread: None,
            log,
            reported: Default::default(),
            failure: None,
            untold: None,
        };
        let client = Client::start(Box::new(pipes), options, attempt).await?;
        Ok(Self { client })
    }

    /// Close an open file. For a file that was written, an error here can
    /// be the only sign that the data was not stored.
    ///
    /// The file is closed even if the future is never polled. If it was opened
    /// for writing, [`Sftp::take_dropped_changes`] says how that went.
    pub fn close_file(
        &mut self,
        file: crate::client::RemoteFile,
    ) -> impl Future<Output = Result<()>> + Send + use<'_> {
        let operation = self.client.begin();
        let id = operation.client.begin_close(file);
        async move {
            let result = operation.client.finish_close(id).await;
            operation.deliver(result)
        }
    }
}

shared_debug!();

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::Error;
    use crate::driver::opened;
    use crate::model::RemotePath;
    use ::tokio::io::AsyncWriteExt;
    use std::process::Command;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use straumr_test_support::HandClock;

    #[::tokio::test]
    async fn shutdown_observations_at_the_deadline() {
        use Wait;
        let clock = HandClock::new();
        let deadline = Deadline::after(clock.time(), Duration::ZERO);
        let (mut session, log) = opened();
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
            unread: None,
            log,
            reported: Default::default(),
            failure: None,
            untold: None,
        };
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            pipes.poll_close(&mut cx, &mut session.link(), deadline),
            Poll::Ready(Ok(Wait::Expired))
        ));
        pipes.write = Writer::Finished;
        assert!(matches!(
            pipes.poll_close(&mut cx, &mut session.link(), deadline),
            Poll::Ready(Ok(Wait::Done))
        ));
        pipes.write = Writer::Stopped;
        assert!(matches!(
            pipes.poll_close(&mut cx, &mut session.link(), deadline),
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
            Ok::<_, Error>(Launch::Custom(Command::new(""), None))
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
                    limit: crate::client::Expired::Connect(_),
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
        use straumr_test_wait::{eventually_async, patience, watched, when_woken};

        async fn case(expires: bool, dropped: bool) {
            // The end comes with the first byte behind INIT.
            const SERVER: &str = r"dd bs=1 count=9 >/dev/null 2>&1
                printf '\000\000\000\005\002\000\000\000\003'
                dd bs=1 count=1 >/dev/null 2>&1";
            let mut command = straumr_test_base::HostTool::Sh.command();
            command.args(["-c", SERVER]);
            let options = SessionOptions::default();
            let (mut timer, deadline) = begin(&options).unwrap();
            let timeout = options.connect_timeout;
            let (attempt, log) = Opening::new(deadline, timeout);
            let session = attempt.id();
            let launch = Launch::Custom(command, None);
            let (stdout, stdin, process) =
                Sftp::prepare_process(launch, timeout, &mut timer, deadline, session)
                    .await
                    .unwrap();
            let state = Arc::clone(&process.stderr);
            let (stdout, stdin) = (Box::pin(stdout), Box::pin(stdin));
            let mut sftp = Sftp::start(stdout, stdin, Some(process), options, timer, attempt, log)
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
                straumr_test_events::observe(observer, || {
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
                    crate::process::reports::awaited(session)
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
            straumr_test_wait::joined("the observer", patience(), teller);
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

    /// What was read before a request went out is no answer to it, whenever it is looked at.
    #[::tokio::test]
    async fn an_answer_that_came_before_its_request_confirms_nothing() {
        use crate::proto::Violation;
        for code in [0, 4] {
            // All of it, and its first byte with the rest behind the request.
            for early in [21, 1] {
                let (reader, mut server) = ::tokio::io::duplex(64);
                let (writer, mut requests) = ::tokio::io::duplex(64);
                server.write_all(crate::driver::VERSION).await.unwrap();
                let mut sftp = Sftp::from_io(reader, writer, SessionOptions::default())
                    .await
                    .unwrap();
                let mut status = [0; 21];
                (status[3], status[4], status[12]) = (17, 101, code);
                server.write_all(&status[..early]).await.unwrap();
                let rest = async {
                    // INIT and the REMOVE.
                    let mut asked = [0; 9 + 15];
                    let came = ::tokio::io::AsyncReadExt::read_exact(&mut requests, &mut asked);
                    if early < status.len() {
                        came.await.unwrap();
                        server.write_all(&status[early..]).await.unwrap();
                    }
                };
                let removal = sftp.remove_file(RemotePath::new("/a").unwrap());
                let (result, ()) = straumr_test_wait::join_woken!(removal, rest);
                let violation = match result {
                    Err(Error::Unconfirmed { source, .. }) => match *source {
                        Error::Protocol { violation, .. } => violation,
                        other => panic!("{other:?}"),
                    },
                    Err(Error::Protocol { violation, .. }) => violation,
                    other => panic!("{other:?}"),
                };
                assert!(
                    matches!(violation, Violation::EarlyReply(crate::proto::Op::Remove)),
                    "{violation}"
                );
            }
        }
    }

    /// With a clock of its own, and streams that want no runtime either.
    #[test]
    fn a_session_over_streams_needs_no_runtime() {
        use ::tokio::io::AsyncReadExt;

        /// An executor that only asks again.
        fn by_hand<T>(future: impl Future<Output = T>) -> T {
            assert!(::tokio::runtime::Handle::try_current().is_err());
            let mut future = std::pin::pin!(future);
            let mut cx = Context::from_waker(std::task::Waker::noop());
            for _ in 0..10_000 {
                if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
                    return value;
                }
            }
            panic!("it does not end");
        }

        let clock = HandClock::new();
        let connect = || {
            let (reader, mut server) = ::tokio::io::duplex(64);
            let (writer, requests) = ::tokio::io::duplex(64);
            let options = SessionOptions {
                clock: Some(clock.handle()),
                ..SessionOptions::default()
            };
            let sftp = by_hand(async {
                server.write_all(crate::driver::VERSION).await.unwrap();
                Sftp::from_io(reader, writer, options).await.unwrap()
            });
            (sftp, server, requests)
        };
        let path = |name| RemotePath::new(name).unwrap();
        let dropped = |sftp: &mut Sftp, name| {
            let removal = std::pin::pin!(sftp.remove_file(path(name)));
            let mut cx = Context::from_waker(std::task::Waker::noop());
            assert!(removal.poll(&mut cx).is_pending());
        };

        let (mut sftp, mut server, mut requests) = connect();
        dropped(&mut sftp, "/a");
        let serve = async {
            requests.read_exact(&mut [0; 9]).await.unwrap();
            for id in [0, 1] {
                requests.read_exact(&mut [0; 15]).await.unwrap();
                let mut done = [0; 21];
                (done[3], done[4], done[8]) = (17, 101, id);
                server.write_all(&done).await.unwrap();
            }
        };
        let (second, ()) =
            by_hand(async { straumr_test_wait::join_woken!(sftp.remove_file(path("/b")), serve) });
        second.unwrap();
        let changes = sftp.take_dropped_changes().changes;
        assert!(
            matches!(&changes[..], [change] if change.outcome() == &crate::client::Outcome::Done)
        );
        // A transfer that the server does not answer ends with its time.
        sftp.set_deadline(Duration::from_secs(1));
        let (source, _held) = ::tokio::io::duplex(1);
        {
            let mut upload = std::pin::pin!(sftp.upload(path("/c"), source));
            let mut cx = Context::from_waker(std::task::Waker::noop());
            assert!(upload.as_mut().poll(&mut cx).is_pending());
            clock.advance(Duration::from_secs(1));
            let result = by_hand(upload);
            // The open of it would create the file.
            let Err(Error::Unconfirmed { source, .. }) = result else {
                panic!("{result:?}");
            };
            assert!(matches!(*source, Error::TimedOut { .. }), "{source:?}");
        }

        let (sftp, _server, _requests) = connect();
        by_hand(sftp.close()).unwrap();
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
        assert!(
            matches!(&dropped[..], [change] if change.outcome() == &crate::client::Outcome::Done)
        );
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
                limit: crate::client::Expired::Deadline,
                ..
            })
        ));
    }
}
