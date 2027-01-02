//! The blocking driver.
//!
//! A read from a pipe cannot be given a time limit, and a write can block
//! because the other side is blocked writing to us. So one thread reads, one
//! writes, and the caller only ever waits on a condition variable. When time
//! is up the caller leaves at once; killing the process then frees the
//! threads. Nobody waits for them. A descendant of the process can keep the pipes
//! open. On Unix the threads end all the same. On Windows those on standard input
//! and output can last as long as that descendant.
//!
//! When the system has no thread to give is the likely moment for a session to
//! end. So every thread it can need, up to its last cleanup, is started before
//! there is anything to clean up, and ending it starts none. A thread is given
//! what it works on afterwards: what a failed start would drop must not be
//! something whose drop waits for the session to end.
//!
//! The writer has nothing more to do once a session ends and it has closed its pipe. So on
//! Linux it then waits for the end of the process and tells the caller. Where that cannot be
//! had, or while the writer is stuck, the caller asks again and again.

use crate::process::PipeStage;
#[cfg(unix)]
use crate::process::Stream;
use std::future::Future;
use std::io::{self, Read, Write};
use std::pin::pin;
use std::sync::Arc;
use std::sync::mpsc::{self, SyncSender};
use std::task::{Context, Poll, Waker};
#[cfg(test)]
use std::time::Duration;
use std::time::Instant;
use straumr_base::{RankedGuard, Signal};

use straumr_base::time::Deadline;
use straumr_host::process::{Next, ProcessEnd, Supervised, blocking};
use straumr_host::{BlockingClock, Sleeper, Watched};

use super::{Launch, Program, connect_expired};
use crate::api::{shared_debug, shared_methods};
use crate::client::Client;
use crate::client::Opening;
use crate::client::{DownloadCheckpoint, DownloadOptions, UploadCheckpoint, UploadOptions};
use crate::client::{Error, Res, Result};
use crate::local::{Blocking, LocalFault, checked_read, checked_write};
use crate::local::{BlockingFile, open_blocking_upload};
use crate::locks::{KnownLock, PipesLock};
use crate::model::PipeOp;
use crate::process::ProcessRecord;
use crate::process::{Failure, LaunchError, PipeFailure, ProcessLink, StopFailure, Wait, WaitFor};
use crate::session::{Link, OutputLog, OutputPosition};
use crate::settings::{InvalidConfig, SessionOptions};
use crate::ssh::SshConfig;
use crate::text::ForeignText;
use crate::transport::{Output, StepError, Transport, TransportEnd};

use straumr_host::ThreadRole;
// Names of a `NamedThread`. The sftp-idle bench counts the threads for stderr.
#[cfg(test)]
const READ_THREAD: &str = ThreadRole::Read.name();
#[cfg(test)]
const WRITE_THREAD: &str = ThreadRole::Write.name();
#[cfg(all(test, unix))]
const STDERR_THREAD: &str = ThreadRole::Stderr.name();
#[cfg(test)]
const INTERRUPT_THREAD: &str = ThreadRole::Intr.name();

mod state;
use state::{Flushed, Inbox, Order, State};

/// What the threads and the caller share. No I/O happens under the lock.
struct Shared {
    /// The number of the session.
    session: straumr_base::ids::SessionId,
    state: PipesLock<State>,
    changed: Signal,
}

impl Watched for Shared {
    type State = State;

    fn lock(&self) -> RankedGuard<'_, State> {
        self.state.lock()
    }

    fn changed(&self) -> &Signal {
        &self.changed
    }
}

impl Shared {
    fn lock(&self) -> RankedGuard<'_, State> {
        self.state.lock()
    }

    fn wait<'a>(&self, guard: RankedGuard<'a, State>) -> RankedGuard<'a, State> {
        self.changed.wait(guard)
    }

    /// Change something that the caller waits for. What the caller itself does
    /// for the threads is not news.
    fn tell(&self, change: impl FnOnce(&mut State)) {
        let mut state = self.lock();
        change(&mut state);
        state.add_news();
        drop(state);
        self.changed.notify_all();
    }

    /// Keep the first failure. An error of the caller's own reader or writer can
    /// do anything when it is dropped, so that happens without the lock.
    ///
    /// All that a failure means is said at once, so nobody sees half of it. The observer
    /// hears of it after that and without the lock.
    fn fail(&self, mut failure: Option<PipeFailure>, end: impl FnOnce(&mut State)) {
        let mut report = None;
        self.tell(|state| {
            report = failure
                .as_ref()
                .map(|failure| crate::process::reports::Report::begin(failure, self.session));
            failure = state.record(failure.take());
            end(state);
        });
        if let Some(report) = report {
            report.tell();
        }
        drop(failure);
    }

    /// Repeat a call as long as it is interrupted. `None` once it is `over`,
    /// which is asked before each time: what makes a blocked call return at the
    /// end of the session may do so with an interruption.
    fn attempt<T>(
        &self,
        over: impl Fn(&State) -> bool,
        mut call: impl FnMut() -> PipeResult<T>,
    ) -> Option<PipeResult<T>> {
        while !over(&self.lock()) {
            match call() {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                result => return Some(result),
            }
        }
        None
    }

    // A caller-supplied adapter can panic even when being dropped. End the wait
    // before discarding its panic payload, whose destructor can itself block.
    fn guarded(&self, worker: IoWorker, run: impl FnOnce()) {
        struct Exit<'a>(&'a Shared, IoWorker);
        impl Drop for Exit<'_> {
            fn drop(&mut self) {
                if !std::thread::panicking() || self.0.lock().is_stopped() {
                    return;
                }
                let operation = match self.1 {
                    IoWorker::Reader => PipeOp::ReadOutput,
                    IoWorker::Writer => PipeOp::WriteInput,
                };
                let failure =
                    PipeFailure::untold(operation, io::Error::other("SFTP worker panicked"));
                self.0.fail(Some(failure), |state| match self.1 {
                    IoWorker::Reader => state.end_input(),
                    IoWorker::Writer => {
                        // A panicking write might already have delivered its slice.
                        state.lose_write();
                        state.writer_has_failed();
                        state.writer_has_gone(false);
                    }
                });
            }
        }
        straumr_base::panics::contain(|| {
            let _exit = Exit(self, worker);
            run();
        });
    }

    fn read_loop(&self, mut from: impl PipeRead) {
        let mut buf = vec![0; crate::limits::IO_BUFFER];
        loop {
            let mut failure = None;
            let count = self
                .attempt(State::is_stopped, || from.read_pipe(&mut buf))
                .unwrap_or(Ok(0))
                .and_then(|count| checked_read(count, buf.len()))
                .unwrap_or_else(|error| {
                    failure = Some(PipeFailure::from_fault(PipeOp::ReadOutput, error));
                    0
                });
            let mut state = self.lock();
            let arrival = state.arrival();
            while count != 0 && state.is_full() {
                state = self.wait(state);
            }
            let end = count == 0 || state.is_stopped();
            drop(state);
            // Nobody else adds to it, so there is still room.
            self.fail(failure, |state| {
                state.append(&buf[..count], arrival);
                if end {
                    state.end_input();
                }
            });
            if end {
                return;
            }
        }
    }

    fn write_loop(&self, mut to: impl PipeWrite, end: Option<ProcessEnd>) {
        // Trades places with `outgoing` on each batch, so the two buffers go
        // round between this thread and the session's instead of one being
        // allocated by one thread and freed by the other.
        let mut buffer = Vec::new();
        loop {
            let mut state = self.lock();
            let order = loop {
                match state.next_output(&mut buffer) {
                    Order::Wait => state = self.wait(state),
                    order => break order,
                }
            };
            drop(state);
            if order == Order::Finish {
                break;
            }
            if let Err(Broken { failure, lost }) = self.write_batch(&mut to, &buffer) {
                // Before the writer is dropped, which can take a while.
                self.fail(Some(failure), |state| {
                    if lost {
                        state.lose_write();
                    }
                    state.writer_has_failed();
                });
                break;
            }
        }
        // This closes the pipe, which tells the server to finish.
        drop(to);
        drop(buffer);
        // Opened before anybody hears of it, who then looks at the process once more. So it is
        // not missed if it has ended by now, and it is the right one if it has not.
        let end = end.and_then(ProcessEnd::open);
        self.tell(|state| state.writer_has_gone(end.is_some()));
        if let Some(end) = end {
            let _wake = end.wait();
            self.tell(|state| state.writer_has_gone(false));
        }
    }

    fn write_batch(&self, to: &mut impl PipeWrite, mut rest: &[u8]) -> Result<(), Broken> {
        while !rest.is_empty() {
            // Claimed under the same lock as the end of the output.
            let Some(count) = self.lock().offer(rest.len()) else {
                return Ok(());
            };
            let result = to.write_pipe(&rest[..count]);
            let taken = match result {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => 0,
                // A writer that fails has taken nothing, which is what `Write` promises.
                Err(error) => {
                    self.lock().settle(0);
                    return Err(Broken::knowing(PipeOp::WriteInput, error));
                }
                Ok(taken) => match checked_write(taken, count) {
                    Ok(taken) => taken,
                    Err(error) => {
                        // One that takes nothing says so. Of one that claims the impossible
                        // nothing is known any more.
                        let lost = taken > count;
                        if !lost {
                            self.lock().settle(0);
                        }
                        return Err(Broken {
                            failure: PipeFailure::from_fault(PipeOp::WriteInput, error),
                            lost,
                        });
                    }
                },
            };
            rest = &rest[taken..];
            self.tell(|state| state.settle(taken));
        }
        self.attempt(State::is_silent, || to.flush_pipe())
            .unwrap_or(Ok(()))
            .map_err(|error| Broken::knowing(PipeOp::FlushInput, error))
    }

    /// Collect the child's stderr into `tail` until it ends, which is news, or the session
    /// stops. A quiet session costs no wake-ups, however long a `ProxyCommand` descendant
    /// keeps stderr open, and one that goes on writing does not hold up the stop.
    fn collect(&self, mut stderr: Stderr, tail: &KnownLock<ProcessRecord>) {
        use straumr_host::process::output::{CollectionStep, drain};
        #[cfg(unix)]
        let read = |buf: &mut [u8]| self.attempt(State::is_stopped, || stderr.read_pipe(buf));
        // Windows anonymous pipes cannot be waited on beside a stop event.
        #[cfg(windows)]
        let mut backoff = straumr_host::process::output::PipePoll::default();
        #[cfg(windows)]
        let read = |buf: &mut [u8]| loop {
            let read = self.attempt(State::is_stopped, || stderr.read(buf).map_err(Into::into))?;
            let Some(delay) = backoff.delay(read.as_ref().err().map(LocalFault::kind)) else {
                return Some(read);
            };
            let state = self.lock();
            if state.is_stopped() {
                return None;
            }
            // real-time: the pipe tells nobody that it has something.
            drop(self.changed.wait_timeout(state, delay));
        };
        if drain(
            &mut [0; crate::limits::STDERR_BUFFER],
            read,
            |buf, result| crate::process::record(tail, buf, result),
        ) == CollectionStep::Stop
        {
            self.tell(|_| {});
        }
    }
}

/// The threads that move the bytes of the session.
#[derive(Clone, Copy)]
enum IoWorker {
    Reader,
    Writer,
}

impl IoWorker {
    fn role(self) -> ThreadRole {
        match self {
            Self::Reader => ThreadRole::Read,
            Self::Writer => ThreadRole::Write,
        }
    }
}

/// Why the writer can write no more.
struct Broken {
    failure: PipeFailure,
    /// Whether nobody knows what the last write took. It is not settled then.
    lost: bool,
}

impl Broken {
    fn knowing(operation: PipeOp, error: LocalFault) -> Self {
        Self {
            failure: PipeFailure::from_fault(operation, error),
            lost: false,
        }
    }
}

#[cfg(unix)]
mod pipes;
#[cfg(unix)]
use pipes::ChildPipe;
type PipeResult<T> = Result<T, LocalFault>;
trait PipeRead {
    fn read_pipe(&mut self, buf: &mut [u8]) -> PipeResult<usize>;
}
trait PipeWrite {
    fn write_pipe(&mut self, buf: &[u8]) -> PipeResult<usize>;
    fn flush_pipe(&mut self) -> PipeResult<()>;
}
impl<T: Read> PipeRead for T {
    fn read_pipe(&mut self, buf: &mut [u8]) -> PipeResult<usize> {
        self.read(buf).map_err(LocalFault::transport)
    }
}
impl<T: Write> PipeWrite for T {
    fn write_pipe(&mut self, buf: &[u8]) -> PipeResult<usize> {
        self.write(buf).map_err(LocalFault::transport)
    }
    fn flush_pipe(&mut self) -> PipeResult<()> {
        self.flush().map_err(LocalFault::transport)
    }
}

type Interrupt = Box<dyn FnOnce() + Send>;

/// Where the threads that read and write expect what they work on.
type IoThreads<R, W> = (SyncSender<R>, SyncSender<(W, Option<ProcessEnd>)>);

#[cfg(unix)]
type Stderr = ChildPipe<std::process::ChildStderr>;
#[cfg(windows)]
type Stderr = straumr_host::process::ProcessStderr;

struct Process {
    child: Supervised,
    stderr: Arc<KnownLock<ProcessRecord>>,
}

impl Process {
    /// Look at the process and at what is known of it.
    fn observe(&mut self) -> RankedGuard<'_, ProcessRecord> {
        crate::process::observe(&self.stderr, || self.child.observe())
    }
}

#[derive(Clone, Copy)]
enum Drive {
    Step,
    Pump,
    Inspect,
}

struct Pipes {
    inbox: Inbox,
    /// The caller, who waits for `shared` or on the clock of the session.
    sleeper: Sleeper<Arc<Shared>>,
    shared: Arc<Shared>,
    process: Option<Process>,
    messages: Option<Arc<KnownLock<ProcessRecord>>>,
    /// Tells the thread that has the caller's interrupt to call it.
    interrupt: Option<SyncSender<()>>,
    /// What the writer had written when `step` last returned.
    written: OutputPosition,
    /// The only writer of the pipe behind [`ChildPipe::wake`]. Dropping it in
    /// `stop` ends every wait there.
    #[cfg(unix)]
    wake: Option<io::PipeWriter>,
}

impl Pipes {
    /// Without threads or a process yet. Dropping it stops what was started.
    fn new(clock: BlockingClock, log: OutputLog) -> Self {
        let session = log.session();
        let shared = Arc::new(Shared {
            session,
            state: PipesLock::new(State::new(log)),
            changed: Default::default(),
        });
        Self {
            inbox: Inbox::default(),
            sleeper: Sleeper::new(Arc::clone(&shared), clock),
            shared,
            process: None,
            messages: None,
            interrupt: None,
            written: Default::default(),
            #[cfg(unix)]
            wake: None,
        }
    }

    /// Start the threads that read and write, and return where they expect the
    /// reader and the writer.
    fn start_io<R: PipeRead + Send + 'static, W: PipeWrite + Send + 'static>(
        &self,
    ) -> Result<IoThreads<R, W>, LaunchError> {
        let (reader, writer) = (Arc::clone(&self.shared), Arc::clone(&self.shared));
        let (read, write) = (IoWorker::Reader, IoWorker::Writer);
        Ok((
            worker(read.role(), move |from: R| {
                reader.guarded(read, || reader.read_loop(from));
            })?,
            worker(write.role(), move |(to, end): (W, _)| {
                writer.guarded(write, || writer.write_loop(to, end));
            })?,
        ))
    }

    /// Start the thread that collects standard error, and return where it expects that.
    fn start_collector(
        &self,
        tail: &Arc<KnownLock<ProcessRecord>>,
    ) -> Result<SyncSender<Stderr>, LaunchError> {
        let (shared, tail) = (Arc::clone(&self.shared), Arc::clone(tail));
        worker(ThreadRole::Stderr, move |stderr| {
            struct Notify<'a>(&'a Shared);
            impl Drop for Notify<'_> {
                fn drop(&mut self) {
                    self.0.tell(|_| {});
                }
            }
            straumr_base::panics::contain(|| {
                let _notify = Notify(&shared);
                let _guard = crate::process::Worker::Collector(Arc::clone(&tail));
                shared.collect(stderr, &tail);
            });
        })
    }

    /// Decide under one lock whether to drain a batch, wait or end. Never
    /// deliver a session event under the lock. A batch paused at a racing
    /// write keeps its place ahead of everything the reader adds meanwhile.
    fn drive(&mut self, session: &mut Link<'_>, mode: Drive) -> Result<Poll<()>, TransportEnd> {
        let mut state = self.shared.lock();
        let inspect = matches!(mode, Drive::Inspect);
        let ended = state.has_ended(session);
        if inspect && !ended {
            return Ok(Poll::Pending);
        }
        let mut wrote = false;
        if !inspect {
            if matches!(mode, Drive::Step) {
                state.take_news();
                let written = state.written();
                wrote = std::mem::replace(&mut self.written, written) != written;
            }
            if state.hand_over(session) {
                self.shared.changed.notify_all();
            }
        }
        if self.inbox.is_empty() && state.is_empty() {
            return if ended {
                Err(TransportEnd::Ended)
            } else {
                Ok(if wrote {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                })
            };
        }
        if inspect && session.awaits_reply() {
            return Ok(Poll::Pending);
        }
        self.inbox.fill(&mut state);
        drop(state);
        self.shared.changed.notify_all();
        let before = session.completed();
        self.inbox.deliver(session)?;
        if session.is_deferred() {
            return Ok(if wrote || session.completed() != before {
                Poll::Ready(())
            } else {
                Poll::Pending
            });
        }
        if !matches!(mode, Drive::Step) {
            let mut state = self.shared.lock();
            if state.is_empty() && state.has_ended(session) {
                return Err(TransportEnd::Ended);
            }
        }
        Ok(Poll::Ready(()))
    }

    /// Wait until a thread or the clock has something new, or `cap` of real
    /// time is over. Whether `deadline` has passed is for the caller to ask.
    ///
    /// The caller clears `news` and looks at the state under one lock, so
    /// whatever changes after that look ends this wait. Before anything else it has
    /// the sleeper begin, so a wake of the clock does as well.
    fn wait(&mut self, deadline: Deadline, cap: straumr_base::time::Timeout) {
        // real-time: a pause between two looks at a process, which knows no other.
        let cap = match cap {
            straumr_base::time::Timeout::Off => None,
            // real-time: child process polling uses the host clock.
            straumr_base::time::Timeout::After(span) => Some(Instant::now() + span),
        };
        let _late = self
            .sleeper
            .sleep(deadline, cap.map(straumr_host::SystemWake::at), |state| {
                !state.has_news()
            });
    }

    fn step(&mut self, session: &mut Link<'_>, deadline: Deadline) -> Result<(), StepError> {
        loop {
            self.sleeper.begin();
            if deadline.passed(self.now()).expect("one transport clock") {
                return Err(StepError::Deadline);
            }
            if self
                .drive(session, Drive::Step)
                .map_err(StepError::End)?
                .is_ready()
            {
                return Ok(());
            }
            self.wait(deadline, straumr_base::time::Timeout::Off);
        }
    }

    fn close(&mut self, session: &mut Link<'_>, deadline: Deadline) -> Result<Wait, TransportEnd> {
        loop {
            self.sleeper.begin();
            let late = crate::transport::deadline_poll(deadline, self.now());
            let mut state = self.shared.lock();
            state.take_news();
            let flushed = state.flushed(session);
            let output = match flushed {
                Flushed::Failed => Output::Failed,
                Flushed::Done => Output::Finished,
                Flushed::Pending => Output::Pending,
            };
            if output.check(late)?.is_break() {
                return Ok(Wait::Expired);
            }
            state.close(session);
            drop(state);
            self.shared.changed.notify_all();
            if flushed == Flushed::Done {
                break;
            }
            self.wait(deadline, straumr_base::time::Timeout::Off);
        }
        Ok(self.wait_for_process(deadline, |_| WaitFor::Exit))
    }

    /// Wait until `enough` is known of the process or `deadline` has passed, and look at it once
    /// at least. Whether it is enough. Where nobody tells of the end of the process this asks
    /// again after a pause, in real time like the process. Only the deadline is on the
    /// session's clock.
    fn wait_for_process(
        &mut self,
        deadline: Deadline,
        wait: impl Fn(&ProcessRecord) -> WaitFor,
    ) -> Wait {
        blocking(
            self,
            |pipes| {
                pipes.sleeper.begin();
                let mut state = pipes.shared.lock();
                state.take_news();
                let told = state.end_is_told();
                drop(state);
                // Behind that, so whatever this does not see yet is told.
                let Some(process) = &mut pipes.process else {
                    return Next::Done(Wait::Done);
                };
                let known = process.observe();
                let observed = wait(&known).observed(&known);
                // Then only the end of its standard error is missing, which is always told.
                let ended = known.has_ended();
                drop(known);
                if let Some(outcome) = observed.outcome(crate::transport::deadline_poll(
                    deadline,
                    pipes.sleeper.now(),
                )) {
                    return Next::Done(outcome);
                }
                if told || ended {
                    Next::Notified
                } else {
                    Next::Poll
                }
            },
            |pipes, delay| {
                pipes.wait(
                    deadline,
                    delay.map_or(
                        straumr_base::time::Timeout::Off,
                        straumr_base::time::Timeout::After,
                    ),
                );
                std::ops::ControlFlow::Continue(())
            },
        )
    }
}

impl ProcessLink for Pipes {
    fn diagnostics(&self) -> Option<&KnownLock<ProcessRecord>> {
        self.process.as_ref().map(|process| process.stderr.as_ref())
    }
    fn snapshot(&mut self) -> Failure {
        match &mut self.process {
            Some(process) => process.observe().last_words(),
            None => Failure::of(self.shared.session),
        }
    }
    fn pipe_failure(&self) -> Option<PipeFailure> {
        self.shared.lock().failure().cloned()
    }
    fn interrupt(&mut self) {
        self.disarm();
        self.shared.lock().stop();
        // Behind the flag, which is what those it wakes look at.
        #[cfg(unix)]
        drop(self.wake.take());
        self.shared.changed.notify_all();
        if let Some(interrupt) = self.interrupt.take() {
            // This is the caller's code and may block, so nobody waits for it.
            if give(&interrupt, ()).is_err() {
                straumr_diagnostics::report!(crate::telemetry::Event::SftpWorkerLost {
                    session: self.shared.session,
                    role: ThreadRole::Intr
                });
            }
        }
    }
    fn reap(&mut self) -> Option<StopFailure> {
        let process = self.process.take()?;
        crate::process::stop(process.child, self.shared.session)
    }
}

impl Drop for Pipes {
    fn drop(&mut self) {
        let _failure = self.stop();
    }
}

impl Transport for Pipes {
    fn messages(&self) -> ForeignText {
        self.messages
            .as_ref()
            .map(|tail| tail.lock().messages())
            .unwrap_or_default()
    }

    fn now(&self) -> straumr_base::time::Reading {
        self.sleeper.now()
    }

    fn disarm(&mut self) {
        self.sleeper.disarm();
    }

    fn poll_step(
        &mut self,
        _: &mut Context<'_>,
        session: &mut Link<'_>,
        deadline: Deadline,
    ) -> Poll<Result<(), StepError>> {
        Poll::Ready(self.step(session, deadline))
    }

    fn pump(&mut self, _: &mut Context<'_>, session: &mut Link<'_>) -> Result<(), TransportEnd> {
        self.drive(session, Drive::Pump).map(drop)
    }

    fn poll_deadline(&mut self, _: &mut Context<'_>, deadline: Deadline) -> Poll<()> {
        if deadline.passed(self.now()).expect("one transport clock") {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    fn stop_output(&mut self, session: &mut Link<'_>) {
        self.shared.lock().end_output(session);
        self.shared.changed.notify_all();
    }

    fn is_broken(&self) -> bool {
        self.shared.lock().is_broken()
    }

    fn take_end(&mut self, session: &mut Link<'_>) -> Option<TransportEnd> {
        self.drive(session, Drive::Inspect).err()
    }

    fn bytes_written(&self) -> OutputPosition {
        self.shared.lock().written()
    }

    fn known_failure(&mut self) -> Failure {
        let failure = self.last_words();
        crate::process::reports::told(self.shared.session);
        failure
    }

    /// [`Self::known_failure`] has waited for it.
    fn poll_told(&mut self, _: &mut Context<'_>) -> Poll<()> {
        Poll::Ready(())
    }

    fn poll_failure(&mut self, _: &mut Context<'_>, deadline: Deadline) -> Poll<Failure> {
        let _complete = self.wait_for_process(deadline, |_| WaitFor::Complete);
        Poll::Ready(self.known_failure())
    }

    fn poll_close(
        &mut self,
        _: &mut Context<'_>,
        session: &mut Link<'_>,
        deadline: Deadline,
    ) -> Poll<Result<Wait, TransportEnd>> {
        Poll::Ready(self.close(session, deadline))
    }

    fn abort(&mut self) {
        let _failure = self.stop();
    }
}

/// The clock of a new session and the end of its connect timeout, from before
/// anything else is done.
fn begin(options: &SessionOptions) -> Result<(BlockingClock, Deadline)> {
    let clock = match options.clock.clone() {
        None => BlockingClock::system(),
        Some(clock) => BlockingClock::new(clock).ok_or_else(|| {
            let fault = crate::settings::SettingFault::BlockingClock;
            InvalidConfig::new(crate::settings::Setting::Clock, fault)
        })?,
    };
    let deadline = Deadline::after(
        straumr_base::time::now(clock.clock().as_ref()),
        options.connect_timeout.get(),
    );
    Ok((clock, deadline))
}

/// Start a thread that waits for what it works on. It ends without calling `body`
/// if that never comes. A `body` that could not be started is dropped here.
fn worker<T: Send + 'static>(
    role: ThreadRole,
    body: impl FnOnce(T) + Send + 'static,
) -> Result<SyncSender<T>, LaunchError> {
    let (sender, receiver) = mpsc::sync_channel(1);
    spawn(role, move || {
        if let Ok(given) = receiver.recv() {
            body(given);
        }
    })?;
    Ok(sender)
}

/// Hand something to a thread that waits for it. There is room, and the thread is
/// there until it has got all it is to have, or its sender is gone.
fn give<T>(worker: &SyncSender<T>, given: T) -> Result<(), LaunchError> {
    worker.send(given).map_err(|lost| {
        straumr_base::panics::discard(lost.0);
        PipeStage::Handoff.error(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "SFTP worker exited before handoff",
        ))
    })
}

fn spawn(role: ThreadRole, body: impl FnOnce() + Send + 'static) -> Result<(), LaunchError> {
    #[cfg(test)]
    let name = role.name();
    #[cfg(test)]
    let refused = faults::refuses(name);
    #[cfg(not(test))]
    let refused = false;
    let started = if refused {
        // As the system's refusal does.
        drop(body);
        Err(io::ErrorKind::WouldBlock.into())
    } else {
        // Descendants and foreign readers can hold a pipe indefinitely.
        static WORKERS: straumr_base::Capacity =
            straumr_base::Capacity::new(crate::limits::WORKERS);
        let place = WORKERS
            .take()
            .map_err(|full| LaunchError::capacity(role, full))?;
        straumr_host::NamedThread::new(role).spawn(move || {
            let _place = place;
            body();
        })
    };
    started.map(drop).map_err(|error| LaunchError::Thread {
        role,
        source: error.into(),
    })
}

/// Poll once. The blocking driver does its waiting inside the poll.
// Only the shared client futures may reach this dispatcher. Every blocking
// transport and local adapter poll completes synchronously, so no wakeup or
// executor is required to run one operation.
fn run<F: Future>(operation: F) -> Result<F::Output, Error> {
    match pin!(operation).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => Ok(result),
        Poll::Pending => Err(Error::Internal(
            crate::client::InternalFault::BlockingPending,
        )),
    }
}

macro_rules! block {
    ($client:expr, $method:ident($($argument:expr),*)) => {{
        let operation=$client.begin();
        let result: Res<_> = run(operation.client.$method($($argument),*))
            .map_err(Into::into)
            .and_then(|result| result);
        operation.deliver(result)
    }};
}

/// A blocking SFTP session.
///
/// Dropping it ends the connection at once. Use [`Sftp::close`] to let the
/// server finish.
pub struct Sftp {
    client: Client,
}

impl Sftp {
    /// Authenticate the intended server over a connected duplex stream.
    /// The connect budget includes SSH, subsystem acceptance and SFTP negotiation.
    pub fn over_ssh(
        stream: impl straumr_host::stream::BoundedIo + Send + 'static,
        settings: straumr_ssh::settings::Settings<
            straumr_ssh::trust::HostTrust,
            straumr_ssh::login::Identity,
        >,
        options: SessionOptions,
    ) -> Result<Self> {
        let (clock, deadline) = begin(&options)?;
        let timer = straumr_base::time::Alarm::off(clock.clock().clone());
        let (attempt, log) = Opening::new(deadline, options.connect_timeout);
        let id = attempt.id();
        let setup = || {
            let mut ssh = straumr_ssh::blocking::Client::tracked(
                straumr_ssh::wait::Blocking::new(stream, clock)?,
                &settings.trust,
                &settings.server,
                deadline,
                straumr_base::entropy::OsRng,
                log,
            )?;
            ssh.handshake()?;
            ssh.login(settings.login)?;
            while !ssh
                .channel()
                .is_some_and(straumr_ssh::channel::Channel::ready)
            {
                ssh.maintain(Deadline::Never)?;
            }
            Ok::<_, straumr_ssh::blocking::Error>(ssh)
        };
        let (port, attempt) = attempt.ready(
            setup().map_err(|e| super::subsystem::opening(e, id, options.connect_timeout)),
        )?;
        let transport =
            super::subsystem::Stream::new(port, timer, id, options.last_words_timeout.get());
        let client = run(Client::start(Box::new(transport), options, attempt))??;
        Ok(Self { client })
    }

    shared_methods! {
        run: block,
        adapter: Blocking,
        file: BlockingFile,
        read: [Read],
        write: [Write],
        async: [],
        await: [],
        from_command: {
            /// On Windows one of those that holds its standard input or output can also
            /// keep a thread of this session for as long as it runs.
        },
        download_file: {},
    }

    fn resolve(
        config: &SshConfig,
        timeout: crate::settings::SessionTimeout,
        _: &mut BlockingClock,
        _: Deadline,
    ) -> Result<Launch> {
        Launch::resolve(config, timeout)
    }

    fn open_upload(
        local: &crate::local::LocalPath,
        offset: crate::model::Offset,
    ) -> impl FnMut(&mut Context<'_>) -> Poll<crate::local::LocalResult<std::fs::File>> {
        move |_| Poll::Ready(open_blocking_upload(local, offset))
    }

    fn from_process(
        launch: Launch,
        options: SessionOptions,
        clock: BlockingClock,
        deadline: Deadline,
    ) -> Result<Self> {
        let (attempt, log) = Opening::new(deadline, options.connect_timeout);
        let setup = Self::prepare_process(launch, &options, clock, deadline, log);
        let (pipes, attempt) = attempt.ready(setup)?;
        Self::start(pipes, options, attempt)
    }

    fn prepare_process(
        launch: Launch,
        options: &SessionOptions,
        clock: BlockingClock,
        deadline: Deadline,
        log: OutputLog,
    ) -> Result<Pipes> {
        let session = log.session();
        let Program {
            mut command,
            diagnostics,
            program_choice,
        } = launch.prepare();
        let tail = Arc::new(KnownLock::new(ProcessRecord::new(
            session,
            diagnostics.before_spawn(),
        )));
        let mut pipes = Pipes::new(clock, log);
        let reaper = crate::process::reaper()?;
        let collector = diagnostics
            .collects()
            .then(|| pipes.start_collector(&tail))
            .transpose()?;
        let (reader, writer) = pipes.start_io()?;
        if deadline
            .passed(pipes.sleeper.now())
            .expect("one transport clock")
        {
            return Err(connect_expired(Some(session), options.connect_timeout));
        }
        let (child, streams) = reaper
            .spawn(
                &mut command,
                straumr_host::process::ProcessOwner::SftpSession(session),
                None,
            )
            .map_err(|source| crate::process::spawn_error(source, program_choice))?;
        let pid = child.id();
        // From here `pipes` owns the child: an error below stops it.
        pipes.messages = Some(Arc::clone(&tail));
        pipes.process = Some(Process {
            child,
            stderr: Arc::clone(&tail),
        });
        tail.lock().bind(diagnostics.bind(pid));
        let (stdin, stdout, stderr) = (streams.stdin, streams.stdout, streams.stderr);
        // Release the rendered environment and redirected handles before login.
        // A caller's captures can panic on drop, so the child is already guarded.
        drop(command);
        let (stdin, stdout) = crate::process::streams(stdin, stdout)?;
        crate::process::check_stderr(collector.is_some(), stderr.is_some())?;
        #[cfg(unix)]
        let (stdin, stdout, stderr, wake) = {
            // Made after the spawn and close-on-exec, so no child holds it.
            let (wake, writer) = io::pipe().map_err(|e| PipeStage::Wake.error(e))?;
            pipes.wake = Some(writer);
            let wake = Arc::new(wake);
            (
                ChildPipe::new(stdin, &wake)
                    .map_err(|e| PipeStage::Nonblocking(Stream::Stdin).error(e))?,
                ChildPipe::new(stdout, &wake)
                    .map_err(|e| PipeStage::Nonblocking(Stream::Stdout).error(e))?,
                stderr
                    .map(|stderr| ChildPipe::new(stderr, &wake))
                    .transpose()
                    .map_err(|e| PipeStage::Nonblocking(Stream::Stderr).error(e))?,
                wake,
            )
        };
        #[cfg(target_os = "linux")]
        let end = Some(ProcessEnd { process: pid, wake });
        #[cfg(not(target_os = "linux"))]
        let end = None;
        // The pipes have it.
        #[cfg(all(unix, not(target_os = "linux")))]
        drop(wake);
        #[cfg(windows)]
        let stderr = stderr.map(straumr_host::process::ProcessStderr::from_child);
        if let (Some(collector), Some(stderr)) = (collector, stderr) {
            give(&collector, stderr)?;
        }
        give(&reader, stdout)?;
        give(&writer, (stdin, end))?;
        Ok(pipes)
    }

    /// Speak SFTP over a reader and a writer that are already connected to a
    /// server, such as two clones of a socket.
    ///
    /// Each gets its own thread, and so does `interrupt`. That is called once, when
    /// the session ends or fails to come about, and nobody waits for it. It has to
    /// make the calls on the reader and the writer return, the one that is blocked
    /// as well as any later one, for example by shutting the socket down. Time
    /// limits hold without it too, but then a thread whose call never returns is
    /// left behind, with what it holds.
    ///
    /// If its thread cannot be started, `interrupt` is not called: that is
    /// [`Error::WorkerSpawn`] or [`Error::WorkerCapacity`], and the reader and
    /// the writer have not been used.
    /// Whenever a thread cannot be started, those two are dropped before this
    /// returns.
    pub fn from_io(
        read: impl Read + Send + 'static,
        write: impl Write + Send + 'static,
        interrupt: Option<Interrupt>,
        options: SessionOptions,
    ) -> Result<Self> {
        let (clock, deadline) = begin(&options)?;
        let (attempt, log) = Opening::new(deadline, options.connect_timeout);
        let session = attempt.id();
        let setup = || {
            let mut pipes = Pipes::new(clock, log);
            if let Some(interrupt) = interrupt {
                pipes.interrupt = Some(worker(ThreadRole::Intr, move |()| {
                    struct OnPanic(straumr_base::ids::SessionId);
                    impl Drop for OnPanic {
                        fn drop(&mut self) {
                            if std::thread::panicking() {
                                straumr_base::panics::contain(|| {
                                    straumr_diagnostics::report!(
                                        crate::telemetry::Event::SftpWorkerLost {
                                            session: self.0,
                                            role: ThreadRole::Intr
                                        }
                                    );
                                });
                            }
                        }
                    }
                    straumr_base::panics::contain(|| {
                        let _guard = OnPanic(session);
                        interrupt();
                    });
                })?);
            }
            let (reader, writer) = pipes.start_io().inspect_err(|_| {
                // Before `read` and `write` go: dropping them can wait for the
                // interrupt.
                drop(pipes.stop());
            })?;
            give(&reader, read)?;
            give(&writer, (write, None))?;
            Ok::<_, LaunchError>(pipes)
        };
        let (pipes, attempt) = attempt.ready(setup())?;
        Self::start(pipes, options, attempt)
    }

    fn start(pipes: Pipes, options: SessionOptions, attempt: Opening) -> Result<Self> {
        run(Client::start(Box::new(pipes), options, attempt))?.map(|client| Self { client })
    }

    /// Close an open file. For a file that was written, an error here can
    /// be the only sign that the data was not stored.
    pub fn close_file(&mut self, file: crate::client::RemoteFile) -> Result<()> {
        let operation = self.client.begin();
        let id = operation.client.begin_close(file);
        let result: Res<()> = run(operation.client.finish_close(id))
            .map_err(Into::into)
            .and_then(|result| result);
        operation.deliver(result)
    }
}

shared_debug!();

/// What the tests make the system refuse on their own thread.
#[cfg(test)]
mod faults {
    use std::cell::{Cell, RefCell};

    thread_local! {
        /// The thread that cannot be started. Empty for any.
        static REFUSED: Cell<Option<&'static str>> = const { Cell::new(None) };
        static ASKED: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) fn refuse(name: &'static str) {
        REFUSED.set(Some(name));
    }

    /// The threads asked for since this was last called.
    pub(super) fn asked() -> Vec<&'static str> {
        ASKED.take()
    }

    pub(super) fn refuses(name: &'static str) -> bool {
        ASKED.with_borrow_mut(|asked| asked.push(name));
        REFUSED
            .get()
            .is_some_and(|refused| refused.is_empty() || refused == name)
    }
}

/// Run `test` on a thread of its own, for what [`faults`] keeps there, and so that
/// it cannot hang the others.
#[cfg(test)]
fn watch_driver(test: impl FnOnce() + Send + 'static) {
    straumr_test_wait::watched(straumr_test_wait::patience(), test);
}

#[cfg(test)]
mod thread_tests;

#[cfg(all(test, unix))]
mod tests;
