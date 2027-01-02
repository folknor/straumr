//! Blocking streams for repository peers.
use super::*;
use crate::failure::{Failure, LaunchError, PipeFailure, Wait};
use crate::local::{LocalFault, checked_read, checked_write};
use crate::locks::PipesLock;
use crate::model::PipeOp;
use crate::session::{Link, OutputLog, OutputPosition};
use crate::text::ForeignText;
use crate::transport::{Output, StepError, Transport, TransportEnd};
use std::io;
use std::sync::Arc;
use std::sync::mpsc::{self, SyncSender};
#[cfg(test)]
use std::time::Duration;
use straumr_base::{RankedGuard, Signal};
use straumr_host::{Sleeper, Watched};

use straumr_host::ThreadRole;
#[cfg(test)]
const READ_THREAD: &str = ThreadRole::Read.name();
#[cfg(test)]
const WRITE_THREAD: &str = ThreadRole::Write.name();
#[cfg(test)]
const INTERRUPT_THREAD: &str = ThreadRole::Intr.name();

use super::state::{Flushed, Inbox, Order, State};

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
                .map(|failure| crate::failure::reports::Report::begin(failure, self.session));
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
                        state.writer_has_gone();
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

    fn write_loop(&self, mut to: impl PipeWrite) {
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
        self.tell(State::writer_has_gone);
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
type IoThreads<R, W> = (SyncSender<R>, SyncSender<W>);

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
    /// Tells the thread that has the caller's interrupt to call it.
    interrupt: Option<SyncSender<()>>,
    /// What the writer had written when `step` last returned.
    written: OutputPosition,
}

impl Pipes {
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
            interrupt: None,
            written: Default::default(),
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
            worker(write.role(), move |to: W| {
                writer.guarded(write, || writer.write_loop(to));
            })?,
        ))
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

    /// Wait until a thread or the clock has something new. Whether `deadline` has passed is for the caller to ask.
    ///
    /// The caller clears `news` and looks at the state under one lock, so
    /// whatever changes after that look ends this wait. Before anything else it has
    /// the sleeper begin, so a wake of the clock does as well.
    fn wait(&mut self, deadline: Deadline) {
        let _late = self
            .sleeper
            .sleep(deadline, None, |state| !state.has_news());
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
            self.wait(deadline);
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
            self.wait(deadline);
        }
        Ok(Wait::Done)
    }
    fn last_words(&mut self) -> Failure {
        let mut f = Failure::of(self.shared.session);
        f.transport = self.pipe_failure().map(Box::new);
        self.stop();
        f
    }
    fn pipe_failure(&self) -> Option<PipeFailure> {
        self.shared.lock().failure().cloned()
    }
    fn stop(&mut self) {
        self.disarm();
        self.shared.lock().stop();
        self.shared.changed.notify_all();
        if let Some(interrupt) = self.interrupt.take() {
            // This is the caller's code and may block, so nobody waits for it.
            if give(ThreadRole::Intr, &interrupt, ()).is_err() {
                straumr_diagnostics::report!(crate::telemetry::Event::SftpWorkerLost {
                    session: self.shared.session,
                    role: ThreadRole::Intr
                });
            }
        }
    }
}

impl Drop for Pipes {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Transport for Pipes {
    fn messages(&self) -> ForeignText {
        ForeignText::default()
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
        crate::failure::reports::told(self.shared.session);
        failure
    }

    /// [`Self::known_failure`] has waited for it.
    fn poll_told(&mut self, _: &mut Context<'_>) -> Poll<()> {
        Poll::Ready(())
    }

    fn poll_failure(&mut self, _: &mut Context<'_>, _: Deadline) -> Poll<Failure> {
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
        self.stop();
    }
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
fn give<T>(role: ThreadRole, worker: &SyncSender<T>, given: T) -> Result<(), LaunchError> {
    worker.send(given).map_err(|lost| {
        straumr_base::panics::discard(lost.0);
        LaunchError::handoff(
            role,
            io::Error::new(
                io::ErrorKind::BrokenPipe,
                "SFTP worker exited before handoff",
            ),
        )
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
        // Test readers can hold a pipe indefinitely.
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

impl Sftp {
    pub(crate) fn peer(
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
                pipes.stop();
            })?;
            give(ThreadRole::Read, &reader, read)?;
            give(ThreadRole::Write, &writer, write)?;
            Ok::<_, LaunchError>(pipes)
        };
        let (pipes, attempt) = attempt.ready(setup())?;
        Self::start(pipes, options, attempt)
    }

    fn start(pipes: Pipes, options: SessionOptions, attempt: Opening) -> Result<Self> {
        run(Client::start(Box::new(pipes), options, attempt))?.map(|client| Self { client })
    }
}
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
