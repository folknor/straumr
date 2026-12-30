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

use crate::PipeStage;
#[cfg(unix)]
use crate::Stream;
use std::fs::File;
use std::future::Future;
use std::io::{self, Read, Write};
use std::path::Path;
use std::pin::pin;
use std::process::Command;
use std::sync::Arc;
use std::sync::mpsc::{self, SyncSender};
use std::task::{Context, Poll, Waker};
#[cfg(test)]
use std::time::Duration;
use std::time::Instant;
use straumr_base::{RankedGuard, Signal};

use straumr_diagnostics::process::{Next, ProcessEnd, Supervised, blocking};
use straumr_time::{Clock, Deadline, Sleeper, SystemClock, Watched};

use super::{Launch, Prepared, connect_expired};
use crate::api::shared_methods;
use crate::client::Client;
use crate::error::{Error, Failure, PipeFailure, PipeOp, Res, Result, StopFailure};
use crate::limits::{RECEIVE_BUFFER, SEND_BUFFER};
use crate::local::{BlockingFile, open_blocking_upload};
use crate::locks::{KnownLock, PipesLock};
use crate::process::ProcessFailure;
use crate::process::ProcessLink;
#[cfg(test)]
use crate::session::next_id;
use crate::session::{Arrival, Managed as Session};
use crate::ssh::{SshConfig, ValidatedSshConfig};
use crate::transport::{Blocking, StepError, Transport, TransportEnd, checked_read, checked_write};
use crate::{DownloadCheckpoint, DownloadOptions, SessionOptions, UploadCheckpoint, UploadOptions};

use straumr_diagnostics::ThreadRole;
// Names of a `NamedThread`. The sftp-idle bench counts the threads for stderr.
#[cfg(test)]
const READ_THREAD: &str = ThreadRole::Read.name();
#[cfg(test)]
const WRITE_THREAD: &str = ThreadRole::Write.name();
#[cfg(all(test, unix))]
const STDERR_THREAD: &str = ThreadRole::Stderr.name();
#[cfg(test)]
const INTERRUPT_THREAD: &str = ThreadRole::Intr.name();

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Admission {
    #[default]
    Accepting,
    Draining,
    Stopped,
}

/// What the threads and the caller share. No I/O happens under the lock.
#[derive(Default)]
struct State {
    received: Vec<u8>,
    /// End offset and writer position of each run of received bytes.
    spans: Vec<(usize, Arrival)>,
    /// Allocated only when a read overlaps an unfinished write.
    offer: Option<Arc<std::sync::OnceLock<crate::session::OutputPosition>>>,
    /// Nothing more will be received. Bytes already received still count.
    read_ended: bool,
    failure: Option<PipeFailure>,
    /// How many threads are telling the observer of a failure that is known here already.
    reporting: usize,
    /// On its way to the writer.
    outgoing: Vec<u8>,
    written: crate::session::OutputPosition,
    /// Offered in the one write whose result is still unknown.
    writing: usize,
    admission: Admission,
    write_failed: bool,
    writer_gone: bool,
    /// Whoever waits for the end of the process need not ask. As long as this is set a thread
    /// waits for it, and takes this back, which is news, when it does not any more, for
    /// whatever reason.
    end_is_told: bool,
    /// Drop everything.
    stop: bool,
    /// Something changed for the caller since it last looked. Only the caller
    /// clears this.
    news: bool,
}

impl State {
    fn ended(&self, session: &mut Session) -> bool {
        if self.write_failed {
            session.retract_sent(self.position());
        }
        self.read_ended || self.write_failed && !session.awaits_reply()
    }

    fn arrival(&mut self) -> Arrival {
        Arrival {
            position: self.position(),
            offer: (self.writing != 0 && !self.write_failed)
                .then(|| Arc::clone(self.offer.get_or_insert_with(Default::default))),
        }
    }

    fn resolve(&mut self, count: usize) {
        self.written = self.written.after(count);
        self.writing = 0;
        if let Some(offer) = self.offer.take() {
            let _published = offer.set(self.written);
        }
    }

    fn append(&mut self, bytes: &[u8], arrival: Arrival) {
        if bytes.is_empty() {
            return;
        }
        self.received.extend_from_slice(bytes);
        let end = self.received.len();
        if let Some((last, previous)) = self.spans.last_mut()
            && previous.position.confirmed == arrival.position.confirmed
            && match (&previous.offer, &arrival.offer) {
                (None, None) => true,
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                _ => false,
            }
        {
            *last = end;
        } else {
            self.spans.push((end, arrival));
        }
    }

    fn position(&self) -> crate::session::WriterPosition {
        crate::session::WriterPosition::offering(self.written, self.writing)
    }
}

struct Shared {
    /// The number of the session.
    session: straumr_diagnostics::SessionId,
    state: PipesLock<State>,
    changed: Signal,
}

#[cfg(test)]
impl Default for Shared {
    fn default() -> Self {
        Self {
            session: next_id(),
            state: Default::default(),
            changed: Default::default(),
        }
    }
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
        state.news = true;
        drop(state);
        self.changed.notify_all();
    }

    /// Keep the first failure. An error of the caller's own reader or writer can
    /// do anything when it is dropped, so that happens without the lock.
    ///
    /// All that a failure means is said at once, so nobody sees half of it. The observer
    /// hears of it after that and without the lock. See [`Self::reported_failure`].
    fn fail(&self, mut failure: Option<PipeFailure>, end: impl FnOnce(&mut State)) {
        /// Also if the observer panics.
        struct Reported<'a>(&'a Shared);
        impl Drop for Reported<'_> {
            fn drop(&mut self) {
                self.0.lock().reporting -= 1;
                self.0.changed.notify_all();
            }
        }
        let report = failure.clone();
        self.tell(|state| {
            state.reporting += usize::from(report.is_some());
            failure = PipeFailure::record(&mut state.failure, failure.take());
            end(state);
        });
        if let Some(report) = report {
            let _reported = Reported(self);
            report.report(self.session);
        }
        drop(failure);
    }

    /// The first failure, once the observer has heard of all that are known. Otherwise it
    /// could hear of the end of the session before it hears why, and the caller could have
    /// the error before the event.
    fn reported_failure(&self) -> Option<PipeFailure> {
        let mut state = self.lock();
        while state.reporting != 0 {
            state = self.wait(state);
        }
        state.failure.clone()
    }

    fn hand_over(&self, state: &mut State, session: &mut Session) {
        let room = SEND_BUFFER.saturating_sub(state.outgoing.len());
        let count = room.min(session.output().len());
        // Nor is anything sent that a server which has ended cannot answer.
        if count != 0 && !state.write_failed && !state.read_ended {
            // Copied, so the session's output keeps its allocation.
            state.outgoing.extend_from_slice(&session.output()[..count]);
            session.advance_output(crate::model::OutputBytes::new(count));
            self.changed.notify_all();
        }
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
    fn guarded(&self, operation: PipeOp, run: impl FnOnce()) {
        struct Exit<'a>(&'a Shared, PipeOp);
        impl Drop for Exit<'_> {
            fn drop(&mut self) {
                if !std::thread::panicking() || self.0.lock().stop {
                    return;
                }
                let failure = PipeFailure::untold(self.1, io::Error::other("SFTP worker panicked"));
                self.0.fail(Some(failure), |state| {
                    state.read_ended = true;
                    if self.1 == PipeOp::WriteInput {
                        // A panicking write might already have delivered its slice.
                        // Keep that uncertainty for teardown, without confirming a reply.
                        if let Some(offer) = state.offer.take() {
                            let _published = offer.set(state.written);
                        }
                        state.write_failed = true;
                        state.writer_gone = true;
                        state.end_is_told = false;
                    }
                });
            }
        }
        straumr_base::panics::contain(|| {
            let _exit = Exit(self, operation);
            run();
        });
    }

    fn read_loop(&self, mut from: impl PipeRead) {
        let mut buf = vec![0; crate::limits::IO_BUFFER];
        loop {
            let mut failure = None;
            let count = self
                .attempt(|state| state.stop, || from.read_pipe(&mut buf))
                .unwrap_or(Ok(0))
                .and_then(|count| checked_read(count, buf.len()))
                .unwrap_or_else(|error| {
                    failure = Some(PipeFailure::from_fault(PipeOp::ReadOutput, error));
                    0
                });
            let mut state = self.lock();
            let arrival = state.arrival();
            while count != 0 && state.received.len() >= RECEIVE_BUFFER && !state.stop {
                state = self.wait(state);
            }
            let end = count == 0 || state.stop;
            drop(state);
            // Nobody else adds to it, so there is still room.
            self.fail(failure, |state| {
                state.append(&buf[..count], arrival);
                state.read_ended = end;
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
            let more = loop {
                if state.stop || state.admission == Admission::Stopped {
                    break false;
                }
                if !state.outgoing.is_empty() {
                    buffer.clear();
                    std::mem::swap(&mut state.outgoing, &mut buffer);
                    break true;
                }
                if state.admission == Admission::Draining {
                    break false;
                }
                state = self.wait(state);
            };
            drop(state);
            if !more {
                break;
            }
            if let Err(failure) = self.write_batch(&mut to, &buffer) {
                // Before the writer is dropped, which can take a while.
                self.fail(Some(failure), |state| {
                    state.resolve(0);
                    state.write_failed = true;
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
        self.tell(|state| {
            state.writer_gone = true;
            state.end_is_told = end.is_some();
        });
        if let Some(end) = end {
            let _wake = end.wait();
            self.tell(|state| state.end_is_told = false);
        }
    }

    fn write_batch(
        &self,
        to: &mut impl PipeWrite,
        mut rest: &[u8],
    ) -> std::result::Result<(), PipeFailure> {
        while !rest.is_empty() {
            let part = &rest[..rest.len().min(crate::limits::IO_BUFFER)];
            // Claim one write under the same lock as stop_output. Nothing
            // beyond this slice can be sent if the session ends meanwhile.
            {
                let mut state = self.lock();
                if state.stop || state.admission == Admission::Stopped {
                    return Ok(());
                }
                state.writing = part.len();
            }
            let result = to.write_pipe(part);
            if matches!(&result, Err(error) if error.kind() == io::ErrorKind::Interrupted) {
                self.tell(|state| state.resolve(0));
                continue;
            }
            let count = result
                .and_then(|n| checked_write(n, part.len()))
                .map_err(|error| PipeFailure::from_fault(PipeOp::WriteInput, error))?;
            rest = &rest[count..];
            self.tell(|state| state.resolve(count));
        }
        self.attempt(
            |state| state.stop || state.admission == Admission::Stopped,
            || to.flush_pipe(),
        )
        .unwrap_or(Ok(()))
        .map_err(|error| PipeFailure::from_fault(PipeOp::FlushInput, error))
    }

    /// Collect the child's stderr into `tail` until it ends, which is news, or the session
    /// stops. A quiet session costs no wake-ups, however long a `ProxyCommand` descendant
    /// keeps stderr open, and one that goes on writing does not hold up the stop.
    fn collect(&self, mut stderr: Stderr, tail: &KnownLock<ProcessFailure>) {
        use straumr_diagnostics::process::output::{CollectionStep, drain};
        #[cfg(unix)]
        let read = |buf: &mut [u8]| self.attempt(|state| state.stop, || stderr.read_pipe(buf));
        // Windows anonymous pipes cannot be waited on beside a stop event.
        #[cfg(windows)]
        let mut backoff = straumr_diagnostics::process::output::PipePoll::default();
        #[cfg(windows)]
        let read = |buf: &mut [u8]| loop {
            let read = self.attempt(|state| state.stop, || stderr.read(buf).map_err(Into::into))?;
            let Some(delay) = backoff.delay(read.as_ref().err().map(crate::LocalFault::kind))
            else {
                return Some(read);
            };
            let state = self.lock();
            if state.stop {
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

#[cfg(unix)]
mod pipes;
#[cfg(unix)]
use pipes::ChildPipe;
type PipeResult<T> = std::result::Result<T, crate::LocalFault>;
trait PipeRead {
    fn read_pipe(&mut self, buf: &mut [u8]) -> PipeResult<usize>;
}
trait PipeWrite {
    fn write_pipe(&mut self, buf: &[u8]) -> PipeResult<usize>;
    fn flush_pipe(&mut self) -> PipeResult<()>;
}
impl<T: Read> PipeRead for T {
    fn read_pipe(&mut self, buf: &mut [u8]) -> PipeResult<usize> {
        self.read(buf).map_err(crate::LocalFault::transport)
    }
}
impl<T: Write> PipeWrite for T {
    fn write_pipe(&mut self, buf: &[u8]) -> PipeResult<usize> {
        self.write(buf).map_err(crate::LocalFault::transport)
    }
    fn flush_pipe(&mut self) -> PipeResult<()> {
        self.flush().map_err(crate::LocalFault::transport)
    }
}

type Interrupt = Box<dyn FnOnce() + Send>;

/// Where the threads that read and write expect what they work on.
type IoThreads<R, W> = (SyncSender<R>, SyncSender<(W, Option<ProcessEnd>)>);

#[cfg(unix)]
type Stderr = ChildPipe<std::process::ChildStderr>;
#[cfg(windows)]
type Stderr = straumr_diagnostics::process::ProcessStderr;

struct Process {
    child: Supervised,
    stderr: Arc<KnownLock<ProcessFailure>>,
}

impl Process {
    /// Look at the process and at what is known of it.
    fn observe(&mut self) -> RankedGuard<'_, ProcessFailure> {
        crate::process::observe(&self.stderr, || self.child.observe())
    }
}

#[derive(Default)]
struct Batch {
    bytes: Vec<u8>,
    spans: Vec<(usize, Arrival)>,
    offset: usize,
    index: usize,
}

impl Batch {
    fn deliver(&mut self, session: &mut Session) -> std::result::Result<(), TransportEnd> {
        while let Some((end, arrival)) = self.spans.get(self.index) {
            let mut part = &self.bytes[self.offset..*end];
            session.receive_at(&mut part, arrival)?;
            self.offset = *end - part.len();
            if session.deferred() {
                return Ok(());
            }
            self.index += 1;
        }
        self.bytes.clear();
        self.spans.clear();
        self.index = 0;
        self.offset = 0;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Drive {
    Step,
    Pump,
    Inspect,
}

struct Pipes {
    batch: Batch,
    /// The caller, who waits for `shared` or on the clock of the session.
    sleeper: Sleeper<Arc<Shared>>,
    shared: Arc<Shared>,
    process: Option<Process>,
    messages: Option<Arc<KnownLock<ProcessFailure>>>,
    /// Tells the thread that has the caller's interrupt to call it.
    interrupt: Option<SyncSender<()>>,
    /// What `State::written` was when `step` last returned.
    written: crate::session::OutputPosition,
    /// The only writer of the pipe behind [`ChildPipe::wake`]. Dropping it in
    /// `stop` ends every wait there.
    #[cfg(unix)]
    wake: Option<io::PipeWriter>,
}

impl Pipes {
    /// Without threads or a process yet. Dropping it stops what was started.
    fn new(clock: Arc<dyn Clock>, session: crate::session::SessionId) -> Self {
        let shared = Arc::new(Shared {
            session,
            state: Default::default(),
            changed: Default::default(),
        });
        Self {
            batch: Batch::default(),
            sleeper: Sleeper::new(
                Arc::clone(&shared),
                straumr_time::BlockingClock::require(clock),
            ),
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
    ) -> Result<IoThreads<R, W>> {
        let (reader, writer) = (Arc::clone(&self.shared), Arc::clone(&self.shared));
        Ok((
            worker(ThreadRole::Read, move |read: R| {
                reader.guarded(PipeOp::ReadOutput, || reader.read_loop(read));
            })?,
            worker(ThreadRole::Write, move |(write, end): (W, _)| {
                writer.guarded(PipeOp::WriteInput, || writer.write_loop(write, end));
            })?,
        ))
    }

    /// Start the thread that collects standard error, and return where it expects that.
    fn start_collector(&self, tail: &Arc<KnownLock<ProcessFailure>>) -> Result<SyncSender<Stderr>> {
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
    fn drive(
        &mut self,
        session: &mut Session,
        mode: Drive,
    ) -> std::result::Result<Poll<()>, TransportEnd> {
        let mut state = self.shared.lock();
        let inspect = matches!(mode, Drive::Inspect);
        let ended = state.ended(session);
        if inspect && !ended {
            return Ok(Poll::Pending);
        }
        let mut wrote = false;
        if !inspect {
            if matches!(mode, Drive::Step) {
                state.news = false;
                wrote = std::mem::replace(&mut self.written, state.written) != state.written;
            }
            self.shared.hand_over(&mut state, session);
        }
        if self.batch.bytes.is_empty() && state.received.is_empty() {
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
        if self.batch.bytes.is_empty() {
            std::mem::swap(&mut self.batch.bytes, &mut state.received);
            std::mem::swap(&mut self.batch.spans, &mut state.spans);
        }
        drop(state);
        self.shared.changed.notify_all();
        let before = session.completed();
        self.batch.deliver(session)?;
        if session.deferred() {
            return Ok(if wrote || session.completed() != before {
                Poll::Ready(())
            } else {
                Poll::Pending
            });
        }
        if !matches!(mode, Drive::Step) {
            let state = self.shared.lock();
            if state.received.is_empty() && state.ended(session) {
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
    fn wait(&mut self, deadline: Deadline, cap: straumr_time::Timeout) {
        // real-time: a pause between two looks at a process, which knows no other.
        let cap = match cap {
            straumr_time::Timeout::Off => None,
            // real-time: child process polling uses the host clock.
            straumr_time::Timeout::After(span) => Some(Instant::now() + span),
        };
        let _late = self
            .sleeper
            .sleep(deadline, cap.map(straumr_time::SystemWake::at), |state| {
                !state.news
            });
    }

    fn step(
        &mut self,
        session: &mut Session,
        deadline: Deadline,
    ) -> std::result::Result<(), StepError> {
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
            self.wait(deadline, straumr_time::Timeout::Off);
        }
    }

    fn close(
        &mut self,
        session: &mut Session,
        deadline: Deadline,
    ) -> std::result::Result<crate::transport::Close, TransportEnd> {
        loop {
            self.sleeper.begin();
            let late = crate::transport::deadline_poll(deadline, self.now());
            let mut state = self.shared.lock();
            state.news = false;
            let failed = state.write_failed || state.read_ended && !session.output().is_empty();
            use crate::transport::Output;
            let output = if failed {
                Output::Failed
            } else if state.writer_gone {
                Output::Finished
            } else {
                Output::Pending
            };
            if output.check(late)?.is_break() {
                return Ok(crate::transport::Close::Expired);
            }
            self.shared.hand_over(&mut state, session);
            if session.output().is_empty() && state.admission == Admission::Accepting {
                state.admission = Admission::Draining;
            }
            let gone = state.writer_gone;
            drop(state);
            self.shared.changed.notify_all();
            if gone {
                break;
            }
            self.wait(deadline, straumr_time::Timeout::Off);
        }
        Ok(self.wait_for_process(deadline, |_| crate::process::WaitFor::Exit))
    }

    /// Wait until `enough` is known of the process or `deadline` has passed, and look at it once
    /// at least. Whether it is enough. Where nobody tells of the end of the process this asks
    /// again after a pause, in real time like the process. Only the deadline is on the
    /// session's clock.
    fn wait_for_process(
        &mut self,
        deadline: Deadline,
        wait: impl Fn(&ProcessFailure) -> crate::process::WaitFor,
    ) -> crate::transport::Close {
        blocking(
            self,
            |pipes| {
                pipes.sleeper.begin();
                let mut state = pipes.shared.lock();
                state.news = false;
                let told = state.end_is_told;
                drop(state);
                // Behind that, so whatever this does not see yet is told.
                let Some(process) = &mut pipes.process else {
                    return Next::Done(crate::transport::Close::Finished);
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
                    delay.map_or(straumr_time::Timeout::Off, straumr_time::Timeout::After),
                );
                std::ops::ControlFlow::Continue(())
            },
        )
    }
}

impl ProcessLink for Pipes {
    fn diagnostics(&self) -> Option<&KnownLock<ProcessFailure>> {
        self.process.as_ref().map(|process| process.stderr.as_ref())
    }
    fn snapshot(&mut self) -> Failure {
        match &mut self.process {
            Some(process) => process.observe().last_words(),
            None => Failure::of(self.shared.session),
        }
    }
    fn pipe_failure(&self) -> Option<PipeFailure> {
        self.shared.reported_failure()
    }
    fn interrupt(&mut self) {
        self.disarm();
        self.shared.lock().stop = true;
        // Behind the flag, which is what those it wakes look at.
        #[cfg(unix)]
        drop(self.wake.take());
        self.shared.changed.notify_all();
        if let Some(interrupt) = self.interrupt.take() {
            // This is the caller's code and may block, so nobody waits for it.
            if give(&interrupt, ()).is_err() {
                straumr_diagnostics::report!(straumr_diagnostics::Event::SftpWorkerLost {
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
    fn messages(&self) -> crate::ForeignText {
        self.messages
            .as_ref()
            .map(|tail| tail.lock().messages())
            .unwrap_or_default()
    }

    fn now(&self) -> straumr_time::Reading {
        self.sleeper.now()
    }

    fn disarm(&mut self) {
        self.sleeper.disarm();
    }

    fn poll_step(
        &mut self,
        _: &mut Context<'_>,
        session: &mut Session,
        deadline: Deadline,
    ) -> Poll<std::result::Result<(), StepError>> {
        Poll::Ready(self.step(session, deadline))
    }

    fn pump(
        &mut self,
        _: &mut Context<'_>,
        session: &mut Session,
    ) -> std::result::Result<(), TransportEnd> {
        self.drive(session, Drive::Pump).map(drop)
    }

    fn poll_deadline(&mut self, _: &mut Context<'_>, deadline: Deadline) -> Poll<()> {
        if deadline.passed(self.now()).expect("one transport clock") {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    fn stop_output(&mut self, session: &mut Session) {
        let mut state = self.shared.lock();
        state.admission = Admission::Stopped;
        session.retract_sent(state.position());
        drop(state);
        self.shared.changed.notify_all();
    }

    fn is_broken(&self) -> bool {
        let state = self.shared.lock();
        state.write_failed || state.read_ended
    }

    fn take_end(&mut self, session: &mut Session) -> Option<TransportEnd> {
        self.drive(session, Drive::Inspect).err()
    }

    fn bytes_written(&self) -> crate::session::OutputPosition {
        self.shared.lock().position().confirmed
    }

    fn known_failure(&mut self) -> Failure {
        self.last_words()
    }

    fn poll_failure(&mut self, _: &mut Context<'_>, deadline: Deadline) -> Poll<Failure> {
        let _complete = self.wait_for_process(deadline, |_| crate::process::WaitFor::Complete);
        Poll::Ready(self.known_failure())
    }

    fn poll_close(
        &mut self,
        _: &mut Context<'_>,
        session: &mut Session,
        deadline: Deadline,
    ) -> Poll<std::result::Result<crate::transport::Close, TransportEnd>> {
        Poll::Ready(self.close(session, deadline))
    }

    fn abort(&mut self) {
        let _failure = self.stop();
    }
}

/// The clock of a new session and the end of its connect timeout, from before
/// anything else is done.
fn begin(options: &SessionOptions) -> Result<(Arc<dyn Clock>, Deadline)> {
    let clock = options.clock.clone();
    let clock = clock.unwrap_or_else(|| Arc::new(SystemClock));
    if !straumr_time::BlockingClock::supports(clock.as_ref()) {
        return Err(Error::config(
            crate::Setting::Clock,
            crate::SettingFault::BlockingClock,
        ));
    }
    let deadline = Deadline::after(
        straumr_time::now(clock.as_ref()),
        options.connect_timeout.get(),
    );
    Ok((clock, deadline))
}

/// Start a thread that waits for what it works on. It ends without calling `body`
/// if that never comes. A `body` that could not be started is dropped here.
fn worker<T: Send + 'static>(
    role: ThreadRole,
    body: impl FnOnce(T) + Send + 'static,
) -> Result<SyncSender<T>> {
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
fn give<T>(worker: &SyncSender<T>, given: T) -> Result<()> {
    worker.send(given).map_err(|lost| {
        straumr_base::panics::discard(lost.0);
        PipeStage::Handoff.error(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "SFTP worker exited before handoff",
        ))
    })
}

fn spawn(role: ThreadRole, body: impl FnOnce() + Send + 'static) -> Result<()> {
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
        static WORKERS: straumr_base::Capacity = straumr_base::Capacity::new(1024);
        let place = WORKERS
            .take()
            .map_err(|full| Error::worker_capacity(role, full))?;
        straumr_diagnostics::NamedThread::new(role).spawn(move || {
            let _place = place;
            body();
        })
    };
    started.map(drop).map_err(|error| Error::WorkerSpawn {
        session: None,
        role,
        source: error.into(),
    })
}

/// Poll once. The blocking driver does its waiting inside the poll.
// Only the shared client futures may reach this dispatcher. Every blocking
// transport and local adapter poll completes synchronously, so no wakeup or
// executor is required to run one operation.
fn run<F: Future>(operation: F) -> std::result::Result<F::Output, Error> {
    match pin!(operation).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => Ok(result),
        Poll::Pending => Err(Error::Internal(crate::InternalFault::BlockingPending)),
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
    client: Client<Pipes>,
}

impl Sftp {
    /// Snapshot the bounded tail of process stderr collected so far. It may
    /// contain server-controlled text. An external stderr file yields empty text.
    pub fn messages(&self) -> crate::ForeignText {
        self.client.messages()
    }

    /// Connect with `ssh` and the default options.
    pub fn connect(config: &SshConfig) -> Result<Self> {
        Self::connect_with(config, SessionOptions::default())
    }

    /// Connect with `ssh`.
    pub fn connect_with(config: &SshConfig, options: SessionOptions) -> Result<Self> {
        let (clock, deadline) = begin(&options)?;
        let launch = Launch::resolve(config, options.connect_timeout)?;
        Self::from_process(launch, options, clock, deadline)
    }

    /// Connect using settings resolved by [`SshConfig::validate`].
    pub fn connect_validated(config: &ValidatedSshConfig, options: SessionOptions) -> Result<Self> {
        let (clock, deadline) = begin(&options)?;
        let launch = Launch::Ssh(config.command(options.connect_timeout).launch());
        Self::from_process(launch, options, clock, deadline)
    }

    /// Run `command` and speak SFTP over its standard input and output, as
    /// with a local `sftp-server`.
    ///
    /// When the session ends, the process is killed, but not what it has started.
    /// On Windows one of those that holds its standard input or output can also
    /// keep a thread of this session for as long as it runs.
    pub fn from_command(command: Command, options: SessionOptions) -> Result<Self> {
        let (clock, deadline) = begin(&options)?;
        Self::from_process(Launch::Custom(command, None), options, clock, deadline)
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
    pub fn from_command_with_stderr(
        command: Command,
        stderr: File,
        options: SessionOptions,
    ) -> Result<Self> {
        let (clock, deadline) = begin(&options)?;
        Self::from_process(
            Launch::Custom(command, Some(stderr)),
            options,
            clock,
            deadline,
        )
    }

    fn from_process(
        launch: Launch,
        options: SessionOptions,
        clock: Arc<dyn Clock>,
        deadline: Deadline,
    ) -> Result<Self> {
        let attempt = super::Attempt::new(deadline, options.connect_timeout);
        let session = attempt.id();
        let setup = Self::prepare_process(launch, &options, clock, deadline, session);
        let (pipes, attempt) = attempt.ready(setup)?;
        Self::start(pipes, options, attempt)
    }

    fn prepare_process(
        launch: Launch,
        options: &SessionOptions,
        clock: Arc<dyn Clock>,
        deadline: Deadline,
        session: crate::session::SessionId,
    ) -> Result<Pipes> {
        let Prepared {
            mut command,
            diagnostics,
            program_choice,
        } = launch.prepare();
        let tail = Arc::new(KnownLock::new(ProcessFailure::new(
            session,
            diagnostics.before_spawn(),
        )));
        let mut pipes = Pipes::new(clock, session);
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
                straumr_diagnostics::ProcessOwner::SftpSession(session),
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
        let stderr = stderr.map(straumr_diagnostics::process::ProcessStderr::from_child);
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
        let attempt = super::Attempt::new(deadline, options.connect_timeout);
        let session = attempt.id();
        let setup = || {
            let mut pipes = Pipes::new(clock, session);
            if let Some(interrupt) = interrupt {
                pipes.interrupt = Some(worker(ThreadRole::Intr, move |()| {
                    struct OnPanic(straumr_diagnostics::SessionId);
                    impl Drop for OnPanic {
                        fn drop(&mut self) {
                            if std::thread::panicking() {
                                straumr_base::panics::contain(|| {
                                    straumr_diagnostics::report!(
                                        straumr_diagnostics::Event::SftpWorkerLost {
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
            Ok(pipes)
        };
        let (pipes, attempt) = attempt.ready(setup())?;
        Self::start(pipes, options, attempt)
    }

    fn start(pipes: Pipes, options: SessionOptions, attempt: super::Attempt) -> Result<Self> {
        run(Client::start(pipes, options, attempt))?.map(|client| Self { client })
    }

    shared_methods!(block, Blocking, [Read], [Write]);

    /// Close an open file. For a file that was written, an error here can
    /// be the only sign that the data was not stored.
    pub fn close_file(&mut self, file: crate::RemoteFile) -> Result<()> {
        let operation = self.client.begin();
        let id = operation.client.begin_close(file);
        let result: Res<()> = run(operation.client.finish_close(id))
            .map_err(Into::into)
            .and_then(|result| result);
        operation.deliver(result)
    }

    /// Download into a regular local file, from the start or from `checkpoint`.
    ///
    /// A fresh checkpoint creates or empties the file. Otherwise the file is
    /// cut back to the checkpoint and continued; it must be the one written
    /// before. It is not touched until the remote file is open and has passed
    /// the checks. The data is not synced to disk.
    pub fn download_file(
        &mut self,
        path: impl std::borrow::Borrow<crate::RemotePath>,
        local: impl AsRef<Path>,
        options: &DownloadOptions,
        checkpoint: &mut DownloadCheckpoint,
    ) -> Result<crate::ByteCount> {
        let local = local.as_ref();
        let mut sink = BlockingFile::new(local, checkpoint.offset())
            .map_err(|source| crate::Error::target_error(source, local))?;
        block!(
            self.client,
            download(path.borrow(), &mut sink, options, checkpoint)
        )
        .map_err(|error| error.with_local_path(local))
    }

    /// Upload a regular local file, from the start or from `checkpoint`.
    pub fn upload_file(
        &mut self,
        local: impl AsRef<Path>,
        path: impl std::borrow::Borrow<crate::RemotePath>,
        options: &UploadOptions,
        checkpoint: &mut UploadCheckpoint,
    ) -> Result<crate::ByteCount> {
        let local = local.as_ref();
        let offset = checkpoint.offset();
        let open = |_: &mut Context<'_>| Poll::Ready(open_blocking_upload(local, offset));
        block!(
            self.client,
            upload_file(open, Blocking, path.borrow(), options, checkpoint)
        )
        .map_err(|error| error.with_local_path(local))
    }
}

impl std::fmt::Debug for Sftp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sftp")
            .field("session", &self.session())
            .field("usable", &self.is_usable())
            .finish_non_exhaustive()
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
fn watched(test: impl FnOnce() + Send + 'static) {
    straumr_test_support::watched(straumr_test_support::patience(), test);
}

#[cfg(test)]
mod thread_tests;

#[cfg(all(test, unix))]
mod tests;
