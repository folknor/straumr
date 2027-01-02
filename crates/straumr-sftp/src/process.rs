//! Shared process failure and stderr collection.

use std::io;
use std::process::ExitStatus;
#[cfg(test)]
use std::time::Duration;
#[cfg(feature = "tokio")]
use straumr_base::wakers::{CallerWaker, wake_all};
use straumr_base::{RankedGuard, panics::run_both};
use straumr_host::process::output::CollectionStep;
use straumr_host::process::{End, Supervised};

use crate::limits::STDERR_TAIL;
use crate::locks::KnownLock;
use crate::model::PipeOp;
use crate::ssh::login::Login;
#[cfg(test)]
use crate::ssh::login::Verdict;
use crate::text::ForeignText;
use reports::Report;

mod failure;
mod launch;
pub(crate) mod reports;
pub use failure::{Failure, PipeFailure, StopFailure, Subsystem};
pub(crate) use launch::{LaunchError, check_stderr, prepare_process, reaper, spawn_error, streams};
pub use launch::{PipeStage, Stream};

pub(crate) use straumr_host::process::ProcessId;

/// Both drivers freeze process evidence and the first I/O error before
/// shutdown. Waking or killing a worker can itself produce a pipe failure.
pub(crate) trait ProcessLink {
    fn snapshot(&mut self) -> Failure;
    fn pipe_failure(&self) -> Option<PipeFailure>;
    fn diagnostics(&self) -> Option<&KnownLock<ProcessRecord>>;
    fn interrupt(&mut self);
    fn reap(&mut self) -> Option<StopFailure>;

    /// All that the caller gets passes here. The observer may still be hearing of it: the
    /// driver waits for that afterwards, since the cleanup waits for nobody.
    fn last_words(&mut self) -> Failure {
        let mut failure = self.snapshot();
        failure.transport = self.pipe_failure().map(Box::new);
        let cleanup = self.stop();
        if let Some(process) = &mut failure.process {
            process.cleanup = cleanup;
        }
        failure
    }

    fn stop(&mut self) -> Option<StopFailure> {
        // Retire before waking the collector so deliberate cancellation
        // cannot look like a lost worker.
        if let Some(state) = self.diagnostics() {
            retire(state);
        }
        self.interrupt();
        self.reap()
    }
}

/// What was observed of the child before observation stopped.
#[derive(Debug, Clone, Default)]
pub enum Termination {
    /// The process had not been observed to exit.
    #[default]
    Pending,
    /// The child's exit status.
    Exited(ExitStatus),
    /// Waiting failed. The process may still be running.
    Failed(PipeFailure),
}

/// Evidence from a child process, including one whose stderr was redirected.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct ProcessReport {
    /// Result of waiting for the child.
    pub termination: Termination,
    /// Standard error, absent when the caller supplied a file.
    pub capture: Option<Capture>,
    /// First error stopping or reaping the process, if observed.
    pub cleanup: Option<StopFailure>,
}

/// The retained stderr tail and the state of its reader.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Capture {
    /// How collection ended.
    pub state: Collection,
    /// How the byte limit affected this tail.
    pub retention: Retention,
    /// The tail from its first whole line, with SSH marks removed. May contain server text.
    pub message: ForeignText,
    pub(crate) login: Option<crate::ssh::login::LoginReport>,
}

/// State of a configured stderr reader when observation stopped.
#[derive(Debug, Clone, Default)]
pub enum Collection {
    /// EOF was not observed.
    #[default]
    Incomplete,
    /// All input was read.
    Complete,
    /// The reader failed.
    Failed(PipeFailure),
}

#[derive(Default)]
struct Collector {
    state: Collection,
    tail: Tail,
    login: Option<Login>,
}

impl Collector {
    fn tail(&self) -> Tail {
        let mut tail = self.tail.clone();
        if let Some(login) = &self.login {
            tail.push(login.pending());
        }
        tail
    }
    fn snapshot(&self) -> Capture {
        let tail = self.tail();
        Capture {
            state: self.state.clone(),
            retention: tail.retention,
            message: tail.text(),
            login: self.login.as_ref().map(Login::report),
        }
    }
}

pub(crate) enum Stderr<L> {
    Redirected,
    Collect(Option<L>),
}

impl Stderr<crate::ssh::login::Plan> {
    pub(crate) fn collects(&self) -> bool {
        matches!(self, Self::Collect(_))
    }
    pub(crate) fn before_spawn(&self) -> Stderr<Login> {
        if self.collects() {
            Stderr::Collect(None)
        } else {
            Stderr::Redirected
        }
    }
    pub(crate) fn bind(self, pid: ProcessId) -> Stderr<Login> {
        match self {
            Self::Redirected => Stderr::Redirected,
            Self::Collect(plan) => Stderr::Collect(plan.map(|plan| plan.bind(pid))),
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Phase {
    #[default]
    Running,
    Frozen,
    Retired,
}

/// Process outcome and bounded stderr collected independently by the driver.
/// No Debug, which would show the output.
pub(crate) struct ProcessRecord {
    #[cfg(all(test, unix, feature = "tokio"))]
    collected: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    /// The number of the session.
    session: straumr_base::ids::SessionId,
    observation: Termination,
    collector: Option<Collector>,
    phase: Phase,
    /// Whom to wake when the stream or the process ends.
    #[cfg(feature = "tokio")]
    pub(crate) waker: Option<CallerWaker>,
}

/// Which part of standard error had to be discarded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Retention {
    /// No bytes lost to the retention bound.
    #[default]
    All,
    /// The retained suffix starts at a line boundary.
    WholeLines,
    /// The retained suffix starts inside a line, so skip its first fragment.
    PartialLine,
}

/// The last of what was written.
#[derive(Clone, Default)]
struct Tail {
    bytes: Vec<u8>,
    retention: Retention,
}

impl Tail {
    fn push(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
        if self.bytes.len() > STDERR_TAIL {
            let surplus = self.bytes.len() - STDERR_TAIL;
            self.retention = if self.bytes[surplus - 1] == b'\n' {
                Retention::WholeLines
            } else {
                Retention::PartialLine
            };
            self.bytes.drain(..surplus);
        }
    }

    fn text(&self) -> ForeignText {
        // The CR of every CRLF goes, and no other.
        let mut text = Vec::with_capacity(self.bytes.len());
        for (at, &byte) in self.bytes.iter().enumerate() {
            if byte != b'\r' || self.bytes.get(at + 1) != Some(&b'\n') {
                text.push(byte);
            }
        }
        let mut text = text.as_slice();
        if self.retention == Retention::PartialLine {
            // The first line has lost its start and could now read as another.
            let end = text.iter().position(|&b| b == b'\n');
            text = end.map_or(&[], |end| &text[end + 1..]);
        }
        ForeignText::new(text.trim_ascii())
    }
}

/// Held from scheduling, including before a task's first poll. Retirement
/// precedes deliberate cancellation. A normal exit has already published EOF,
/// an exit status or an error, and therefore has nothing left to do here.
pub(crate) enum Worker {
    Collector(std::sync::Arc<KnownLock<ProcessRecord>>),
    #[cfg(feature = "tokio")]
    Watcher(std::sync::Arc<KnownLock<ProcessRecord>>),
}
impl Drop for Worker {
    fn drop(&mut self) {
        straumr_base::panics::contain(|| {
            let lost = || {
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "process worker stopped unexpectedly",
                )
            };
            match self {
                Self::Collector(state) => {
                    if state.lock().reading() {
                        record(state, &[], Err(lost().into()));
                    }
                }
                #[cfg(feature = "tokio")]
                Self::Watcher(state) => {
                    // observe publishes and wakes on a wait error.
                    drop(observe(state, || Some(End::Failed(lost().into()))));
                }
            }
        });
    }
}

/// On the deadline wake a completed observation wins. The caller chooses
/// whether it needs just the process exit or also the end of stderr.
#[derive(Clone, Copy)]
pub(crate) enum WaitFor {
    Exit,
    Complete,
}

/// How a wait with a deadline ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wait {
    Done,
    Expired,
}

pub(crate) enum ObservationState {
    Ready,
    Pending,
}
impl WaitFor {
    pub(crate) fn observed(self, state: &ProcessRecord) -> ObservationState {
        let ready = match self {
            Self::Exit => state.has_ended(),
            Self::Complete => state.is_complete(),
        };
        if ready {
            ObservationState::Ready
        } else {
            ObservationState::Pending
        }
    }
}
impl ObservationState {
    pub(crate) fn outcome(self, deadline: std::task::Poll<()>) -> Option<Wait> {
        if matches!(self, Self::Ready) {
            Some(Wait::Done)
        } else if deadline.is_ready() {
            Some(Wait::Expired)
        } else {
            None
        }
    }
}

/// Record a read of standard error, and return whether it was the last.
///
/// The observer and the waker are somebody else's code, which can ask here again.
/// They are called without the lock.
pub(crate) fn record(
    state: &KnownLock<ProcessRecord>,
    buf: &[u8],
    result: Result<usize, crate::local::LocalFault>,
) -> CollectionStep {
    let result = result.map_err(|error| PipeFailure::from_fault(PipeOp::ReadStderr, error));
    // Keep the original outside the guard, including when a late read
    // is rejected. Only the report and the collector need their own copies.
    let mut state = state.lock();
    if state.phase != Phase::Running {
        return CollectionStep::Stop;
    }
    let session = state.session;
    let failed = result
        .as_ref()
        .err()
        .map(|failure| Report::begin(failure, session));
    let step = state.record_read(buf, result.as_ref().copied());
    #[cfg(all(test, unix, feature = "tokio"))]
    if step == CollectionStep::Stop
        && let Some(flag) = state.collected.take()
    {
        flag.store(true, std::sync::atomic::Ordering::Release);
    }
    let events = state
        .collector
        .as_mut()
        .and_then(|collector| collector.login.as_mut())
        .map(Login::take_events)
        .unwrap_or_default();
    #[cfg(feature = "tokio")]
    let waker = if step == CollectionStep::Stop {
        state.waker.take()
    } else {
        None
    };
    drop(state);
    let report =
        || {
            if let Some(failed) = failed {
                failed.tell();
            }
            for event in events.into_iter().flatten() {
                use crate::ssh::login::LoginEvent;
                match event {
                    LoginEvent::NewHostKey => {
                        straumr_diagnostics::report!(
                            crate::telemetry::Event::SftpHostKeyAccepted { session }
                        );
                    }
                    LoginEvent::WeakKeyExchange => straumr_diagnostics::report!(
                        crate::telemetry::Event::SftpKeyExchangeWarned { session }
                    ),
                }
            }
        };
    // Nobody else has the waker any more, so it is woken even if the observer panics.
    run_both(report, || {
        #[cfg(feature = "tokio")]
        wake_all(waker);
    });
    step
}

/// Wake whoever waits for the end of the process.
#[cfg(feature = "tokio")]
pub(crate) fn wake(state: &KnownLock<ProcessRecord>) {
    let mut state = state.lock();
    let waker = state.waker.take();
    // As in `record`.
    drop(state);
    wake_all(waker);
}

/// Look at the process and at what is known of it.
///
/// Once its end is known, or that nobody can learn of it, `look` is not called again:
/// asking in a loop would fail and be told each time. It is called under the lock, so
/// that of two who ask at the same time only one does, and none after [`retire`].
/// The observer is not, as in [`record`].
pub(crate) fn observe(
    state: &KnownLock<ProcessRecord>,
    look: impl FnOnce() -> Option<End>,
) -> RankedGuard<'_, ProcessRecord> {
    let mut known = state.lock();
    if known.has_ended() || known.phase != Phase::Running {
        return known;
    }
    match look() {
        None => known,
        Some(End::Exited(exit)) => {
            known.observation = Termination::Exited(exit);
            known
        }
        Some(End::Lost(error) | End::Failed(error)) => {
            let failure = PipeFailure::from_fault(
                PipeOp::Wait,
                crate::local::LocalFault::Io(crate::cause::IoCause::from(error)),
            );
            let failed = Report::begin(&failure, known.session);
            known.observation = Termination::Failed(failure);
            // The watcher can unwind in the report before it reaches its final wake.
            #[cfg(feature = "tokio")]
            let waker = known.waker.take();
            drop(known);
            run_both(
                || failed.tell(),
                || {
                    #[cfg(feature = "tokio")]
                    wake_all(waker);
                },
            );
            state.lock()
        }
    }
}

pub(crate) fn retire(state: &KnownLock<ProcessRecord>) {
    state.lock().phase = Phase::Retired;
}

#[cfg(test)]
impl Default for ProcessRecord {
    fn default() -> Self {
        Self::new(crate::session::next_id(), Stderr::Collect(None))
    }
}

impl ProcessRecord {
    /// Without a pipe there is no end of it to wait for.
    pub(crate) fn new(session: straumr_base::ids::SessionId, stderr: Stderr<Login>) -> Self {
        let collector = match stderr {
            Stderr::Redirected => None,
            Stderr::Collect(login) => Some(Collector {
                login,
                ..Collector::default()
            }),
        };
        Self {
            session,
            #[cfg(all(test, unix, feature = "tokio"))]
            collected: collection_tests::NEXT.take(),
            collector,
            observation: Termination::Pending,
            phase: Default::default(),
            #[cfg(feature = "tokio")]
            waker: None,
        }
    }

    pub(crate) fn bind(&mut self, stderr: Stderr<Login>) {
        if let (Some(collector), Stderr::Collect(login)) = (&mut self.collector, stderr) {
            collector.login = login;
        }
    }

    #[cfg(test)]
    /// What `ssh` has said of the login so far.
    pub(crate) fn verdict(&self) -> Option<Verdict> {
        self.collector
            .as_ref()?
            .login
            .as_ref()
            .and_then(Login::verdict)
    }

    fn reading(&self) -> bool {
        matches!(
            self.collector.as_ref().map(|collector| &collector.state),
            Some(Collection::Incomplete)
        )
    }

    fn record_read(&mut self, buf: &[u8], result: Result<usize, &PipeFailure>) -> CollectionStep {
        let Some(collector) = &mut self.collector else {
            return CollectionStep::Stop;
        };
        if self.phase != Phase::Running || !matches!(collector.state, Collection::Incomplete) {
            return CollectionStep::Stop;
        }
        match result {
            Ok(0) => collector.state = Collection::Complete,
            Ok(n) => {
                self.push(&buf[..n]);
                return CollectionStep::Continue;
            }
            Err(error) => collector.state = Collection::Failed(error.clone()),
        }
        CollectionStep::Stop
    }

    fn push(&mut self, bytes: &[u8]) {
        if self.phase != Phase::Running {
            return;
        }
        if let Some(collector) = &mut self.collector {
            match &mut collector.login {
                Some(login) => collector.tail.push(&login.read(bytes)),
                None => collector.tail.push(bytes),
            }
        }
    }

    /// Whether nothing more is to be learned from the process itself.
    pub(crate) fn has_ended(&self) -> bool {
        !matches!(self.observation, Termination::Pending)
    }

    /// Whether [`observe`] does not look any more.
    #[cfg(feature = "tokio")]
    pub(crate) fn is_settled(&self) -> bool {
        self.has_ended() || self.phase != Phase::Running
    }

    pub(crate) fn is_complete(&self) -> bool {
        self.has_ended() && !self.reading()
    }

    /// What is known now, and nothing that comes later counts.
    pub(crate) fn last_words(&mut self) -> Failure {
        if self.phase == Phase::Running {
            self.phase = Phase::Frozen;
        }
        self.failure()
    }

    pub(crate) fn messages(&self) -> ForeignText {
        self.collector
            .as_ref()
            .map(|collector| collector.tail().text())
            .unwrap_or_default()
    }

    pub(crate) fn failure(&self) -> Failure {
        Failure {
            session: Some(self.session),
            process: Some(Box::new(ProcessReport {
                termination: self.observation.clone(),
                capture: self.collector.as_ref().map(Collector::snapshot),
                cleanup: None,
            })),
            transport: None,
            subsystem: None,
        }
    }
}

/// Kill the process unless it has ended, and have it reaped. Returns the first error.
pub(crate) fn stop(
    child: Supervised,
    session: straumr_base::ids::SessionId,
) -> Option<StopFailure> {
    let pid = child.id();
    let stopped = child.stop()?;
    if stopped.attempted() {
        straumr_diagnostics::report!(crate::telemetry::Event::SftpProcessStopRequested {
            session,
            pid
        });
    }
    stopped
        .first_failure()
        .map(|(operation, error)| StopFailure {
            operation,
            source: error.into(),
        })
}

/// The operations on the pipes and those on the process that failed, of what a test was told.
#[cfg(test)]
pub(crate) fn failed_ops(
    events: &[straumr_diagnostics::Event],
) -> (Vec<PipeOp>, Vec<straumr_host::process::ProcessStopOp>) {
    use crate::telemetry::Event;
    let mut ops = (Vec::new(), Vec::new());
    for event in events {
        if let Some(Event::SftpPipeFailed { op, .. }) = event.get() {
            ops.0.push(op);
        } else if let Some(straumr_host::telemetry::Event::ProcessStopFailed { op, .. }) =
            event.get()
        {
            ops.1.push(op);
        }
    }
    ops
}

#[cfg(all(test, unix, feature = "tokio"))]
mod collection_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_reaper_identifies_the_attempt_without_a_thread_error() {
        use straumr_base::Full;
        use straumr_host::process::ReaperRefused;
        let id = crate::session::next_id();
        let error = crate::client::Error::from(launch::reaper_failure(ReaperRefused::Full(Full {
            limit: 7,
        })))
        .in_session(id);
        assert_eq!(error.session(), Some(id));
        assert_eq!(error.to_string(), "all 7 child process places in use");
        assert!(std::error::Error::source(&error).is_none());
        assert_eq!(io::Error::from(error).kind(), io::ErrorKind::QuotaExceeded);
        let quota = io::ErrorKind::QuotaExceeded;
        assert!(matches!(
            launch::reaper_failure(ReaperRefused::Thread(quota.into())),
            LaunchError::Thread { source, .. } if source.kind() == quota
        ));
    }

    #[test]
    fn a_full_worker_pool_is_not_a_child_limit() {
        use straumr_base::Full;
        use straumr_host::ThreadRole;
        let error =
            crate::client::Error::from(LaunchError::capacity(ThreadRole::Read, Full { limit: 3 }));
        assert_eq!(error.to_string(), "all 3 blocking worker places in use");
        assert!(matches!(
            error,
            crate::client::Error::WorkerCapacity {
                role: ThreadRole::Read,
                limit,
                ..
            } if limit.get() == 3
        ));
    }

    #[test]
    fn worker_loss_is_reported_only_while_observation_is_live() {
        for retired in [false, true] {
            let state = std::sync::Arc::new(KnownLock::new(ProcessRecord::new(
                crate::session::next_id(),
                crate::process::Stderr::Collect(None),
            )));
            if retired {
                retire(&state);
            }
            drop(Worker::Collector(std::sync::Arc::clone(&state)));
            #[cfg(feature = "tokio")]
            drop(Worker::Watcher(std::sync::Arc::clone(&state)));
            let report = state.lock().failure();
            let process = report.process.unwrap();
            let state = process.capture.unwrap().state;
            assert!(matches!(
                (retired, state),
                (true, Collection::Incomplete) | (false, Collection::Failed(_))
            ));
            #[cfg(feature = "tokio")]
            assert_eq!(
                matches!(process.termination, Termination::Failed(_)),
                !retired
            );
        }
    }

    /// The verdict does not depend on what is kept, and a line without an end is
    /// kept too.
    #[test]
    fn a_verdict_outlives_the_text_it_was_read_from() {
        let mut state = ProcessRecord::new(
            crate::session::next_id(),
            crate::process::Stderr::Collect(Some(
                crate::ssh::login::Plan::marked(crate::ssh::HostKeyPolicy::AcceptNew)
                    .bind(crate::process::ProcessId(7)),
            )),
        );

        state.push(b"sshconnect2.c:verify_host_key_callback():1 (pid=7): no\r\n");
        assert_eq!(state.failure().message(), "no");
        assert_eq!(state.verdict(), Some(Verdict::HostKey));
        state.push(&vec![b'x'; STDERR_TAIL * 2]);
        state.push(b"\nthe end");
        assert_eq!(state.failure().message(), "the end");
        assert_eq!(state.verdict(), Some(Verdict::HostKey));
    }

    #[test]
    fn an_option_hint_survives_the_stderr_tail() {
        let mut state = ProcessRecord::new(
            crate::session::next_id(),
            crate::process::Stderr::Collect(Some(
                crate::ssh::login::Plan::marked(crate::ssh::HostKeyPolicy::Strict)
                    .bind(crate::process::ProcessId(7)),
            )),
        );
        state.push(b"command-line: line 0: Bad configuration option: permitremoteopen\n");
        state.push(&vec![b'x'; STDERR_TAIL * 2]);
        state.push(b"\nthe end");
        let failure = state.last_words();
        assert_eq!(failure.message(), "the end");
        assert_eq!(failure.login_marks(), Some(crate::ssh::LoginMarks::Unseen));
        assert_eq!(
            failure.rejected_option(),
            Some(crate::ssh::RejectedOption::PermitRemoteOpen)
        );
        assert_eq!(state.verdict(), None);
    }

    #[test]
    fn the_verdict_is_that_of_the_last_words() {
        let refusal = b"sshconnect2.c:verify_host_key_callback():1 (pid=7): no\r\n";
        let mut state = ProcessRecord::new(
            crate::session::next_id(),
            crate::process::Stderr::Collect(Some(
                crate::ssh::login::Plan::marked(crate::ssh::HostKeyPolicy::AcceptNew)
                    .bind(crate::process::ProcessId(7)),
            )),
        );

        assert_eq!(state.last_words().message(), "");
        assert_eq!(
            state.record_read(refusal, Ok(refusal.len())),
            CollectionStep::Stop
        );
        assert_eq!(
            state.record_read(
                &[],
                Err(&PipeFailure::untold(
                    PipeOp::ReadStderr,
                    io::ErrorKind::Other.into()
                ))
            ),
            CollectionStep::Stop
        );
        assert!(state.failure().io().is_none());
        assert!(matches!(
            state.failure().capture().unwrap().state,
            Collection::Incomplete
        ));
        assert_eq!(state.verdict(), None);
        assert_eq!(state.failure().message(), "");
        assert_eq!(state.record_read(&[], Ok(0)), CollectionStep::Stop);
    }

    /// The tail is not longer for the line that is still held back.
    #[test]
    fn a_line_without_an_end_counts_for_the_limit() {
        let mut state = ProcessRecord::new(
            crate::session::next_id(),
            crate::process::Stderr::Collect(Some(
                crate::ssh::login::Plan::marked(crate::ssh::HostKeyPolicy::AcceptNew)
                    .bind(crate::process::ProcessId(7)),
            )),
        );
        state.push(b"cut\n");
        for _ in 0..STDERR_TAIL / 16 - 1 {
            state.push(b"fifteen letters\n");
        }
        state.push(b"fifteen letters.");
        let report = state.failure();
        let message = report.message();
        assert!(message.as_bytes().starts_with(b"fifteen letters\n"));
        assert_eq!(message.as_bytes().len(), STDERR_TAIL);
    }

    #[test]
    fn exit_and_interruption_on_the_deadline_wake() {
        let clock = straumr_test_support::HandClock::new();
        let until = straumr_base::time::Deadline::after(clock.time(), Duration::from_secs(1));
        let state = KnownLock::new(ProcessRecord::default());
        clock.advance(Duration::from_secs(1));
        let late = if until.passed(clock.time()).unwrap() {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        };
        let waiting = observe(&state, || None);
        assert!(matches!(
            WaitFor::Exit.observed(&waiting).outcome(late),
            Some(Wait::Expired)
        ));
        drop(waiting);
        let exited = observe(&state, || Some(End::Exited(ExitStatus::default())));
        assert!(matches!(
            WaitFor::Exit.observed(&exited).outcome(late),
            Some(Wait::Done)
        ));
        assert!(matches!(
            WaitFor::Complete.observed(&exited).outcome(late),
            Some(Wait::Expired)
        ));
    }

    #[test]
    fn pending_observation_is_retried_until_retirement() {
        let state = KnownLock::new(ProcessRecord::default());
        assert!(!observe(&state, || None).has_ended());
        assert!(observe(&state, || Some(End::Exited(ExitStatus::default()))).has_ended());
        let state = KnownLock::new(ProcessRecord::default());
        assert!(!observe(&state, || None).has_ended());
        retire(&state);
        drop(observe(&state, || unreachable!()));
    }

    #[test]
    fn wait_failure_and_stderr_end_are_both_required_for_completion() {
        let state = KnownLock::new(ProcessRecord::default());
        let mut state = observe(&state, || {
            Some(End::Failed(
                io::Error::from(io::ErrorKind::PermissionDenied).into(),
            ))
        });
        assert!(!state.is_complete());
        assert_eq!(
            state.record_read(b"detail", Ok(6)),
            CollectionStep::Continue
        );
        assert_eq!(state.record_read(&[], Ok(0)), CollectionStep::Stop);
        assert!(state.is_complete());
        let failure = state.failure();
        drop(state);
        assert_eq!(failure.message(), "detail");
        assert_eq!(
            failure.io().unwrap().source.kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn a_whole_line_behind_a_cut_one_is_kept() {
        for end in ["", "\n"] {
            let mut state = ProcessRecord::default();
            state.push(b"cut\n");
            state.push(&vec![b'x'; STDERR_TAIL - 1]);
            state.push(end.as_bytes());
            assert_eq!(state.failure().message().as_bytes().len(), STDERR_TAIL - 1);
        }
    }

    #[test]
    fn the_first_of_wait_and_stderr_failures_is_kept() {
        for first in [PipeOp::Wait, PipeOp::ReadStderr] {
            let state = KnownLock::new(ProcessRecord::default());
            let wait = || {
                let known = observe(&state, || {
                    Some(End::Failed(
                        io::Error::from(io::ErrorKind::PermissionDenied).into(),
                    ))
                });
                assert!(known.has_ended());
            };
            if first == PipeOp::Wait {
                wait();
            }
            assert_eq!(
                record(&state, &[], Err(io::ErrorKind::InvalidData.into())),
                CollectionStep::Stop
            );
            if first == PipeOp::ReadStderr {
                wait();
            }
            let mut state = state.lock();
            assert!(state.is_complete());
            let failure = state.last_words();
            drop(state);
            assert_eq!(failure.io().unwrap().operation, first);
        }
    }

    #[test]
    fn reading_messages_and_rejecting_late_errors_leave_the_first_failure_intact() {
        let state = KnownLock::new(ProcessRecord::default());
        assert_eq!(record(&state, b"detail", Ok(6)), CollectionStep::Continue);
        for kind in [io::ErrorKind::InvalidData, io::ErrorKind::BrokenPipe] {
            assert_eq!(record(&state, &[], Err(kind.into())), CollectionStep::Stop);
            assert_eq!(state.lock().messages(), "detail");
        }
        let failure = state.lock().last_words();
        assert_eq!(
            failure.io().unwrap().source.kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn process_events_run_unlocked() {
        use std::{cell::RefCell, rc::Rc};
        let state = Rc::new(KnownLock::new(ProcessRecord::default()));
        let told = Rc::new(RefCell::new(Vec::new()));
        let (asked, heard) = (Rc::clone(&state), Rc::clone(&told));
        let observer = move |event| {
            let state = asked.try_lock().expect("observer runs unlocked");
            let failure = state.failure();
            drop(state);
            assert_eq!(failure.io().unwrap().operation, PipeOp::ReadStderr);
            heard.borrow_mut().push(event);
        };
        straumr_test_events::observe(observer, || {
            assert_eq!(
                record(&state, &[], Err(io::ErrorKind::InvalidData.into())),
                CollectionStep::Stop
            );
            assert!(
                observe(&state, || Some(End::Failed(
                    io::Error::from(io::ErrorKind::PermissionDenied).into()
                )))
                .has_ended()
            );
            // It is known by now, and neither asked for nor told again.
            assert!(observe(&state, || unreachable!()).has_ended());
        });
        assert_eq!(
            failed_ops(&told.take()),
            (vec![PipeOp::ReadStderr, PipeOp::Wait], vec![])
        );
    }

    /// Also for a failure of the standard error and of the wait, whoever's thread that is on.
    #[test]
    fn a_process_failure_is_not_handed_out_before_its_observer_returns() {
        use std::sync::{Arc, mpsc};
        for op in [PipeOp::ReadStderr, PipeOp::Wait] {
            let patience = straumr_test_wait::patience();
            straumr_test_wait::watched(patience, move || {
                let state = Arc::new(KnownLock::new(ProcessRecord::default()));
                let session = state.lock().session;
                let (called, call) = mpsc::channel();
                let (go, wait) = mpsc::channel::<()>();
                let shared = Arc::clone(&state);
                let worker = std::thread::spawn(move || {
                    let observer = move |_| {
                        called.send(()).unwrap();
                        wait.recv().unwrap();
                    };
                    straumr_test_events::observe(observer, || {
                        if op == PipeOp::Wait {
                            let error = io::Error::from(io::ErrorKind::PermissionDenied);
                            drop(observe(&shared, || Some(End::Failed(error.into()))));
                        } else {
                            let error = io::ErrorKind::InvalidData;
                            assert_eq!(
                                record(&shared, &[], Err(error.into())),
                                CollectionStep::Stop
                            );
                        }
                    });
                });
                call.recv().unwrap();
                // Everybody can see it already, and another session has no part in this.
                let failure = state.lock().failure();
                assert_eq!(failure.io().unwrap().operation, op);
                crate::process::reports::told(crate::session::next_id());
                let (tells, told) = mpsc::channel();
                let caller = std::thread::spawn(move || {
                    tells.send(None).unwrap();
                    crate::process::reports::told(session);
                    tells.send(Some(op)).unwrap();
                });
                assert_eq!(told.recv(), Ok(None));
                assert_eq!(told.try_recv(), Err(mpsc::TryRecvError::Empty));
                go.send(()).unwrap();
                assert_eq!(told.recv(), Ok(Some(op)));
                for thread in [worker, caller] {
                    straumr_test_wait::joined("failure report", patience, thread);
                }
            });
        }
    }

    /// It comes back for the state, and panics when it is woken and when it is dropped. The
    /// observer has no part in that, and its own panic goes on.
    #[cfg(feature = "tokio")]
    #[test]
    fn whoever_waits_is_woken_unlocked_and_whatever_panics() {
        use std::panic::{AssertUnwindSafe, catch_unwind, panic_any};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let waited_for = || {
            let state = Arc::new(KnownLock::new(ProcessRecord::default()));
            let unlocked = Arc::new(AtomicBool::new(false));
            let (asked, found) = (Arc::clone(&state), Arc::clone(&unlocked));
            let (waker, counts) = straumr_test_wait::hostile::waker_that(move || {
                found.store(asked.try_lock().is_some(), Ordering::Relaxed);
            });
            state.lock().waker = Some(waker.into());
            let seen = move || (counts.counts(), unlocked.load(Ordering::Relaxed));
            (state, seen)
        };
        // Woken once with the state free, and dropped.
        const RELEASED: ((usize, usize), bool) = ((1, 1), true);

        let (state, seen) = waited_for();
        assert_eq!(record(&state, &[], Ok(0)), CollectionStep::Stop);
        assert_eq!(seen(), RELEASED);

        let (state, seen) = waited_for();
        let panic = straumr_test_events::observe(
            |_| panic_any("wait observer"),
            || {
                let wait = || {
                    drop(observe(&state, || {
                        Some(End::Failed(
                            io::Error::from(io::ErrorKind::InvalidData).into(),
                        ))
                    }));
                };
                catch_unwind(AssertUnwindSafe(wait)).unwrap_err()
            },
        );
        assert_eq!(panic.downcast_ref(), Some(&"wait observer"));
        assert!(state.lock().has_ended());
        assert_eq!(seen(), RELEASED);

        let (state, seen) = waited_for();
        wake(&state);
        assert_eq!(seen(), RELEASED);

        let (state, seen) = waited_for();
        let panic = straumr_test_events::observe(
            |_| panic_any("the observer"),
            || {
                let read = || record(&state, &[], Err(io::ErrorKind::InvalidData.into()));
                catch_unwind(AssertUnwindSafe(read)).unwrap_err()
            },
        );
        assert_eq!(panic.downcast_ref(), Some(&"the observer"));
        assert_eq!(seen(), RELEASED);
    }

    #[test]
    fn nobody_looks_at_a_process_that_is_being_cleaned_up() {
        let state = KnownLock::new(ProcessRecord::default());
        retire(&state);
        assert!(!observe(&state, || unreachable!()).has_ended());
    }

    /// Its number can be that of another process.
    #[cfg(unix)]
    #[test]
    fn a_process_that_somebody_else_has_reaped_is_left_alone() {
        let gone = || Some(End::Lost(io::Error::from(rustix::io::Errno::CHILD).into()));
        let state = KnownLock::new(ProcessRecord::default());
        let ((), told) = straumr_test_events::observed(|| {
            assert!(observe(&state, gone).has_ended());
            retire(&state);
            assert!(observe(&state, || unreachable!()).has_ended());
        });
        assert_eq!(failed_ops(&told), (vec![PipeOp::Wait], vec![]));
    }
}
