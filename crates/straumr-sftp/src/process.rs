//! Shared process failure and stderr collection.

use std::io;
use std::process::{Child, ExitStatus};
use std::time::Duration;
#[cfg(feature = "tokio")]
use straumr_base::wakers::{CallerWaker, wake_all};
use straumr_base::{RankedGuard, panics::run_both};
use straumr_diagnostics::ProcessOwner;
use straumr_diagnostics::process::{Reaper, ReaperRefused, is_gone};

use crate::ForeignText;
use crate::error::{Failure, PipeFailure, PipeOp, StopFailure};
use crate::limits::{REAP_BACKOFF_INITIAL, REAP_BACKOFF_MAX, REAP_BACKOFF_PART, STDERR_TAIL};
use crate::locks::KnownLock;
use crate::login::Login;
#[cfg(test)]
use crate::login::Verdict;

#[derive(Debug, Clone, Copy)]
pub(crate) struct ProcessId(pub(crate) u32);

/// Both drivers freeze process evidence and the first I/O error before
/// shutdown. Waking or killing a worker can itself produce a pipe failure.
pub(crate) trait ProcessLink {
    fn snapshot(&mut self) -> Failure;
    fn pipe_failure(&self) -> Option<PipeFailure>;
    fn diagnostics(&self) -> Option<&KnownLock<ProcessFailure>>;
    fn interrupt(&mut self);
    fn relinquish(&mut self);
    fn reap(&mut self) -> Option<StopFailure>;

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
        let disposition = self.diagnostics().map(retire);
        self.interrupt();
        match disposition? {
            Disposition::Relinquish => {
                self.relinquish();
                None
            }
            Disposition::Reap => self.reap(),
        }
    }
}

pub(crate) fn streams(
    stdin: Option<std::process::ChildStdin>,
    stdout: Option<std::process::ChildStdout>,
) -> crate::Result<(std::process::ChildStdin, std::process::ChildStdout)> {
    let missing = |stream| PipeStage::Missing(stream).error(io::Error::other("pipe missing"));
    Ok((
        stdin.ok_or_else(|| missing(Stream::Stdin))?,
        stdout.ok_or_else(|| missing(Stream::Stdout))?,
    ))
}

pub(crate) fn check_stderr(collect: bool, present: bool) -> crate::Result<()> {
    if collect != present {
        return Err(PipeStage::Missing(Stream::Stderr)
            .error(io::Error::other("the stderr pipe is missing")));
    }
    Ok(())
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
    pub(crate) login: Option<crate::login::LoginReport>,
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
    fn snapshot(&self) -> Capture {
        let mut tail = self.tail.clone();
        if let Some(login) = &self.login {
            tail.push(login.pending());
        }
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

impl Stderr<crate::login::Plan> {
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

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Disposition {
    Relinquish,
    Reap,
}

/// Process outcome and bounded stderr collected independently by the driver.
/// No Debug, which would show the output.
pub(crate) struct ProcessFailure {
    #[cfg(all(test, unix, feature = "tokio"))]
    collected: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    /// The number of the session.
    session: straumr_diagnostics::SessionId,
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
    Collector(std::sync::Arc<KnownLock<ProcessFailure>>),
    #[cfg(feature = "tokio")]
    Watcher(std::sync::Arc<KnownLock<ProcessFailure>>),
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
                    drop(observe(state, || Err(lost())));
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

pub(crate) enum ObservationState {
    Ready,
    Pending,
}
impl WaitFor {
    pub(crate) fn observed(self, state: &ProcessFailure) -> ObservationState {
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
    pub(crate) fn outcome(self, deadline: std::task::Poll<()>) -> Option<crate::transport::Close> {
        use crate::transport::Close;
        if matches!(self, Self::Ready) {
            Some(Close::Finished)
        } else if deadline.is_ready() {
            Some(Close::Expired)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum CollectionStep {
    Continue,
    Stop,
}

/// Record a read of standard error, and return whether it was the last.
///
/// The observer and the waker are somebody else's code, which can ask here again.
/// They are called without the lock.
pub(crate) fn record(
    state: &KnownLock<ProcessFailure>,
    buf: &[u8],
    result: Result<usize, crate::LocalFault>,
) -> CollectionStep {
    let result = result.map_err(|error| PipeFailure::from_fault(PipeOp::ReadStderr, error));
    let failure = result.as_ref().err().cloned();
    let mut state = state.lock();
    if state.phase != Phase::Running {
        return CollectionStep::Stop;
    }
    let session = state.session;
    let step = state.record_read(buf, result);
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
            if let Some(failure) = failure {
                failure.report(session);
            }
            for event in events.into_iter().flatten() {
                use crate::login::LoginEvent;
                match event {
                    LoginEvent::NewHostKey => straumr_diagnostics::report!(
                        straumr_diagnostics::Event::SftpHostKeyAccepted { session }
                    ),
                    LoginEvent::WeakKeyExchange => straumr_diagnostics::report!(
                        straumr_diagnostics::Event::SftpKeyExchangeWarned { session }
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
pub(crate) fn wake(state: &KnownLock<ProcessFailure>) {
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
    state: &KnownLock<ProcessFailure>,
    look: impl FnOnce() -> io::Result<Option<ExitStatus>>,
) -> RankedGuard<'_, ProcessFailure> {
    let mut known = state.lock();
    if known.has_ended() || known.phase != Phase::Running {
        return known;
    }
    match look() {
        Ok(exit) => {
            if let Some(exit) = exit {
                known.observation = Termination::Exited(exit);
            }
            known
        }
        // Yield to the scheduler so cancellation and deadlines still run.
        Err(error) if error.kind() == io::ErrorKind::Interrupted => known,
        Err(error) => {
            let failure = PipeFailure::untold(PipeOp::Wait, error);
            known.observation = Termination::Failed(failure.clone());
            let session = known.session;
            // The watcher can unwind in the report before it reaches its final wake.
            #[cfg(feature = "tokio")]
            let waker = known.waker.take();
            drop(known);
            run_both(
                || failure.report(session),
                || {
                    #[cfg(feature = "tokio")]
                    wake_all(waker);
                },
            );
            state.lock()
        }
    }
}

/// From now on the process belongs to whoever cleans it up. Whether there is nothing to
/// do for that, since a look has found that it [is gone](is_gone), which whoever looked tells.
pub(crate) fn retire(state: &KnownLock<ProcessFailure>) -> Disposition {
    let mut state = state.lock();
    state.phase = Phase::Retired;
    match &state.observation {
        Termination::Failed(failure) if failure.source.as_io().is_some_and(is_gone) => {
            Disposition::Relinquish
        }
        _ => Disposition::Reap,
    }
}

#[cfg(test)]
impl Default for ProcessFailure {
    fn default() -> Self {
        Self::new(crate::session::next_id(), Stderr::Collect(None))
    }
}

impl ProcessFailure {
    /// Without a pipe there is no end of it to wait for.
    pub(crate) fn new(session: straumr_diagnostics::SessionId, stderr: Stderr<Login>) -> Self {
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
            collected: collection::NEXT.take(),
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

    fn record_read(&mut self, buf: &[u8], result: Result<usize, PipeFailure>) -> CollectionStep {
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
            Err(error) => collector.state = Collection::Failed(error),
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
            .map(|collector| collector.snapshot().message)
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
        }
    }
}

/// Why process observation switched to another backend. Counted once
/// per failed setup or wait, never once per retry of the polling loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WatchFallback {
    /// The kernel has no process descriptors.
    Unsupported,
    /// The host refused a process descriptor.
    Denied,
    /// The process or system descriptor limit was reached.
    Exhausted,
    /// Another error opening a descriptor.
    Open,
    /// The descriptor could not be made nonblocking.
    Flags,
    /// The runtime could not register the descriptor.
    Registration,
    /// Polling the descriptor failed.
    Readiness,
    /// The descriptor became readable before exit could be observed.
    Early,
    /// No Unix child signal subscription could be maintained.
    Signal,
}
impl WatchFallback {
    fn counter(self) -> &'static std::sync::atomic::AtomicUsize {
        use std::sync::atomic::AtomicUsize;
        static COUNTS: [AtomicUsize; WatchFallback::Signal as usize + 1] =
            [const { AtomicUsize::new(0) }; WatchFallback::Signal as usize + 1];
        &COUNTS[self as usize]
    }
    /// Process-wide count since startup, wrapping at the machine word size.
    pub fn count(self) -> usize {
        self.counter().load(std::sync::atomic::Ordering::Relaxed)
    }
    #[cfg(any(target_os = "linux", all(feature = "tokio", unix)))]
    pub(crate) fn record(self) {
        self.counter()
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(target_os = "linux")]
fn descriptor<T>(open: impl FnOnce() -> rustix::io::Result<T>) -> Result<T, WatchFallback> {
    use rustix::io::Errno;
    open().map_err(|error| match error {
        Errno::NOSYS => WatchFallback::Unsupported,
        Errno::PERM | Errno::ACCESS => WatchFallback::Denied,
        Errno::MFILE | Errno::NFILE => WatchFallback::Exhausted,
        _ => WatchFallback::Open,
    })
}

/// Readiness only advises another observation. The process number can
/// already have been reused, so always check again after opening.
#[cfg(target_os = "linux")]
pub(crate) fn end_of(pid: ProcessId) -> Result<std::os::fd::OwnedFd, WatchFallback> {
    let pid = rustix::process::Pid::from_raw(pid.0.cast_signed()).ok_or(WatchFallback::Open)?;
    descriptor(|| rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()))
}

/// How often to ask whether a process has ended where nothing tells of it.
pub(crate) struct Backoff(straumr_time::Backoff);

impl Default for Backoff {
    fn default() -> Self {
        Self(straumr_time::Backoff::new(
            REAP_BACKOFF_INITIAL,
            REAP_BACKOFF_MAX,
            REAP_BACKOFF_PART,
        ))
    }
}

impl Backoff {
    pub(crate) fn next(&mut self) -> Duration {
        self.0.pause()
    }
}

/// A temporarily empty pipe backs off. An interruption says nothing about
/// readiness and must not restart the delay.
#[cfg(any(windows, all(feature = "tokio", test)))]
#[derive(Default)]
pub(crate) struct StderrPoll(Backoff);

#[cfg(any(windows, all(feature = "tokio", test)))]
impl StderrPoll {
    pub(crate) fn delay(&mut self, kind: Option<io::ErrorKind>) -> Option<Duration> {
        match kind {
            Some(io::ErrorKind::WouldBlock) => Some(self.0.next()),
            Some(io::ErrorKind::Interrupted) => None,
            _ => {
                self.0 = Backoff::default();
                None
            }
        }
    }
}

/// There is a thread that waits for the end of a process that was killed. Asked before one is
/// started, so that ending a session needs no thread.
pub(crate) fn reaper() -> crate::Result<Reaper> {
    straumr_diagnostics::process::reaper().map_err(reaper_failure)
}

fn reaper_failure(reason: ReaperRefused) -> crate::Error {
    let role = straumr_diagnostics::ThreadRole::Reaper;
    match reason {
        ReaperRefused::Full(full) => crate::Error::worker_capacity(role, full),
        ReaperRefused::Thread(source) => crate::Error::WorkerSpawn {
            session: None,
            role,
            source: source.into(),
        },
    }
}

/// Kill the process unless it has ended, and have it reaped. Returns the first error.
pub(crate) fn stop(
    reaper: Reaper,
    child: Child,
    session: straumr_diagnostics::SessionId,
) -> Option<StopFailure> {
    let pid = child.id();
    let stopped = reaper.stop(child, None, ProcessOwner::SftpSession(session));
    if stopped.attempted() {
        straumr_diagnostics::report!(straumr_diagnostics::Event::SftpProcessStopRequested {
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

pub(crate) fn pipe_stdio(command: &mut std::process::Command) {
    command
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
}

/// Without a file, standard error is a pipe too.
pub(crate) fn prepare_process(command: &mut std::process::Command, stderr: Option<std::fs::File>) {
    pipe_stdio(command);
    if let Some(stderr) = stderr {
        command.stderr(stderr);
    }
}

pub(crate) fn spawn_error(
    source: std::io::Error,
    program_choice: crate::ProgramChoice,
) -> crate::Error {
    crate::Error::Spawn {
        session: None,
        program_choice,
        source: source.into(),
    }
}

/// Child stream, named from the child's side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    /// Child input.
    Stdin,
    /// Child output.
    Stdout,
    /// Child diagnostics.
    Stderr,
}
/// The failed step of driver setup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PipeStage {
    /// Preparing the process on a blocking worker.
    Launch,
    /// Giving a worker its pipe.
    Handoff,
    /// Creating the cancellation pipe.
    Wake,
    /// Creating a child pipe.
    Create(Stream),
    /// Expected pipe absent or unexpected pipe present.
    Missing(Stream),
    /// Preparing nonblocking operations.
    Nonblocking(Stream),
    /// Registering a child stream with the runtime.
    Register(Stream),
}
impl PipeStage {
    pub(crate) fn error(self, source: std::io::Error) -> crate::Error {
        crate::Error::Pipes {
            session: None,
            stage: self,
            source: source.into(),
        }
    }
}
/// The operations on the pipes and those on the process that failed, of what a test was told.
#[cfg(test)]
pub(crate) fn failed_ops(
    events: &[straumr_diagnostics::Event],
) -> (Vec<PipeOp>, Vec<straumr_diagnostics::ProcessStopOp>) {
    use straumr_diagnostics::Event;
    let mut ops = (Vec::new(), Vec::new());
    for event in events {
        match *event {
            Event::SftpPipeFailed { op, .. } => ops.0.push(op),
            Event::ProcessStopFailed { op, .. } => ops.1.push(op),
            _ => {}
        }
    }
    ops
}

#[cfg(all(test, unix, feature = "tokio"))]
mod collection;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_reaper_identifies_the_attempt_without_a_thread_error() {
        use straumr_diagnostics::process::Full;
        let id = crate::session::next_id();
        let error = reaper_failure(ReaperRefused::Full(Full { limit: 7 })).in_session(id);
        assert_eq!(error.session(), Some(id));
        assert_eq!(error.to_string(), "all 7 child process places in use");
        assert!(std::error::Error::source(&error).is_none());
        assert_eq!(io::Error::from(error).kind(), io::ErrorKind::QuotaExceeded);
        let quota = io::ErrorKind::QuotaExceeded;
        assert!(matches!(
            reaper_failure(ReaperRefused::Thread(quota.into())),
            crate::Error::WorkerSpawn { source, .. } if source.kind() == quota
        ));
    }

    #[test]
    fn a_full_worker_pool_is_not_a_child_limit() {
        use straumr_diagnostics::{ThreadRole, process::Full};
        let error = crate::Error::worker_capacity(ThreadRole::Read, Full { limit: 3 });
        assert_eq!(error.to_string(), "all 3 blocking worker places in use");
        assert!(matches!(
            error,
            crate::Error::WorkerCapacity {
                role: ThreadRole::Read,
                limit,
                ..
            } if limit.get() == 3
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn descriptor_failures_select_a_reason_without_a_host_prerequisite() {
        use rustix::io::Errno;
        for (error, reason) in [
            (Errno::NOSYS, WatchFallback::Unsupported),
            (Errno::PERM, WatchFallback::Denied),
            (Errno::MFILE, WatchFallback::Exhausted),
        ] {
            assert_eq!(descriptor::<()>(|| Err(error)), Err(reason));
        }
    }

    #[test]
    fn worker_loss_is_reported_only_while_observation_is_live() {
        for retired in [false, true] {
            let state = std::sync::Arc::new(KnownLock::new(ProcessFailure::new(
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
        let mut state = ProcessFailure::new(
            crate::session::next_id(),
            crate::process::Stderr::Collect(Some(
                crate::login::Plan::marked(crate::HostKeyPolicy::AcceptNew)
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
        let mut state = ProcessFailure::new(
            crate::session::next_id(),
            crate::process::Stderr::Collect(Some(
                crate::login::Plan::marked(crate::HostKeyPolicy::Strict)
                    .bind(crate::process::ProcessId(7)),
            )),
        );
        state.push(b"command-line: line 0: Bad configuration option: permitremoteopen\n");
        state.push(&vec![b'x'; STDERR_TAIL * 2]);
        state.push(b"\nthe end");
        let failure = state.last_words();
        assert_eq!(failure.message(), "the end");
        assert_eq!(failure.login_marks(), Some(crate::LoginMarks::Unseen));
        assert_eq!(
            failure.rejected_option(),
            Some(crate::RejectedOption::PermitRemoteOpen)
        );
        assert_eq!(state.verdict(), None);
    }

    #[test]
    fn the_verdict_is_that_of_the_last_words() {
        let refusal = b"sshconnect2.c:verify_host_key_callback():1 (pid=7): no\r\n";
        let mut state = ProcessFailure::new(
            crate::session::next_id(),
            crate::process::Stderr::Collect(Some(
                crate::login::Plan::marked(crate::HostKeyPolicy::AcceptNew)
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
                Err(PipeFailure::untold(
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
        let mut state = ProcessFailure::new(
            crate::session::next_id(),
            crate::process::Stderr::Collect(Some(
                crate::login::Plan::marked(crate::HostKeyPolicy::AcceptNew)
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
        use crate::transport::Close;
        let clock = straumr_test_support::HandClock::new();
        let until = straumr_time::Deadline::after(clock.time(), Duration::from_secs(1));
        let state = KnownLock::new(ProcessFailure::default());
        clock.advance(Duration::from_secs(1));
        let late = crate::transport::deadline_poll(until, clock.time());
        let waiting = observe(&state, || Err(io::ErrorKind::Interrupted.into()));
        assert!(matches!(
            WaitFor::Exit.observed(&waiting).outcome(late),
            Some(Close::Expired)
        ));
        drop(waiting);
        let exited = observe(&state, || Ok(Some(ExitStatus::default())));
        assert!(matches!(
            WaitFor::Exit.observed(&exited).outcome(late),
            Some(Close::Finished)
        ));
        assert!(matches!(
            WaitFor::Complete.observed(&exited).outcome(late),
            Some(Close::Expired)
        ));
    }

    #[test]
    fn interrupted_observation_is_retried_on_the_next_turn() {
        let state = KnownLock::new(ProcessFailure::default());
        assert!(!observe(&state, || Err(io::ErrorKind::Interrupted.into())).has_ended());
        assert!(observe(&state, || Ok(Some(ExitStatus::default()))).has_ended());
        let state = KnownLock::new(ProcessFailure::default());
        assert!(!observe(&state, || Err(io::ErrorKind::Interrupted.into())).has_ended());
        let _disposition = retire(&state);
        drop(observe(&state, || unreachable!()));
    }

    #[test]
    fn wait_failure_and_stderr_end_are_both_required_for_completion() {
        let state = KnownLock::new(ProcessFailure::default());
        let mut state = observe(&state, || Err(io::ErrorKind::PermissionDenied.into()));
        assert!(!state.is_complete());
        assert_eq!(
            state.record_read(b"detail", Ok(6)),
            CollectionStep::Continue
        );
        assert_eq!(state.record_read(&[], Ok(0)), CollectionStep::Stop);
        assert!(state.is_complete());
        let failure = state.failure();
        assert_eq!(failure.message(), "detail");
        assert_eq!(
            failure.io().unwrap().source.kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn a_whole_line_behind_a_cut_one_is_kept() {
        for end in ["", "\n"] {
            let mut state = ProcessFailure::default();
            state.push(b"cut\n");
            state.push(&vec![b'x'; STDERR_TAIL - 1]);
            state.push(end.as_bytes());
            assert_eq!(state.failure().message().as_bytes().len(), STDERR_TAIL - 1);
        }
    }

    #[test]
    fn the_first_of_wait_and_stderr_failures_is_kept() {
        for first in [PipeOp::Wait, PipeOp::ReadStderr] {
            let state = KnownLock::new(ProcessFailure::default());
            let wait = || {
                let known = observe(&state, || Err(io::ErrorKind::PermissionDenied.into()));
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
            assert_eq!(state.last_words().io().unwrap().operation, first);
        }
    }

    #[test]
    fn process_events_run_unlocked() {
        use std::{cell::RefCell, rc::Rc};
        let state = Rc::new(KnownLock::new(ProcessFailure::default()));
        let told = Rc::new(RefCell::new(Vec::new()));
        let (asked, heard) = (Rc::clone(&state), Rc::clone(&told));
        let observer = move |event| {
            let state = asked.try_lock().expect("observer runs unlocked");
            assert_eq!(state.failure().io().unwrap().operation, PipeOp::ReadStderr);
            heard.borrow_mut().push(event);
        };
        straumr_test_support::observe(observer, || {
            assert_eq!(
                record(&state, &[], Err(io::ErrorKind::InvalidData.into())),
                CollectionStep::Stop
            );
            assert!(observe(&state, || Err(io::ErrorKind::PermissionDenied.into())).has_ended());
            // It is known by now, and neither asked for nor told again.
            assert!(observe(&state, || unreachable!()).has_ended());
        });
        assert_eq!(
            failed_ops(&told.take()),
            (vec![PipeOp::ReadStderr, PipeOp::Wait], vec![])
        );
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
            let state = Arc::new(KnownLock::new(ProcessFailure::default()));
            let unlocked = Arc::new(AtomicBool::new(false));
            let (asked, found) = (Arc::clone(&state), Arc::clone(&unlocked));
            let (waker, counts) = straumr_test_support::hostile::waker_that(move || {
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
        let panic = straumr_test_support::observe(
            |_| panic_any("wait observer"),
            || {
                let wait = || drop(observe(&state, || Err(io::ErrorKind::InvalidData.into())));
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
        let panic = straumr_test_support::observe(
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
        let state = KnownLock::new(ProcessFailure::default());
        assert_eq!(retire(&state), Disposition::Reap);
        assert!(!observe(&state, || unreachable!()).has_ended());
    }

    /// Its number can be that of another process.
    #[cfg(unix)]
    #[test]
    fn a_process_that_somebody_else_has_reaped_is_left_alone() {
        let gone = || Err(rustix::io::Errno::CHILD.into());
        let state = KnownLock::new(ProcessFailure::default());
        let ((), told) = straumr_test_support::observed(|| {
            assert!(observe(&state, gone).has_ended());
            assert_eq!(retire(&state), Disposition::Relinquish);
        });
        assert_eq!(failed_ops(&told), (vec![PipeOp::Wait], vec![]));
    }
}
