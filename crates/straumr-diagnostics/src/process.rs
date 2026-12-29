//! How the family ends a process that it has started. It is here since both crates that start
//! some depend on this one, and what goes wrong with it is told.
//!
//! A kill is a request. Mostly the process is gone moments later, but one that hangs in a file
//! system whose server is away can stay for good. Somebody has to wait for its end, or a zombie
//! is left of it, and whoever started it has better things to do: the runtime of a session can be
//! gone or driven by nobody, and a lookup has an answer to give. So one thread waits for all of
//! them. It is started before the first process is, since the likely moment for the system to have
//! no thread to give is the one at which a session ends. It never ends, and costs no wake-ups
//! while there is nobody to wait for and nothing left to tell.
//!
//! That thread never runs an observer or a logger, which could hold up everybody else's end.
//! What it has to say is told by a thread that is there only for that long.
//!
//! None of this outlasts the program, nor does it work in the child of a `fork` without an
//! `exec`, which has none of the threads.
use crate::locks::{ArrivalsLock, MailLock};
use crate::{Event, NamedThread, ProcessOwner, ProcessStopOp};
use std::{
    collections::VecDeque,
    io,
    process::{Child, ExitStatus},
    time::{Duration, Instant},
};
use straumr_base::{Signal, panics::contain};

#[derive(Clone, Copy)]
struct Policy {
    first: Duration,
    growth: u32,
    ceiling: Duration,
    reporter_retry: Duration,
    warn: Duration,
    capacity: usize,
}
const PRODUCTION: Policy = Policy {
    first: Duration::from_millis(1),
    growth: 2,
    ceiling: Duration::from_secs(1),
    reporter_retry: Duration::from_secs(1),
    warn: Duration::from_secs(5),
    capacity: 256,
};
const _: () = assert!(PRODUCTION.capacity > 0);

/// Role reported on failure to start the process reaper.
pub const REAPER_ROLE: &str = crate::ThreadRole::Reaper.name();
const REAPER: NamedThread = NamedThread::new(crate::ThreadRole::Reaper);
const REPORTER: NamedThread = NamedThread::new(crate::ThreadRole::Report);

static DESK: Desk<Child> = Desk::new(PRODUCTION);

/// Says that the thread is there that waits for processes that were killed. Get it before you
/// start one.
#[derive(Debug)]
pub struct Reaper(Lease);

/// A try-only limit. Releasing a lease calls no application code and wakes no waiter.
#[derive(Debug)]
pub struct Capacity(std::sync::atomic::AtomicUsize, usize);

/// Held until the last owner (worker or reaper) is finished.
#[derive(Debug, Clone)]
pub struct Lease {
    _charge: std::sync::Arc<Charge>,
}
#[derive(Debug)]
struct Charge(&'static Capacity);
impl Drop for Charge {
    fn drop(&mut self) {
        self.0.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}
impl Capacity {
    pub const fn new(limit: usize) -> Self {
        Self(std::sync::atomic::AtomicUsize::new(0), limit)
    }
    pub fn reserve(&'static self) -> io::Result<Lease> {
        use std::sync::atomic::Ordering::Relaxed;
        self.0
            .try_update(Relaxed, Relaxed, |used| {
                if used < self.1 { Some(used + 1) } else { None }
            })
            .map_err(|used| {
                io::Error::new(
                    io::ErrorKind::QuotaExceeded,
                    format!("all {used} places in use"),
                )
            })?;
        Ok(Lease {
            _charge: std::sync::Arc::new(Charge(self)),
        })
    }
}
static CHILDREN: Capacity = Capacity::new(256);
type Kept = (Lease, Option<Lease>);

/// What happened to ownership after the request.
#[derive(Debug)]
pub enum Disposition {
    Reaped,
    Gone(io::Error),
    HandedOff(Option<io::Error>),
}

/// How [`Reaper::stop`] went, independent of event delivery.
#[derive(Debug)]
pub enum Stopped {
    AlreadyExited,
    OwnershipLost(io::Error),
    /// The worker must retry the initial probe before it may signal the child.
    Deferred,
    Attempted {
        before: Option<io::Error>,
        kill: io::Result<()>,
        disposition: Disposition,
    },
}
impl Stopped {
    pub fn attempted(&self) -> bool {
        matches!(self, Self::Attempted { .. })
    }
    pub fn first_failure(self) -> Option<(ProcessStopOp, io::Error)> {
        use ProcessStopOp::{Kill, Reap};
        match self {
            Self::AlreadyExited | Self::Deferred => None,
            Self::OwnershipLost(e) => Some((Reap, e)),
            Self::Attempted {
                before,
                kill,
                disposition,
            } => before
                .map(|e| (Reap, e))
                .or_else(|| kill.err().map(|e| (Kill, e)))
                .or_else(|| match disposition {
                    Disposition::Gone(e) | Disposition::HandedOff(Some(e)) => Some((Reap, e)),
                    _ => None,
                }),
        }
    }
}

/// Start the thread unless it is there. A refusal is told, and no process should be started then.
pub fn reaper() -> io::Result<Reaper> {
    let place = CHILDREN.reserve()?;
    DESK.start(|run| REAPER.spawn_untold(run).map(drop))
        .inspect_err(|error| REAPER.report_refusal(error))?;
    Ok(Reaper(place))
}

impl Reaper {
    /// Kill the process unless it has ended, without waiting for its end. The thread does that,
    /// and holds what is `kept` for as long.
    ///
    /// One that [is gone](is_gone) is not killed. If somebody else reaps the children of this
    /// program, one can go between the look and the kill all the same, and nothing here can
    /// prevent that its number has another owner by then.
    ///
    /// The observer is somebody else's code. By the time it is called, and may panic, the
    /// process is reaped, gone or handed over.
    pub fn stop(self, process: Child, kept: Option<Lease>, owner: ProcessOwner) -> Stopped {
        DESK.stop(process, Some((self.0, kept)), owner)
    }
}

/// Whether a failed wait says that there is no such child any more: somebody else has reaped it,
/// or the application ignores `SIGCHLD`. Its number can belong to another process by now, which
/// must not be killed.
pub fn is_gone(error: &io::Error) -> bool {
    #[cfg(unix)]
    {
        error.raw_os_error() == Some(rustix::io::Errno::CHILD.raw_os_error())
    }
    #[cfg(not(unix))]
    {
        let _ = error;
        false
    }
}

trait Process {
    fn id(&self) -> u32;
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>>;
    fn kill(&mut self) -> io::Result<()>;
}

impl Process for Child {
    fn id(&self) -> u32 {
        self.id()
    }
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.try_wait()
    }
    fn kill(&mut self) -> io::Result<()> {
        self.kill()
    }
}

/// An interruption says nothing about the process, and least of all that it may be killed.
fn look(process: &mut impl Process) -> io::Result<Option<ExitStatus>> {
    for _ in 0..2 {
        match process.try_wait() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            answer => return answer,
        }
    }
    Err(io::ErrorKind::Interrupted.into())
}

/// A process that was killed and is not known to have ended.
struct Waiting<P> {
    process: P,
    _kept: Option<Kept>,
    owner: ProcessOwner,
    /// When it is told of, unless it has ended.
    mark: Instant,
    outlives: bool,
    pending_kill: bool,
    refused: Option<io::ErrorKind>,
    reported: Option<io::ErrorKind>,
    pause: Duration,
    next: Instant,
}

/// Look at those whose turn it is, and let go of the ones that are over. Returns what is to be
/// told.
fn observe_all<const REPORT: bool, P: Process>(
    policy: Policy,
    waiting: &mut Vec<Waiting<P>>,
    mut now: impl FnMut() -> Instant,
) -> Vec<Event> {
    let mut events = Vec::new();
    let mut late = Vec::new();
    waiting.retain_mut(|one| {
        // From before the look, so that nobody is late who had ended in time.
        let at = now();
        if at < one.next {
            return true;
        }
        match one.process.try_wait() {
            Ok(Some(_)) => return false,
            Ok(None) => {
                if one.pending_kill {
                    one.pending_kill = false;
                    one.refused = one.process.kill().err().map(|e| e.kind());
                    one.mark = at + policy.warn;
                    if REPORT && let Some(kind) = one.refused {
                        events.push(Event::ProcessStopFailed {
                            owner: one.owner,
                            pid: one.process.id(),
                            op: ProcessStopOp::Kill,
                            kind,
                        });
                    }
                }
                one.reported = None;
                if REPORT && !one.outlives && at >= one.mark {
                    one.outlives = true;
                    late.push((one.owner, one.process.id(), one.refused));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            // Only loss of ownership ends the obligation to wait. An
            // interruption is silent and every other failure backs off.
            Err(error) => {
                if REPORT && one.reported != Some(error.kind()) {
                    one.reported = Some(error.kind());
                    events.push(Event::ProcessStopFailed {
                        owner: one.owner,
                        pid: one.process.id(),
                        op: ProcessStopOp::Reap,
                        kind: error.kind(),
                    });
                }
                if is_gone(&error) {
                    return false;
                }
            }
        }
        one.next = at + one.pause;
        if one.mark > at {
            one.next = one.next.min(one.mark);
        }
        one.pause = (one.pause * policy.growth).min(policy.ceiling);
        true
    });
    if !REPORT {
        return events;
    }
    // Whoever was looked at later can have ended, so they are counted now.
    let count = waiting.iter().filter(|one| one.outlives).count();
    events.extend(
        late.into_iter()
            .map(|(owner, pid, refused)| Event::ProcessOutlivesKill {
                owner,
                pid,
                count,
                refused,
            }),
    );
    events
}

struct Desk<P> {
    policy: Policy,
    now: fn() -> Instant,
    arrivals: ArrivalsLock<Arrivals<P>>,
    arrival: Signal,
    mail: MailLock<Mail>,
}

struct Arrivals<P> {
    new: Vec<Waiting<P>>,
    /// Whether the thread is there that takes them. It stays.
    attended: bool,
    starting: bool,
}

#[derive(Default)]
struct Mail {
    untold: VecDeque<Event>,
    /// Whether a thread is there that tells them.
    telling: bool,
    /// The system had no thread for that, and is not asked again before this.
    again: Option<Instant>,
}

impl Mail {
    fn push(&mut self, event: Event, capacity: usize) {
        if self.untold.len() == capacity {
            self.untold.pop_front();
        }
        self.untold.push_back(event);
    }
}

impl<P> Desk<P> {
    const fn new(policy: Policy) -> Self {
        Self {
            policy,
            // real-time: process waits and the signal use the system clock.
            now: Instant::now,
            arrivals: ArrivalsLock::new(Arrivals {
                new: Vec::new(),
                attended: false,
                starting: false,
            }),
            arrival: Signal::new(),
            mail: MailLock::new(Mail {
                untold: VecDeque::new(),
                telling: false,
                again: None,
            }),
        }
    }
}

impl<P: Process + Send + 'static> Desk<P> {
    /// Only the caller that claimed startup spawns, with no locks held.
    /// It must not tell anybody of a refusal.
    fn start(
        &'static self,
        spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut arrivals = self.arrivals.lock();
        while arrivals.starting {
            arrivals = self.arrival.wait(arrivals);
        }
        if arrivals.attended {
            return Ok(());
        }
        arrivals.starting = true;
        drop(arrivals);
        struct Starting<P>(&'static Desk<P>, bool)
        where
            P: 'static;
        impl<P> Drop for Starting<P> {
            fn drop(&mut self) {
                let mut arrivals = self.0.arrivals.lock();
                arrivals.starting = false;
                arrivals.attended = self.1;
                drop(arrivals);
                self.0.arrival.notify_all();
            }
        }
        let mut claim = Starting(self, false);
        spawn(Box::new(|| self.attend()))?;
        claim.1 = true;
        Ok(())
    }

    fn stop(&self, mut process: P, kept: Option<Kept>, owner: ProcessOwner) -> Stopped {
        let pid = process.id();
        let mut kept = kept;
        let mut transfer = |process, pending_kill, refused| {
            let asked = (self.now)();
            self.arrivals.lock().new.push(Waiting {
                process,
                _kept: kept.take(),
                owner,
                mark: asked + self.policy.warn,
                outlives: false,
                pending_kill,
                refused,
                reported: None,
                pause: self.policy.first,
                next: asked + self.policy.first,
            });
            self.arrival.notify_one();
        };
        let stopped = match look(&mut process) {
            Ok(Some(_)) => Stopped::AlreadyExited,
            Err(e) if is_gone(&e) => Stopped::OwnershipLost(e),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                transfer(process, true, None);
                Stopped::Deferred
            }
            before => {
                let kill = process.kill();
                let disposition = match look(&mut process) {
                    Ok(Some(_)) => Disposition::Reaped,
                    Err(e) if is_gone(&e) => Disposition::Gone(e),
                    other => {
                        transfer(process, false, kill.as_ref().err().map(|e| e.kind()));
                        Disposition::HandedOff(
                            other
                                .err()
                                .filter(|e| e.kind() != io::ErrorKind::Interrupted),
                        )
                    }
                };
                Stopped::Attempted {
                    before: before.err(),
                    kill,
                    disposition,
                }
            }
        };
        drop(kept);
        let mut errors = [None; 3];
        match &stopped {
            Stopped::AlreadyExited | Stopped::Deferred => {}
            Stopped::OwnershipLost(e) => errors[0] = Some(e.kind()),
            Stopped::Attempted {
                before,
                kill,
                disposition,
            } => {
                errors[0] = before.as_ref().map(io::Error::kind);
                errors[1] = kill.as_ref().err().map(|e| e.kind());
                if let Disposition::Gone(e) | Disposition::HandedOff(Some(e)) = disposition {
                    errors[2] = Some(e.kind());
                }
            }
        }
        use ProcessStopOp::{Kill, Reap};
        straumr_base::panics::to_each([Reap, Kill, Reap].into_iter().zip(errors), |(op, kind)| {
            if let Some(kind) = kind {
                crate::report!(Event::ProcessStopFailed {
                    owner,
                    pid,
                    op,
                    kind
                });
            }
        });
        stopped
    }

    /// Wait for all that come, for good.
    fn attend(&'static self) -> ! {
        let mut waiting = Vec::new();
        loop {
            // Keep ownership outside the supervised loop. A panic leaves the
            // current child in the vector and the next pass looks immediately.
            contain(|| self.serve(&mut waiting));
            // Avoid spinning on a persistent system failure.
            std::thread::sleep(self.policy.ceiling);
        }
    }

    fn serve(&'static self, waiting: &mut Vec<Waiting<P>>) {
        let mut next = (!waiting.is_empty()).then(|| (self.now)());
        loop {
            let mut arrivals = self.arrivals.lock();
            // Under the lock from the look to the wait: no arrival falls between the two.
            while arrivals.new.is_empty() {
                let Some(next) = next else {
                    arrivals = self.arrival.wait(arrivals);
                    continue;
                };
                // real-time: the process knows no other.
                let left = next.saturating_duration_since((self.now)());
                if left.is_zero() {
                    break;
                }
                // real-time: as above.
                arrivals = self.arrival.wait_timeout(arrivals, left).0;
            }
            waiting.append(&mut arrivals.new);
            drop(arrivals);
            // real-time: the process knows no other.
            next = self.turn(waiting, self.now, |run| {
                REPORTER.spawn_untold(run).map(drop)
            });
        }
    }

    /// Returns when the next turn is, if nobody comes before that.
    fn turn(
        &'static self,
        waiting: &mut Vec<Waiting<P>>,
        mut now: impl FnMut() -> Instant,
        spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> io::Result<()>,
    ) -> Option<Instant> {
        let events = observe_all::<{ crate::REPORTING }, _>(self.policy, waiting, &mut now);
        let again = self.post(events, now(), spawn);
        waiting.iter().map(|one| one.next).chain(again).min()
    }

    /// Have the events told. If there is no thread for it now, they stay, and this returns when
    /// to come again.
    fn post(
        &'static self,
        events: Vec<Event>,
        now: Instant,
        spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> io::Result<()>,
    ) -> Option<Instant> {
        if !crate::REPORTING {
            return None;
        }
        let mut mail = self.mail.lock();
        for event in events {
            mail.push(event, self.policy.capacity);
        }
        let due = mail.again.is_none_or(|again| again <= now);
        if due && !mail.telling && !mail.untold.is_empty() {
            // Reserve before unlocking. The reporter may already have drained
            // the queue and released this reservation when spawn returns.
            mail.telling = true;
            mail.again = None;
            drop(mail);
            let mut result = None;
            contain(|| result = Some(spawn(Box::new(|| self.tell()))));
            let error = match result {
                Some(Ok(())) => return None,
                Some(Err(e)) => e,
                None => io::ErrorKind::Other.into(),
            };
            mail = self.mail.lock();
            mail.telling = false;
            mail.push(REPORTER.refusal(&error), self.policy.capacity);
            mail.again = Some(now + self.policy.reporter_retry);
        }
        mail.again
    }

    fn tell(&self) {
        loop {
            let mut mail = self.mail.lock();
            let Some(event) = mail.untold.pop_front() else {
                // Under the same lock: what comes later gets a new thread.
                mail.telling = false;
                return;
            };
            drop(mail);
            contain(|| crate::emit(event));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn look_at_all<P: Process>(
        policy: Policy,
        waiting: &mut Vec<Waiting<P>>,
        now: impl FnMut() -> Instant,
    ) -> Vec<Event> {
        observe_all::<true, _>(policy, waiting, now)
    }
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    };
    use straumr_test_wait::eventually;

    const HELPER: ProcessOwner = ProcessOwner::ProxyHelper(crate::HelperInvocation {
        query: crate::ProxyHelperQuery::GnomeSettings,
        number: std::num::NonZeroU64::MIN,
    });
    const SESSION: ProcessOwner = ProcessOwner::SftpSession(crate::SessionId::TEST);
    const PID: u32 = 7;

    fn refused() -> io::Error {
        io::ErrorKind::PermissionDenied.into()
    }

    fn over() -> ExitStatus {
        ExitStatus::default()
    }

    type Answer = fn() -> io::Result<Option<ExitStatus>>;

    /// Gives these answers in turn, and the last one for good.
    struct Script {
        answers: Vec<Answer>,
        kill: fn() -> io::Result<()>,
        kills: Arc<AtomicUsize>,
    }

    impl Script {
        fn new(answers: &[Answer]) -> Self {
            Self {
                answers: answers.to_vec(),
                kill: || Ok(()),
                kills: Arc::default(),
            }
        }
    }

    impl Process for Script {
        fn id(&self) -> u32 {
            PID
        }
        fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
            if self.answers.len() > 1 {
                self.answers.remove(0)()
            } else {
                self.answers[0]()
            }
        }
        fn kill(&mut self) -> io::Result<()> {
            self.kills.fetch_add(1, SeqCst);
            (self.kill)()
        }
    }

    const RUNS: Answer = || Ok(None);
    const ENDED: Answer = || Ok(Some(over()));
    #[cfg(unix)]
    const GONE: Answer = || Err(rustix::io::Errno::CHILD.into());
    const INTERRUPTED: Answer = || Err(io::ErrorKind::Interrupted.into());
    const UNKNOWN: Answer = || Err(refused());

    /// Ends when it is told to.
    struct Stuck(Arc<AtomicBool>);
    impl Process for Stuck {
        fn id(&self) -> u32 {
            PID
        }
        fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
            Ok(self.0.load(SeqCst).then(over))
        }
        fn kill(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[cfg(all(unix, feature = "observer"))]
    /// How many were killed, whether it was handed over, and which operations failed.
    fn stop(script: Script) -> (usize, bool, Vec<ProcessStopOp>) {
        let desk = Desk::new(PRODUCTION);
        let kills = Arc::clone(&script.kills);
        let (stopped, events) = crate::gather(|| desk.stop(script, None, HELPER));
        let ops: Vec<_> = events
            .iter()
            .copied()
            .map(|event| match event {
                Event::ProcessStopFailed {
                    owner: HELPER,
                    pid: PID,
                    op,
                    ..
                } => op,
                other => panic!("{other:?}"),
            })
            .collect();
        let attempted = stopped.attempted();
        if crate::REPORTING {
            assert_eq!(
                ops.first(),
                stopped.first_failure().as_ref().map(|(op, _)| op)
            );
        }
        let kills = kills.load(SeqCst);
        assert_eq!(attempted, kills == 1);
        (kills, !desk.arrivals.lock().new.is_empty(), ops)
    }

    #[cfg(all(unix, feature = "observer"))]
    #[test]
    fn a_process_is_killed_only_while_it_is_ours_and_every_failure_is_told() {
        use ProcessStopOp::{Kill, Reap};
        for (answers, kills, left, ops) in [
            (&[ENDED][..], 0, false, &[][..]),
            (&[INTERRUPTED, ENDED], 0, false, &[]),
            (&[GONE], 0, false, &[Reap]),
            (&[RUNS, ENDED], 1, false, &[]),
            (&[RUNS, GONE], 1, false, &[Reap]),
            (&[RUNS, INTERRUPTED, RUNS], 1, true, &[]),
            (&[RUNS, UNKNOWN], 1, true, &[Reap]),
            (&[UNKNOWN, ENDED], 1, false, &[Reap]),
        ] {
            assert_eq!(stop(Script::new(answers)), (kills, left, ops.to_vec()));
        }
        let mut script = Script::new(&[UNKNOWN]);
        script.kill = || Err(refused());
        assert_eq!(stop(script), (1, true, vec![Reap, Kill, Reap]));
    }

    #[test]
    #[cfg(feature = "observer")]
    fn a_process_has_been_handed_over_when_its_failure_is_told() {
        static DESK: Desk<Script> = Desk::new(PRODUCTION);
        static HANDED: AtomicUsize = AtomicUsize::new(0);
        let mut script = Script::new(&[RUNS]);
        script.kill = || Err(refused());
        let _observer = crate::tests::observe(|event| {
            if let Event::ProcessStopFailed {
                op: ProcessStopOp::Kill,
                ..
            } = event
            {
                // A failed assertion here would only be the panic that follows.
                let arrivals = DESK.arrivals.try_lock();
                HANDED.store(arrivals.map_or(0, |arrivals| arrivals.new.len()), SeqCst);
                panic!("the observer");
            }
        });
        contain(|| drop(DESK.stop(script, None, SESSION)));
        assert_eq!(HANDED.load(SeqCst), 1);
        assert_eq!(DESK.arrivals.lock().new.len(), 1);
    }

    #[test]
    fn repeated_interrupts_defer_the_kill_and_refusal_survives_handoff() {
        let desk = Desk::new(PRODUCTION);
        let mut script = Script::new(&[INTERRUPTED, INTERRUPTED, RUNS]);
        script.kill = || Err(refused());
        let kills = script.kills.clone();
        assert!(matches!(desk.stop(script, None, HELPER), Stopped::Deferred));
        assert_eq!(kills.load(SeqCst), 0);
        let mut all = std::mem::take(&mut desk.arrivals.lock().new);
        let now = all[0].next;
        let _ = observe_all::<false, _>(PRODUCTION, &mut all, || now);
        assert_eq!(kills.load(SeqCst), 1);
        assert!(matches!(
            look_at_all(PRODUCTION, &mut all, || now + PRODUCTION.warn).as_slice(),
            [Event::ProcessOutlivesKill {
                refused: Some(io::ErrorKind::PermissionDenied),
                ..
            }]
        ));
    }

    fn waiting(answers: &[Answer], owner: ProcessOwner, asked: Instant) -> Waiting<Script> {
        Waiting {
            process: Script::new(answers),
            _kept: None,
            owner,
            mark: asked + PRODUCTION.warn,
            outlives: false,
            pending_kill: false,
            refused: None,
            reported: None,
            pause: PRODUCTION.first,
            next: asked,
        }
    }

    #[test]
    fn those_that_outlive_their_kill_are_told_once_and_counted_together() {
        // real-time: only a place to count from.
        let start = Instant::now();
        let late = |owner, count| Event::ProcessOutlivesKill {
            refused: None,
            owner,
            pid: PID,
            count,
        };
        let mut all = vec![
            waiting(&[RUNS], HELPER, start),
            waiting(&[RUNS, RUNS, ENDED], SESSION, start),
            waiting(&[RUNS], SESSION, start),
        ];
        assert_eq!(look_at_all(PRODUCTION, &mut all, || start), []);
        // Not before the next look is due.
        assert_eq!(look_at_all(PRODUCTION, &mut all, || start), []);
        assert_eq!(all[1].process.answers.len(), 2);
        for one in &all {
            assert_eq!(one.next, start + PRODUCTION.first);
        }
        // One that is looked at after the others can have ended, and does not count.
        all.push(waiting(&[ENDED], HELPER, start));
        assert_eq!(
            look_at_all(PRODUCTION, &mut all, || start + PRODUCTION.warn),
            [late(HELPER, 3), late(SESSION, 3), late(SESSION, 3)]
        );
        let later = start + PRODUCTION.warn + PRODUCTION.ceiling;
        assert_eq!(look_at_all(PRODUCTION, &mut all, || later), []);
        assert_eq!(all.len(), 2, "the second has ended");
        all.push(waiting(&[RUNS], HELPER, start));
        assert_eq!(
            look_at_all(PRODUCTION, &mut all, || later),
            [late(HELPER, 3)]
        );
    }

    #[test]
    fn interrupts_and_ordinary_failures_both_back_off() {
        // real-time: only a place to count from.
        let start = Instant::now();
        let mut all = vec![waiting(&[INTERRUPTED, ENDED], HELPER, start)];
        assert_eq!(
            look_at_all(PRODUCTION, &mut all, || start + PRODUCTION.warn),
            []
        );
        // It is not asked again at once although its mark is over.
        assert_eq!(all[0].next, start + PRODUCTION.warn + PRODUCTION.first);
        assert_eq!(
            look_at_all(PRODUCTION, &mut all, || start + PRODUCTION.warn * 2),
            []
        );
        assert!(all.is_empty());

        all.push(waiting(&[UNKNOWN, ENDED], SESSION, start));
        let lost = Event::ProcessStopFailed {
            owner: SESSION,
            pid: PID,
            op: ProcessStopOp::Reap,
            kind: io::ErrorKind::PermissionDenied,
        };
        assert_eq!(look_at_all(PRODUCTION, &mut all, || start), [lost]);
        assert_eq!(all.len(), 1);
        assert!(look_at_all(PRODUCTION, &mut all, || start + PRODUCTION.first).is_empty());
        assert!(all.is_empty());
    }

    /// The pauses grow, and the look at the mark is not missed for them.
    #[test]
    fn a_process_is_looked_at_less_often_as_time_goes_by() {
        // real-time: only a place to count from.
        let start = Instant::now();
        let mut all = vec![waiting(&[RUNS], HELPER, start)];
        let (mut looks, mut told) = (Vec::new(), Vec::new());
        while looks.len() < 20 {
            let at = all[0].next;
            looks.push(at);
            if !look_at_all(PRODUCTION, &mut all, || at).is_empty() {
                told.push(at);
            }
        }
        assert_eq!(told, [start + PRODUCTION.warn]);
        assert_eq!(looks[19] - looks[18], PRODUCTION.ceiling);
    }

    #[test]
    fn of_all_who_ask_one_starts_the_thread_and_a_refusal_is_for_now() {
        static DESK: Desk<Stuck> = Desk::new(PRODUCTION);
        let error = DESK
            .start(|_| {
                assert!(DESK.arrivals.try_lock().is_some());
                Err(refused())
            })
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        const ALL: usize = 8;
        let [come, started] = [const { AtomicUsize::new(0) }; 2];
        let go_on = AtomicBool::new(false);
        std::thread::scope(|scope| {
            for _ in 0..ALL {
                scope.spawn(|| {
                    come.fetch_add(1, SeqCst);
                    DESK.start(|_| {
                        started.fetch_add(1, SeqCst);
                        eventually("leave to go on", || go_on.load(SeqCst));
                        Ok(())
                    })
                    .unwrap();
                });
            }
            eventually("all of them, and one that starts", || {
                come.load(SeqCst) == ALL && started.load(SeqCst) > 0
            });
            assert!(DESK.arrivals.lock().starting);
            go_on.store(true, SeqCst);
        });
        assert_eq!(started.load(SeqCst), 1);
    }

    #[test]
    fn a_failed_turn_keeps_ownership_for_the_next_pass() {
        static DESK: Desk<Script> = Desk::new(PRODUCTION);
        let now = Instant::now();
        let mut all = vec![waiting(&[ENDED], HELPER, now)];
        contain(|| {
            DESK.turn(&mut all, || panic!("turn"), |_| unreachable!());
        });
        assert_eq!(all.len(), 1);
        assert_eq!(DESK.turn(&mut all, || now, |_| unreachable!()), None);
        assert!(all.is_empty());
    }

    #[test]
    #[cfg(feature = "observer")]
    fn a_reporter_can_finish_before_spawn_returns() {
        static DESK: Desk<Script> = Desk::new(PRODUCTION);
        let event = Event::EntropyUnavailable;
        let (next, events) = crate::gather(|| {
            DESK.post(vec![event], Instant::now(), |run| {
                assert!(DESK.mail.try_lock().is_some());
                run();
                Ok(())
            })
        });
        assert_eq!(next, None);
        assert_eq!(events, [event]);
        assert!(!DESK.mail.lock().telling);
    }

    #[test]
    #[cfg(feature = "observer")]
    fn reporter_refusals_are_told_in_order_when_it_starts() {
        static DESK: Desk<Script> = Desk::new(PRODUCTION);
        // real-time: only a place to count from.
        let start = Instant::now();
        let event = Event::ProcessOutlivesKill {
            refused: None,
            owner: HELPER,
            pid: PID,
            count: 1,
        };
        let post = || DESK.post(vec![event], start, |_| Err(refused()));
        let (again, immediate) = crate::gather(post);
        assert!(immediate.is_empty());
        let again = DESK.post(Vec::new(), again.unwrap(), |_| Err(refused()));
        let mut run = None;
        let next = DESK.post(Vec::new(), again.unwrap(), |tell| {
            run = Some(tell);
            Ok(())
        });
        assert_eq!(next, None);
        let ((), told) = crate::gather(run.unwrap());
        let failure = Event::ThreadStartFailed {
            role: crate::ThreadRole::Report,
            kind: io::ErrorKind::PermissionDenied,
        };
        assert_eq!(told, [event, failure, failure]);
    }

    #[test]
    #[cfg(feature = "observer")]
    fn what_finds_no_thread_is_told_later_and_the_oldest_makes_room() {
        static DESK: Desk<Script> = Desk::new(Policy {
            capacity: 4,
            reporter_retry: Duration::from_secs(2),
            ..PRODUCTION
        });
        // real-time: only a place to count from.
        let start = Instant::now();
        let late = |count| Event::ProcessOutlivesKill {
            refused: None,
            owner: HELPER,
            pid: PID,
            count,
        };
        assert_eq!(DESK.post(Vec::new(), start, |_| unreachable!()), None);
        // The failed probe is retried before the reporter is due.
        let mut all = vec![waiting(&[UNKNOWN, ENDED], SESSION, start)];
        let again = start + DESK.policy.reporter_retry;
        let turn = DESK.turn(&mut all, || start, |_| Err(refused()));
        let retry = start + PRODUCTION.first;
        assert_eq!(turn, Some(retry));
        assert_eq!(all.len(), 1);
        let turn = DESK.turn(&mut all, || retry, |_| unreachable!());
        assert!(all.is_empty());
        assert_eq!(turn, Some(again));
        // Whoever comes meanwhile makes no new try.
        let early = again - PRODUCTION.first;
        let post = DESK.post(vec![late(0)], early, |_| unreachable!());
        assert_eq!(post, Some(again));
        // Nothing new is needed for the next one.
        let mut run = None;
        let turn = DESK.turn(
            &mut all,
            || again,
            |told| {
                run = Some(told);
                Ok(())
            },
        );
        assert_eq!(turn, None);
        // One is at it already.
        let many = (1..=DESK.policy.capacity + 1).map(late).collect();
        assert_eq!(DESK.post(many, again, |_| unreachable!()), None);
        let ((), told) = crate::gather(run.unwrap());
        assert_eq!(told.len(), DESK.policy.capacity);
        assert_eq!(
            (told[0], told[DESK.policy.capacity - 1]),
            (late(2), late(DESK.policy.capacity + 1))
        );
        assert!(!DESK.mail.lock().telling);
    }

    /// All of it together, with an observer that panics and then never returns.
    #[test]
    #[cfg(feature = "observer")]
    fn nobody_waits_for_the_observer_to_be_reaped() {
        static DESK: Desk<Stuck> = Desk::new(Policy {
            warn: Duration::from_millis(50),
            ..PRODUCTION
        });
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        use straumr_base::Lock;
        static GATE: Lock<()> = Lock::new(());
        static POOL: Capacity = Capacity::new(3);
        let kill = || {
            let end = Arc::new(AtomicBool::new(false));
            let kept = POOL.reserve().unwrap();
            let free = std::sync::Arc::downgrade(&kept._charge);
            assert!(
                DESK.stop(Stuck(Arc::clone(&end)), Some((kept, None)), HELPER)
                    .attempted()
            );
            (end, free)
        };
        let closed = GATE.lock();
        let _observer = crate::tests::observe(|event| {
            if matches!(event, Event::ProcessOutlivesKill { .. }) {
                if CALLS.fetch_add(1, SeqCst) == 0 {
                    panic!("the observer");
                }
                drop(GATE.lock());
            }
        });
        DESK.start(|run| REAPER.spawn_untold(run).map(drop))
            .unwrap();
        let (first, free) = kill();
        eventually("the first event", || CALLS.load(SeqCst) == 1);
        assert!(
            free.upgrade().is_some(),
            "its place is taken as long as it lives"
        );
        let (second, _) = kill();
        eventually("the second event", || CALLS.load(SeqCst) == 2);
        // The observer hangs.
        let (third, last) = kill();
        assert_eq!(
            POOL.reserve().unwrap_err().kind(),
            io::ErrorKind::QuotaExceeded
        );
        for end in [&first, &second, &third] {
            end.store(true, SeqCst);
        }
        eventually("the first place", || free.upgrade().is_none());
        eventually("the last place", || last.upgrade().is_none());
        drop(closed);
        eventually("the reporter", || !DESK.mail.lock().telling);
    }
}

#[test]
fn settings_process_docs() {
    assert_eq!(PRODUCTION.warn, Duration::from_secs(5));
    for source in [
        include_str!("event.rs"),
        include_str!("../../../docs/timeouts-and-errors.md"),
    ] {
        assert!(source.contains("five seconds"));
        assert!(source.contains(&format!("At most {} reports", PRODUCTION.capacity)));
    }
}
