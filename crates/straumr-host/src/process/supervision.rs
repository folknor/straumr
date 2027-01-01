//! The family starts children through [`Reaper::spawn`]. [`Supervised`] remembers
//! the first terminal observation. A process known to be gone must never be
//! signalled again. Applications should leave reaping to this owner. An external
//! reaper can still race the interval between the final probe and a signal.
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
use super::{ProcessOwner, ProcessStopOp};
use crate::locks::{ArrivalsLock, MailLock};
use crate::tuning::process::{PRODUCTION, Policy};
use crate::{NamedThread, telemetry::Event};
use std::{
    io,
    process::{Child, ExitStatus},
    time::Instant,
};
use straumr_base::{Signal, panics::contain, time::Backoff};

/// Role reported on failure to start the process reaper.
pub const REAPER_ROLE: &str = crate::ThreadRole::Reaper.name();
const REAPER: NamedThread = NamedThread::new(crate::ThreadRole::Reaper);
const REPORTER: NamedThread = NamedThread::new(crate::ThreadRole::Report);

static DESK: Desk<Child> = Desk::new(PRODUCTION);

/// Says that the thread is there that waits for processes that were killed. Get it before you
/// start one.
#[derive(Debug)]
pub struct Reaper(Lease);

use straumr_base::{Capacity, Full, Lease};

/// Why a child cannot be entrusted to the reaper.
#[derive(Debug)]
pub enum ReaperRefused {
    Full(Full),
    Thread(io::Error),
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

/// How [`Supervised::stop`] went, independent of event delivery.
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
    fn failures(&mut self) -> impl Iterator<Item = (ProcessStopOp, &mut io::Error)> {
        use ProcessStopOp::{Kill, Reap};
        let (before, kill, after) = match self {
            Self::AlreadyExited | Self::Deferred => (None, None, None),
            Self::OwnershipLost(e) => (Some(e), None, None),
            Self::Attempted {
                before,
                kill,
                disposition,
            } => {
                let after = match disposition {
                    Disposition::Gone(e) | Disposition::HandedOff(Some(e)) => Some(e),
                    Disposition::Reaped | Disposition::HandedOff(None) => None,
                };
                (before.as_mut(), kill.as_mut().err(), after)
            }
        };
        [(Reap, before), (Kill, kill), (Reap, after)]
            .into_iter()
            .filter_map(|(op, error)| error.map(|e| (op, e)))
    }

    pub fn first_failure(mut self) -> Option<(ProcessStopOp, io::Error)> {
        self.failures()
            .next()
            .map(|(op, e)| (op, std::mem::replace(e, io::ErrorKind::Other.into())))
    }
}

/// Reserve a place before starting a child. Either refusal is told here, and no process should be
/// started then.
pub fn reaper() -> Result<Reaper, ReaperRefused> {
    reserve_reaper(&CHILDREN, || {
        DESK.start(|run| REAPER.spawn_untold(run).map(drop))
            .inspect_err(|error| REAPER.report_refusal(error))
    })
}

fn reserve_reaper(
    children: &'static Capacity,
    start: impl FnOnce() -> io::Result<()>,
) -> Result<Reaper, ReaperRefused> {
    let place = children.reserve().map_err(|full| {
        straumr_diagnostics::report!(Event::ProcessCapacity { limit: full.limit });
        ReaperRefused::Full(full)
    })?;
    start().map_err(ReaperRefused::Thread)?;
    Ok(Reaper(place))
}

#[cfg(windows)]
mod windows_pipe;
#[cfg(windows)]
pub use windows_pipe::ProcessStderr;

pub mod output;
mod supervised;
pub use supervised::{Cancellation, End, Streams, Supervised, cancellation};
mod watch;
pub use watch::{LIVE_POLL_MAX, Next, ProcessEnd, WatchFallback, blocking};
#[cfg(feature = "tokio-process")]
pub use watch::{asked, settled};

/// Whether a failed wait says that there is no such child any more: somebody else has reaped it,
/// or the application ignores `SIGCHLD`. Its number can belong to another process by now, which
/// must not be killed.
fn is_gone(error: &io::Error) -> bool {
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
    fn id(&self) -> crate::process::ProcessId;
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>>;
    fn kill(&mut self) -> io::Result<()>;
}

mod mail;
mod observation;
use mail::Mail;
use observation::observe_all;

/// A child retained until exit or loss of ownership.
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
    pauses: Backoff,
    next: Instant,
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
                refused: None,
                untold: straumr_diagnostics::queue::Queue::new("process", policy.capacity),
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

    /// Wait for all that come, for good.
    fn attend(&'static self) -> ! {
        let mut waiting = Vec::new();
        loop {
            // Keep ownership outside the supervised loop. A panic leaves the
            // current child in the vector and the next pass looks immediately.
            contain(|| self.serve(&mut waiting));
            // Avoid spinning on a persistent system failure.
            // real-time: Back off after a host failure even if application time is paused.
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
        let events =
            observe_all::<{ straumr_diagnostics::REPORTING }, _>(self.policy, waiting, &mut now);
        let again = self.post(events, now(), spawn);
        waiting.iter().map(|one| one.next).chain(again).min()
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

    fn helper() -> ProcessOwner {
        static ID: std::sync::LazyLock<straumr_base::ids::HelperId> =
            std::sync::LazyLock::new(straumr_base::ids::HelperId::next);
        ProcessOwner::Helper {
            number: *ID,
            name: "helper",
        }
    }
    fn session() -> ProcessOwner {
        static ID: std::sync::LazyLock<straumr_base::ids::SessionId> =
            std::sync::LazyLock::new(straumr_base::ids::SessionId::next);
        ProcessOwner::SftpSession(*ID)
    }
    const PID: crate::process::ProcessId = crate::process::ProcessId(7);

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
        fn id(&self) -> crate::process::ProcessId {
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

    #[test]
    fn a_live_observation_yields_after_two_interruptions_and_remembers_its_answer() {
        use supervised::observe;
        let never: Answer = || panic!("terminal observation repeated");
        let mut saved = None;
        let mut script = Script::new(&[INTERRUPTED, INTERRUPTED, INTERRUPTED, ENDED, never]);
        assert!(observe(&mut script, &mut saved).is_none());
        for _ in 0..2 {
            assert!(matches!(
                observe(&mut script, &mut saved),
                Some(End::Exited(_))
            ));
        }
        let mut saved = None;
        let mut script = Script::new(&[UNKNOWN, never]);
        for _ in 0..2 {
            assert!(
                matches!(observe(&mut script, &mut saved), Some(End::Failed(error)) if error.kind() == io::ErrorKind::PermissionDenied)
            );
        }
        #[cfg(unix)]
        {
            let mut saved = None;
            let mut script = Script::new(&[GONE, never]);
            for _ in 0..2 {
                assert!(matches!(
                    observe(&mut script, &mut saved),
                    Some(End::Lost(_))
                ));
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn loss_of_ownership_precludes_kill_and_ends_observation() {
        let desk = Desk::new(PRODUCTION);
        let script = Script::new(&[GONE]);
        let kills = std::sync::Arc::clone(&script.kills);
        assert!(matches!(
            desk.stop(script, None, session()),
            Stopped::OwnershipLost(_)
        ));
        assert_eq!(kills.load(SeqCst), 0);
        assert!(desk.arrivals.lock().new.is_empty());

        // real-time: only a place to count from.
        let start = Instant::now();
        let mut all = vec![waiting(&[UNKNOWN, GONE], helper(), start)];
        assert!(observe_all::<false, _>(PRODUCTION, &mut all, || start).is_empty());
        assert_eq!(all.len(), 1);
        let next = all[0].next;
        assert!(observe_all::<false, _>(PRODUCTION, &mut all, || next).is_empty());
        assert!(all.is_empty());
    }

    #[cfg(feature = "observer")]
    /// Ends when it is told to.
    struct Stuck(Arc<AtomicBool>);
    #[cfg(feature = "observer")]
    impl Process for Stuck {
        fn id(&self) -> crate::process::ProcessId {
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
        let (stopped, events) = straumr_diagnostics::gather(|| desk.stop(script, None, helper()));
        let ops: Vec<_> = events
            .iter()
            .map(|event| match event.get::<Event>().unwrap() {
                Event::ProcessStopFailed {
                    owner,
                    pid: PID,
                    op,
                    ..
                } if owner == helper() => op,
                other => panic!("{other:?}"),
            })
            .collect();
        let attempted = stopped.attempted();
        if straumr_diagnostics::REPORTING {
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
            } = event.get::<Event>().unwrap()
            {
                // A failed assertion here would only be the panic that follows.
                let arrivals = DESK.arrivals.try_lock();
                HANDED.store(arrivals.map_or(0, |arrivals| arrivals.new.len()), SeqCst);
                panic!("the observer");
            }
        });
        contain(|| drop(DESK.stop(script, None, session())));
        assert_eq!(HANDED.load(SeqCst), 1);
        assert_eq!(DESK.arrivals.lock().new.len(), 1);
    }

    #[test]
    fn repeated_interrupts_defer_the_kill_and_refusal_survives_handoff() {
        let desk = Desk::new(PRODUCTION);
        let mut script = Script::new(&[INTERRUPTED, INTERRUPTED, RUNS]);
        script.kill = || Err(refused());
        let kills = std::sync::Arc::clone(&script.kills);
        assert!(matches!(
            desk.stop(script, None, helper()),
            Stopped::Deferred
        ));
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

    #[test]
    fn a_failed_probe_after_interrupts_allows_one_kill_but_does_not_prove_liveness() {
        let desk = Desk::new(PRODUCTION);
        let script = Script::new(&[INTERRUPTED, INTERRUPTED, UNKNOWN, UNKNOWN, RUNS, ENDED]);
        let kills = Arc::clone(&script.kills);
        assert!(matches!(
            desk.stop(script, None, session()),
            Stopped::Deferred
        ));
        let mut all = std::mem::take(&mut desk.arrivals.lock().new);
        let first = all[0].next;
        assert!(matches!(
            look_at_all(PRODUCTION, &mut all, || first).as_slice(),
            [Event::ProcessStopFailed {
                op: ProcessStopOp::Reap,
                ..
            }]
        ));
        assert_eq!(kills.load(SeqCst), 1);
        let mark = first + PRODUCTION.warn;
        assert!(look_at_all(PRODUCTION, &mut all, || mark).is_empty());
        let next = all[0].next;
        assert!(matches!(
            look_at_all(PRODUCTION, &mut all, || next).as_slice(),
            [Event::ProcessOutlivesKill { count: 1, .. }]
        ));
        let next = all[0].next;
        assert!(look_at_all(PRODUCTION, &mut all, || next).is_empty());
        assert!(all.is_empty());
        assert_eq!(kills.load(SeqCst), 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_deferred_kill_never_signals_after_loss_of_ownership() {
        let desk = Desk::new(PRODUCTION);
        let script = Script::new(&[INTERRUPTED, INTERRUPTED, INTERRUPTED, GONE]);
        let kills = Arc::clone(&script.kills);
        assert!(matches!(
            desk.stop(script, None, session()),
            Stopped::Deferred
        ));
        let mut all = std::mem::take(&mut desk.arrivals.lock().new);
        for _ in 0..2 {
            let next = all[0].next;
            let _ = look_at_all(PRODUCTION, &mut all, || next);
        }
        assert_eq!(kills.load(SeqCst), 0);
        assert!(all.is_empty());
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
            pauses: PRODUCTION.pauses(),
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
            waiting(&[RUNS], helper(), start),
            waiting(&[RUNS, RUNS, ENDED], session(), start),
            waiting(&[RUNS], session(), start),
        ];
        assert_eq!(look_at_all(PRODUCTION, &mut all, || start), []);
        // Not before the next look is due.
        assert_eq!(look_at_all(PRODUCTION, &mut all, || start), []);
        assert_eq!(all[1].process.answers.len(), 2);
        for one in &all {
            assert_eq!(one.next, start + PRODUCTION.first);
        }
        // One that is looked at after the others can have ended, and does not count.
        all.push(waiting(&[ENDED], helper(), start));
        assert_eq!(
            look_at_all(PRODUCTION, &mut all, || start + PRODUCTION.warn),
            [late(helper(), 3), late(session(), 3), late(session(), 3)]
        );
        let later = start + PRODUCTION.warn + PRODUCTION.ceiling;
        assert_eq!(look_at_all(PRODUCTION, &mut all, || later), []);
        assert_eq!(all.len(), 2, "the second has ended");
        all.push(waiting(&[RUNS], helper(), start));
        assert_eq!(
            look_at_all(PRODUCTION, &mut all, || later),
            [late(helper(), 3)]
        );
    }

    #[test]
    fn interrupts_and_ordinary_failures_both_back_off() {
        // real-time: only a place to count from.
        let start = Instant::now();
        let mut all = vec![waiting(&[INTERRUPTED, ENDED], helper(), start)];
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

        all.push(waiting(&[UNKNOWN, ENDED], session(), start));
        let lost = Event::ProcessStopFailed {
            owner: session(),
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
        let mut all = vec![waiting(&[RUNS], helper(), start)];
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
    fn a_full_pool_and_a_system_quota_have_different_refusals() {
        static ONE: Capacity = Capacity::new(1);
        let held = ONE.reserve().unwrap();
        let (refused, events) =
            straumr_diagnostics::gather(|| reserve_reaper(&ONE, || panic!("no thread needed")));
        assert!(matches!(
            refused,
            Err(ReaperRefused::Full(Full { limit: 1 }))
        ));
        if straumr_diagnostics::REPORTING {
            assert_eq!(events, [Event::ProcessCapacity { limit: 1 }]);
            assert_eq!(events[0].level(), straumr_diagnostics::Level::Warn);
        }
        drop(held);
        assert!(matches!(
            reserve_reaper(&ONE, || Err(io::ErrorKind::QuotaExceeded.into())),
            Err(ReaperRefused::Thread(e)) if e.kind() == io::ErrorKind::QuotaExceeded
        ));
        drop(ONE.reserve().unwrap());
    }

    #[test]
    fn of_all_who_ask_one_starts_the_thread_and_a_refusal_is_for_now() {
        static DESK: Desk<Script> = Desk::new(PRODUCTION);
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
        let mut all = vec![waiting(&[ENDED], helper(), now)];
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
        let event = Event::ProcessCapacity { limit: 1 };
        let (next, events) = straumr_diagnostics::gather(|| {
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
    fn reporter_refusals_cannot_displace_the_original_report() {
        static DESK: Desk<Script> = Desk::new(PRODUCTION);
        // real-time: only a place to count from.
        let start = Instant::now();
        let event = Event::ProcessOutlivesKill {
            refused: None,
            owner: helper(),
            pid: PID,
            count: 1,
        };
        let post = || DESK.post(vec![event], start, |_| Err(refused()));
        let (again, immediate) = straumr_diagnostics::gather(post);
        assert!(immediate.is_empty());
        let mut again = again;
        for _ in 0..PRODUCTION.capacity {
            again = DESK.post(Vec::new(), again.unwrap(), |_| Err(refused()));
        }
        let mut run = None;
        let next = DESK.post(Vec::new(), again.unwrap(), |tell| {
            run = Some(tell);
            Ok(())
        });
        assert_eq!(next, None);
        let ((), told) = straumr_diagnostics::gather(run.unwrap());
        let failure = Event::ThreadStartFailed {
            role: crate::ThreadRole::Report,
            kind: io::ErrorKind::PermissionDenied,
        };
        assert_eq!(told.len(), 3);
        assert_eq!(told[0], event);
        assert_eq!(told[1], failure);
        assert_eq!(
            told[2],
            straumr_diagnostics::ReportsOmitted {
                source: "process",
                debug: 0,
                warnings: PRODUCTION.capacity,
                errors: 0,
            }
        );
    }

    #[test]
    #[cfg(feature = "observer")]
    fn what_finds_no_thread_is_told_later_and_the_first_and_last_stay() {
        static DESK: Desk<Script> = Desk::new(Policy {
            capacity: 4,
            reporter_retry: std::time::Duration::from_secs(2),
            ..PRODUCTION
        });
        // real-time: only a place to count from.
        let start = Instant::now();
        let late = |count| Event::ProcessOutlivesKill {
            refused: None,
            owner: helper(),
            pid: PID,
            count,
        };
        assert_eq!(DESK.post(Vec::new(), start, |_| unreachable!()), None);
        // The failed probe is retried before the reporter is due.
        let mut all = vec![waiting(&[UNKNOWN, ENDED], session(), start)];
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
        let ((), told) = straumr_diagnostics::gather(run.unwrap());
        assert_eq!(told.len(), DESK.policy.capacity + 2);
        assert_eq!(told[1], REPORTER.refusal(&refused()));
        assert_eq!(
            told[2],
            straumr_diagnostics::ReportsOmitted {
                source: "process",
                debug: 0,
                warnings: 3,
                errors: 0,
            }
        );
        assert!(matches!(
            told[0].get::<Event>(),
            Some(Event::ProcessStopFailed {
                op: ProcessStopOp::Reap,
                ..
            })
        ));
        assert_eq!(
            told[3..],
            [late(0), late(1), late(DESK.policy.capacity + 1)]
        );
        assert!(!DESK.mail.lock().telling);
    }

    /// All of it together, with an observer that panics and then never returns.
    #[test]
    #[cfg(feature = "observer")]
    fn nobody_waits_for_the_observer_to_be_reaped() {
        static DESK: Desk<Stuck> = Desk::new(Policy {
            warn: std::time::Duration::from_millis(50),
            ..PRODUCTION
        });
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        static GATE: std::sync::Mutex<()> = std::sync::Mutex::new(());
        static POOL: Capacity = Capacity::new(3);
        let kill = || {
            let end = Arc::new(AtomicBool::new(false));
            let kept = POOL.reserve().unwrap();
            let free = std::sync::Arc::downgrade(&kept);
            assert!(
                DESK.stop(Stuck(Arc::clone(&end)), Some((kept, None)), helper())
                    .attempted()
            );
            (end, free)
        };
        let closed = GATE.lock().unwrap();
        let _observer = crate::tests::observe(|event| {
            if matches!(
                event.get::<Event>().unwrap(),
                Event::ProcessOutlivesKill { .. }
            ) {
                if CALLS.fetch_add(1, SeqCst) == 0 {
                    panic!("the observer");
                }
                drop(GATE.lock().unwrap());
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
        assert_eq!(POOL.reserve().unwrap_err(), Full { limit: 3 });
        for end in [&first, &second, &third] {
            end.store(true, SeqCst);
        }
        eventually("the first place", || free.upgrade().is_none());
        eventually("the last place", || last.upgrade().is_none());
        drop(closed);
        eventually("the reporter", || !DESK.mail.lock().telling);
    }

    #[test]
    fn settings_process_docs() {
        assert_eq!(PRODUCTION.warn, std::time::Duration::from_secs(5));
        let telemetry = include_str!("../telemetry.rs");
        let (telemetry, _) = telemetry.split_once("    ProcessOutlivesKill {").unwrap();
        let (_, telemetry) = telemetry.rsplit_once("Meta::new").unwrap();
        let guide = straumr_test_support::guide::paragraph_with(
            include_str!("../../../../docs/timeouts-and-errors.md"),
            "`ProcessOutlivesKill`, at `Warn`",
        );
        for text in [telemetry, guide] {
            assert!(text.contains("five seconds"), "{text}");
            let reports = format!("At most {} reports", PRODUCTION.capacity);
            assert!(text.contains(&reports), "{text}");
        }
    }
}
