//! Threads for what the asynchronous driver has to block for: a certificate check
//! that waits on disk or network, and a signing device's readiness. They need no runtime,
//! so they serve every executor alike.
//!
//! One crew serves the whole process. A handshake has a thread only while it has work for
//! one, so a peer that says nothing costs none. A thread that is done is used again,
//! and ends after a while without work.
//!
//! Work that begins cannot be stopped. A handshake that is given up leaves it behind, and a
//! check that hangs keeps its thread and its session until it returns. So [`Checks`] counts
//! the checks, and refuses one more before it could be the next to hang.
use super::reactorless::promise;
use crate::locks::{ChecksLock, CrewLock};
use crate::tls::limits::{
    ABANDONED_VERIFIER_THREADS, IDLE_THREAD, VERIFIER_REFUSALS_QUIET, VERIFIER_THREADS,
};
use crate::tls::{Readiness, VerifierUnavailable};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::time::Duration;
use std::io;
use std::sync::mpsc;
use std::thread::ThreadId;
use std::time::Instant;
use straumr_base::{RankedGuard, panics::contain};
use straumr_diagnostics::{Event, TlsVerifierLimit, report};

type Job = Box<dyn FnOnce() + Send>;

static CREW: Crew = Crew::new(IDLE_THREAD);

/// It never caps the threads. For checks there are [`Checks`], and a wait for a signer ends
/// soon after its handshake.
struct Crew {
    /// Threads without work, newest last.
    idle: CrewLock<Vec<Hand>>,
    patience: Duration,
}

/// The one way to give a thread work. It is with the idle ones, with whoever reserved the
/// thread, or with the thread itself beside its job. If it is dropped, the thread ends.
struct Hand {
    thread: ThreadId,
    jobs: mpsc::Sender<(Job, Hand)>,
}

impl Crew {
    const fn new(patience: Duration) -> Self {
        Self {
            idle: CrewLock::new(Vec::new()),
            patience,
        }
    }

    fn idle(&self) -> RankedGuard<'_, Vec<Hand>> {
        self.idle.lock()
    }

    /// Takes a thread, or starts one. Only that can fail, and there is no job yet that
    /// could be lost by it.
    fn reserve(&'static self) -> io::Result<Hand> {
        let idle = self.idle().pop();
        if let Some(hand) = idle {
            return Ok(hand);
        }
        let (jobs, queue) = mpsc::channel();
        let thread =
            straumr_diagnostics::NamedThread::new("tls-job").spawn(move || self.serve(&queue))?;
        Ok(Hand {
            thread: thread.thread().id(),
            jobs,
        })
    }

    fn serve(&self, queue: &mpsc::Receiver<(Job, Hand)>) {
        let mut next = queue.recv().ok();
        while let Some((job, hand)) = next {
            // With the wake in it, which can be any code of the executor's. Only then
            // is the thread free for others.
            contain(job);
            let thread = hand.thread;
            self.idle().push(hand);
            // real-time: the threads are those of the process, and no connection's clock is theirs.
            next = match queue.recv_timeout(self.patience) {
                Ok(next) => Some(next),
                Err(_) if self.retire(thread) => None,
                // It was reserved as its time ran out.
                Err(_) => queue.recv().ok(),
            };
        }
    }

    /// Whether the thread was idle still, and is not any more.
    fn retire(&self, thread: ThreadId) -> bool {
        let mut idle = self.idle();
        let at = idle.iter().position(|hand| hand.thread == thread);
        at.map(|at| idle.remove(at)).is_some()
    }
}

impl Hand {
    fn give(self, job: Job) {
        let jobs = self.jobs.clone();
        // It ends only once its hand is gone, and this is it.
        assert!(jobs.send((job, self)).is_ok(), "a reserved thread ended");
    }
}

/// How many checks there may be in the process, whichever configurations they are for. A
/// limit for each verifier would bound nothing for a caller that makes them as it goes.
///
/// A place is taken for whatever the engine is given to read, since nothing outside of it
/// can tell which part leads to the verifier. It is held until the engine has returned, and
/// what it left behind is gone or somebody's.
struct Checks {
    load: ChecksLock<Load>,
    /// Waited for or not.
    at_once: usize,
    /// With this many that nobody waits for, no other gets a place. More can come of those
    /// that have one, up to `at_once`.
    abandoned: usize,
}

#[derive(Default)]
struct Load {
    taken: usize,
    /// Those of them that nobody waits for.
    abandoned: usize,
    /// The refusals for each of the two.
    refused_at_once: Refusals,
    refused_abandoned: Refusals,
}

/// A warning says so much of the refusals for one limit: that they begin, and then once in a
/// while how many there were. To tell of them again whenever there was room in between would be
/// a warning for each check that ends while the process is at its limit.
#[derive(Default)]
struct Refusals {
    told: Option<Instant>,
    /// Since then.
    untold: u64,
}

impl Refusals {
    const fn new() -> Self {
        Self {
            told: None,
            untold: 0,
        }
    }

    /// One more. If it is to be told, so many there were since the last time, and how long ago
    /// that is.
    fn add(&mut self, now: Instant) -> Option<(u64, Option<Duration>)> {
        self.untold = self.untold.saturating_add(1);
        let since = self.told.map(|told| now.saturating_duration_since(told));
        if since.is_some_and(|since| since < VERIFIER_REFUSALS_QUIET) {
            return None;
        }
        self.told = Some(now);
        Some((core::mem::take(&mut self.untold), since))
    }
}

static CHECKS: Checks = Checks::new(VERIFIER_THREADS, ABANDONED_VERIFIER_THREADS);

impl Checks {
    const fn new(at_once: usize, abandoned: usize) -> Self {
        let load = Load {
            taken: 0,
            abandoned: 0,
            refused_at_once: Refusals::new(),
            refused_abandoned: Refusals::new(),
        };
        Self {
            load: ChecksLock::new(load),
            at_once,
            abandoned,
        }
    }

    fn load(&self) -> RankedGuard<'_, Load> {
        self.load.lock()
    }

    fn take(&'static self) -> Result<Place, VerifierLimit> {
        let mut load = self.load();
        // It says more than the other one: to wait a little will not help.
        let (limit, told_as, refusals) = if load.abandoned >= self.abandoned {
            let refusals = &mut load.refused_abandoned;
            (
                VerifierLimit::Abandoned,
                TlsVerifierLimit::Abandoned,
                refusals,
            )
        } else if load.taken >= self.at_once {
            let refusals = &mut load.refused_at_once;
            (VerifierLimit::AtOnce, TlsVerifierLimit::AtOnce, refusals)
        } else {
            load.taken += 1;
            return Ok(Place {
                checks: self,
                abandoned: false,
            });
        };
        // real-time: for how often a warning is repeated.
        let tell = refusals.add(Instant::now());
        // Whoever hears of it can be a logger that has a handshake of its own.
        drop(load);
        if let Some((refused, since)) = tell {
            report!(Event::TlsVerifierLimitReached {
                limit: told_as,
                refused,
                since,
            });
        }
        Err(limit)
    }
}

/// One of the [`Checks`], for as long as this is there.
pub(super) struct Place {
    checks: &'static Checks,
    abandoned: bool,
}

impl Place {
    /// Nobody waits for the check any more.
    pub(super) fn abandon(&mut self) {
        if !core::mem::replace(&mut self.abandoned, true) {
            self.checks.load().abandoned += 1;
        }
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut load = self.checks.load();
        load.taken -= 1;
        load.abandoned -= usize::from(self.abandoned);
    }
}

/// Why a handshake got no thread to verify its peer on: the process has too many at work for
/// that already. It is the source of a [`VerifierUnavailable`], and says nothing about the peer.
///
/// Only the asynchronous constructors of [`TlsStream`](crate::TlsStream) give it, for a verifier
/// that [blocks](crate::tls::CertificateVerifier::blocks). Until the handshake is complete they
/// feed each piece of input on another thread, whether or not it leads to the verifier, and nothing
/// can stop that, also when the handshake is given up. So any such piece can be the one that is
/// refused. The limits are for all verifiers of the process together, and one that hangs can keep
/// the others from being asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum VerifierLimit {
    /// 64 or more of these threads are at work for handshakes that were given up, as when a
    /// verifier hangs. There is room again once they are fewer.
    Abandoned,
    /// 1024 are at work or about to be, for whomever.
    AtOnce,
}

impl fmt::Display for VerifierLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Abandoned => {
                "too many threads are still verifying peers for handshakes that were given up"
            }
            Self::AtOnce => "too many threads are verifying peers",
        })
    }
}

impl core::error::Error for VerifierLimit where Self: Send + Sync + 'static {}

/// A thread for one piece of work.
pub(super) struct Reserved {
    hand: Hand,
    place: Option<Place>,
}

impl Reserved {
    /// For the engine, which may ask a verifier that blocks. Whatever keeps it from being
    /// asked says nothing about the peer.
    pub(super) fn for_a_check() -> Result<Self, VerifierUnavailable> {
        Self::under(&CHECKS)
    }

    fn under(checks: &'static Checks) -> Result<Self, VerifierUnavailable> {
        let place = checks.take().map_err(VerifierUnavailable::new)?;
        let hand = CREW.reserve().map_err(VerifierUnavailable::new)?;
        Ok(Self {
            hand,
            place: Some(place),
        })
    }

    /// Runs `work` there, and waits for it without blocking the executor. If it panics,
    /// that goes on here, as if it had run in place. Given up, it does not begin any
    /// more, or goes on for nobody.
    pub(super) async fn run<T: Send + 'static>(
        self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        let (promise, outcome) = promise(self.place);
        // The thread is anybody's. Only this job has its events where the handshake has them.
        let job = straumr_diagnostics::carry(move || promise.fulfil(work));
        self.hand.give(Box::new(job));
        outcome.wait().await
    }
}

/// Waits until `readiness` is ready, without blocking the executor, in slices of `slice`. A
/// dropped or cancelled handshake frees the thread and its copy of the descriptor within one
/// (scheduling aside). That is why no limit counts these.
pub(super) async fn wait_ready(readiness: Readiness, slice: Duration) -> io::Result<()> {
    // real-time: after each slice it looks whether anybody still waits.
    in_slices(move || readiness.wait_timeout(slice)).await
}

/// Calls `wait` on a thread until it says that the wait is over, and no more once this future
/// is gone.
async fn in_slices(mut wait: impl FnMut() -> io::Result<bool> + Send + 'static) -> io::Result<()> {
    let reserved = Reserved {
        hand: CREW.reserve()?,
        place: None,
    };
    let alive = Arc::new(());
    let watch = Arc::downgrade(&alive);
    let result = reserved.run(move || {
        // The upgrade is a check only: nothing strong is held across the wait.
        while watch.upgrade().is_some() && !wait()? {}
        Ok(())
    });
    let result = result.await;
    drop(alive);
    result
}

#[cfg(test)]
mod tests {
    use super::super::reactorless::tests::*;
    use super::*;
    use alloc::sync::Weak;
    use core::cell::RefCell;
    use core::pin::{Pin, pin};
    use core::task::{Context, Poll, Waker};
    use std::error::Error as _;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::string::ToString;
    use std::task::Wake;
    use std::thread;
    use straumr_test_support::{eventually, observed, patience, watched};
    use straumr_time::{Clock, SystemClock};

    type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

    /// Limits of the test's own, which nothing else in this process takes from.
    fn checks(at_once: usize, abandoned: usize) -> &'static Checks {
        Box::leak(Box::new(Checks::new(at_once, abandoned)))
    }

    fn counts(checks: &Checks) -> (usize, usize) {
        let load = checks.load();
        (load.taken, load.abandoned)
    }

    fn limit(refused: Result<Reserved, VerifierUnavailable>) -> Option<VerifierLimit> {
        source_of(&refused.err()?).downcast_ref().copied()
    }

    fn source_of(refused: &VerifierUnavailable) -> &(dyn std::error::Error + 'static) {
        refused.source().unwrap()
    }

    fn run<T: Send + 'static>(
        checks: &'static Checks,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> impl Future<Output = T> {
        Reserved::under(checks).unwrap().run(work)
    }

    /// Checks that have begun, wait to be let go, and are polled no more.
    struct Hanging {
        checks: &'static Checks,
        runs: Vec<Pin<Box<dyn Future<Output = ()>>>>,
        gates: Vec<mpsc::Sender<()>>,
    }
    impl Hanging {
        fn new(checks: &'static Checks) -> Self {
            Self {
                checks,
                runs: Vec::new(),
                gates: Vec::new(),
            }
        }
        fn begin(&mut self) {
            let (go, gate) = mpsc::channel();
            let (begun, begins) = mpsc::channel();
            let mut run = Box::pin(run(self.checks, move || {
                begun.send(()).unwrap();
                // Or its sender is gone.
                let _ended = gate.recv();
            }));
            let polled = run.as_mut().poll(&mut Context::from_waker(Waker::noop()));
            assert!(polled.is_pending());
            begins.recv().unwrap();
            self.runs.push(run);
            self.gates.push(go);
        }
    }

    /// One after the other, as a client does that tries again.
    #[test]
    fn a_row_of_abandoned_checks_ends_at_its_limit() {
        watched(patience(), || {
            let checks = checks(10, 3);
            let mut hanging = Hanging::new(checks);
            for abandoned in 0..3 {
                assert_eq!(counts(checks), (abandoned, abandoned));
                hanging.begin();
                hanging.runs.clear();
            }
            assert_eq!(counts(checks), (3, 3));
            for _ in 0..5 {
                let refused = limit(Reserved::under(checks));
                assert_eq!(refused, Some(VerifierLimit::Abandoned));
            }
            // One returns, and one more may begin.
            hanging.gates.pop();
            eventually("a place", || counts(checks) == (2, 2));
            hanging.begin();
            assert_eq!(counts(checks), (3, 2));
            hanging.runs.clear();
            let refused = limit(Reserved::under(checks));
            assert_eq!(refused, Some(VerifierLimit::Abandoned));
            hanging.gates.clear();
            eventually("the end of all", || counts(checks) == (0, 0));
        });
    }

    /// Those that somebody waits for count only towards the other limit, and that one holds
    /// when all are given up together.
    #[test]
    fn checks_abandoned_at_once_are_no_more_than_there_may_be() {
        watched(patience(), || {
            let checks = checks(5, 2);
            let mut hanging = Hanging::new(checks);
            for _ in 0..5 {
                hanging.begin();
            }
            assert_eq!(counts(checks), (5, 0));
            let refused = limit(Reserved::under(checks));
            assert_eq!(refused, Some(VerifierLimit::AtOnce));
            hanging.runs.clear();
            assert_eq!(counts(checks), (5, 5));
            let refused = limit(Reserved::under(checks));
            assert_eq!(refused, Some(VerifierLimit::Abandoned));
            hanging.gates.truncate(2);
            eventually("room", || counts(checks) == (2, 2));
            hanging.gates.truncate(1);
            eventually("room under both", || counts(checks) == (1, 1));
            assert_eq!(block_on(run(checks, || 7)), 7);
            hanging.gates.clear();
            eventually("the end of all", || counts(checks) == (0, 0));
        });
    }

    /// The first refusal, then the first after a minute of quiet, with all those between. The
    /// quiet begins when one is told, however many come after it.
    #[test]
    fn refusals_are_told_once_in_a_while_with_their_number() {
        let begin = Instant::now();
        let mut refusals = Refusals::new();
        for (millis, expected) in [
            (0, Some((1, None))),
            (1_000, None),
            (59_999, None),
            (60_000, Some((3, Some(60_000)))),
            (60_000, None),
            (100_000, None),
            (120_000, Some((3, Some(60_000)))),
            (400_000_000, Some((1, Some(399_880_000)))),
        ] {
            let told = refusals.add(begin + Duration::from_millis(millis));
            let expected = expected.map(|(count, since)| (count, since.map(Duration::from_millis)));
            assert_eq!(told, expected, "{millis}");
        }
    }

    /// Each limit has its own warning, and room in between makes no new one.
    #[test]
    fn the_first_refusal_for_a_limit_is_a_warning() {
        watched(patience(), || {
            let checks = checks(3, 2);
            let begun = Instant::now();
            let ((), events) = observed(|| {
                let mut places: Vec<_> = (0..3).map(|_| checks.take().unwrap()).collect();
                let refused = || checks.take().err().unwrap();
                for _ in 0..3 {
                    assert_eq!(refused(), VerifierLimit::AtOnce);
                }
                for place in &mut places[..2] {
                    place.abandon();
                }
                for _ in 0..3 {
                    assert_eq!(refused(), VerifierLimit::Abandoned);
                }
                places.clear();
                places.extend((0..3).map(|_| checks.take().unwrap()));
                assert_eq!(refused(), VerifierLimit::AtOnce);
            });
            assert!(
                begun.elapsed() < VERIFIER_REFUSALS_QUIET,
                "too slow to tell"
            );
            let first = |limit| Event::TlsVerifierLimitReached {
                limit,
                refused: 1,
                since: None,
            };
            let [at_once, abandoned] = [TlsVerifierLimit::AtOnce, TlsVerifierLimit::Abandoned];
            assert_eq!(events, [first(at_once), first(abandoned)]);
        });
    }

    /// A verifier that asks for a check of its own is told, and does not wait for itself.
    #[test]
    fn a_check_within_a_check_is_refused_and_does_not_hang() {
        watched(patience(), || {
            let checks = checks(1, 1);
            let inner = block_on(run(checks, move || limit(Reserved::under(checks))));
            assert_eq!(inner, Some(VerifierLimit::AtOnce));
            assert_eq!(counts(checks), (0, 0));
        });
    }

    /// Reserved, or handed over to a thread that has not begun with it yet.
    #[test]
    fn work_that_nobody_waits_for_does_not_begin() {
        watched(patience(), || {
            let checks = checks(1, 1);
            drop(Reserved::under(checks).unwrap());
            assert_eq!(counts(checks), (0, 0));
            drop(run::<()>(checks, || panic!("nobody polled it")));
            assert_eq!(counts(checks), (0, 0));

            let place = checks.take().unwrap();
            let (promise, outcome) = promise(Some(place));
            drop(outcome);
            assert_eq!(counts(checks), (1, 1));
            let (gone, ends) = mpsc::channel();
            let unwanted = Bomb(gone);
            let (begun, begins) = mpsc::channel();
            promise.fulfil(move || {
                begun.send(()).unwrap();
                drop(unwanted);
            });
            ends.recv().unwrap();
            assert!(begins.recv().is_err(), "it began");
            assert_eq!(counts(checks), (0, 0));
        });
    }

    /// What a check leaves behind can hang as well, when it is dropped.
    #[test]
    fn a_place_is_held_until_an_abandoned_outcome_is_gone() {
        struct Hangs(mpsc::Sender<()>, mpsc::Receiver<()>);
        impl Drop for Hangs {
            fn drop(&mut self) {
                self.0.send(()).unwrap();
                let _ended = self.1.recv();
            }
        }
        watched(patience(), || {
            let checks = checks(1, 1);
            let (dropping, drops) = mpsc::channel();
            let (go, gate) = mpsc::channel::<()>();
            let (end, ended) = mpsc::channel::<()>();
            let (begun, begins) = mpsc::channel();
            let mut hangs = Box::pin(run(checks, move || {
                begun.send(()).unwrap();
                gate.recv().unwrap();
                Hangs(dropping, ended)
            }));
            let polled = hangs.as_mut().poll(&mut Context::from_waker(Waker::noop()));
            assert!(polled.is_pending());
            begins.recv().unwrap();
            drop(hangs);
            go.send(()).unwrap();
            drops.recv().unwrap();
            assert_eq!(counts(checks), (1, 1));
            drop(end);
            eventually("the place", || counts(checks) == (0, 0));
        });
    }

    /// An outcome that is there belongs to who waited, and holds no place.
    #[test]
    fn an_outcome_that_nobody_fetches_is_dropped_by_who_waited() {
        struct Where(mpsc::Sender<thread::ThreadId>);
        impl Drop for Where {
            fn drop(&mut self) {
                self.0.send(thread::current().id()).unwrap();
            }
        }
        watched(patience(), || {
            let checks = checks(1, 1);
            let (go, gate) = mpsc::channel::<()>();
            let (dropped, drops) = mpsc::channel();
            let (woken, wakes) = mpsc::channel();
            let waker = Arc::new(Tells(woken)).into();
            let mut here = Box::pin(run(checks, move || {
                gate.recv().unwrap();
                Where(dropped)
            }));
            let polled = here.as_mut().poll(&mut Context::from_waker(&waker));
            assert!(polled.is_pending());
            go.send(()).unwrap();
            wakes.recv().unwrap();
            assert_eq!(counts(checks), (0, 0));
            assert_eq!(drops.try_recv(), Err(mpsc::TryRecvError::Empty));
            drop(here);
            assert_eq!(drops.recv().unwrap(), thread::current().id());
            assert_eq!(counts(checks), (0, 0));
        });
    }

    /// An executor that polls its only task right inside `wake`.
    struct Inline(std::sync::Mutex<Option<Task>>);
    impl Wake for Inline {
        fn wake(self: Arc<Self>) {
            let mut task = self.0.lock().unwrap();
            let waker = Arc::clone(&self).into();
            let polled = task
                .as_mut()
                .map(|task| task.as_mut().poll(&mut Context::from_waker(&waker)));
            if polled.is_some_and(|polled| polled.is_ready()) {
                *task = None;
            }
        }
    }

    /// The task goes on inside the wake, on the thread of the check, and has another one there.
    /// The place of the first is free by then, though its thread is not. The second ends once
    /// the task waits for it, so that one goes on inside its wake too.
    #[test]
    fn an_executor_that_polls_inside_wake_gets_its_outcomes() {
        watched(patience(), || {
            let checks = checks(1, 1);
            let (go, gate) = mpsc::channel::<()>();
            let (done, seen) = mpsc::channel();
            let executor = Arc::new_cyclic(|executor: &Weak<Inline>| {
                let executor = Weak::clone(executor);
                let task = async move {
                    let here = || thread::current().id();
                    let first = run(checks, move || (gate.recv().unwrap(), here()).1).await;
                    let inside = here();
                    let second = move || {
                        drop(executor.upgrade().unwrap().0.lock().unwrap());
                        here()
                    };
                    let second = run(checks, second).await;
                    let after = here();
                    let soon = SystemClock.now() + Duration::from_millis(1);
                    SystemClock.sleep_until(soon).await;
                    done.send([first, inside, second, after]).unwrap();
                };
                Inline(std::sync::Mutex::new(Some(Box::pin(task))))
            });
            executor.wake();
            go.send(()).unwrap();
            let [first, inside, second, after] = seen.recv().unwrap();
            assert_eq!(first, inside);
            assert_eq!(second, after);
            assert_ne!(first, second);
        });
    }

    /// Whoever waits for a job that panics is woken and gets the panic, and its place is free.
    #[test]
    fn the_panic_of_a_job_goes_on_where_it_is_awaited() {
        watched(patience(), || {
            let checks = checks(1, 1);
            let (go, gate) = mpsc::channel::<()>();
            let (woken, wakes) = mpsc::channel();
            let waker = Arc::new(Tells(woken)).into();
            let mut cx = Context::from_waker(&waker);
            let mut waits = pin!(run(checks, move || {
                gate.recv().unwrap();
                std::panic::panic_any("the job")
            }));
            assert!(waits.as_mut().poll(&mut cx).is_pending());
            go.send(()).unwrap();
            wakes.recv().unwrap();
            assert_eq!(counts(checks), (0, 0));
            let polled = catch_unwind(AssertUnwindSafe(|| waits.as_mut().poll(&mut cx)));
            assert_eq!(polled.unwrap_err().downcast_ref(), Some(&"the job"));
        });
    }

    /// The thread was there before, and began for somebody else.
    #[test]
    fn a_job_tells_where_its_handshake_does() {
        use straumr_diagnostics::gather;
        watched(patience(), || {
            let crew: &'static Crew = Box::leak(Box::new(Crew::new(patience())));
            let run = |index| {
                let reserved = Reserved {
                    hand: crew.reserve().unwrap(),
                    place: None,
                };
                let job = move || report!(Event::TlsBundledRootsSkipped { count: index });
                let ((), events) = gather(|| block_on(reserved.run(job)));
                assert_eq!(events, [Event::TlsBundledRootsSkipped { count: index }]);
                eventually("an idle thread", || crew.idle().len() == 1);
                crew.idle()[0].thread
            };
            assert_eq!(run(1), run(2));
        });
    }

    /// Nobody claims the outcome, on whichever thread it then ends, or the waker panics. The
    /// thread is there for the next one in any case.
    #[test]
    fn panics_that_are_nobodys_leave_the_thread_and_the_place() {
        watched(patience(), || {
            let crew: &'static Crew = Box::leak(Box::new(Crew::new(patience())));
            let checks = checks(1, 1);
            let on = |place| Reserved {
                hand: crew.reserve().unwrap(),
                place: Some(place),
            };
            let thread = || {
                eventually("an idle thread", || crew.idle().len() == 1);
                crew.idle()[0].thread
            };
            assert_eq!(block_on(on(checks.take().unwrap()).run(|| 1)), 1);
            let only = thread();
            let (called, calls) = mpsc::channel();
            let panics = Arc::new(Panics(called.clone())).into();
            for (late, waker) in [(true, Waker::noop()), (false, &panics)] {
                let (go, gate) = mpsc::channel::<()>();
                let (begun, begins) = mpsc::channel();
                let bomb = Bomb(called.clone());
                let mut run = Box::pin(on(checks.take().unwrap()).run(move || {
                    begun.send(()).unwrap();
                    gate.recv().unwrap();
                    std::panic::panic_any(bomb)
                }));
                let polled = run.as_mut().poll(&mut Context::from_waker(waker));
                assert!(matches!(polled, Poll::<()>::Pending));
                begins.recv().unwrap();
                if late {
                    drop(run);
                    go.send(()).unwrap();
                } else {
                    go.send(()).unwrap();
                    // The wake, and the end of its panic.
                    calls.recv().unwrap();
                    calls.recv().unwrap();
                    drop(run);
                }
                calls.recv().unwrap();
                assert_eq!(thread(), only);
                eventually("the place", || counts(checks) == (0, 0));
            }
        });
    }

    /// Taken just before its time runs out, a thread waits for what it was taken for. Nothing
    /// may come of that, and then it ends.
    #[test]
    fn a_reserved_thread_outlasts_its_time_and_an_idle_one_ends() {
        const TIME: Duration = Duration::from_millis(20);
        std::thread_local! {
            /// Hung up as the thread ends.
            static LIVES: RefCell<Option<mpsc::Sender<()>>> = const { RefCell::new(None) };
        }
        /// A thread that was idle, and how to hear of its end.
        fn used(crew: &'static Crew) -> (Hand, mpsc::Receiver<()>) {
            loop {
                let hand = crew.reserve().unwrap();
                let thread = hand.thread;
                let (lives, end) = mpsc::channel();
                hand.give(Box::new(move || LIVES.set(Some(lives))));
                let begun = Instant::now();
                // This one can be too late as well, and the thread has ended.
                while begun.elapsed() < 5 * TIME {
                    let idle = crew.idle().pop();
                    if let Some(hand) = idle {
                        assert_eq!(hand.thread, thread);
                        return (hand, end);
                    }
                    thread::yield_now();
                }
                // So there is never a second one.
                assert!(end.recv().is_err());
            }
        }
        watched(patience(), || {
            let crew: &'static Crew = Box::leak(Box::new(Crew::new(TIME)));
            let (hand, end) = used(crew);
            // real-time: the threads of a crew go by the system's, and this is past their time.
            thread::sleep(3 * TIME);
            assert_eq!(end.try_recv(), Err(mpsc::TryRecvError::Empty));
            let (ran, runs) = mpsc::channel();
            let reserved = hand.thread;
            hand.give(Box::new(move || ran.send(thread::current().id()).unwrap()));
            assert_eq!(runs.recv().unwrap(), reserved);
            assert!(end.recv().is_err());
            assert!(crew.idle().is_empty());

            let (hand, end) = used(crew);
            drop(hand);
            assert!(end.recv().is_err());
        });
    }

    #[test]
    fn a_limit_has_the_numbers_it_says() {
        let source = include_str!("crew.rs");
        assert!(source.contains(&format!("/// {} or more of these", CHECKS.abandoned)));
        assert!(source.contains(&format!("/// {} are at work", CHECKS.at_once)));
        let unavailable = VerifierUnavailable::new(VerifierLimit::AtOnce);
        assert_ne!(
            unavailable.to_string(),
            unavailable.source().unwrap().to_string()
        );
    }

    #[cfg(unix)]
    #[test]
    fn wait_ready_returns_once_the_descriptor_is_readable() {
        use std::io::Write;
        use std::os::unix::net::UnixStream;
        let (device, mut peer) = UnixStream::pair().unwrap();
        let readiness = Readiness::new(device.into());
        // Also if it is over before the next poll: that has to have been told.
        let wait = wait_ready(readiness, Duration::from_millis(50));
        let mut wait = pin!(straumr_test_support::when_woken(wait));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(wait.as_mut().poll(&mut cx).is_pending());
        peer.write_all(b"x").unwrap();
        block_on(wait).unwrap();
    }

    /// One that has begun, however often it was not ready.
    #[test]
    fn a_wait_that_is_given_up_ends_with_its_slice() {
        watched(patience(), || {
            let (slice, slices) = mpsc::channel();
            let (go, gate) = mpsc::channel::<()>();
            let mut wait = Box::pin(in_slices(move || {
                slice.send(()).unwrap();
                gate.recv().unwrap();
                Ok(false)
            }));
            let polled = wait.as_mut().poll(&mut Context::from_waker(Waker::noop()));
            assert!(polled.is_pending());
            for _ in 0..3 {
                slices.recv().unwrap();
                go.send(()).unwrap();
            }
            slices.recv().unwrap();
            drop(wait);
            go.send(()).unwrap();
            assert!(slices.recv().is_err());
        });
    }

    /// A cancelled wait lets go of its descriptor: the peer sees EOF once
    /// the slice ends, though the device never became ready.
    #[cfg(unix)]
    #[test]
    fn cancelled_wait_releases_the_descriptor() {
        use std::io::Read;
        use std::os::unix::net::UnixStream;
        let (device, peer) = UnixStream::pair().unwrap();
        let mut peer = straumr_test_support::Peer::new(peer, patience());
        let readiness = Readiness::new(device.into());
        {
            let mut cx = Context::from_waker(Waker::noop());
            let mut wait = pin!(wait_ready(readiness, Duration::from_millis(10)));
            assert!(wait.as_mut().poll(&mut cx).is_pending());
        }
        let mut byte = [0; 1];
        assert_eq!(peer.read(&mut byte).unwrap(), 0);
    }
}
