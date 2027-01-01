//! A thread that sleeps until it is woken or a time comes, by whatever clock.
use crate::{BlockingClock, SystemWake, Timer, locks::AloneLock};
#[cfg(test)]
use std::time::Instant;
use std::{
    fmt,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
    task::{Wake, Waker},
};
use straumr_base::time::Deadline;
use straumr_base::{RankedGuard, Signal};

/// Something under a lock that threads wait for a change of. A [`Sleeper`] is one of them.
///
/// Both methods always give the same lock and the signal that belongs to it, and call nothing of
/// an application's. Whoever holds the lock does not make, poll or drop a sleep of a clock, or
/// ask one for the time: a clock can wake a sleeper under a lock of its own.
pub trait Watched: Send + Sync + 'static {
    type State;
    fn lock(&self) -> RankedGuard<'_, Self::State>;
    /// Notified after every change that can end a sleep.
    fn changed(&self) -> &Signal;
}

impl<W: Watched> Watched for Arc<W> {
    type State = W::State;
    fn lock(&self) -> RankedGuard<'_, Self::State> {
        W::lock(self)
    }
    fn changed(&self) -> &Signal {
        W::changed(self)
    }
}

/// A thread that sleeps until something [`Watched`] changes, its [`waker`](Self::waker) is woken
/// or a time on a [`straumr_base::time::Clock`] comes. The clock does not have to keep the system's time.
///
/// Each has a mark of its own for its wakes, so none takes that of another, and a wake that comes
/// before the sleep is not lost. It leaves the token of `std::thread::park` alone, which any code
/// on the thread can use up.
///
/// Use, move and drop it with no lock held. After it is gone its wakers wake nobody, and they
/// keep nothing that it watched.
///
/// ```
/// use std::{sync::{Arc, atomic::{AtomicBool, Ordering}}, time::Duration};
/// use straumr_base::time::{Clock, Deadline};
/// use straumr_host::{Sleeper, SystemClock};
///
/// let clock: Arc<dyn Clock> = Arc::new(SystemClock);
/// let mut sleeper = Sleeper::alone(straumr_host::BlockingClock::new(Arc::clone(&clock)).unwrap());
/// let (waker, done) = (sleeper.waker(), Arc::new(AtomicBool::new(false)));
/// let does = Arc::clone(&done);
/// std::thread::spawn(move || {
///     does.store(true, Ordering::Release);
///     waker.wake();
/// });
/// let end = Deadline::after(straumr_base::time::now(&*clock), Duration::from_secs(60));
/// loop {
///     sleeper.begin();
///     if done.load(Ordering::Acquire) {
///         break;
///     }
///     assert!(sleeper.sleep(end, None, |()| true).recheck(), "it took too long");
/// }
/// ```
pub struct Sleeper<W: Watched> {
    told: Arc<Told<W>>,
    waker: Waker,
    timer: Timer,
}

struct Told<W> {
    watched: W,
    /// Woken since [`Sleeper::begin`]. A wake can be all that orders what somebody has done
    /// before what this thread sees next, so both sides swap, and several wakes add up.
    mark: AtomicBool,
}

/// What [`Sleeper::sleep`] established about the deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SleepOutcome {
    /// The deadline belongs to another timeline. No sleep took place.
    WrongClock,
    /// The clock showed that the deadline had passed before waiting.
    Expired,
    /// Check the state and clock again. A cap, signal or spurious wake can end the wait.
    Recheck,
}
impl SleepOutcome {
    #[must_use]
    pub fn recheck(self) -> bool {
        self == Self::Recheck
    }
}

thread_local! {
    static CHECKING:std::cell::Cell<*const Signal>=const {std::cell::Cell::new(std::ptr::null())};
}

/// What the wakers hold. A clock may keep one for longer than its sleep.
struct Wakes<W>(Weak<Told<W>>);

impl<W: Watched> Wake for Wakes<W> {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        let Some(told) = self.0.upgrade() else {
            return;
        };
        told.mark.swap(true, Ordering::AcqRel);
        // A synchronous wake from a predicate already owns the lock.
        // Its own mark is rechecked before sleeping. Other sleepers can
        // be notified under the shared lock without reacquiring it.
        if std::ptr::eq(CHECKING.get(), told.watched.changed()) {
            told.watched.changed().notify_all();
            return;
        }
        // A thread that has just looked holds the lock until it sleeps.
        drop(told.watched.lock());
        told.watched.changed().notify_all();
    }
}

impl<W: Watched> Sleeper<W> {
    #[must_use]
    pub fn new(watched: W, clock: BlockingClock) -> Self {
        let told = Arc::new(Told {
            watched,
            mark: AtomicBool::new(false),
        });
        let waker = Waker::from(Arc::new(Wakes(Arc::downgrade(&told))));
        Self {
            told,
            timer: Timer::new(clock, waker.clone()),
            waker,
        }
    }

    /// For whatever else is to end the sleep. Writers must release the
    /// watched lock before waking. The sleep predicate itself can wake inline.
    #[must_use]
    pub fn waker(&self) -> Waker {
        self.waker.clone()
    }

    /// By the clock of this sleeper.
    #[must_use]
    pub fn now(&self) -> straumr_base::time::Reading {
        self.timer.now()
    }

    /// Before a look at anything that may end the sleep, the clock included. A wake from here on
    /// counts, and what came before one that this forgets is there to be seen.
    pub fn begin(&self) {
        self.told.mark.swap(false, Ordering::AcqRel);
    }

    /// Sleep for as long as `stays` holds, which is asked under the lock, until `end` on the
    /// clock, or until `cap` by the time of the system.
    ///
    /// [`SleepOutcome::Expired`] only if the clock says that `end` has passed. That is asked before the sleep and not
    /// behind it, and there is none then. Recheck is a call to look again. It says nothing of why
    /// the sleep has ended, which can be for nothing, or because it was long.
    #[must_use]
    pub fn sleep(
        &mut self,
        end: Deadline,
        cap: Option<SystemWake>,
        mut stays: impl FnMut(&W::State) -> bool,
    ) -> SleepOutcome {
        let wait = self.timer.wait(end);
        if wait == crate::TimerWait::WrongClock {
            return SleepOutcome::WrongClock;
        }
        let Told { watched, mark } = &*self.told;
        let state = watched.lock();
        // Asked behind the lock, which may have taken its time.
        let Some(left) = wait.left(cap) else {
            return SleepOutcome::Expired;
        };
        // real-time: on a clock of another time, the waker ends it.
        let _woken = watched.changed().wait_timeout_while(state, left, |state| {
            struct Restore(*const Signal);
            impl Drop for Restore {
                fn drop(&mut self) {
                    CHECKING.set(self.0);
                }
            }
            let _restore = Restore(CHECKING.replace(watched.changed()));
            !mark.load(Ordering::Acquire) && stays(state) && !mark.load(Ordering::Acquire)
        });
        SleepOutcome::Recheck
    }

    /// No time is waited for any more, and the clock has no sleep of this one.
    pub fn disarm(&mut self) {
        self.timer.disarm();
    }
}

impl<W: Watched> fmt::Debug for Sleeper<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sleeper")
            .field("timer", &self.timer)
            .finish_non_exhaustive()
    }
}

/// Nothing but its wakes ends the sleep of a [`Sleeper::alone`].
#[derive(Default)]
pub struct Alone {
    lock: AloneLock<()>,
    changed: Signal,
}

impl Watched for Alone {
    type State = ();
    fn lock(&self) -> RankedGuard<'_, ()> {
        self.lock.lock()
    }
    fn changed(&self) -> &Signal {
        &self.changed
    }
}

impl fmt::Debug for Alone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Alone").finish_non_exhaustive()
    }
}

impl Sleeper<Alone> {
    /// For a thread that polls something, or that nothing else wakes.
    #[must_use]
    pub fn alone(clock: BlockingClock) -> Self {
        Self::new(Alone::default(), clock)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::{Mutex, mpsc},
        thread,
        time::Duration,
    };
    use straumr_base::time::{Clock, Sleep};
    use straumr_test_wait::{patience, watched};

    const HOUR: Duration = Duration::from_secs(3600);

    /// Moved by hand. It keeps every waker for good, and wakes under its lock.
    #[derive(Clone)]
    struct Hand(Arc<straumr_base::time::TimeSource<Mutex<State>>>);
    type State = (Instant, Vec<Waker>);
    impl Hand {
        fn new() -> Self {
            Self(Arc::new(straumr_base::time::TimeSource::new(Mutex::new((
                Instant::now(),
                Vec::new(),
            )))))
        }
        fn pass(&self, time: Duration) {
            let mut hand = self.0.lock().unwrap();
            hand.0 += time;
            hand.1.iter().for_each(Waker::wake_by_ref);
        }
        fn wakers(&self) -> usize {
            self.0.lock().unwrap().1.len()
        }
    }
    impl Clock for Hand {
        fn base(&self) -> straumr_base::time::TimeBase {
            self.0.base()
        }
        fn now(&self) -> Instant {
            self.0.lock().unwrap().0
        }
        fn sleep_until(&self, at: Instant) -> Sleep {
            let hand = self.clone();
            Box::pin(std::future::poll_fn(move |cx| {
                let mut hand = hand.0.lock().unwrap();
                if hand.0 >= at {
                    return std::task::Poll::Ready(());
                }
                hand.1.push(cx.waker().clone());
                std::task::Poll::Pending
            }))
        }
    }

    /// Fails if `test` hangs.
    fn ends(test: impl FnOnce() + Send + 'static) {
        watched(patience(), test);
    }

    #[test]
    fn a_predicate_can_wake_itself_without_locking_twice() {
        ends(|| {
            let mut sleep = Sleeper::alone(BlockingClock::system());
            let waker = sleep.waker();
            sleep.begin();
            assert_eq!(
                // real-time: Exercise a synchronous self-wake inside the sleeper.
                sleep.sleep(Deadline::Never, None, |_| {
                    waker.wake_by_ref();
                    true
                }),
                SleepOutcome::Recheck
            );
        });
    }
    #[test]
    fn a_wake_before_the_sleep_ends_it_and_one_before_that_does_not() {
        ends(|| {
            let mut sleeper = Sleeper::alone(crate::BlockingClock::system());
            // Whether it would have slept. The state is not asked if it was woken.
            let sleeps = |sleeper: &mut Sleeper<Alone>| {
                let mut asked = false;
                assert!(
                    sleeper
                        // real-time: The predicate returns immediately unless a stored wake bypasses it.
                        .sleep(Deadline::Never, None, |()| {
                            asked = true;
                            false
                        })
                        .recheck()
                );
                asked
            };
            assert!(sleeps(&mut sleeper));
            sleeper.waker().wake();
            // It counts until the next look, and not after.
            assert!(!sleeps(&mut sleeper) && !sleeps(&mut sleeper));
            sleeper.begin();
            assert!(sleeps(&mut sleeper));
        });
    }

    /// What `park` of the standard library has for the thread is not touched.
    #[test]
    fn the_token_of_the_thread_is_left_alone() {
        ends(|| {
            let mut sleeper = Sleeper::alone(crate::BlockingClock::system());
            thread::current().unpark();
            sleeper.waker().wake();
            // real-time: The predicate returns immediately unless a stored wake bypasses it.
            assert!(sleeper.sleep(Deadline::Never, None, |()| true).recheck());
            thread::park();
        });
    }

    #[test]
    fn a_cap_that_has_passed_is_no_end() {
        let hand = Hand::new();
        let mut sleeper =
            Sleeper::alone(crate::BlockingClock::new(Arc::new(hand.clone())).unwrap());
        let end = Deadline::after(sleeper.now(), HOUR);
        assert!(
            sleeper
                // real-time: Exercise an already elapsed host cap.
                .sleep(end, Some(SystemWake::at(Instant::now())), |()| true)
                .recheck()
        );
        hand.pass(HOUR);
        assert!(!sleeper.sleep(end, None, |()| true).recheck());
    }

    #[test]
    fn a_clock_that_moves_wakes_who_sleeps() {
        ends(|| {
            let hand = Hand::new();
            let mut sleeper =
                Sleeper::alone(crate::BlockingClock::new(Arc::new(hand.clone())).unwrap());
            let end = Deadline::after(sleeper.now(), HOUR);
            let (asleep, sleeps) = mpsc::channel();
            let moving = thread::spawn(move || {
                // Told under the lock, which the wake needs and only the sleep gives back.
                sleeps.recv().unwrap();
                hand.pass(HOUR);
            });
            sleeper.begin();
            assert!(
                sleeper
                    // real-time: The other thread advances the manual clock after registration.
                    .sleep(end, None, |()| {
                        let _told = asleep.send(());
                        true
                    })
                    .recheck()
            );
            sleeper.begin();
            assert!(!sleeper.sleep(end, None, |()| true).recheck());
            moving.join().unwrap();
        });
    }

    #[derive(Default)]
    struct Count {
        lock: AloneLock<u32>,
        changed: Signal,
    }
    impl Watched for Count {
        type State = u32;
        fn lock(&self) -> RankedGuard<'_, u32> {
            self.lock.lock()
        }
        fn changed(&self) -> &Signal {
            &self.changed
        }
    }

    #[test]
    fn a_change_ends_a_sleep_and_each_sleeper_has_its_own_wake() {
        ends(|| {
            let count = Arc::<Count>::default();
            let (tells, told) = mpsc::channel();
            let sleeps = |name: &'static str| {
                let mut sleeper = Sleeper::new(Arc::clone(&count), crate::BlockingClock::system());
                let (waker, tells) = (sleeper.waker(), tells.clone());
                let thread = thread::spawn(move || {
                    let mut asleep = false;
                    assert!(
                        sleeper
                            // real-time: Check that a state change wakes the blocked thread.
                            .sleep(Deadline::Never, None, |n| {
                                if !std::mem::replace(&mut asleep, true) {
                                    tells.send((name, None)).unwrap();
                                }
                                *n == 0
                            })
                            .recheck()
                    );
                    let seen = *sleeper.told.watched.lock();
                    tells.send((name, Some(seen))).unwrap();
                });
                (thread, waker)
            };
            let ((first, waker), (second, _)) = (sleeps("first"), sleeps("second"));
            let mut asleep = [told.recv().unwrap(), told.recv().unwrap()];
            asleep.sort_unstable();
            assert_eq!(asleep, [("first", None), ("second", None)]);
            waker.wake();
            assert_eq!(told.recv().unwrap(), ("first", Some(0)));
            // The other was notified as well, and that was not for it.
            *count.lock() = 1;
            count.changed().notify_all();
            assert_eq!(told.recv().unwrap(), ("second", Some(1)));
            first.join().unwrap();
            second.join().unwrap();
        });
    }

    /// The clock here never lets go of a waker.
    #[test]
    fn a_waker_that_is_left_over_keeps_nothing() {
        let hand = Hand::new();
        let count = Arc::<Count>::default();
        let mut sleeper = Sleeper::new(
            Arc::clone(&count),
            crate::BlockingClock::new(Arc::new(hand.clone())).unwrap(),
        );
        let end = Deadline::after(sleeper.now(), HOUR);
        assert!(sleeper.sleep(end, None, |_| false).recheck());
        assert_eq!(hand.wakers(), 1);
        drop(sleeper);
        assert_eq!(Arc::strong_count(&count), 1);
        hand.pass(HOUR);
    }

    /// As with a future that is woken from elsewhere just as this thread looks again: what was
    /// done before the wake is seen, or the sleep ends.
    #[test]
    fn whatever_was_done_before_a_wake_is_seen() {
        ends(|| {
            let done = Arc::new(AtomicBool::new(false));
            let mut sleeper = Sleeper::alone(crate::BlockingClock::system());
            for _ in 0..500 {
                done.store(false, Ordering::Relaxed);
                let (sets, waker) = (Arc::clone(&done), sleeper.waker());
                let sets = thread::spawn(move || {
                    // The wake alone tells of it.
                    sets.store(true, Ordering::Relaxed);
                    waker.wake();
                });
                loop {
                    sleeper.begin();
                    if done.load(Ordering::Relaxed) {
                        break;
                    }
                    // real-time: The predicate returns immediately unless a stored wake bypasses it.
                    assert!(sleeper.sleep(Deadline::Never, None, |()| true).recheck());
                }
                sets.join().unwrap();
            }
        });
    }
}
