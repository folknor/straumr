//! How a thread that sleeps on something of its own hears that a time is up.
use std::{
    fmt,
    task::{Context, Waker},
    time::{Duration, Instant},
};
use straumr_base::nothing_locked;
use straumr_base::time::{Alarm, Clock, Deadline, Reading, TimeBase, wait_step};

/// A clock whose timers progress independently of the thread being blocked.
/// Clocks that depend on a runtime making progress cannot be used here.
#[derive(Clone)]
pub struct BlockingClock(straumr_base::Shared<dyn Clock>);
impl BlockingClock {
    /// Whether this clock can advance while the calling thread is blocked.
    #[must_use]
    pub fn supports(clock: &dyn Clock) -> bool {
        !TimeBase::of(clock).needs_runtime()
    }
    #[must_use]
    pub fn new(clock: impl Into<straumr_base::Shared<dyn Clock>>) -> Option<Self> {
        let clock = clock.into();
        Self::supports(clock.as_ref()).then_some(Self(clock))
    }
    /// The clock itself, for what takes any.
    #[must_use]
    pub fn into_inner(self) -> straumr_base::Shared<dyn Clock> {
        self.0
    }
    /// The system clock always advances independently.
    #[must_use]
    pub fn system() -> Self {
        Self(crate::SystemClock::shared().clone())
    }

    /// Borrow the handle for a driver that also works with runtime clocks.
    #[must_use]
    pub fn clock(&self) -> &straumr_base::Shared<dyn Clock> {
        &self.0
    }

    /// A finite deadline belongs to the time source that produced its reading.
    /// An unbounded wait can be used with any source.
    #[must_use]
    pub fn accepts(&self, end: Deadline) -> bool {
        belongs(end, TimeBase::of(self.0.as_ref()))
    }
}

pub(crate) fn belongs(end: Deadline, base: TimeBase) -> bool {
    match end {
        Deadline::Never => true,
        Deadline::At(at) => at.base() == base,
    }
}
/// An absolute wake on the operating system's monotonic clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SystemWake(Instant);
impl SystemWake {
    pub fn after(span: Duration) -> Self {
        Self(
            Reading::system()
                .saturating_add(span)
                .on(TimeBase::System)
                .expect("system timeline"),
        )
    }
    pub fn instant(self) -> Instant {
        self.0
    }
    #[must_use]
    pub fn at(system: Instant) -> Self {
        Self(system)
    }
}

/// Bounds the wait of a thread in a poll of the system's or the like by a [`Clock`]. A thread
/// that waits on a condition variable, or for a waker alone, has a [`Sleeper`](crate::Sleeper).
///
/// A clock that [keeps the system's time](straumr_base::time::keeps_system_time) costs no timer: the thread
/// waits with a timeout. For any other one a sleep is armed whose waker has to end the wait.
/// It can do so before the wait begins, so it leaves a mark that the thread looks at under
/// the lock of whatever it waits on, or rings something that stays rung.
///
/// Use, move and drop it with no lock held that the waker takes: a clock can wake under a lock
/// of its own.
///
/// ```
/// use std::{sync::Arc, task::Waker, time::Duration};
/// use straumr_base::time::Deadline;
/// use straumr_host::{SystemClock, Timer};
///
/// let clock = Arc::new(SystemClock);
/// let end = Deadline::after(straumr_base::time::now(&*clock), Duration::from_millis(1));
/// // It has nothing to wake on this clock.
/// let mut timer = Timer::new(straumr_host::BlockingClock::new(clock).unwrap(), Waker::noop().clone());
/// while let Some(left) = timer.wait(end).left(None) {
///     std::thread::sleep(left);
/// }
/// ```
pub struct Timer {
    alarm: Alarm,
    waker: Waker,
}

/// What ends the wait of a thread, apart from what it waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum TimerWait {
    /// The deadline belongs to another timeline. No wait was armed.
    WrongClock,
    /// Nothing is to be waited for: the time is up.
    Expired,
    /// The thread itself, at this time of the system's. There can be more left then.
    Until(SystemWake),
    /// The waker, or nothing if there is no end.
    Signalled,
}

impl TimerWait {
    /// How long to wait now, a day at most, and no longer than until `cap` by the time of
    /// the system. `None` on expiry or a clock mismatch. Ask again after a wait that ended for nothing.
    #[must_use]
    pub fn left(self, cap: Option<SystemWake>) -> Option<Duration> {
        let end = match self {
            Self::WrongClock | Self::Expired => return None,
            Self::Until(end) => Some(end),
            Self::Signalled => None,
        };
        let left = end.into_iter().chain(cap).min().map(|end| {
            // real-time: both are.
            end.0.saturating_duration_since(Instant::now())
        });
        Some(wait_step(left.unwrap_or(straumr_base::time::MAX_WAIT)))
    }
}

impl Timer {
    #[must_use]
    pub fn new(clock: BlockingClock, waker: Waker) -> Self {
        Self {
            alarm: Alarm::off(clock.0),
            waker,
        }
    }

    #[must_use]
    pub fn now(&self) -> Reading {
        self.alarm.reading()
    }

    /// Get ready for a wait until `end`, on the clock of this timer. Once it is over, ask
    /// again.
    pub fn wait(&mut self, end: Deadline) -> TimerWait {
        nothing_locked();
        if end == Deadline::Never {
            // No clock is asked for that.
            self.disarm();
            return TimerWait::Signalled;
        }
        let clock = self.alarm.cutoff().clock();
        let base = TimeBase::of(clock.as_ref());
        if !belongs(end, base) {
            self.disarm();
            return TimerWait::WrongClock;
        }
        if base == TimeBase::System {
            let now = straumr_base::time::now(clock.as_ref());
            if end.passed(now).expect("one timer clock") {
                return TimerWait::Expired;
            }
            return TimerWait::Until(SystemWake::at(
                end.wake(now)
                    .expect("one timer clock")
                    .expect("finite deadline")
                    .on(TimeBase::System)
                    .expect("system timeline"),
            ));
        }
        self.alarm.set(end);
        let polled = self.alarm.poll(&mut Context::from_waker(&self.waker));
        if polled.is_ready() {
            TimerWait::Expired
        } else {
            TimerWait::Signalled
        }
    }

    /// Nothing is waited for any more.
    pub fn disarm(&mut self) {
        self.alarm.disarm();
    }
}

impl fmt::Debug for Timer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Timer")
            .field("alarm", &self.alarm)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SystemClock;
    use std::sync::Arc;
    use std::{
        sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        task::Wake,
    };
    use straumr_base::time::{MAX_WAIT, Sleep, TimeSource};

    const HOUR: Duration = Duration::from_secs(3600);

    #[derive(Default)]
    struct Woken(AtomicUsize);
    impl Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The system's time, and no sleep may be asked of it.
    struct Unarmed;
    impl Clock for Unarmed {
        fn base(&self) -> TimeBase {
            TimeBase::System
        }
        fn now(&self) -> Instant {
            Instant::now()
        }
        fn sleep_until(&self, _: Instant) -> Sleep {
            panic!("the thread can wait by itself")
        }
    }

    /// Its sleeps are over once polled with the time that was set.
    struct Hand(Arc<TimeSource<Mutex<Instant>>>);
    impl Clock for Hand {
        fn base(&self) -> TimeBase {
            self.0.base()
        }
        fn now(&self) -> Instant {
            *self.0.lock().unwrap()
        }
        fn sleep_until(&self, at: Instant) -> Sleep {
            let time = Arc::clone(&self.0);
            Box::pin(std::future::poll_fn(move |cx| {
                if *time.lock().unwrap() >= at {
                    return std::task::Poll::Ready(());
                }
                // Whoever wakes too often is right.
                cx.waker().wake_by_ref();
                std::task::Poll::Pending
            }))
        }
    }

    #[test]
    fn a_deadline_belongs_to_its_source_even_at_the_same_instant() {
        let source = Arc::new(TimeSource::new(Mutex::new(Instant::now())));
        let clock = BlockingClock::new(Arc::new(Hand(Arc::clone(&source)))).unwrap();
        let mut timer = Timer::new(clock.clone(), Waker::noop().clone());
        let at = *source.lock().unwrap();
        let foreign = Deadline::At(TimeSource::new(()).base().reading(at));
        assert!(!clock.accepts(foreign));
        assert!(clock.accepts(Deadline::Never));
        assert!(clock.accepts(Deadline::At(source.base().reading(at))));
        assert_eq!(timer.wait(foreign), TimerWait::WrongClock);
        let mut sleeper = crate::Sleeper::alone(BlockingClock::system());
        assert_eq!(
            sleeper.sleep(foreign, None, |()| panic!()),
            crate::SleepOutcome::WrongClock
        );
        let runtime = Hand(Arc::new(TimeSource::runtime(Mutex::new(at))));
        assert!(BlockingClock::new(Arc::new(runtime)).is_none());
    }

    #[test]
    fn the_time_of_the_system_arms_nothing() {
        let mut timer = Timer::new(
            crate::BlockingClock::new(Arc::new(Unarmed)).unwrap(),
            Waker::noop().clone(),
        );
        let now = timer.now();
        assert_eq!(timer.wait(Deadline::Never), TimerWait::Signalled);
        assert_eq!(timer.wait(Deadline::At(now)), TimerWait::Expired);
        let end = now + HOUR;
        let wait = timer.wait(Deadline::At(end));
        assert_eq!(
            wait,
            TimerWait::Until(SystemWake::at(
                end.on(TimeBase::System).expect("system timeline")
            ))
        );
        let left = wait.left(None).unwrap();
        assert!(left <= HOUR && left > HOUR / 2);
        let far = timer.wait(Deadline::after(now, MAX_WAIT * 3));
        assert!(matches!(far, TimerWait::Until(at) if at.0 <= Instant::now() + MAX_WAIT));
        assert!(straumr_base::time::keeps_system_time(&SystemClock));
    }

    #[test]
    fn another_clock_wakes_the_thread() {
        let time = Arc::new(TimeSource::new(Mutex::new(Instant::now())));

        let woken = Arc::new(Woken::default());
        let clock = Arc::new(Hand(Arc::clone(&time)));
        let mut timer = Timer::new(
            crate::BlockingClock::new(clock).unwrap(),
            Arc::clone(&woken).into(),
        );
        assert_eq!(timer.wait(Deadline::Never), TimerWait::Signalled);
        assert_eq!(woken.0.load(Ordering::Relaxed), 0);
        let start = timer.now();
        let end = Deadline::after(start, HOUR);
        assert_eq!(timer.wait(end), TimerWait::Signalled);
        assert_eq!(woken.0.load(Ordering::Relaxed), 1);
        *time.lock().unwrap() += HOUR;
        assert_eq!(timer.wait(end), TimerWait::Expired);
        assert_eq!(timer.now(), start + HOUR);
    }

    #[test]
    fn a_cap_of_the_systems_counts_beside_the_clock() {
        let now = Instant::now();
        let soon = Some(SystemWake::at(now + HOUR));
        assert_eq!(TimerWait::Expired.left(soon), None);
        assert_eq!(TimerWait::Signalled.left(None), Some(MAX_WAIT));
        assert_eq!(
            TimerWait::Signalled.left(Some(SystemWake::at(now))),
            Some(Duration::ZERO)
        );
        assert!(TimerWait::Signalled.left(soon).unwrap() <= HOUR);
        assert!(
            TimerWait::Until(SystemWake::at(now + HOUR * 2))
                .left(soon)
                .unwrap()
                <= HOUR
        );
        assert_eq!(
            TimerWait::Until(SystemWake::at(now)).left(soon),
            Some(Duration::ZERO)
        );
    }
}
