//! Clocks, and deadlines that carry theirs.
use crate::time::{Deadline, Reading, Remaining, TimeBase, Timeout, UnixSecond, UnixTime};
use std::{
    fmt,
    future::{Future, poll_fn},
    pin::{Pin, pin},
    sync::Arc,
    task::{Context, Poll, ready},
    time::Instant,
};

/// A timer of a [`Clock`].
pub type Sleep = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Monotonic timestamps, and wakeups on the same time.
///
/// An instance has one time, whatever thread asks. Async sleeps may depend
/// on an executor. A blocking wait additionally requires `straumr_host::BlockingClock`.
pub trait Clock: Send + Sync {
    /// Return the base of the source being sampled. Forward it unchanged through
    /// wrappers, and give independently moving state its own [crate::time::TimeSource].
    /// A runtime clock cannot drive blocking waits.
    fn base(&self) -> TimeBase;

    /// A nondecreasing timestamp.
    fn now(&self) -> Instant;

    /// Ends when [`now`](Self::now) reaches `at`, which is no more than
    /// [`MAX_WAIT`](crate::time::MAX_WAIT) ahead. It can be dropped early.
    ///
    /// For a whole deadline use [`Cutoff::wait`], [`Cutoff::race`] or an
    /// [`Alarm`]. They split distant waits into steps the timer can handle.
    fn sleep_until(&self, at: Instant) -> Sleep;
}

/// Read [`Clock::now`] with the debug check that no lock is held.
#[must_use]
#[track_caller]
pub fn now(clock: &dyn Clock) -> Reading {
    crate::ambient::foreign(|| clock.base().reading(clock.now()))
}

/// Ask [`crate::time::keeps_system_time`] with the same check as [`now`].
#[must_use]
#[track_caller]
pub fn keeps_system_time(clock: &dyn Clock) -> bool {
    TimeBase::of(clock) == TimeBase::System
}

/// Read [`WallClock::unix`] with the same check as [`now`]. A clock that says a time before 1970
/// does not know the time, so that is `None` as well.
#[must_use]
#[track_caller]
pub fn unix(clock: &dyn WallClock) -> Option<UnixTime> {
    crate::ambient::foreign(|| clock.unix()).filter(|time| time.second() >= UnixSecond::EPOCH)
}

/// Whether the two clocks report interchangeable readings on the same timeline.
#[must_use]
pub fn same_time(one: &crate::Shared<dyn Clock>, other: &crate::Shared<dyn Clock>) -> bool {
    TimeBase::of(one.as_ref()) == TimeBase::of(other.as_ref())
}

/// The time by the calendar, for certificates, dates in messages and the like. It can
/// be set, so nothing is measured by it.
///
/// ```
/// use straumr_base::time::{UnixSecond, UnixTime, WallClock};
///
/// struct Fixed;
/// impl WallClock for Fixed {
///     fn unix(&self) -> Option<UnixTime> {
///         Some(UnixSecond::new(784_111_777).into())
///     }
/// }
/// assert_eq!(Fixed.unix().unwrap().second().get(), 784_111_777);
/// ```
pub trait WallClock: Send + Sync {
    /// The time in UTC. `None` if there is no time to be had, and one before 1970 is taken for
    /// that. What this means is for whoever asks: a certificate is refused, and a
    /// server adds no date to its responses.
    fn unix(&self) -> Option<UnixTime>;
}

impl<C: Clock + 'static> From<Arc<C>> for crate::Shared<dyn Clock> {
    fn from(clock: Arc<C>) -> Self {
        Self::new(clock)
    }
}
// shared: Convert an already erased clock.
impl From<Arc<dyn Clock>> for crate::Shared<dyn Clock> {
    fn from(clock: Arc<dyn Clock>) -> Self {
        Self::new(clock)
    }
}
impl<C: WallClock + 'static> From<Arc<C>> for crate::Shared<dyn WallClock> {
    fn from(clock: Arc<C>) -> Self {
        Self::new(clock)
    }
}
// shared: Convert an already erased clock.
impl From<Arc<dyn WallClock>> for crate::Shared<dyn WallClock> {
    fn from(clock: Arc<dyn WallClock>) -> Self {
        Self::new(clock)
    }
}

/// A deadline and the clock it is judged by. Derive it from a timeout.
/// Timestamp-fed drivers alone should use [`Cutoff::from_engine`] or
/// [`Alarm::set`], which require a deadline on the supplied clock.
///
/// ```
/// use std::{sync::Arc, time::{Duration, Instant}};
/// use straumr_base::time::{Clock, Cutoff, Remaining, Sleep, TimeBase, TimeSource, Timeout};
///
/// struct Stopped(TimeSource<Instant>);
/// impl Clock for Stopped {
///     fn base(&self) -> TimeBase { self.0.base() }
///     fn now(&self) -> Instant {
///         *self.0
///     }
///     fn sleep_until(&self, _: Instant) -> Sleep {
///         Box::pin(std::future::pending())
///     }
/// }
///
/// let clock = Arc::new(Stopped(TimeSource::new(Instant::now())));
/// let all = Cutoff::after(clock, Duration::from_secs(4));
/// assert_eq!(all.within(Timeout::Off).left(), Remaining::For(Duration::from_secs(4)));
/// assert_eq!(all.within(Duration::from_secs(1)).left(), Remaining::For(Duration::from_secs(1)));
/// assert_eq!(all.share(std::num::NonZeroU32::new(2).unwrap()).left(), Remaining::For(Duration::from_secs(2)));
/// assert!(all.within(Duration::ZERO).expired());
/// ```
#[derive(Clone)]
pub struct Cutoff {
    end: Deadline,
    clock: crate::Shared<dyn Clock>,
}

/// Whose end a [capped](Cutoff::cap) cutoff has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CutoffSource {
    /// That of the cutoff there was.
    Outer,
    /// That of the timeout that was added. Also when both end at once, or neither ever does.
    Added,
}

impl fmt::Debug for Cutoff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cutoff")
            .field("end", &self.end)
            .finish_non_exhaustive()
    }
}

impl Cutoff {
    /// `timeout` from now, as [`Deadline::after`].
    #[must_use]
    pub fn after(clock: impl Into<crate::Shared<dyn Clock>>, timeout: impl Into<Timeout>) -> Self {
        let clock = clock.into();
        // A timeout that is off needs no reading.
        let end = match timeout.into() {
            Timeout::Off => Deadline::Never,
            Timeout::After(timeout) => Deadline::after(now(&*clock), timeout),
        };
        Self { end, clock }
    }

    /// An end that was found before, on this clock. Unlike the time that was left of it, it
    /// does not move with a second reading.
    #[must_use]
    pub fn from_engine(clock: impl Into<crate::Shared<dyn Clock>>, end: Deadline) -> Self {
        let clock = clock.into();
        end.check(clock.as_ref());
        Self { end, clock }
    }

    #[must_use]
    /// Project a wait onto a transport clock. The source is sampled first, so
    /// a pause between readings can extend the wait. Independent clocks must
    /// advance at comparable rates. Only a shared time base preserves the instant.
    pub fn project(&self, clock: &crate::Shared<dyn Clock>) -> Self {
        let end = if let Deadline::At(at) = self.end
            && !same_time(&self.clock, clock)
        {
            let left = at
                .saturating_duration_since(now(self.clock.as_ref()))
                .expect("cutoff owns its clock");
            Deadline::after_finite(now(clock.as_ref()), left)
        } else {
            self.end
        };
        Self {
            clock: clock.clone(),
            end,
        }
    }

    #[must_use]
    pub fn clock(&self) -> &crate::Shared<dyn Clock> {
        &self.clock
    }

    /// For a state machine that is given the time of this same clock.
    #[must_use]
    pub fn end(&self) -> Deadline {
        self.end
    }

    #[must_use]
    pub fn expired(&self) -> bool {
        self.end != Deadline::Never && self.end.passed(now(&*self.clock)).expect("one timer clock")
    }

    pub fn left(&self) -> Remaining {
        if self.end == Deadline::Never {
            return Remaining::Unlimited;
        }
        self.end.left(now(&*self.clock)).expect("one timer clock")
    }

    /// This, or `timeout` from now unless this ends before it, and which of them it is.
    #[must_use]
    pub fn cap(&self, timeout: impl Into<Timeout>) -> (Self, CutoffSource) {
        let (_, end, source) = self.cap_at(timeout.into());
        (end, source)
    }

    /// Like [`Self::cap`], retaining the added budget before capping it.
    /// Both ends use the same reading, even on a clock that advances at every call.
    #[must_use]
    pub fn cap_with_budget(&self, timeout: impl Into<Timeout>) -> (Self, Self, CutoffSource) {
        let (added, end, source) = self.cap_at(timeout.into());
        (
            Self {
                end: added,
                clock: self.clock.clone(),
            },
            end,
            source,
        )
    }

    fn cap_at(&self, timeout: Timeout) -> (Deadline, Self, CutoffSource) {
        let added = Self::after(self.clock.clone(), timeout);
        if added.end <= self.end {
            (added.end, added, CutoffSource::Added)
        } else {
            (added.end, self.clone(), CutoffSource::Outer)
        }
    }

    /// This, or `timeout` from now if that is first.
    #[must_use]
    pub fn within(&self, timeout: impl Into<Timeout>) -> Self {
        self.cap(timeout).0
    }

    /// The first of `count` equal parts of the time left.
    #[must_use]
    pub fn share(&self, count: std::num::NonZeroU32) -> Self {
        if self.end == Deadline::Never {
            return self.clone();
        }
        self.share_at(now(&*self.clock), count)
            .expect("cutoff owns its clock")
    }

    /// Divide at a reading from this cutoff's clock, shared with the route planner.
    pub fn share_at(&self, reading: Reading, count: std::num::NonZeroU32) -> Option<Self> {
        Some(Self {
            end: self.end.share(reading, count)?,
            clock: self.clock.clone(),
        })
    }

    #[must_use]
    pub fn alarm(&self) -> Alarm {
        Alarm {
            cutoff: self.clone(),
            armed: None,
        }
    }

    /// Waits for the end, forever if there is none.
    pub async fn wait(&self) {
        let mut alarm = self.alarm();
        poll_fn(|cx| alarm.poll(cx)).await;
    }

    /// Runs `work` until the end. Once the time is up it is neither started
    /// nor polled, and a success that came too late is `late`.
    ///
    /// # Errors
    ///
    /// `late`, or that of `work`.
    pub async fn race<T, E>(
        &self,
        work: impl Future<Output = Result<T, E>>,
        late: E,
    ) -> Result<T, E> {
        let mut work = pin!(work);
        let mut alarm = self.alarm();
        let done = poll_fn(|cx| {
            if alarm.poll(cx).is_ready() {
                return Poll::Ready(None);
            }
            let done = ready!(work.as_mut().poll(cx));
            // The time can run out during the poll that ends the work.
            Poll::Ready(if done.is_ok() && self.expired() {
                None
            } else {
                Some(done)
            })
        })
        .await;
        done.unwrap_or(Err(late))
    }
}

/// The timer behind every wait for a [`Cutoff`]. It is armed no more than
/// [`MAX_WAIT`](crate::time::MAX_WAIT) ahead, so it can wake before the end.
pub struct Alarm {
    cutoff: Cutoff,
    armed: Option<Arm>,
}

/// One bounded clock sleep. Readiness proves the target was reached under
/// [`Clock::sleep_until`]'s contract. A driver can also observe passage by
/// sampling its clock, even when the sleep has yet to wake.
pub struct Arm {
    at: Reading,
    sleep: Option<Sleep>,
}
impl Arm {
    /// Retire an active sleep in the calling driver's panic boundary.
    /// Ordinary drop contains destructor failures during cancellation or unwind.
    pub fn retire(mut self) {
        crate::ambient::foreign(|| drop(self.sleep.take()));
    }

    /// Arm one step from a reading on this clock. An infinite deadline or a
    /// reading on a different timeline has no step here.
    pub fn new(clock: &dyn Clock, end: Deadline, reading: Reading) -> Option<Self> {
        reading.on(TimeBase::of(clock))?;
        let Deadline::At(at) = end.wake(reading)? else {
            return None;
        };
        let sleep = crate::ambient::foreign(|| clock.sleep_until(at.at));
        Some(Self {
            at,
            sleep: Some(sleep),
        })
    }
    pub fn target(&self) -> Reading {
        self.at
    }
    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        crate::ambient::foreign(|| self.sleep.as_mut().expect("armed").as_mut().poll(cx))
    }
}
impl Drop for Arm {
    fn drop(&mut self) {
        crate::panics::discard(self.sleep.take());
    }
}

impl Alarm {
    /// Start with no timer armed and retain the clock for future waits.
    #[must_use]
    pub fn off(clock: impl Into<crate::Shared<dyn Clock>>) -> Self {
        Cutoff::from_engine(clock, Deadline::Never).alarm()
    }
    /// A reading on the clock that drives this alarm.
    #[must_use]
    pub fn reading(&self) -> Reading {
        now(self.cutoff.clock.as_ref())
    }

    /// Retire any outstanding sleep without changing the clock.
    pub fn disarm(&mut self) {
        self.set(Deadline::Never);
    }

    /// Wait until the given deadline. An earlier wake can be reused when
    /// a deadline moves later. Use [disarm](Self::disarm) to cancel the wait.
    pub fn poll_until(&mut self, cx: &mut Context<'_>, end: Deadline) -> Poll<()> {
        end.check(self.cutoff.clock.as_ref());
        // Keep an earlier wake while a moving deadline recedes.
        if end < self.cutoff.end {
            self.set(end);
        }
        loop {
            ready!(self.poll(cx));
            if self.cutoff.end == end {
                return Poll::Ready(());
            }
            self.set(end);
        }
    }

    #[must_use]
    pub fn cutoff(&self) -> &Cutoff {
        &self.cutoff
    }

    /// Moves the end, for a driver that works out its deadlines from the time
    /// of this alarm's own clock. One of another clock means nothing here.
    pub fn set(&mut self, end: Deadline) {
        end.check(self.cutoff.clock.as_ref());
        if self.cutoff.end != end {
            self.cutoff.end = end;
            self.armed = None;
        }
    }

    /// Ready once the end has passed. Ready also leaves the alarm unarmed.
    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let Cutoff { end, clock } = &self.cutoff;
        if *end == Deadline::Never {
            return Poll::Pending;
        }
        let now = now(&**clock);
        if end.passed(now).expect("one timer clock") {
            self.armed = None;
            return Poll::Ready(());
        }
        if self.armed.is_none() {
            self.armed = Arm::new(clock.as_ref(), *end, now);
        }
        let Some(arm) = &mut self.armed else {
            return Poll::Pending;
        };
        // A timer can lag the clock, and even making or polling it can
        // spend the remaining time. Never wait for a late wakeup.
        if arm.poll(cx).is_ready() {
            let last = *end == Deadline::At(arm.target());
            self.armed = None;
            if last {
                return Poll::Ready(());
            }
            // One step per poll so immediately ready sleeps cannot starve work.
            if !end
                .passed(crate::time::now(clock.as_ref()))
                .expect("one timer clock")
            {
                crate::time::repoll(cx.waker());
            }
        }
        if end
            .passed(crate::time::now(clock.as_ref()))
            .expect("one timer clock")
        {
            self.armed = None;
            return Poll::Ready(());
        }
        Poll::Pending
    }
}

impl fmt::Debug for Alarm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Alarm")
            .field("end", &self.cutoff.end)
            .field("armed", &self.armed.as_ref().map(|armed| armed.at))
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::MAX_WAIT;
    use futures_lite::future::{block_on, poll_once, ready};
    use std::{sync::Mutex, time::Duration};

    const HOUR: Duration = Duration::from_secs(3600);

    #[test]
    fn a_clock_before_1970_knows_no_time() {
        struct At(i64);
        impl WallClock for At {
            fn unix(&self) -> Option<UnixTime> {
                Some(UnixSecond::new(self.0).into())
            }
        }
        for (second, known) in [(i64::MIN, false), (-1, false), (0, true), (i64::MAX, true)] {
            assert_eq!(unix(&At(second)).is_some(), known, "{second}");
        }
    }

    /// Every sleep is ready at once and moves the time by what it was armed
    /// for, plus `late`.
    struct Leaping {
        now: crate::time::TimeSource<Mutex<Instant>>,
        armed: Mutex<Vec<Duration>>,
        late: Duration,
    }
    impl Clock for Leaping {
        fn base(&self) -> crate::time::TimeBase {
            self.now.base()
        }
        fn now(&self) -> Instant {
            *self.now.lock().unwrap()
        }
        fn sleep_until(&self, at: Instant) -> Sleep {
            let mut now = self.now.lock().unwrap();
            self.armed.lock().unwrap().push(at - *now);
            *now = at + self.late;
            Box::pin(ready(()))
        }
    }
    fn leaping(late: Duration) -> Arc<Leaping> {
        Arc::new(Leaping {
            now: crate::time::TimeSource::new(Mutex::new(Instant::now())),
            armed: Mutex::default(),
            late,
        })
    }

    /// Moved by hand. Its sleeps never end.
    struct Manual(crate::time::TimeSource<Mutex<Instant>>);
    impl Clock for Manual {
        fn base(&self) -> crate::time::TimeBase {
            self.0.base()
        }
        fn now(&self) -> Instant {
            *self.0.lock().unwrap()
        }
        fn sleep_until(&self, _: Instant) -> Sleep {
            Box::pin(std::future::pending())
        }
    }

    const CHILD: straumr_test_wait::child::Case<'static> =
        straumr_test_wait::child::Case::new("time::clock::tests::clock_unwinds", "");

    #[test]
    fn the_last_clock_reference_survives_a_panicking_sample() {
        let mut command = CHILD.command();
        command.ignored();
        command.run();
    }

    #[test]
    #[ignore = "a second panic would abort the process"]
    fn clock_unwinds() {
        let Some(entered) = CHILD.enter() else { return };
        struct Broken {
            _payload: straumr_test_wait::hostile::Payload,
        }
        impl Clock for Broken {
            fn base(&self) -> TimeBase {
                TimeBase::System
            }
            fn now(&self) -> Instant {
                panic!("sample")
            }
            fn sleep_until(&self, _: Instant) -> Sleep {
                unreachable!()
            }
        }
        let (payload, drops) = straumr_test_wait::hostile::Payload::counted();
        let panic = std::panic::catch_unwind(move || {
            drop(Cutoff::after(Arc::new(Broken { _payload: payload }), HOUR));
        })
        .unwrap_err();
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"sample"));
        assert_eq!(drops.count(), 1);
        entered.complete();
    }

    #[test]
    fn equal_coordinates_require_projection_between_independent_clocks() {
        use std::panic::{AssertUnwindSafe, catch_unwind};
        let at = Instant::now();
        let make = || -> crate::Shared<dyn Clock> {
            Arc::new(Manual(crate::time::TimeSource::new(Mutex::new(at)))).into()
        };
        let (one, two) = (make(), make());
        assert!(!same_time(&one, &two));
        let (a, b) = (now(one.as_ref()), now(two.as_ref()));
        assert_eq!(a.partial_cmp(&b), None);
        assert_eq!(a - b, None);
        assert_eq!(b.checked_duration_since(a), None);
        assert_eq!(b.on(one.base()), None);
        assert_eq!(a - (a + HOUR), Some(Duration::ZERO));
        assert_eq!((a + HOUR) - a, Some(HOUR));
        let end = Deadline::At(a);
        let other = Deadline::At(b);
        assert_eq!(end.partial_cmp(&other), None);
        assert_eq!(end.earlier(other), None);
        assert_eq!(end.later(other), None);
        assert_eq!(end.left(b), None);
        assert_eq!(end.passed(b), None);
        assert_eq!(end.step(b), None);
        assert_eq!(end.share(b, std::num::NonZeroU32::MIN), None);
        assert_eq!(end.wake(b), None);
        assert!(Arm::new(one.as_ref(), end, b).is_none());
        assert!(Arm::new(two.as_ref(), end, b).is_none());
        assert_eq!(Deadline::Never.left(b), Some(Remaining::Unlimited));
        let limit = Cutoff::after(one, HOUR);
        let other = limit.project(&two);
        assert_eq!(other.left(), crate::time::Remaining::For(HOUR));
        assert_ne!(limit.end(), other.end());
        let mut alarm = Alarm::off(two.clone());
        assert!(catch_unwind(AssertUnwindSafe(|| alarm.set(limit.end()))).is_err());
        assert!(catch_unwind(AssertUnwindSafe(|| Cutoff::from_engine(two, limit.end()))).is_err());
        alarm.set(other.end());
    }

    #[test]
    fn a_wait_ends_on_the_clock_even_if_the_timer_lags() {
        let clock = Arc::new(Manual(crate::time::TimeSource::new(Mutex::new(
            Instant::now(),
        ))));
        let end = Cutoff::after(Arc::<Manual>::clone(&clock), HOUR);
        block_on(async {
            let mut wait = pin!(end.wait());
            assert!(poll_once(&mut wait).await.is_none());
            *clock.0.lock().unwrap() += HOUR;
            assert_eq!(poll_once(&mut wait).await, Some(()));
            assert_eq!(poll_once(end.wait()).await, Some(()));
        });
    }

    #[test]
    fn an_expired_race_neither_polls_nor_arms() {
        let clock = leaping(Duration::ZERO);
        let none = Cutoff::after(Arc::<Leaping>::clone(&clock), Duration::ZERO);
        let work = poll_fn(|_| -> Poll<Result<(), _>> { panic!("polled too late") });
        assert_eq!(block_on(none.race(work, "late")), Err("late"));
        assert!(clock.armed.lock().unwrap().is_empty());
    }

    /// The timer of a clock that was moved can still pend.
    #[test]
    fn what_the_clock_says_ends_a_race() {
        let clock = Arc::new(Manual(crate::time::TimeSource::new(Mutex::new(
            Instant::now(),
        ))));
        let second = Duration::from_secs(1);
        let pass = || *clock.0.lock().unwrap() += second;
        for (result, expected) in [(Ok(1), Err("late")), (Err("broken"), Err("broken"))] {
            let end = Cutoff::after(Arc::<Manual>::clone(&clock), second);
            let work = async {
                pass();
                result
            };
            assert_eq!(block_on(end.race(work, "late")), expected);
        }
        let end = Cutoff::after(Arc::<Manual>::clone(&clock), second);
        block_on(async {
            let mut race = pin!(end.race(std::future::pending::<Result<(), _>>(), "late"));
            assert!(poll_once(&mut race).await.is_none());
            pass();
            assert_eq!(poll_once(&mut race).await, Some(Err("late")));
        });
    }

    /// The time runs out while the timer is made, and that pends.
    #[test]
    fn work_does_not_begin_behind_a_timer_that_took_too_long() {
        struct Slow(crate::time::TimeSource<Mutex<Instant>>);
        impl Clock for Slow {
            fn base(&self) -> crate::time::TimeBase {
                self.0.base()
            }
            fn now(&self) -> Instant {
                *self.0.lock().unwrap()
            }
            fn sleep_until(&self, at: Instant) -> Sleep {
                *self.0.lock().unwrap() = at;
                Box::pin(std::future::pending())
            }
        }
        let end = Cutoff::after(
            Arc::new(Slow(crate::time::TimeSource::new(Mutex::new(
                Instant::now(),
            )))),
            HOUR,
        );
        assert_eq!(block_on(poll_once(end.wait())), Some(()));
        let end = Cutoff::after(
            Arc::new(Slow(crate::time::TimeSource::new(Mutex::new(
                Instant::now(),
            )))),
            HOUR,
        );
        let work = poll_fn(|_| -> Poll<Result<(), _>> { panic!("begun too late") });
        assert_eq!(block_on(end.race(work, "late")), Err("late"));
    }

    /// Two readings could name one limit and return the other.
    #[test]
    fn a_cap_reads_the_clock_once() {
        struct Counting(crate::time::TimeSource<Instant>, Mutex<u32>);
        impl Clock for Counting {
            fn base(&self) -> crate::time::TimeBase {
                self.0.base()
            }
            fn now(&self) -> Instant {
                *self.1.lock().unwrap() += 1;
                *self.0
            }
            fn sleep_until(&self, _: Instant) -> Sleep {
                Box::pin(std::future::pending())
            }
        }
        let clock = Arc::new(Counting(
            crate::time::TimeSource::new(Instant::now()),
            Mutex::new(0),
        ));
        let outer = Cutoff::after(Arc::<Counting>::clone(&clock), HOUR);
        for timeout in [HOUR / 2, HOUR * 2] {
            *clock.1.lock().unwrap() = 0;
            drop(outer.cap(timeout));
            assert_eq!(*clock.1.lock().unwrap(), 1);
        }
    }

    #[test]
    fn a_cutoff_that_is_off_asks_nothing() {
        struct Silent(crate::time::TimeSource<()>);
        impl Clock for Silent {
            fn base(&self) -> crate::time::TimeBase {
                self.0.base()
            }
            fn now(&self) -> Instant {
                panic!("nothing to compare")
            }
            fn sleep_until(&self, _: Instant) -> Sleep {
                panic!("nothing to wait for")
            }
        }
        let off = Cutoff::after(
            Arc::new(Silent(crate::time::TimeSource::new(()))),
            Timeout::Off,
        );
        assert!(!off.expired());
        assert_eq!(off.left(), Remaining::Unlimited);
        assert_eq!(
            off.share(std::num::NonZeroU32::new(2).unwrap()).end(),
            Deadline::Never
        );
        assert_eq!(block_on(off.race(ready(Ok::<_, ()>(1)), ())), Ok(1));
        assert!(block_on(poll_once(off.wait())).is_none());
        assert_eq!(off.cap(Timeout::Off).1, CutoffSource::Added);
    }

    #[test]
    fn a_cap_says_which_limit_is_first() {
        let clock = Arc::new(Manual(crate::time::TimeSource::new(Mutex::new(
            Instant::now(),
        ))));
        let outer = Cutoff::after(clock, HOUR);
        for (timeout, first, left) in [
            (Timeout::After(HOUR * 2), CutoffSource::Outer, HOUR),
            (Timeout::Off, CutoffSource::Outer, HOUR),
            (Timeout::After(HOUR), CutoffSource::Added, HOUR),
            (Timeout::After(HOUR / 2), CutoffSource::Added, HOUR / 2),
        ] {
            let (capped, which) = outer.cap(timeout);
            assert_eq!((which, capped.left()), (first, Remaining::For(left)));
        }
    }

    #[test]
    fn a_distant_end_is_armed_one_wait_at_a_time() {
        let clock = leaping(Duration::ZERO);
        let end = Cutoff::after(Arc::<Leaping>::clone(&clock), MAX_WAIT * 2 + HOUR);
        block_on(end.wait());
        assert_eq!(*clock.armed.lock().unwrap(), [MAX_WAIT, MAX_WAIT, HOUR]);
    }

    #[test]
    fn a_wake_that_comes_after_the_end_is_the_end() {
        let clock = leaping(HOUR * 2);
        let end = Cutoff::after(Arc::<Leaping>::clone(&clock), MAX_WAIT + HOUR);
        assert_eq!(block_on(poll_once(end.wait())), Some(()));
        assert_eq!(*clock.armed.lock().unwrap(), [MAX_WAIT]);
    }

    /// The largest finite timeout, against a clock that never lets the timer
    /// pend: the operation still gets its turns.
    #[test]
    fn a_ready_timer_does_not_starve_the_operation() {
        let clock = leaping(Duration::ZERO);
        let huge = Duration::MAX - Duration::from_nanos(1);
        let end = Cutoff::after(Arc::<Leaping>::clone(&clock), huge);
        let mut turns = 0;
        let work = poll_fn(|cx| {
            turns += 1;
            if turns == 5 {
                return Poll::Ready(Ok(()));
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        });
        assert_eq!(block_on(end.race(work, "late")), Ok(()));
        assert_eq!(*clock.armed.lock().unwrap(), [MAX_WAIT; 5]);
    }

    #[test]
    fn a_moved_alarm_lets_its_sleep_go() {
        struct Counted(crate::time::TimeSource<Instant>, Arc<()>);
        impl Clock for Counted {
            fn base(&self) -> crate::time::TimeBase {
                self.0.base()
            }
            fn now(&self) -> Instant {
                *self.0
            }
            fn sleep_until(&self, _: Instant) -> Sleep {
                let held = Arc::clone(&self.1);
                Box::pin(async move {
                    let _held = held;
                    std::future::pending::<()>().await;
                })
            }
        }
        let armed = Arc::new(());
        let start = Instant::now();
        let clock = Arc::new(Counted(
            crate::time::TimeSource::new(start),
            Arc::clone(&armed),
        ));
        let mut alarm = Cutoff::after(clock, HOUR).alarm();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(alarm.poll(&mut cx).is_pending());
        alarm.set(alarm.cutoff().end());
        assert_eq!(Arc::strong_count(&armed), 3, "the same end keeps it");
        alarm.set(Deadline::Never);
        assert_eq!(Arc::strong_count(&armed), 2);
        assert!(alarm.poll(&mut cx).is_pending());
        assert_eq!(Arc::strong_count(&armed), 2);
    }
}
