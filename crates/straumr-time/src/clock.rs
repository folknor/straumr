//! Clocks, and deadlines that carry theirs.
#[cfg(feature = "tokio")]
use crate::TimeSource;
use crate::{Deadline, Reading, Remaining, TimeBase, Timeout};
use std::{
    fmt,
    future::{Future, poll_fn},
    pin::{Pin, pin},
    sync::Arc,
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

/// A timer of a [`Clock`].
pub type Sleep = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Monotonic timestamps, and wakeups on the same time.
///
/// An instance has one time, whatever thread asks. Async sleeps may depend
/// on an executor. A blocking wait additionally requires [`crate::BlockingClock`].
pub trait Clock: Send + Sync {
    /// Return the base of the source being sampled. Forward it unchanged through
    /// wrappers, and give independently moving state its own [crate::TimeSource].
    /// A runtime clock cannot drive blocking waits.
    fn base(&self) -> TimeBase;

    /// A nondecreasing timestamp.
    fn now(&self) -> Instant;

    /// Ends when [`now`](Self::now) reaches `at`, which is no more than
    /// [`MAX_WAIT`](crate::MAX_WAIT) ahead. It can be dropped early.
    ///
    /// For a whole deadline use [`Cutoff::wait`], [`Cutoff::race`] or an
    /// [`Alarm`]. They split distant waits into steps the timer can handle.
    fn sleep_until(&self, at: Instant) -> Sleep;
}

/// Read [`Clock::now`] with the debug check that no lock is held.
#[must_use]
#[track_caller]
pub fn now(clock: &dyn Clock) -> Reading {
    straumr_base::ambient::foreign(|| clock.base().reading(clock.now()))
}

/// Ask [`crate::keeps_system_time`] with the same check as [`now`].
#[must_use]
#[track_caller]
pub fn keeps_system_time(clock: &dyn Clock) -> bool {
    TimeBase::of(clock) == TimeBase::System
}

/// Read [`WallClock::unix`] with the same check as [`now`].
#[must_use]
#[track_caller]
pub fn unix(clock: &dyn WallClock) -> Option<Duration> {
    straumr_base::ambient::foreign(|| clock.unix())
}

/// Whether the two clocks report interchangeable readings on the same timeline.
#[must_use]
pub fn same_time(one: &Arc<dyn Clock>, other: &Arc<dyn Clock>) -> bool {
    TimeBase::of(one.as_ref()) == TimeBase::of(other.as_ref())
}

/// The time by the calendar, for certificates, dates in messages and the like. It can
/// be set, so nothing is measured by it.
///
/// ```
/// use std::time::Duration;
/// use straumr_time::WallClock;
///
/// struct Fixed;
/// impl WallClock for Fixed {
///     fn unix(&self) -> Option<Duration> {
///         Some(Duration::from_secs(784_111_777))
///     }
/// }
/// assert_eq!(Fixed.unix().unwrap().as_secs(), 784_111_777);
/// ```
pub trait WallClock: Send + Sync {
    /// The time since 1970 began, in UTC. `None` if there is no time to be had, or one
    /// before that. What this means is for whoever asks: a certificate is refused, and a
    /// server adds no date to its responses.
    fn unix(&self) -> Option<Duration>;
}

/// A deadline and the clock it is judged by. Derive it from a timeout.
/// Timestamp-fed drivers alone should use [`Cutoff::from_engine`] or
/// [`Alarm::set`], which require a deadline on the supplied clock.
///
/// ```
/// use std::{sync::Arc, time::{Duration, Instant}};
/// use straumr_time::{Clock, Cutoff, Remaining, Sleep, TimeBase, TimeSource, Timeout};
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
    clock: Arc<dyn Clock>,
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
    pub fn after(clock: Arc<dyn Clock>, timeout: impl Into<Timeout>) -> Self {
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
    pub fn from_engine(clock: Arc<dyn Clock>, end: Deadline) -> Self {
        end.check(clock.as_ref());
        Self { end, clock }
    }

    #[must_use]
    /// Project a wait onto a transport clock. The source is sampled first, so
    /// a pause between readings can extend the wait. Independent clocks must
    /// advance at comparable rates. Only a shared time base preserves the instant.
    pub fn project(&self, clock: &Arc<dyn Clock>) -> Self {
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
            clock: std::sync::Arc::clone(clock),
            end,
        }
    }

    #[must_use]
    pub fn clock(&self) -> &Arc<dyn Clock> {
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
                clock: Arc::clone(&self.clock),
            },
            end,
            source,
        )
    }

    fn cap_at(&self, timeout: Timeout) -> (Deadline, Self, CutoffSource) {
        let added = Self::after(Arc::clone(&self.clock), timeout);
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
            clock: Arc::clone(&self.clock),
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
/// [`MAX_WAIT`](crate::MAX_WAIT) ahead, so it can wake before the end.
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
        straumr_base::ambient::foreign(|| drop(self.sleep.take()));
    }

    /// Arm one step from a reading on this clock. An infinite deadline or a
    /// reading on a different timeline has no step here.
    pub fn new(clock: &dyn Clock, end: Deadline, reading: Reading) -> Option<Self> {
        reading.on(TimeBase::of(clock))?;
        let Deadline::At(at) = end.wake(reading)? else {
            return None;
        };
        let sleep = straumr_base::ambient::foreign(|| clock.sleep_until(at.at));
        Some(Self {
            at,
            sleep: Some(sleep),
        })
    }
    pub fn target(&self) -> Reading {
        self.at
    }
    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        straumr_base::ambient::foreign(|| self.sleep.as_mut().expect("armed").as_mut().poll(cx))
    }
}
impl Drop for Arm {
    fn drop(&mut self) {
        straumr_base::panics::discard(self.sleep.take());
    }
}

impl Alarm {
    /// Start with no timer armed and retain the clock for future waits.
    #[must_use]
    pub fn off(clock: Arc<dyn Clock>) -> Self {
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
                .passed(crate::now(clock.as_ref()))
                .expect("one timer clock")
            {
                crate::repoll(cx.waker());
            }
        }
        if end
            .passed(crate::now(clock.as_ref()))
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

/// The time of one Tokio runtime, paused or not, also for other threads.
///
/// Its timers need that runtime: they stand still while nobody runs a
/// current-thread one, and panic once it is gone. So this is no clock for
/// what blocks the runtime's thread or outlives it.
/// In particular, a blocking client, proxy resolver or PAC script needs a
/// clock that can wake it while the calling thread is blocked.
#[cfg(feature = "tokio")]
#[derive(Clone, Debug)]
pub struct TokioClock {
    runtime: tokio::runtime::Handle,
    /// Only the time of a current-thread runtime can be paused.
    base: TimeBase,
}

#[cfg(feature = "tokio")]
fn runtime_base(runtime: &tokio::runtime::Handle) -> TimeBase {
    use std::{
        collections::HashMap,
        sync::{LazyLock, Weak},
    };
    if runtime.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
        return TimeBase::System;
    }

    // Tokio can reuse an id after shutdown. Only the runtime owns the
    // strong reference, in a task with no timer or wakeups. Shutdown
    // cancels it even if the executor never polled it. Neither clocks nor
    // surviving readings can extend this registration.
    struct Registration {
        base: TimeBase,
        live: Weak<TimeSource<()>>,
    }
    impl Registration {
        // Upgrading the weak pointer here could keep an old registration
        // alive during a concurrent shutdown and reuse of the runtime id.
        fn current(&self) -> Option<TimeBase> {
            (self.live.strong_count() != 0).then_some(self.base)
        }
    }
    type Sources = HashMap<tokio::runtime::Id, Registration>;
    static SOURCES: LazyLock<crate::locks::SourcesLock<Sources>> = LazyLock::new(Default::default);
    let id = runtime.id();
    if let Some(source) = SOURCES.lock().get(&id).and_then(Registration::current) {
        return source;
    }
    // Spawn outside the lock. Tokio can run user hooks synchronously.
    let source = Arc::new(TimeSource::runtime(()));
    let weak = Arc::downgrade(&source);
    let base = source.base();
    let task = runtime.spawn(async move {
        std::future::pending::<()>().await;
        drop(source);
    });
    let mut sources = SOURCES.lock();
    if let Some(other) = sources.get(&id).and_then(Registration::current) {
        drop(sources);
        task.abort();
        return other;
    }
    sources.retain(|_, source| source.current().is_some());
    sources.insert(id, Registration { base, live: weak });
    base
}

#[cfg(feature = "tokio")]
impl TokioClock {
    /// # Panics
    ///
    /// Outside a live runtime with time enabled.
    #[must_use]
    #[track_caller]
    pub fn current() -> Self {
        Self::try_current().expect("Tokio clock requires a live timer driver")
    }

    /// Refuse absent runtimes and missing timers before starting work.
    pub fn try_current() -> std::io::Result<Self> {
        Self::try_new(tokio::runtime::Handle::try_current().map_err(std::io::Error::other)?)
    }

    /// Probe the timer driver once. The caller must keep this runtime
    /// running for the lifetime of its timers. Shutdown can still race a sleep.
    pub fn try_new(runtime: tokio::runtime::Handle) -> std::io::Result<Self> {
        {
            let _entered = runtime.enter();
            Self::register(|| {
                // A stopped driver can construct a sleep but fail at registration.
                // real-time: Probe the actual runtime timer driver.
                let mut timer = pin!(tokio::time::sleep(crate::MAX_WAIT));
                let _probe = timer
                    .as_mut()
                    .poll(&mut Context::from_waker(std::task::Waker::noop()));
                Ok(())
            })?;
        }
        Ok(Self {
            base: runtime_base(&runtime),
            runtime,
        })
    }

    /// Only for Tokio registrations whose API panics for a missing driver.
    /// Tokio exposes no fallible capability query. Panic hooks still run,
    /// so builds with aborting panics must supply a suitable runtime.
    #[doc(hidden)]
    pub fn register<T>(operation: impl FnOnce() -> std::io::Result<T>) -> std::io::Result<T> {
        tokio::runtime::Handle::try_current().map_err(std::io::Error::other)?;
        let mut result = None;
        straumr_base::panics::contain(|| result = Some(operation()));
        result.unwrap_or_else(|| Err(std::io::Error::other("Tokio driver unavailable")))
    }
}

#[cfg(feature = "tokio")]
impl From<tokio::runtime::Handle> for TokioClock {
    fn from(runtime: tokio::runtime::Handle) -> Self {
        Self::try_new(runtime).expect("Tokio clock requires a live timer driver")
    }
}

#[cfg(all(test, feature = "tokio", panic = "unwind"))]
#[test]
fn tokio_clock_refuses_missing_disabled_and_stopped_timers() {
    assert!(TokioClock::try_current().is_err());
    let bare = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    assert!(TokioClock::try_new(bare.handle().clone()).is_err());
    let live = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let handle = live.handle().clone();
    TokioClock::try_new(handle.clone()).unwrap();
    drop(live);
    assert!(TokioClock::try_new(handle).is_err());
}

// Tokio finds the time and the timer driver through the thread, so both are
// asked for with the runtime entered.
#[cfg(feature = "tokio")]
impl Clock for TokioClock {
    fn now(&self) -> Instant {
        if self.base == TimeBase::System {
            // real-time: this is the clock. It saves entering the runtime at every reading.
            return Instant::now();
        }
        let _entered = self.runtime.enter();
        // real-time: Tokio's, which can be paused. This is the clock.
        tokio::time::Instant::now().into_std()
    }

    fn base(&self) -> TimeBase {
        self.base
    }

    fn sleep_until(&self, at: Instant) -> Sleep {
        let _entered = self.runtime.enter();
        // real-time: Tokio's, as above.
        Box::pin(tokio::time::sleep_until(at.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MAX_WAIT;
    use futures_lite::future::{block_on, poll_once, ready};
    use std::sync::Mutex;

    const HOUR: Duration = Duration::from_secs(3600);

    /// Every sleep is ready at once and moves the time by what it was armed
    /// for, plus `late`.
    struct Leaping {
        now: crate::TimeSource<Mutex<Instant>>,
        armed: Mutex<Vec<Duration>>,
        late: Duration,
    }
    impl Clock for Leaping {
        fn base(&self) -> crate::TimeBase {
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
            now: crate::TimeSource::new(Mutex::new(Instant::now())),
            armed: Mutex::default(),
            late,
        })
    }

    /// Moved by hand. Its sleeps never end.
    struct Manual(crate::TimeSource<Mutex<Instant>>);
    impl Clock for Manual {
        fn base(&self) -> crate::TimeBase {
            self.0.base()
        }
        fn now(&self) -> Instant {
            *self.0.lock().unwrap()
        }
        fn sleep_until(&self, _: Instant) -> Sleep {
            Box::pin(std::future::pending())
        }
    }

    #[test]
    fn equal_coordinates_require_projection_between_independent_clocks() {
        use std::panic::{AssertUnwindSafe, catch_unwind};
        let at = Instant::now();
        let make =
            || -> Arc<dyn Clock> { Arc::new(Manual(crate::TimeSource::new(Mutex::new(at)))) };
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
        #[cfg(feature = "stream")]
        assert_eq!(crate::Opportunity::at(b, end, Deadline::Never, false), None);
        assert_eq!(Deadline::Never.left(b), Some(Remaining::Unlimited));
        let limit = Cutoff::after(one, HOUR);
        let other = limit.project(&two);
        assert_eq!(other.left(), crate::Remaining::For(HOUR));
        assert_ne!(limit.end(), other.end());
        let mut alarm = Alarm::off(Arc::clone(&two));
        assert!(catch_unwind(AssertUnwindSafe(|| alarm.set(limit.end()))).is_err());
        assert!(catch_unwind(AssertUnwindSafe(|| Cutoff::from_engine(two, limit.end()))).is_err());
        alarm.set(other.end());
    }

    #[test]
    fn a_wait_ends_on_the_clock_even_if_the_timer_lags() {
        let clock = Arc::new(Manual(crate::TimeSource::new(Mutex::new(Instant::now()))));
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
        let clock = Arc::new(Manual(crate::TimeSource::new(Mutex::new(Instant::now()))));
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
        struct Slow(crate::TimeSource<Mutex<Instant>>);
        impl Clock for Slow {
            fn base(&self) -> crate::TimeBase {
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
            Arc::new(Slow(crate::TimeSource::new(Mutex::new(Instant::now())))),
            HOUR,
        );
        assert_eq!(block_on(poll_once(end.wait())), Some(()));
        let end = Cutoff::after(
            Arc::new(Slow(crate::TimeSource::new(Mutex::new(Instant::now())))),
            HOUR,
        );
        let work = poll_fn(|_| -> Poll<Result<(), _>> { panic!("begun too late") });
        assert_eq!(block_on(end.race(work, "late")), Err("late"));
    }

    /// Two readings could name one limit and return the other.
    #[test]
    fn a_cap_reads_the_clock_once() {
        struct Counting(crate::TimeSource<Instant>, Mutex<u32>);
        impl Clock for Counting {
            fn base(&self) -> crate::TimeBase {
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
            crate::TimeSource::new(Instant::now()),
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
        struct Silent(crate::TimeSource<()>);
        impl Clock for Silent {
            fn base(&self) -> crate::TimeBase {
                self.0.base()
            }
            fn now(&self) -> Instant {
                panic!("nothing to compare")
            }
            fn sleep_until(&self, _: Instant) -> Sleep {
                panic!("nothing to wait for")
            }
        }
        let off = Cutoff::after(Arc::new(Silent(crate::TimeSource::new(()))), Timeout::Off);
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
        let clock = Arc::new(Manual(crate::TimeSource::new(Mutex::new(Instant::now()))));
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
        struct Counted(crate::TimeSource<Instant>, Arc<()>);
        impl Clock for Counted {
            fn base(&self) -> crate::TimeBase {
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
        let clock = Arc::new(Counted(crate::TimeSource::new(start), Arc::clone(&armed)));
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

    #[cfg(feature = "tokio")]
    #[test]
    fn runtime_identity_survives_all_readers_and_ends_at_shutdown() {
        let sample = || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .start_paused(true)
                .build()
                .unwrap();
            let readings = std::thread::scope(|scope| {
                let readers = [(); 4]
                    .map(|()| scope.spawn(|| now(&TokioClock::from(runtime.handle().clone()))));
                readers.map(|reader| reader.join().unwrap())
            });
            let first = readings[0];
            assert_eq!(readings, [first; 4]);
            runtime.block_on(async {
                tokio::time::advance(HOUR).await;
                let clock = TokioClock::current();
                assert_eq!(now(&clock) - first, Some(HOUR));
                let end = Deadline::At(first + HOUR);
                assert!(Cutoff::from_engine(Arc::new(clock), end).expired());
            });
            first
        };
        assert_eq!(sample().partial_cmp(&sample()), None);
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn a_runtimes_clock_is_the_same_from_every_thread() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async {
            let clock = Arc::new(TokioClock::current());
            let begun = clock.now();
            let end = Cutoff::after(Arc::<TokioClock>::clone(&clock), HOUR);
            tokio::time::advance(HOUR / 2).await;
            let elsewhere = std::thread::spawn(move || {
                let mut wait = Box::pin(async move { end.wait().await });
                assert!(block_on(poll_once(&mut wait)).is_none());
                (clock.now(), wait)
            });
            let (now, wait) = elsewhere.join().unwrap();
            assert_eq!(now, begun + HOUR / 2);
            // Paused time goes on to the next timer when all are idle.
            wait.await;
            assert_eq!(tokio::time::Instant::now().into_std(), begun + HOUR);
        });
    }

    /// It says so of itself only where Tokio lets nobody pause it, and keeps its own time also
    /// in a runtime that is paused.
    #[cfg(feature = "tokio")]
    #[test]
    fn a_runtime_with_many_threads_keeps_the_time_of_the_system() {
        let many = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_time()
            .build()
            .unwrap();
        let many = TokioClock::from(many.handle().clone());
        assert!(keeps_system_time(&many));
        let one = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        one.block_on(async {
            assert!(!keeps_system_time(&TokioClock::current()));
            assert!(crate::BlockingClock::new(Arc::new(TokioClock::current())).is_none());
            tokio::time::advance(HOUR).await;
            let before = Instant::now();
            let now = many.now();
            assert!(before <= now && now <= Instant::now());
        });
    }

    /// The timer neither panics nor fires on the largest finite timeout.
    #[cfg(feature = "tokio")]
    #[test]
    fn a_runtimes_clock_takes_a_huge_timeout() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let huge = Duration::MAX - Duration::from_nanos(1);
            let end = Cutoff::after(Arc::new(TokioClock::current()), huge);
            assert!(poll_once(end.wait()).await.is_none());
        });
    }
}
