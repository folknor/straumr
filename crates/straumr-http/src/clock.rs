use std::{
    future::{Future, poll_fn},
    pin::Pin,
    task::{Context, Poll, ready},
    time::Instant,
};
use straumr_time::Deadline;

/// Supplies monotonic timestamps and wakeups on the same timebase. A wakeup
/// is asked for at most [`straumr_time::MAX_WAIT`] ahead, and never for a
/// deadline that is off.
pub trait Clock: Send + Sync {
    /// Returns a nondecreasing timestamp.
    fn now(&self) -> Instant;
    /// Wakes when [`Self::now`] reaches the deadline. May be dropped early.
    fn sleep_until(&self, deadline: Instant) -> Pin<Box<dyn Future<Output = ()> + Send>>;

    /// Returns a timestamp on the same timebase as [`Self::sleep_on`].
    fn now_on(&self, _driver: crate::Driver) -> Instant {
        self.now()
    }

    /// Arms a timer on the driver's runtime when supported by this clock.
    fn sleep_on(&self, deadline: Instant, _driver: crate::Driver) -> Sleep {
        self.sleep_until(deadline)
    }
}

// Not trait methods, so no clock can replace the bound on what it is asked.
impl dyn Clock + '_ {
    /// Waits for the deadline, forever if it is [`Deadline::NEVER`].
    pub async fn wait_until(&self, end: Deadline) {
        let mut alarm = Alarm::default();
        poll_fn(|cx| alarm.poll(cx, end, || self.now(), |at| self.sleep_until(at))).await;
    }

    /// Waits on the driver's runtime, as [`Clock::sleep_on`] does.
    pub async fn wait_on(&self, end: Deadline, driver: crate::Driver) {
        let mut alarm = Alarm::default();
        poll_fn(|cx| {
            alarm.poll(
                cx,
                end,
                || self.now_on(driver),
                |at| self.sleep_on(at, driver),
            )
        })
        .await;
    }
}

/// Uses the operating system monotonic clock.
#[derive(Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        #[cfg(feature = "blocking")]
        {
            Instant::now()
        }
        #[cfg(not(feature = "blocking"))]
        {
            tokio::time::Instant::now().into_std()
        }
    }

    fn sleep_until(&self, deadline: Instant) -> Sleep {
        Self::timer(deadline, crate::Driver::default())
    }

    fn now_on(&self, driver: crate::Driver) -> Instant {
        match driver {
            #[cfg(feature = "blocking")]
            crate::Driver::Blocking => self.now(),
            #[cfg(feature = "tokio")]
            crate::Driver::Tokio => tokio::time::Instant::now().into_std(),
        }
    }

    fn sleep_on(&self, deadline: Instant, driver: crate::Driver) -> Sleep {
        Self::timer(deadline, driver)
    }
}

pub type Sleep = Pin<Box<dyn Future<Output = ()> + Send>>;

impl SystemClock {
    pub(crate) fn timer(deadline: Instant, driver: crate::Driver) -> Sleep {
        match driver {
            #[cfg(feature = "blocking")]
            crate::Driver::Blocking => Box::pin(async move {
                async_io::Timer::at(deadline).await;
            }),
            #[cfg(feature = "tokio")]
            crate::Driver::Tokio => Box::pin(async move {
                tokio::time::sleep_until(deadline.into()).await;
            }),
        }
    }
}

/// The timer behind every wait on a deadline: the instant it is armed for,
/// which can come before the deadline, and its sleep. Start a new one when
/// the deadline changes.
#[derive(Default)]
pub(crate) struct Alarm(Option<(Instant, Sleep)>);

impl Alarm {
    /// Ready once `end` has passed. Ready also leaves the alarm unarmed.
    pub(crate) fn poll(
        &mut self,
        cx: &mut Context<'_>,
        end: Deadline,
        now: impl Fn() -> Instant,
        arm: impl Fn(Instant) -> Sleep,
    ) -> Poll<()> {
        let (at, sleep) = match &mut self.0 {
            Some(armed) => armed,
            None => {
                let Some(at) = end.wake(now()) else {
                    return Poll::Pending;
                };
                self.0.insert((at, arm(at)))
            }
        };
        ready!(sleep.as_mut().poll(cx));
        let at = *at;
        self.0 = None;
        // A task that was held up can see the end pass on an earlier wake.
        if end == Deadline::at(at) || end.passed(now()) {
            return Poll::Ready(());
        }
        // One step at a time: a clock whose sleeps are always ready must not
        // keep what this wait bounds from being polled.
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// A deadline with the clock and driver it is judged on.
#[cfg(feature = "high-level-client")]
pub(crate) struct Cutoff<C> {
    end: Deadline,
    clock: C,
    driver: crate::Driver,
}

#[cfg(feature = "high-level-client")]
impl<C: std::ops::Deref<Target: Clock>> Cutoff<C> {
    pub(crate) fn new(end: Deadline, clock: C, driver: crate::Driver) -> Self {
        Self { end, clock, driver }
    }

    pub(crate) fn expired(&self) -> bool {
        self.end.passed(self.clock.now_on(self.driver))
    }

    pub(crate) fn poll(&self, alarm: &mut Alarm, cx: &mut Context<'_>) -> Poll<()> {
        alarm.poll(
            cx,
            self.end,
            || self.clock.now_on(self.driver),
            |at| self.clock.sleep_on(at, self.driver),
        )
    }

    pub(crate) async fn wait(&self) {
        let mut alarm = Alarm::default();
        poll_fn(|cx| self.poll(&mut alarm, cx)).await;
    }

    pub(crate) async fn race<T, E>(
        &self,
        work: impl Future<Output = Result<T, E>>,
        on_expiry: E,
    ) -> Result<T, E> {
        if self.expired() {
            return Err(on_expiry);
        }
        futures_lite::future::or(
            async {
                self.wait().await;
                Err(on_expiry)
            },
            work,
        )
        .await
    }
}

#[cfg(all(test, feature = "high-level-client", feature = "blocking"))]
mod tests {
    use super::*;
    use futures_lite::future::{block_on, poll_once};
    use std::{
        sync::{Arc, Mutex},
        time::Duration,
    };
    use straumr_time::MAX_WAIT;

    struct FixedClock(Instant);

    impl Clock for FixedClock {
        fn now(&self) -> Instant {
            self.0
        }

        fn sleep_until(&self, _: Instant) -> Sleep {
            panic!("this deadline must not arm a timer");
        }
    }

    #[test]
    fn expired_race_does_not_poll_work_or_arm_timer() {
        let now = Instant::now();
        let clock = FixedClock(now);
        let deadline = Cutoff::new(now.into(), &clock, crate::Driver::Blocking);
        let work = std::future::poll_fn(|_| -> std::task::Poll<Result<(), _>> {
            panic!("an expired deadline must not poll the operation");
        });

        assert_eq!(block_on(deadline.race(work, "expired")), Err("expired"));
    }

    #[test]
    fn a_deadline_that_is_off_arms_nothing() {
        let clock = FixedClock(Instant::now());
        let off = Deadline::after(clock.0, Duration::MAX);
        let race = Cutoff::new(off, &clock, crate::Driver::Blocking);
        assert_eq!(
            block_on(race.race(std::future::ready(Ok::<_, ()>(1)), ())),
            Ok(1)
        );
        let clock: &dyn Clock = &clock;
        block_on(async {
            assert!(poll_once(clock.wait_until(off)).await.is_none());
            let wait = clock.wait_on(off, crate::Driver::Blocking);
            assert!(poll_once(wait).await.is_none());
        });
    }

    /// Every sleep is ready at once and moves the time by what it was armed
    /// for, plus `late`.
    struct Leaping {
        now: Mutex<Instant>,
        armed: Arc<Mutex<Vec<Duration>>>,
        late: Duration,
    }

    impl Clock for Leaping {
        fn now(&self) -> Instant {
            *self.now.lock().unwrap()
        }

        fn sleep_until(&self, at: Instant) -> Sleep {
            let mut now = self.now.lock().unwrap();
            self.armed.lock().unwrap().push(at - *now);
            *now = at + self.late;
            Box::pin(std::future::ready(()))
        }
    }

    fn leaping(late: Duration) -> (Leaping, Instant, Arc<Mutex<Vec<Duration>>>) {
        let start = Instant::now();
        let armed = Arc::default();
        let clock = Leaping {
            now: Mutex::new(start),
            armed: Arc::clone(&armed),
            late,
        };
        (clock, start, armed)
    }

    #[test]
    fn a_distant_deadline_is_armed_one_wait_at_a_time() {
        let hour = Duration::from_secs(3600);
        let (clock, start, armed) = leaping(Duration::ZERO);
        let clock: &dyn Clock = &clock;
        block_on(clock.wait_until(Deadline::after(start, MAX_WAIT * 2 + hour)));
        assert_eq!(*armed.lock().unwrap(), [MAX_WAIT, MAX_WAIT, hour]);
    }

    #[test]
    fn a_wake_that_comes_after_the_end_is_the_end() {
        let hour = Duration::from_secs(3600);
        let (clock, start, armed) = leaping(hour * 2);
        let clock: &dyn Clock = &clock;
        let wait = clock.wait_until(Deadline::after(start, MAX_WAIT + hour));
        assert_eq!(block_on(poll_once(wait)), Some(()));
        assert_eq!(*armed.lock().unwrap(), [MAX_WAIT]);
    }

    /// The largest finite timeout, against a clock that never lets the timer
    /// pend: the operation still gets its turns.
    #[test]
    fn a_ready_timer_does_not_starve_the_operation() {
        let (clock, start, armed) = leaping(Duration::ZERO);
        let end = Deadline::after(start, Duration::MAX - Duration::from_nanos(1));
        let mut turns = 0;
        let work = std::future::poll_fn(|cx| {
            turns += 1;
            if turns == 5 {
                return Poll::Ready(Ok(()));
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        });
        let race = Cutoff::new(end, &clock, crate::Driver::Blocking);
        assert_eq!(block_on(race.race(work, "expired")), Ok(()));
        assert_eq!(*armed.lock().unwrap(), [MAX_WAIT; 5]);
    }

    /// Neither runtime's timer panics or fires on the largest finite deadline.
    #[test]
    fn the_system_clock_takes_a_huge_deadline() {
        let huge = Duration::MAX - Duration::from_nanos(1);
        let clock: &dyn Clock = &SystemClock;
        let arm = |driver| async move {
            let end = Deadline::after(clock.now_on(driver), huge);
            assert!(poll_once(clock.wait_on(end, driver)).await.is_none());
        };
        block_on(arm(crate::Driver::Blocking));
        #[cfg(feature = "tokio")]
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(arm(crate::Driver::Tokio));
    }
}
