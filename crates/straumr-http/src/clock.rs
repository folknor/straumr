#[cfg(feature = "high-level-client")]
use std::time::Duration;
use std::{future::Future, pin::Pin, time::Instant};

/// Supplies monotonic timestamps and wakeups on the same timebase.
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

#[cfg(feature = "high-level-client")]
pub(crate) struct Deadline<C> {
    end: Instant,
    clock: C,
    driver: crate::Driver,
}

#[cfg(feature = "high-level-client")]
impl<C: std::ops::Deref<Target: Clock>> Deadline<C> {
    pub(crate) fn new(end: Instant, clock: C, driver: crate::Driver) -> Self {
        Self { end, clock, driver }
    }

    pub(crate) fn expired(&self) -> bool {
        self.clock.now_on(self.driver) >= self.end
    }

    pub(crate) fn timer(&self) -> Sleep {
        self.clock.sleep_on(self.end, self.driver)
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
                self.timer().await;
                Err(on_expiry)
            },
            work,
        )
        .await
    }
}

#[cfg(feature = "high-level-client")]
pub(crate) fn after(now: Instant, duration: Duration) -> Instant {
    // Very large caller budgets saturate to the last instant this clock can
    // represent. Ordinary budgets take only the first checked addition.
    if let Some(end) = now.checked_add(duration) {
        return end;
    }
    let mut lo = Duration::ZERO;
    let mut hi = duration;
    let mut end = now;
    while hi - lo > Duration::from_nanos(1) {
        let mid = lo + (hi - lo) / 2;
        if let Some(time) = now.checked_add(mid) {
            end = time;
            lo = mid;
        } else {
            hi = mid;
        }
    }
    end
}

#[cfg(all(test, feature = "high-level-client", feature = "blocking"))]
mod tests {
    use super::*;

    struct FixedClock(Instant);

    impl Clock for FixedClock {
        fn now(&self) -> Instant {
            self.0
        }

        fn sleep_until(&self, _: Instant) -> Sleep {
            panic!("an expired deadline must not arm a timer");
        }
    }

    #[test]
    fn expired_race_does_not_poll_work_or_arm_timer() {
        let now = Instant::now();
        let clock = FixedClock(now);
        let deadline = Deadline::new(now, &clock, crate::Driver::Blocking);
        let work = std::future::poll_fn(|_| -> std::task::Poll<Result<(), _>> {
            panic!("an expired deadline must not poll the operation");
        });

        assert_eq!(
            futures_lite::future::block_on(deadline.race(work, "expired")),
            Err("expired"),
        );
    }
}
