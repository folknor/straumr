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
pub(crate) struct Deadline {
    end: Instant,
    clock: std::sync::Arc<dyn Clock>,
    timer: Sleep,
    driver: crate::Driver,
}

#[cfg(feature = "high-level-client")]
impl Deadline {
    pub(crate) fn new(
        end: Instant,
        clock: &std::sync::Arc<dyn Clock>,
        driver: crate::Driver,
    ) -> Self {
        Self {
            end,
            clock: std::sync::Arc::clone(clock),
            timer: clock.sleep_on(end, driver),
            driver,
        }
    }

    pub(crate) fn expired(&self) -> bool {
        self.clock.now_on(self.driver) >= self.end
    }

    pub(crate) fn poll_timer(&mut self, cx: &mut std::task::Context<'_>) -> bool {
        self.timer.as_mut().poll(cx).is_ready()
    }
}
