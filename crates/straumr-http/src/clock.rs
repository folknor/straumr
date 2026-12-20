use std::{future::Future, pin::Pin, time::Instant};

/// Supplies monotonic timestamps and wakeups on the same timebase.
pub trait Clock: Send + Sync {
    /// Returns a nondecreasing timestamp.
    fn now(&self) -> Instant;
    /// Wakes when [`Self::now`] reaches the deadline. May be dropped early.
    fn sleep_until(&self, deadline: Instant) -> Pin<Box<dyn Future<Output = ()> + Send>>;
}

/// Uses the operating system monotonic clock.
#[derive(Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn sleep_until(&self, deadline: Instant) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        Box::pin(async move {
            async_io::Timer::at(deadline).await;
        })
    }
}
