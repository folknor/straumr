//! The clocks the drivers run on when they are given none.
use crate::Driver;
use std::sync::Arc;
use straumr_time::Clock;
#[cfg(feature = "blocking")]
use {
    std::{sync::LazyLock, time::Instant},
    straumr_time::Sleep,
};

/// The operating system's monotonic clock. A thread of the process drives its
/// timers, so it serves every thread and executor.
#[cfg(feature = "blocking")]
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

#[cfg(feature = "blocking")]
impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn sleep_until(&self, at: Instant) -> Sleep {
        Box::pin(async move {
            async_io::Timer::at(at).await;
        })
    }
}

impl Driver {
    /// The driver's own clock: [`SystemClock`], or that of the Tokio runtime
    /// this is called in.
    ///
    /// # Panics
    ///
    /// With the Tokio driver outside a runtime.
    #[must_use]
    pub fn clock(self) -> Arc<dyn Clock> {
        match self {
            #[cfg(feature = "blocking")]
            Self::Blocking => {
                static SYSTEM: LazyLock<Arc<SystemClock>> = LazyLock::new(Arc::default);
                Arc::<SystemClock>::clone(&SYSTEM)
            }
            #[cfg(feature = "tokio")]
            Self::Tokio => Arc::new(straumr_time::TokioClock::current()),
        }
    }
}

#[cfg(all(test, feature = "blocking"))]
mod tests {
    use super::*;
    use futures_lite::future::{block_on, poll_once};
    use std::time::Duration;
    use straumr_time::Cutoff;

    /// The timer neither panics nor fires on the largest finite timeout.
    #[test]
    fn the_system_clock_takes_a_huge_timeout() {
        let huge = Duration::MAX - Duration::from_nanos(1);
        let end = Cutoff::after(Driver::Blocking.clock(), huge);
        assert!(block_on(poll_once(end.wait())).is_none());
    }
}
