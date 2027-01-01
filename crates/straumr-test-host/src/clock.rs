use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use straumr_base::time::{Clock, Sleep};
use straumr_host::SystemClock;
use straumr_test_wait::PAUSE;

/// The time of the system, from a clock that does something each time it is asked: it stops a
/// server, panics, or looks who asks.
pub struct AskedClock<F>(F);

impl<F: Fn() + Send + Sync + 'static> AskedClock<F> {
    pub fn new(asked: F) -> Arc<Self> {
        Arc::new(Self(asked))
    }

    /// For whoever takes a clock.
    pub fn handle(self: &Arc<Self>) -> straumr_base::Shared<dyn Clock> {
        Arc::<Self>::clone(self).into()
    }
}

impl<F: Fn() + Send + Sync> Clock for AskedClock<F> {
    fn base(&self) -> straumr_base::time::TimeBase {
        straumr_base::time::TimeBase::System
    }
    fn now(&self) -> Instant {
        (self.0)();
        Instant::now()
    }

    fn sleep_until(&self, at: Instant) -> Sleep {
        // real-time: it is the time of the system.
        SystemClock.sleep_until(at)
    }
}

/// The time of the system and what a function adds to that, which can grow at any time. Nobody
/// hears of that, so its sleeps look at it every few milliseconds.
pub struct SkewedClock<F>(Arc<straumr_base::time::TimeSource<F>>);

impl<F: Fn() -> Duration + Send + Sync + 'static> SkewedClock<F> {
    pub fn new(skew: F) -> Arc<Self> {
        Arc::new(Self(Arc::new(straumr_base::time::TimeSource::new(skew))))
    }

    /// For whoever takes a clock.
    pub fn handle(self: &Arc<Self>) -> straumr_base::Shared<dyn Clock> {
        Arc::<Self>::clone(self).into()
    }
}

impl<F: Fn() -> Duration + Send + Sync + 'static> Clock for SkewedClock<F> {
    fn base(&self) -> straumr_base::time::TimeBase {
        self.0.base()
    }
    fn now(&self) -> Instant {
        Instant::now()
            .checked_add((self.0)())
            .expect("skew exceeds Instant range")
    }

    fn sleep_until(&self, at: Instant) -> Sleep {
        let clock = Self(Arc::clone(&self.0));
        Box::pin(async move {
            loop {
                let left = at.saturating_duration_since(clock.now());
                if left.is_zero() {
                    return;
                }
                // real-time: the pause between two looks at the skew.
                SystemClock
                    .sleep_until(
                        Instant::now()
                            .checked_add(left.min(PAUSE))
                            .expect("recheck exceeds Instant range"),
                    )
                    .await;
            }
        })
    }
}

#[test]
fn skew_must_fit_the_system_clock() {
    use std::panic::catch_unwind;
    assert!(catch_unwind(|| SkewedClock::new(|| Duration::MAX).now()).is_err());
}
