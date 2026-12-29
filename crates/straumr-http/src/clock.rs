//! The clocks the drivers run on when they are given none.
use crate::Driver;
use std::sync::Arc;
use straumr_time::Clock;

impl Driver {
    /// The driver's own clock: [`SystemClock`](straumr_time::SystemClock), or that of the Tokio
    /// runtime this is called in.
    ///
    /// # Panics
    ///
    /// With the Tokio driver outside a live runtime with timers.
    #[must_use]
    pub fn clock(self) -> Arc<dyn Clock> {
        self.try_clock().expect("the Tokio driver needs a runtime")
    }

    /// None without a live Tokio timer driver. Socket registration also requires I/O.
    pub fn try_clock(self) -> Option<Arc<dyn Clock>> {
        Some(match self {
            #[cfg(feature = "blocking")]
            Self::Blocking => Arc::clone(straumr_time::SystemClock::shared()),
            #[cfg(feature = "tokio")]
            Self::Tokio => runtime_clock(&tokio::runtime::Handle::try_current().ok()?)?,
        })
    }
}

/// Keep identity while a cutoff or a connection is alive, without keeping
/// the runtime itself alive. A pausable clock is specific to its runtime.
#[cfg(feature = "tokio")]
pub(crate) fn runtime_clock(runtime: &tokio::runtime::Handle) -> Option<Arc<dyn Clock>> {
    use crate::locks::ClocksLock;
    use std::{
        collections::HashMap,
        sync::{LazyLock, Weak},
    };
    type Clocks = HashMap<tokio::runtime::Id, Weak<dyn Clock>>;
    static CLOCKS: LazyLock<ClocksLock<Clocks>> = LazyLock::new(Default::default);
    if let Some(clock) = CLOCKS.lock().get(&runtime.id()).and_then(Weak::upgrade) {
        return Some(clock);
    }
    // Probe outside the lock. A panic hook can itself ask for a clock.
    let candidate: Arc<dyn Clock> =
        Arc::new(straumr_time::TokioClock::try_new(runtime.clone()).ok()?);
    let mut clocks = CLOCKS.lock();
    if let Some(clock) = clocks.get(&runtime.id()).and_then(Weak::upgrade) {
        return Some(clock);
    }
    clocks.retain(|_, clock| clock.strong_count() > 0);
    let clock = candidate;
    clocks.insert(runtime.id(), Arc::downgrade(&clock));
    Some(clock)
}

#[cfg(all(test, feature = "tokio"))]
#[test]
fn pausable_runtime_clocks_keep_distinct_identities() {
    assert!(Driver::Tokio.try_clock().is_none());
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap()
    };
    let (one, two) = (runtime(), runtime());
    let first = one.block_on(async { Driver::Tokio.clock() });
    let second = two.block_on(async { Driver::Tokio.clock() });
    assert!(!straumr_time::same_time(&first, &second));
    assert!(Arc::ptr_eq(&first, &runtime_clock(one.handle()).unwrap()));
}
