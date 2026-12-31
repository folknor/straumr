//! The clocks the drivers run on when they are given none.
use crate::Driver;
use std::sync::Arc;
use straumr_base::time::Clock;

impl Driver {
    /// The driver's own clock: [`SystemClock`](straumr_host::SystemClock), or that of the Tokio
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
            Self::Blocking => Arc::clone(straumr_host::SystemClock::shared()),
            #[cfg(feature = "tokio")]
            Self::Tokio => runtime_clock(&tokio::runtime::Handle::try_current().ok()?)?,
        })
    }
}

#[cfg(feature = "tokio")]
pub(crate) fn runtime_clock(runtime: &tokio::runtime::Handle) -> Option<Arc<dyn Clock>> {
    Some(Arc::new(
        straumr_host::TokioClock::try_new(runtime.clone()).ok()?,
    ))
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
    assert!(!straumr_base::time::same_time(&first, &second));
    assert!(straumr_base::time::same_time(
        &first,
        &runtime_clock(one.handle()).unwrap()
    ));
}
