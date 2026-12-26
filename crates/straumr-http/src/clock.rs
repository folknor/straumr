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
    /// With the Tokio driver outside a runtime.
    #[must_use]
    pub fn clock(self) -> Arc<dyn Clock> {
        match self {
            #[cfg(feature = "blocking")]
            Self::Blocking => {
                use std::sync::LazyLock;
                // The same one each time: a deadline is known by its clock.
                static SYSTEM: LazyLock<Arc<straumr_time::SystemClock>> =
                    LazyLock::new(Arc::default);
                Arc::<straumr_time::SystemClock>::clone(&SYSTEM)
            }
            #[cfg(feature = "tokio")]
            Self::Tokio => Arc::new(straumr_time::TokioClock::current()),
        }
    }
}
