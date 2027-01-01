//! The clocks the drivers run on when they are given none.
use crate::Driver;
#[cfg(feature = "tokio")]
use std::sync::Arc;
use straumr_base::time::Clock;

/// The driver could not obtain its default clock.
#[derive(Debug)]
#[non_exhaustive]
pub enum ClockError {
    #[cfg(feature = "tokio")]
    Tokio(straumr_host::TokioUnavailable),
}
impl std::fmt::Display for ClockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the driver clock is unavailable")
    }
}
impl std::error::Error for ClockError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match *self {
            #[cfg(feature = "tokio")]
            Self::Tokio(ref cause) => Some(cause),
        }
    }
}

impl straumr_base::QuotesNobody for ClockError {}

impl Driver {
    /// The system clock for blocking calls, or the clock of the current
    /// Tokio runtime. Tokio needs live timers. Socket registration also
    /// needs I/O. With aborting panics enable both before use.
    pub fn try_clock(self) -> Result<straumr_base::Shared<dyn Clock>, ClockError> {
        Ok(match self {
            #[cfg(feature = "blocking")]
            Self::Blocking => straumr_host::SystemClock::shared().clone(),
            #[cfg(feature = "tokio")]
            Self::Tokio => {
                Arc::new(straumr_host::TokioClock::try_current().map_err(ClockError::Tokio)?).into()
            }
        })
    }
}

#[cfg(all(test, feature = "tokio"))]
mod tests;
