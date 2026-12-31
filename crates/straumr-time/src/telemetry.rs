//! Structured observations of time operations.
use straumr_diagnostics::{
    Level::{Debug, Warn},
    Metadata as Meta,
};

straumr_diagnostics::events! {Event {
    /// The system timer keeper ended unexpectedly.
    TimerKeeperExited => Meta::new(Warn, None),
    /// Polling sleeps now wait in short steps after a start failure.
    TimerFallback => Meta::new(Warn, None),
    /// A replacement timer keeper has started.
    TimerRecovered { after: std::time::Duration, } => Meta::new(Debug,None),
}}
