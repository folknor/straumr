//! Diagnostics captured by tests on one thread or in one process.
#![forbid(unsafe_code)]

mod observed;
pub mod process_events;
pub use observed::{observe, observed, observed_as};
