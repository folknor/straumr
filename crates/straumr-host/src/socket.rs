//! Sockets whose timeouts hold, and what the system needs to be told of one, or asked.
//!
//! [`TimedSocket`] is for blocking code. A Unix socket that is polled has one of its own for each
//! reactor, in the modules `tokio` and `async_io`. The functions are for whoever keeps the time of a non-blocking socket
//! itself, as the blocking drivers of straumr-server do, which have a clock of their own and look
//! for a stop between two waits.
#[cfg(all(unix, feature = "async-io-socket"))]
pub mod async_io;
mod drain;
#[cfg(feature = "tcp")]
mod keepalive;
#[cfg(all(unix, any(feature = "tokio-socket", feature = "async-io-socket")))]
mod look;
mod options;
mod timed;
#[cfg(all(unix, feature = "tokio-socket"))]
pub mod tokio;
#[cfg(feature = "tcp")]
mod user_timeout;
mod waiting;

#[cfg(feature = "tcp")]
pub use crate::tuning::{DEFAULT_TCP_KEEPALIVE, KEEPALIVE_MAX, USER_TIMEOUT_MAX};
pub use drain::DrainBudget;
#[cfg(feature = "tcp")]
pub use keepalive::{Idle, Keepalive};
pub use options::{Applied, no_linger, set_option};
pub use timed::{HandoffError, NotRestored, Prepared, Socket, TimedSocket};
#[cfg(feature = "tcp")]
pub use user_timeout::{Unacknowledged, UserTimeout};
pub use waiting::{READABLE, at_once, first, no_room_yet, room_step, timespec, wait, write_failed};

#[cfg(all(test, unix, feature = "tokio-socket", feature = "async-io-socket"))]
mod unix_tests;
