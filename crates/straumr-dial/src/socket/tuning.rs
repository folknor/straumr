//! Defaults and bounds of lookups, dials and loads of roots.
use std::{num::NonZeroUsize, time::Duration};

pub use straumr_host::socket::DEFAULT_TCP_KEEPALIVE;
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_ATTEMPT_DELAY: Duration = Duration::from_millis(250);
pub(crate) const DEFAULT_LOOKUPS: usize = 16;

/// Per running service queue and per shared load, independent of worker capacity.
pub(crate) const WAITERS: usize = 1024;
/// Addresses retained per resolution.
pub(super) use straumr_host::dns::MAX_ADDRESSES as ANSWERS;
/// Concurrent attempts per dial.
pub(super) const LIVE: usize = 8;
/// New attempts per poll, including immediate failures.
pub(super) const STARTS: usize = 8;

/// How many sockets are tried for one address before an unusable port is a
/// failure.
pub(super) const PORT_TRIES: NonZeroUsize = NonZeroUsize::new(3).unwrap();

impl crate::tls::RootPool {
    /// Maximum simultaneous configured root loads across all policies in the process.
    /// A load that hangs keeps its place even after its callers give up.
    pub const PROCESS_LIMIT: usize = 16;
}

/// Wake Windows polling after enqueuing a wait, see reactor::Rearm.
#[cfg(feature = "blocking")]
pub(super) const REARM: Duration = Duration::from_millis(1);
