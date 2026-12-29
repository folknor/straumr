//! Shared defaults for socket users and high-level clients.
use crate::offload::Places;
use std::{
    num::NonZeroUsize,
    sync::{Arc, LazyLock},
    time::Duration,
};

pub use straumr_time::tcp::DEFAULT_TCP_KEEPALIVE;
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_ATTEMPT_DELAY: Duration = Duration::from_millis(250);
pub(crate) const DEFAULT_LOOKUPS: usize = 16;

/// Per running service queue and per shared load, independent of worker capacity.
pub(crate) const WAITERS: usize = 1024;
/// Addresses retained per resolution.
pub(super) const ANSWERS: usize = 256;
/// Concurrent attempts per dial.
pub(super) const LIVE: usize = 8;
/// New attempts per poll, including immediate failures.
pub(super) const STARTS: usize = 8;

/// An OS lookup concurrency budget. Clones share permits even across clients.
/// By default all clients and standalone socket lookups share 16 permits.
///
/// It is the only limit there is. Each lookup runs on a thread of its own, with either
/// driver, and counts until the system has answered, also if nobody waits for it any more.
#[derive(Clone)]
pub struct DnsPool(pub(super) Arc<Places>);
impl std::fmt::Debug for DnsPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DnsPool(..)")
    }
}

impl DnsPool {
    /// Total permits, including those in use.
    pub fn capacity(&self) -> usize {
        self.0.1
    }

    /// Whether both pools draw on the same permits.
    pub fn shares_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub fn new(concurrency: NonZeroUsize) -> Self {
        Self(Places::new(concurrency.get()))
    }
}

impl Default for DnsPool {
    fn default() -> Self {
        static SHARED: LazyLock<DnsPool> = LazyLock::new(|| DnsPool(Places::new(DEFAULT_LOOKUPS)));
        SHARED.clone()
    }
}

/// How often an interrupted read is made again at once. After that it is left to the next
/// poll, so that timers have their turn.
#[cfg(all(unix, feature = "blocking"))]
pub(crate) const READS: usize = 16;

/// How many sockets are tried for one address before an unusable port is a
/// failure.
pub(super) const PORT_TRIES: NonZeroUsize = NonZeroUsize::new(3).unwrap();

/// How many loads there can be at a time in the process. Nothing ends one that hangs, and a
/// program can make a policy for each of its clients. If all of them hang, others wait.
pub(crate) const LOADS: usize = 16;

/// Wake Windows polling after enqueuing a wait, see reactor::Rearm.
#[cfg(feature = "blocking")]
pub(super) const REARM: Duration = Duration::from_millis(1);
