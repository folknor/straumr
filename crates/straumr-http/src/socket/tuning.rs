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
