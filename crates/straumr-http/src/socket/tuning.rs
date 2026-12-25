//! Shared defaults for socket users and high-level clients.
use async_lock::Semaphore;
use std::{
    num::NonZeroUsize,
    sync::{Arc, LazyLock},
    time::Duration,
};

pub const DEFAULT_TCP_KEEPALIVE: Duration = Duration::from_secs(60);
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_ATTEMPT_DELAY: Duration = Duration::from_millis(250);
pub(crate) const DEFAULT_LOOKUPS: usize = 16;

/// An OS lookup concurrency budget. Clones share permits even across clients.
/// By default all clients and standalone socket lookups share 16 permits.
#[derive(Debug, Clone)]
pub struct DnsPool(pub(super) Arc<Semaphore>);

impl DnsPool {
    pub fn new(concurrency: NonZeroUsize) -> Self {
        Self(Arc::new(Semaphore::new(concurrency.get())))
    }
}

impl Default for DnsPool {
    fn default() -> Self {
        static SHARED: LazyLock<DnsPool> =
            LazyLock::new(|| DnsPool(Arc::new(Semaphore::new(DEFAULT_LOOKUPS))));
        SHARED.clone()
    }
}
