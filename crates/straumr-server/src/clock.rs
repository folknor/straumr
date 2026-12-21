use crate::{DateCache, HttpDate};
use std::{
    cell::RefCell,
    time::{Duration, SystemTime},
};

/// Keep system waits within the bounds accepted by older kernels.
pub(crate) const MAX_OS_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);
pub(crate) const MAX_IDLE_WAIT: Duration = Duration::from_secs(60 * 60);
pub(crate) const ACCEPT_RETRY: Duration = Duration::from_millis(25);

pub(crate) const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const DEFAULT_UPLOAD_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const DEFAULT_LINGER_TIMEOUT: Duration = Duration::from_secs(1);
pub(crate) const DEFAULT_LINGER_BYTES: usize = 1024 * 1024;
#[cfg(feature = "web")]
pub(crate) const DEFAULT_ADMISSION_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(feature = "web")]
pub(crate) const DEFAULT_MAX_PENDING: usize = 16;

thread_local! {
    static DATE: RefCell<DateCache> = const { RefCell::new(DateCache::new()) };
}

pub(crate) fn now() -> SystemTime {
    SystemTime::now()
}

pub(crate) fn date(time: SystemTime) -> HttpDate {
    let seconds = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    DATE.with(|cache| *cache.borrow_mut().update(seconds))
}
