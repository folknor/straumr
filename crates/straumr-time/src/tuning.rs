//! Wait budgets and platform bounds. Unit rounding stays in the OS adapters.
use std::time::Duration;
#[cfg(feature = "dns")]
pub const MAX_ADDRESSES: usize = 64;
pub(crate) const MAX_WAIT: Duration = Duration::from_secs(24 * 60 * 60);
pub(crate) const SAMPLE: Duration = Duration::from_millis(100);
#[cfg(feature = "stream")]
pub(crate) const LAST_ANSWER_TIME: Duration = Duration::from_secs(1);
pub(crate) const THREAD_RETRY: Duration = Duration::from_millis(100);
pub(crate) const FALLBACK_POLL: Duration = Duration::from_millis(1);
#[cfg(feature = "stream")]
pub(crate) const PACE: Duration = Duration::from_millis(10);
#[cfg(feature = "stream")]
pub(crate) const ATTEMPTS: usize = 64;
#[cfg(feature = "tcp")]
pub(crate) const DEFAULT_TCP_KEEPALIVE: Duration = Duration::from_secs(60);

/// Two consecutive immediate readiness misses trigger a pause.
#[cfg(feature = "stream")]
pub(crate) const MISSES: u8 = 2;
#[cfg(feature = "socket")]
pub(crate) const WAIT_STEP: Duration = if cfg!(windows) { SAMPLE } else { MAX_WAIT };
/// Bound what Winsock can accept before the next deadline check.
#[cfg(feature = "socket")]
pub(crate) const SEND_SLICE: usize = if cfg!(windows) { 1 << 16 } else { usize::MAX };
/// Apply the Linux ceiling on all platforms.
#[cfg(feature = "tcp")]
pub(crate) const KEEPALIVE_MAX: Duration = Duration::from_secs(32_767);
#[cfg(all(windows, feature = "tcp"))]
pub(crate) const PROBE_INTERVAL: Duration = Duration::from_secs(1);

#[test]
fn settings_sampling() {
    assert_eq!(SAMPLE, Duration::from_millis(100));
    assert!(
        include_str!("../../../docs/timeouts-and-errors.md")
            .contains("try again every tenth of a second")
    );
    #[cfg(feature = "socket")]
    assert_eq!(
        crate::sockets::first(&[0; 65537]).len(),
        if cfg!(windows) { 65536 } else { 65537 }
    );
}
