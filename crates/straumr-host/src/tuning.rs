//! Wait budgets and platform bounds. Unit rounding stays in the OS adapters.
use std::time::Duration;
#[cfg(feature = "dns")]
pub const MAX_ADDRESSES: usize = 64;
pub(crate) const SAMPLE: Duration = Duration::from_millis(100);
#[cfg(feature = "stream")]
pub(crate) const LAST_ANSWER_TIME: Duration = Duration::from_secs(1);
pub(crate) const THREAD_RETRY: Duration = Duration::from_millis(100);
pub(crate) const FALLBACK_POLL: Duration = Duration::from_millis(1);
#[cfg(feature = "stream")]
pub(crate) const PACE: Duration = Duration::from_millis(10);
#[cfg(feature = "stream")]
pub(crate) const LAYERED_PACE: Duration = Duration::from_millis(1);
#[cfg(feature = "stream")]
pub(crate) const ATTEMPTS: usize = 64;
#[cfg(feature = "tcp")]
pub(crate) const DEFAULT_TCP_KEEPALIVE: Duration = Duration::from_secs(60);

/// Two consecutive immediate readiness misses trigger a pause.
#[cfg(feature = "stream")]
pub(crate) const MISSES: u8 = 2;
#[cfg(feature = "socket")]
pub(crate) const WAIT_STEP: Duration = if cfg!(windows) {
    SAMPLE
} else {
    straumr_base::time::MAX_WAIT
};
/// Bound what Winsock can accept before the next deadline check.
#[cfg(feature = "socket")]
pub(crate) const SEND_SLICE: usize = if cfg!(windows) { 1 << 16 } else { usize::MAX };
/// Apply the Linux ceiling on all platforms.
#[cfg(feature = "tcp")]
pub(crate) const KEEPALIVE_MAX: Duration = Duration::from_secs(32_767);
#[cfg(all(windows, feature = "tcp"))]
pub(crate) const PROBE_INTERVAL: Duration = Duration::from_secs(1);

/// Linux keeps this many bytes of a name, and `ps`, `top` and debuggers show no more.
pub(crate) const SHOWN: usize = 15;

#[cfg(any(test, feature = "process"))]
pub(crate) mod process {
    use super::Duration;
    use std::num::NonZeroU32;
    use straumr_base::time::Backoff;
    pub(crate) const LIVE_POLL_MAX: Duration = Duration::from_millis(50);
    #[derive(Clone, Copy)]
    pub(crate) struct Policy {
        pub(crate) first: Duration,
        /// Each pause is longer than the one before by this part of it.
        pub(crate) part: NonZeroU32,
        pub(crate) ceiling: Duration,
        pub(crate) reporter_retry: Duration,
        pub(crate) warn: Duration,
        pub(crate) capacity: usize,
    }
    impl Policy {
        /// Between the looks at one child that nobody waits for any more.
        pub(crate) fn pauses(self) -> Backoff {
            Backoff::new(self.first, self.ceiling, self.part)
        }
    }
    pub(crate) const PRODUCTION: Policy = Policy {
        first: Duration::from_millis(1),
        // They double.
        part: NonZeroU32::MIN,
        ceiling: Duration::from_secs(1),
        reporter_retry: Duration::from_secs(1),
        warn: Duration::from_secs(5),
        capacity: 256,
    };
    const _: () = assert!(PRODUCTION.capacity > 0);
}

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
