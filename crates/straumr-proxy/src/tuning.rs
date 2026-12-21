use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use straumr_http::Clock;

pub(crate) const SETTINGS_FAILURE_TTL: Duration = Duration::from_secs(30);
pub(crate) const SETTINGS_REFRESH: Duration = Duration::from_secs(60);
pub(crate) const PAC_TIMEOUT: Duration = Duration::from_secs(3);
pub(crate) const DOWN_TTL: Duration = Duration::from_secs(300);
pub(crate) const SOCKS_ADDRESSES: usize = 4;
#[cfg(any(unix, all(feature = "pac", any(test, not(windows)))))]
pub(crate) const HELPER_POLL: Duration = Duration::from_millis(1);
#[cfg(any(unix, all(feature = "pac", any(test, not(windows)))))]
pub(crate) const HELPER_OUTPUT: usize = 1 << 20;

pub(crate) const LOGIN_SWEEP: usize = 64;
pub(crate) const LOGIN_CAPACITY: usize = 1024;
pub(crate) const LOGIN_BACKOFF: Duration = Duration::from_secs(64);
pub(crate) const DOWN_CAPACITY: usize = 1024;
pub(crate) const LOOKUP_CAPACITY: usize = 16;
#[cfg(any(unix, all(feature = "pac", any(test, not(windows)))))]
pub(crate) const HELPER_READERS: usize = 16;
#[cfg(any(target_os = "macos", straumr_check_macos))]
pub(crate) const CF_RUN_LOOP_SLICE: Duration = Duration::from_millis(50);
pub(crate) const CONNECT_MARGIN: Duration = Duration::from_secs(1);

#[cfg(feature = "pac")]
pub(crate) mod pac {
    pub(crate) const SCRIPT_BYTES: usize = 1 << 20;
    pub(crate) const SCRIPT_STACK: usize = 16 << 20;
    pub(crate) const LOOP_ITERATIONS: u64 = 20_000_000;
    pub(crate) const RECURSION: usize = 400;
    pub(crate) const CACHED_SCRIPTS: usize = 8;
    pub(crate) const CACHED_NAMES: usize = 256;
    pub(crate) const GLOB_STEPS: u64 = 50_000_000;
    pub(crate) const LOOKUPS_PER_CALL: u32 = 32;
    pub(crate) const DNS_WORKERS: usize = 16;
    pub(crate) const SCRIPT_WORKERS: usize = 64;
    #[cfg(any(test, not(any(windows, target_os = "macos", straumr_check_macos))))]
    pub(crate) const REDIRECTS: usize = 3;
}

/// Time limits and cache lifetimes for the portable PAC engine.
#[cfg(feature = "pac")]
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct PacTuning {
    pub dns_timeout: Duration,
    pub dns_ttl: Duration,
    pub quarantine: Duration,
    pub script_ttl: Duration,
    pub failure_ttl: Duration,
}

#[cfg(feature = "pac")]
impl Default for PacTuning {
    fn default() -> Self {
        Self {
            dns_timeout: Duration::from_secs(2),
            dns_ttl: Duration::from_secs(30),
            quarantine: Duration::from_secs(30),
            script_ttl: Duration::from_secs(300),
            failure_ttl: Duration::from_secs(30),
        }
    }
}

#[cfg(test)]
pub(crate) fn monotonic_now() -> Instant {
    straumr_http::Clock::now(&straumr_http::SystemClock)
}

#[allow(clippy::disallowed_methods, reason = "default NTLM wall-clock source")]
pub(crate) fn wall_now() -> std::time::SystemTime {
    std::time::SystemTime::now()
}

#[derive(Clone)]
pub(crate) struct Budget {
    clock: Arc<dyn Clock>,
    end: Instant,
}

impl Budget {
    pub(crate) fn new(clock: Arc<dyn Clock>, timeout: Duration) -> Self {
        let now = clock.now();
        Self {
            clock,
            end: now.checked_add(timeout).unwrap_or(now),
        }
    }

    #[cfg(all(
        feature = "pac",
        any(test, not(any(windows, target_os = "macos", straumr_check_macos)))
    ))]
    pub(crate) fn clock(&self) -> Arc<dyn Clock> {
        Arc::clone(&self.clock)
    }

    pub(crate) fn remaining(&self) -> Duration {
        self.end.saturating_duration_since(self.clock.now())
    }
}
