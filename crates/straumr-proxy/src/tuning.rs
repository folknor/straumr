#[cfg(any(unix, windows, feature = "pac"))]
use std::sync::mpsc;
#[cfg(test)]
use std::time::Instant;
use std::{sync::Arc, time::Duration};

use straumr_http::{Clock, Deadline};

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
/// Of those, for one resolver. More than one because WinHTTP and CFNetwork
/// evaluate a script for several targets at once.
pub(crate) const LOOKUP_PLACES: usize = 4;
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

/// Time limits and cache lifetimes for the portable PAC engine. Any of them
/// can be `Duration::MAX`: that limit is then off, and what would have expired
/// is kept. A script in `quarantine` is then not asked again while it is cached.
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
    end: Deadline,
}

/// Makes `attempt`, a wait of at most the time it is given, until what is
/// `left` runs out. None is a wait without a limit. A single wait would not
/// do: the standard library takes a finite one that reaches past the end of
/// the clock for one without a limit.
#[cfg(any(unix, windows, feature = "pac"))]
fn in_steps<T>(
    left: impl Fn() -> Duration,
    mut attempt: impl FnMut(Option<Duration>) -> Result<T, mpsc::RecvTimeoutError>,
) -> Result<T, mpsc::RecvTimeoutError> {
    loop {
        let Some(limit) = straumr_time::limit(left()) else {
            return attempt(None);
        };
        let step = limit.min(straumr_time::MAX_WAIT);
        match attempt(Some(step)) {
            // Late, or with the rest of the time still to go.
            Err(mpsc::RecvTimeoutError::Timeout) if step < limit && !left().is_zero() => {}
            result => return result,
        }
    }
}

impl Budget {
    pub(crate) fn new(clock: Arc<dyn Clock>, timeout: Duration) -> Self {
        let end = Deadline::after(clock.now(), timeout);
        Self { clock, end }
    }

    #[cfg(all(
        feature = "pac",
        any(test, not(any(windows, target_os = "macos", straumr_check_macos)))
    ))]
    pub(crate) fn clock(&self) -> Arc<dyn Clock> {
        Arc::clone(&self.clock)
    }

    /// `Duration::MAX` when there is no limit.
    pub(crate) fn remaining(&self) -> Duration {
        self.end.left(self.clock.now())
    }

    /// This budget, or `timeout` from now if that ends first.
    #[cfg(feature = "pac")]
    pub(crate) fn within(&self, timeout: Duration) -> Self {
        let own = Self::new(Arc::clone(&self.clock), timeout);
        Self {
            end: own.end.min(self.end),
            ..own
        }
    }

    #[cfg(any(unix, windows, feature = "pac"))]
    pub(crate) fn recv<T>(&self, rx: &mpsc::Receiver<T>) -> Result<T, mpsc::RecvTimeoutError> {
        in_steps(
            || self.remaining(),
            |limit| match limit {
                Some(limit) => rx.recv_timeout(limit),
                None => rx.recv().map_err(Into::into),
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_budget_can_be_off_or_huge() {
        let budget = |timeout| Budget::new(Arc::new(straumr_http::SystemClock), timeout);
        assert_eq!(budget(Duration::MAX).remaining(), Duration::MAX);
        let huge = budget(Duration::MAX - Duration::from_nanos(1)).remaining();
        assert!(huge > straumr_time::MAX_WAIT && huge < Duration::MAX);
        assert!(budget(Duration::ZERO).remaining().is_zero());
    }

    #[test]
    #[cfg(any(unix, windows, feature = "pac"))]
    fn a_receive_waits_in_steps_for_what_is_left() {
        use mpsc::RecvTimeoutError::{Disconnected, Timeout};
        use std::cell::{Cell, RefCell};
        const DAY: Duration = straumr_time::MAX_WAIT;
        let hour = Duration::from_secs(3600);
        // Every wait runs out, `late` after the time it was given.
        let waits = |limit: Duration, late: Duration| {
            let left = Cell::new(limit);
            let asked = RefCell::new(Vec::new());
            let result = in_steps(
                || left.get(),
                |step| -> Result<(), _> {
                    asked.borrow_mut().push(step);
                    let Some(step) = step else {
                        return Err(Disconnected);
                    };
                    left.set(left.get().saturating_sub(step + late));
                    Err(Timeout)
                },
            );
            (result.unwrap_err(), asked.into_inner())
        };
        let none = Duration::ZERO;
        assert_eq!(waits(Duration::MAX, none), (Disconnected, vec![None]));
        assert_eq!(waits(none, none), (Timeout, vec![Some(none)]));
        assert_eq!(waits(DAY, none), (Timeout, vec![Some(DAY)]));
        assert_eq!(
            waits(DAY * 2 + hour, none),
            (Timeout, vec![Some(DAY), Some(DAY), Some(hour)])
        );
        // The rest of the time went by with the first step.
        assert_eq!(waits(DAY + hour, hour * 2), (Timeout, vec![Some(DAY)]));
        assert_eq!(
            waits(DAY + hour * 3, hour),
            (Timeout, vec![Some(DAY), Some(hour * 2)])
        );
        // An answer ends it at any step.
        let steps = Cell::new(0);
        let second = in_steps(
            || DAY * 5,
            |_| {
                steps.set(steps.get() + 1);
                if steps.get() == 2 {
                    Ok(7)
                } else {
                    Err(Timeout)
                }
            },
        );
        assert_eq!((second, steps.get()), (Ok(7), 2));
    }

    #[test]
    #[cfg(feature = "pac")]
    fn a_shorter_limit_ends_first() {
        let clock = Arc::new(straumr_http::SystemClock);
        let second = Duration::from_secs(1);
        let off = Budget::new(clock, Duration::MAX);
        assert_eq!(off.within(Duration::MAX).remaining(), Duration::MAX);
        assert!(off.within(second).remaining() <= second);
        let short = off.within(second);
        assert!(short.within(second * 60).remaining() <= second);
        assert!(short.within(Duration::MAX).remaining() <= second);
    }
}
