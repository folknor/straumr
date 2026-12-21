//! The end of a connection as the drivers see it: one deadline, and how far
//! the last look for the peer's Close goes once it has passed.

use core::time::Duration;

use crate::keepalive::{Millis, Timeout};

/// What one read counts for at least, whatever it brought, so that a stream
/// that gives a byte at a time, or none, ends the search as well.
const SEARCH_READ: usize = 1024;

/// One deadline, from the first of this end's Close, the peer's, or a
/// failure. Nothing starts it again. Past it nothing is written. Input is
/// still read, for a Close only, until there is none or the search has cost
/// its allowance: a caller that comes back late finds the answer a peer gave
/// in time, and a peer that floods does not keep the connection.
///
/// Times are since the driver's own start.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Ending {
    /// The configured close timeout.
    timeout: Timeout,
    /// The deadline once it starts.
    at: Option<Millis>,
    left: usize,
}

impl Ending {
    /// `timeout` in milliseconds, as
    /// [`Connection::take_close_timeout`](crate::Connection) gives it.
    pub(crate) const fn new(timeout: Timeout, allowance: usize) -> Self {
        Self {
            timeout,
            at: None,
            left: allowance,
        }
    }

    /// Starts the deadline, the first time only.
    pub(crate) fn start(&mut self, now: Duration) {
        if self.at.is_none() {
            // Rounded up: never shorter than the caller asked for.
            let now = u64::try_from(now.as_nanos().div_ceil(1_000_000)).unwrap_or(u64::MAX);
            self.at = self.timeout.deadline(Millis(now));
        }
    }

    /// Changes the timeout. A deadline that runs already stays.
    pub(crate) fn set_timeout(&mut self, timeout: Timeout) {
        self.timeout = timeout;
    }

    pub(crate) fn at(&self) -> Option<Millis> {
        self.at
    }

    pub(crate) fn expired(&self, now: Duration) -> bool {
        self.at().is_some_and(|at| at <= Millis::from_duration(now))
    }

    /// Accounts for one read of `n` bytes after the deadline.
    pub(crate) fn searched(&mut self, n: usize) {
        self.left = self.left.saturating_sub(n.max(SEARCH_READ));
    }

    /// The maximum size of the next read.
    pub(crate) const fn remaining(&self) -> usize {
        self.left
    }

    /// Whether the search is over.
    pub(crate) const fn exhausted(&self) -> bool {
        self.left == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keepalive::ClockMillis;

    #[test]
    fn test_ending_starts_once_and_rounds_up() {
        let mut e = Ending::new(Timeout::After(ClockMillis::new(Millis(100))), 1024 * 1024);
        assert_eq!(e.at(), None);
        assert!(!e.expired(Duration::MAX));
        e.start(Duration::from_micros(1_500));
        e.start(Duration::from_millis(50));
        assert_eq!(e.at(), Some(Millis(102)));
        assert!(!e.expired(Duration::from_micros(101_999)));
        assert!(e.expired(Duration::from_millis(102)));
    }

    #[test]
    fn test_ending_without_a_timeout_never_expires() {
        let mut e = Ending::new(Timeout::Off, 1024 * 1024);
        e.start(Duration::ZERO);
        assert_eq!(e.at(), None);
        assert!(!e.expired(Duration::MAX));
    }

    #[test]
    fn test_ending_retains_a_saturated_deadline() {
        let mut e = Ending::new(Timeout::After(ClockMillis::new(Millis(1))), 0);
        e.start(Duration::from_millis(u64::MAX));
        e.start(Duration::ZERO);
        assert_eq!(e.at(), Some(Millis(u64::MAX)));
        assert!(e.expired(Duration::from_millis(u64::MAX)));
    }

    #[test]
    fn test_ending_search_is_bounded_in_bytes_and_reads() {
        for (n, reads) in [(0, 1024), (1, 1024), (64 * 1024, 16)] {
            let mut e = Ending::new(Timeout::After(ClockMillis::new(Millis(0))), 1024 * 1024);
            for _ in 0..reads {
                assert!(!e.exhausted());
                e.searched(n);
            }
            assert!(e.exhausted());
        }
    }
}
