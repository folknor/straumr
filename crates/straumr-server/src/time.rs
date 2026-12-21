//! Elapsed-time budgets and bounded operating-system waits.
use std::{
    io, thread,
    time::{Duration, Instant},
};

/// A positive interval between wakeups.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct NonZeroDuration(Duration);

impl NonZeroDuration {
    pub const fn new(duration: Duration) -> Option<Self> {
        if duration.is_zero() {
            None
        } else {
            Some(Self(duration))
        }
    }
    pub const fn get(self) -> Duration {
        self.0
    }
}

/// Keep system waits within the bounds accepted by older kernels.
pub(crate) const MAX_OS_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);
pub(crate) const MAX_IDLE_WAIT: Duration = Duration::from_secs(60 * 60);

#[derive(Clone, Copy)]
pub(crate) struct Deadline(Option<Instant>);

impl Deadline {
    pub(crate) fn optional(start: Instant, budget: Option<Duration>) -> Self {
        Self(budget.and_then(|duration| start.checked_add(duration)))
    }

    pub(crate) fn new(start: Instant, budget: Duration) -> Self {
        Self(start.checked_add(budget))
    }

    /// When it passes, if ever.
    #[cfg(feature = "web")]
    pub(crate) fn end(self) -> Option<Instant> {
        self.0
    }

    pub(crate) fn left(self, now: Instant) -> io::Result<Duration> {
        let left = self
            .0
            .map_or(Duration::MAX, |end| end.saturating_duration_since(now));
        if left.is_zero() {
            Err(io::ErrorKind::TimedOut.into())
        } else {
            Ok(left)
        }
    }
}

/// Socket timers can fire before the caller's deadline, including when the
/// deadline exceeds the longest timeout supported by the platform.
pub(crate) fn socket_attempt<T>(
    mut remaining: impl FnMut() -> io::Result<Duration>,
    mut attempt: impl FnMut(Duration) -> io::Result<io::Result<T>>,
) -> io::Result<T> {
    loop {
        let result = attempt(remaining()?.min(MAX_OS_TIMEOUT))?;
        match result {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                thread::sleep(remaining()?.min(Duration::from_millis(1)));
            }
            result => return result,
        }
    }
}

#[test]
fn intervals_preserve_submillisecond_precision() {
    assert_eq!(NonZeroDuration::new(Duration::ZERO), None);
    let tick = Duration::from_nanos(1);
    assert_eq!(NonZeroDuration::new(tick).unwrap().get(), tick);
}
