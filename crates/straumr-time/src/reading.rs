//! Coordinates on a monotonic clock.
use std::{
    cmp::Ordering,
    ops::{Add, AddAssign, Sub, SubAssign},
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
    time::{Duration, Instant},
};

/// Stable identity shared by clocks whose readings are interchangeable.
/// Allocate once per time base and copy it when cloning the clock.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Timeline(usize);

impl Timeline {
    pub fn unique() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(1);
        Self(
            NEXT.try_update(Relaxed, Relaxed, |id| id.checked_add(1))
                .expect("clock identity space exhausted"),
        )
    }
}

/// How a clock progresses. An independent clock can wake a blocked thread
/// without running any work on that thread.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum TimeBase {
    System,
    Independent(Timeline),
    Runtime(Timeline),
}

impl TimeBase {
    /// Tag a raw sample at the clock implementation boundary.
    pub fn reading(self, at: Instant) -> Reading {
        Reading { at, base: self }
    }

    pub(crate) fn of(clock: &dyn crate::Clock) -> Self {
        straumr_base::ambient::foreign(|| clock.base())
    }
}

/// A point on one timeline. Ordering and subtraction across clocks panic.
/// Use [projection](crate::Cutoff::project) to move a deadline to another clock.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Reading {
    pub(crate) at: Instant,
    pub(crate) base: TimeBase,
}

impl Reading {
    pub fn system() -> Self {
        TimeBase::System.reading(crate::SystemClock::sample())
    }

    /// Extract a coordinate for a timer on this same clock.
    pub fn on(self, base: TimeBase) -> Instant {
        self.check(base);
        self.at
    }
    pub(crate) fn check(self, base: TimeBase) {
        assert_eq!(self.base, base, "different clocks");
    }

    /// Clamp a finite offset to the last point this clock can represent.
    pub fn saturating_add(self, by: Duration) -> Self {
        self.checked_add(by)
            .unwrap_or_else(|| crate::last_instant(self, by))
    }

    pub fn checked_add(self, by: Duration) -> Option<Self> {
        Some(Self {
            at: self.at.checked_add(by)?,
            ..self
        })
    }
    pub fn checked_sub(self, by: Duration) -> Option<Self> {
        Some(Self {
            at: self.at.checked_sub(by)?,
            ..self
        })
    }
    pub fn checked_duration_since(self, earlier: Self) -> Option<Duration> {
        self.check(earlier.base);
        self.at.checked_duration_since(earlier.at)
    }
    pub fn saturating_duration_since(self, earlier: Self) -> Duration {
        self.checked_duration_since(earlier).unwrap_or_default()
    }
    pub fn duration_since(self, earlier: Self) -> Duration {
        self.saturating_duration_since(earlier)
    }
}

impl Ord for Reading {
    fn cmp(&self, other: &Self) -> Ordering {
        self.check(other.base);
        self.at.cmp(&other.at)
    }
}
impl PartialOrd for Reading {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Add<Duration> for Reading {
    type Output = Self;
    fn add(self, by: Duration) -> Self {
        Self {
            at: self.at + by,
            ..self
        }
    }
}
impl AddAssign<Duration> for Reading {
    fn add_assign(&mut self, by: Duration) {
        self.at += by;
    }
}
impl Sub<Duration> for Reading {
    type Output = Self;
    fn sub(self, by: Duration) -> Self {
        Self {
            at: self.at - by,
            ..self
        }
    }
}
impl SubAssign<Duration> for Reading {
    fn sub_assign(&mut self, by: Duration) {
        self.at -= by;
    }
}
impl Sub for Reading {
    type Output = Duration;
    fn sub(self, earlier: Self) -> Duration {
        self.saturating_duration_since(earlier)
    }
}
