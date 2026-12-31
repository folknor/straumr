//! Coordinates on a monotonic clock.
use std::{
    cmp::Ordering,
    ops::{Add, AddAssign, Sub, SubAssign},
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
    time::{Duration, Instant},
};

/// Opaque identity and progress policy of a custom source.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Timeline {
    id: usize,
    runtime: bool,
}

impl Timeline {
    fn unique(runtime: bool) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(1);
        let id = NEXT
            .try_update(Relaxed, Relaxed, |id| id.checked_add(1))
            .expect("clock identity space exhausted");
        Self { id, runtime }
    }
}

/// The state of one time source and its permanent identity. Share the source
/// (for example in an Arc) across readers. Copying the state into a new
/// source gives the copy a distinct timeline, even at the same instant.
#[derive(Debug)]
pub struct TimeSource<T> {
    state: T,
    base: TimeBase,
}

impl<T> TimeSource<T> {
    pub fn new(state: T) -> Self {
        Self {
            state,
            base: TimeBase::Custom(Timeline::unique(false)),
        }
    }

    /// A source that requires its executor to make progress.
    pub fn runtime(state: T) -> Self {
        Self {
            state,
            base: TimeBase::Custom(Timeline::unique(true)),
        }
    }

    pub fn base(&self) -> TimeBase {
        self.base
    }
}

impl<T> std::ops::Deref for TimeSource<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.state
    }
}

/// How a clock progresses. An independent clock can wake a blocked thread
/// without running any work on that thread.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum TimeBase {
    System,
    Custom(Timeline),
}

impl TimeBase {
    pub fn needs_runtime(self) -> bool {
        matches!(self, Self::Custom(Timeline { runtime: true, .. }))
    }

    /// Tag a raw sample at the clock implementation boundary.
    pub fn reading(self, at: Instant) -> Reading {
        Reading { at, base: self }
    }

    /// Ask [`Clock::base`](crate::time::Clock::base) with the same check as
    /// [`now`](crate::time::now). Whoever has a clock of a caller asks it this way.
    #[must_use]
    #[track_caller]
    pub fn of(clock: &dyn crate::time::Clock) -> Self {
        crate::ambient::foreign(|| clock.base())
    }
}

/// A point on one timeline. Ordering and subtraction return None across timelines.
/// Use [projection](crate::time::Cutoff::project) to move a deadline to another clock.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Reading {
    pub(super) at: Instant,
    pub(super) base: TimeBase,
}

impl Reading {
    pub fn system() -> Self {
        // real-time: sample the system timeline directly.
        TimeBase::System.reading(Instant::now())
    }

    pub fn base(self) -> TimeBase {
        self.base
    }

    /// Extract a coordinate for a timer on this same clock.
    pub fn on(self, base: TimeBase) -> Option<Instant> {
        (self.base == base).then_some(self.at)
    }
    pub(super) fn check(self, base: TimeBase) {
        assert_eq!(self.base, base, "different clocks");
    }

    /// Clamp a finite offset to the last point this clock can represent.
    pub fn saturating_add(self, by: Duration) -> Self {
        self.checked_add(by)
            .unwrap_or_else(|| crate::time::last_instant(self, by))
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
        self.on(earlier.base)?.checked_duration_since(earlier.at)
    }
    /// Zero for reversed readings, None for unrelated sources.
    pub fn saturating_duration_since(self, earlier: Self) -> Option<Duration> {
        Some(self.on(earlier.base)?.saturating_duration_since(earlier.at))
    }
}

impl PartialOrd for Reading {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.on(other.base)?.cmp(&other.at))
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
    type Output = Option<Duration>;
    fn sub(self, earlier: Self) -> Self::Output {
        self.saturating_duration_since(earlier)
    }
}
