//! Points in the time of the calendar. How long something lasts is a [`Duration`], and none of
//! these becomes one without the other point that it is measured from.
use std::time::{Duration, SystemTime};

/// A second of Unix time: so many after 1970 began in UTC, or before it if negative. Dates in
/// certificates and in fields of HTTP are as exact as this.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixSecond(i64);

impl UnixSecond {
    /// The first second of 1970.
    pub const EPOCH: Self = Self(0);
    pub const MIN: Self = Self(i64::MIN);
    pub const MAX: Self = Self(i64::MAX);

    #[must_use]
    pub const fn new(since_1970: i64) -> Self {
        Self(since_1970)
    }

    #[must_use]
    pub const fn get(self) -> i64 {
        self.0
    }

    /// So many seconds later, unless that is beyond [`MAX`](Self::MAX).
    #[must_use]
    pub const fn checked_add(self, seconds: u64) -> Option<Self> {
        match self.0.checked_add_unsigned(seconds) {
            Some(second) => Some(Self(second)),
            None => None,
        }
    }

    /// So many seconds earlier, unless that is before [`MIN`](Self::MIN).
    #[must_use]
    pub const fn checked_sub(self, seconds: u64) -> Option<Self> {
        match self.0.checked_sub_unsigned(seconds) {
            Some(second) => Some(Self(second)),
            None => None,
        }
    }

    /// How long after `earlier` this is. `None` if it is before it.
    #[must_use]
    pub const fn since(self, earlier: Self) -> Option<Duration> {
        if self.0 < earlier.0 {
            return None;
        }
        Some(Duration::from_secs(self.0.abs_diff(earlier.0)))
    }
}

/// A moment of Unix time, as a [`WallClock`](super::WallClock) tells it.
///
/// It is a point in time and no length of it, so it cannot be taken for a timeout:
///
/// ```compile_fail,E0277
/// use straumr_base::time::{Timeout, UnixSecond, UnixTime};
/// let _: Timeout = UnixTime::from(UnixSecond::EPOCH).into();
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnixTime {
    second: UnixSecond,
    /// Below a whole second, and after its beginning also before 1970.
    nanos: u32,
}

const SECOND: u32 = 1_000_000_000;

impl UnixTime {
    /// So many nanoseconds after `second` began. `None` for a whole second of them or more.
    #[must_use]
    pub const fn new(second: UnixSecond, nanos: u32) -> Option<Self> {
        if nanos < SECOND {
            Some(Self { second, nanos })
        } else {
            None
        }
    }

    /// The second that this is in, which began no later than this.
    #[must_use]
    pub const fn second(self) -> UnixSecond {
        self.second
    }

    /// How many nanoseconds after its [`second`](Self::second) began it is.
    #[must_use]
    pub const fn subsec_nanos(self) -> u32 {
        self.nanos
    }

    /// So much later, if there is such a time.
    #[must_use]
    pub const fn checked_add(self, by: Duration) -> Option<Self> {
        // Both are below a second, so the sum fits.
        let nanos = self.nanos + by.subsec_nanos();
        let Some(second) = self.second.checked_add(by.as_secs()) else {
            return None;
        };
        if nanos < SECOND {
            return Self::new(second, nanos);
        }
        match second.checked_add(1) {
            Some(second) => Self::new(second, nanos - SECOND),
            None => None,
        }
    }

    /// So much earlier, if there is such a time.
    #[must_use]
    pub const fn checked_sub(self, by: Duration) -> Option<Self> {
        let Some(second) = self.second.checked_sub(by.as_secs()) else {
            return None;
        };
        if let Some(nanos) = self.nanos.checked_sub(by.subsec_nanos()) {
            return Self::new(second, nanos);
        }
        match second.checked_sub(1) {
            Some(second) => Self::new(second, self.nanos + SECOND - by.subsec_nanos()),
            None => None,
        }
    }

    /// How long after `earlier` this is. `None` if it is before it.
    #[must_use]
    pub const fn since(self, earlier: Self) -> Option<Duration> {
        let Some(seconds) = self.second.since(earlier.second) else {
            return None;
        };
        if let Some(nanos) = self.nanos.checked_sub(earlier.nanos) {
            return Some(Duration::new(seconds.as_secs(), nanos));
        }
        match seconds.as_secs().checked_sub(1) {
            Some(seconds) => Some(Duration::new(seconds, self.nanos + SECOND - earlier.nanos)),
            None => None,
        }
    }
}

/// The beginning of that second.
impl From<UnixSecond> for UnixTime {
    fn from(second: UnixSecond) -> Self {
        Self { second, nanos: 0 }
    }
}

/// Exact on every system that has a clock, where none holds more seconds than this does. What is
/// beyond, as the type allows it where there is no clock, becomes the first or the last time.
impl From<SystemTime> for UnixTime {
    fn from(time: SystemTime) -> Self {
        let epoch = Self::from(UnixSecond::EPOCH);
        match time.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(since) => epoch.checked_add(since).unwrap_or(Self {
                second: UnixSecond::MAX,
                nanos: SECOND - 1,
            }),
            Err(before) => epoch
                .checked_sub(before.duration())
                .unwrap_or(Self::from(UnixSecond::MIN)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn at(second: i64, nanos: u32) -> UnixTime {
        UnixTime::new(UnixSecond::new(second), nanos).unwrap()
    }

    #[test]
    fn seconds_add_up_to_both_ends() {
        let (min, max) = (UnixSecond::MIN, UnixSecond::MAX);
        assert_eq!(max.since(min), Some(Duration::from_secs(u64::MAX)));
        assert_eq!(min.checked_add(u64::MAX), Some(max));
        assert_eq!(max.checked_sub(u64::MAX), Some(min));
        assert_eq!(max.checked_add(1), None);
        assert_eq!(min.checked_sub(1), None);
        assert_eq!(UnixSecond::EPOCH.since(UnixSecond::new(1)), None);
        assert_eq!(max.since(max), Some(Duration::ZERO));
    }

    #[test]
    fn a_time_carries_and_borrows_a_second() {
        let half = Duration::from_millis(500);
        assert_eq!(at(0, 500_000_000).checked_add(half), Some(at(1, 0)));
        assert_eq!(at(0, 0).checked_sub(half), Some(at(-1, 500_000_000)));
        let nano = Duration::from_nanos(1);
        assert_eq!(at(0, 0).checked_sub(nano), Some(at(-1, 999_999_999)));
        assert_eq!(at(-1, 999_999_999).second(), UnixSecond::new(-1));
        assert_eq!(at(101, 0).since(at(100, 750_000_000)), Some(half / 2));
        assert_eq!(at(0, 0).since(at(0, 1)), None);
        assert_eq!(
            at(1, 0).since(at(0, 1)),
            Some(Duration::new(0, 999_999_999))
        );
        let last = at(i64::MAX, 999_999_999);
        assert_eq!(last.checked_add(nano), None);
        assert_eq!(at(i64::MIN, 0).checked_sub(nano), None);
        assert_eq!(
            last.since(at(i64::MIN, 0)),
            Some(Duration::new(u64::MAX, 999_999_999))
        );
        assert_eq!(at(0, 0).checked_add(Duration::MAX), None);
        assert_eq!(UnixTime::new(UnixSecond::EPOCH, SECOND), None);
    }

    #[test]
    fn the_time_of_the_system_keeps_its_fraction_on_both_sides_of_1970() {
        let (epoch, step) = (SystemTime::UNIX_EPOCH, Duration::from_millis(1_250));
        assert_eq!(UnixTime::from(epoch), at(0, 0));
        assert_eq!(UnixTime::from(epoch + step), at(1, 250_000_000));
        assert_eq!(UnixTime::from(epoch - step), at(-2, 750_000_000));
    }
}
