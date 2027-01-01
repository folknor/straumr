//! The Gregorian calendar, also for the time before there was one, as days before and after
//! 1970-01-01. The arithmetic is Howard Hinnant's: a year begins in March, so that a leap day is
//! the last day of one, and 400 years are always as long.

use crate::time::{UnixSecond, UnixTime};

/// Unix seconds in one calendar day.
const SECONDS_PER_DAY: i64 = 86_400;
/// Last Unix second with a four-digit Gregorian year.
pub const LAST_FOUR_DIGIT_SECOND: UnixSecond = UnixSecond::new(253_402_300_799);

/// A `FILETIME` of Windows: steps of 100 ns since 1601 began in UTC.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileTime(u64);

impl FileTime {
    /// The last one that there is.
    pub const MAX: Self = Self(u64::MAX);

    /// The step that `time` is in. `None` before 1601 and after [`MAX`](Self::MAX).
    #[must_use]
    pub const fn at(time: UnixTime) -> Option<Self> {
        let Some(seconds) = time.second().checked_add(11_644_473_600) else {
            return None;
        };
        if seconds.get() < 0 {
            return None;
        }
        let Some(ticks) = seconds.get().unsigned_abs().checked_mul(10_000_000) else {
            return None;
        };
        match ticks.checked_add((time.subsec_nanos() / 100) as u64) {
            Some(ticks) => Some(Self(ticks)),
            None => None,
        }
    }

    #[must_use]
    pub const fn ticks(self) -> u64 {
        self.0
    }

    /// The word that is called `dwLowDateTime`.
    #[must_use]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the other word has the rest"
    )]
    pub const fn low(self) -> u32 {
        self.0 as u32
    }

    /// The word that is called `dwHighDateTime`.
    #[must_use]
    pub const fn high(self) -> u32 {
        (self.0 >> 32) as u32
    }
}

/// Days in 400 years.
const ERA: i64 = 146_097;
/// From the first of March of the year 0 to 1970-01-01.
const EPOCH: i64 = 719_468;

/// A signed count from 1970-01-01.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EpochDay(pub i64);

/// A month of the year, January the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Month(u8);

impl Month {
    /// By its number from 1 to 12.
    #[must_use]
    pub const fn new(number: u8) -> Option<Self> {
        if number >= 1 && number <= 12 {
            Some(Self(number))
        } else {
            None
        }
    }

    /// From 1 to 12.
    #[must_use]
    pub const fn number(self) -> u8 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidDate {
    /// The month has no such day.
    Day,
    /// It is too far away to be counted.
    Range,
}

/// A Gregorian date whose day can be counted from 1970.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CivilDate {
    epoch: EpochDay,
    year: i64,
    month: Month,
    day: u8,
}

impl CivilDate {
    pub const fn new(year: i64, month: Month, day: u8) -> Result<Self, InvalidDate> {
        if day == 0 || day > days_in_month(year, month.0) {
            return Err(InvalidDate::Day);
        }
        match days(year, month.0, day) {
            Some(value) => Ok(Self {
                epoch: EpochDay(value),
                year,
                month,
                day,
            }),
            None => Err(InvalidDate::Range),
        }
    }

    pub const fn epoch(self) -> EpochDay {
        self.epoch
    }
    pub const fn year(self) -> i64 {
        self.year
    }
    pub const fn month(self) -> Month {
        self.month
    }
    /// Of the month, from 1.
    pub const fn day(self) -> u8 {
        self.day
    }

    /// The second at this time of the day. `None` if it is beyond what a [`UnixSecond`] counts.
    pub const fn at(self, time: TimeOfDay) -> Option<UnixSecond> {
        // The midnight of the first day is out of range though a later second of it is not.
        let second = self.epoch.0 as i128 * SECONDS_PER_DAY as i128 + time.0 as i128;
        if second < i64::MIN as i128 || second > i64::MAX as i128 {
            return None;
        }
        #[expect(clippy::cast_possible_truncation, reason = "it was compared just now")]
        Some(UnixSecond::new(second as i64))
    }
}

/// Whole seconds since midnight, excluding leap seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TimeOfDay(u32);

impl TimeOfDay {
    pub const fn new(hour: u8, minute: u8, second: u8) -> Option<Self> {
        if hour > 23 || minute > 59 || second > 59 {
            return None;
        }
        Some(Self(
            hour as u32 * 3600 + minute as u32 * 60 + second as u32,
        ))
    }

    pub const fn seconds(self) -> u32 {
        self.0
    }

    #[expect(clippy::cast_possible_truncation, reason = "it is below 24")]
    pub const fn hour(self) -> u8 {
        (self.0 / 3600) as u8
    }
    pub const fn minute(self) -> u8 {
        (self.0 / 60 % 60) as u8
    }
    pub const fn second(self) -> u8 {
        (self.0 % 60) as u8
    }
}

impl EpochDay {
    pub const fn civil(self) -> CivilDate {
        let (year, month, day) = date(self.0);
        CivilDate {
            epoch: self,
            year,
            month: Month(month),
            day,
        }
    }

    /// The day that `second` is in, and the time of that day.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the remainder is from 0 to 86399"
    )]
    pub const fn split(second: UnixSecond) -> (Self, TimeOfDay) {
        (
            Self(second.get().div_euclid(SECONDS_PER_DAY)),
            TimeOfDay(second.get().rem_euclid(SECONDS_PER_DAY) as u32),
        )
    }
}

/// The days from 1970-01-01 to this date. `None` if there is no such date, or if it is too far away
/// to be counted.
///
/// A revocation list has a date for each of its entries, so nothing here divides in `i128`, which
/// is a call for every division and took more of the time of reading a list than anything else.
#[must_use]
#[inline]
const fn days(year: i64, month: u8, day: u8) -> Option<i64> {
    if day < 1 || day > days_in_month(year, month) {
        return None;
    }
    let month_from_march = (month as i64 + 9) % 12;
    let Some(y) = year.checked_sub((month <= 2) as i64) else {
        return None;
    };
    let year_of_era = y.rem_euclid(400);
    let day_of_year = (153 * month_from_march + 2) / 5 + day as i64 - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    // Only this can be too large. Near the last date that fits the product alone already is.
    let days = y.div_euclid(400) as i128 * ERA as i128 + (day_of_era - EPOCH) as i128;
    if days < i64::MIN as i128 || days > i64::MAX as i128 {
        return None;
    }
    #[expect(clippy::cast_possible_truncation, reason = "it was compared just now")]
    Some(days as i64)
}

/// How long a month is, and 0 for one that does not exist.
const fn days_in_month(year: i64, month: u8) -> u8 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => 0,
    }
}

/// The year, the month and the day that is so many days from 1970-01-01.
#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a day is below 32 and a month below 13"
)]
const fn date(days: i64) -> (i64, u8, u8) {
    // The epoch is added to the two parts, since the sum with all the days may not fit.
    let day = days.rem_euclid(ERA) + EPOCH % ERA;
    let era = days.div_euclid(ERA) + EPOCH / ERA + day / ERA;
    let day_of_era = day % ERA;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = (month_from_march + 2) % 12 + 1;
    let year = era * 400 + year_of_era + (month <= 2) as i64;
    (year, month as u8, day as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_days_and_ordinary_clock_fields() {
        for day in [EpochDay(i64::MIN), EpochDay(-1), EpochDay(i64::MAX)] {
            let date = day.civil();
            assert_eq!(
                CivilDate::new(date.year(), date.month(), date.day()),
                Ok(date)
            );
            assert_eq!(date.epoch(), day);
        }
        // The first and the last day are not there whole.
        for second in [i64::MIN, i64::MIN + 86_399, -1, 0, i64::MAX].map(UnixSecond::new) {
            let (day, time) = EpochDay::split(second);
            assert_eq!(day.civil().at(time), Some(second));
        }
        let midnight = TimeOfDay::new(0, 0, 0).unwrap();
        let late = TimeOfDay::new(23, 59, 59).unwrap();
        for (end, beyond) in [(UnixSecond::MIN, midnight), (UnixSecond::MAX, late)] {
            assert_eq!(EpochDay::split(end).0.civil().at(beyond), None);
        }
        assert_eq!(EpochDay(i64::MAX).civil().at(midnight), None);
        let (day, time) = EpochDay::split(UnixSecond::new(-1));
        assert_eq!((day, time), (EpochDay(-1), late));
        assert_eq!((time.hour(), time.minute(), time.second()), (23, 59, 59));
        assert_eq!(TimeOfDay::new(23, 59, 60), None);
        assert_eq!([0, 13].map(Month::new), [None; 2]);
        let [first, second] = [1, 2].map(|month| Month::new(month).unwrap());
        assert_eq!(CivilDate::new(1, second, 29), Err(InvalidDate::Day));
        assert_eq!(CivilDate::new(i64::MAX, first, 1), Err(InvalidDate::Range));
    }

    #[test]
    fn filetime_bounds_and_precision() {
        let at = |second, nanos| {
            let time = UnixTime::new(UnixSecond::new(second), nanos).unwrap();
            FileTime::at(time).map(FileTime::ticks)
        };
        let epoch = 116_444_736_000_000_000;
        assert_eq!(at(0, 0), Some(epoch));
        assert_eq!(at(1, 199), Some(epoch + 10_000_001));
        assert_eq!(at(-11_644_473_600, 0), Some(0));
        assert_eq!(at(-11_644_473_601, 999_999_999), None);
        let delta = u64::MAX - epoch;
        let (last, step) = (delta / 10_000_000, (delta % 10_000_000) as u32);
        let last = i64::try_from(last).unwrap();
        assert_eq!(at(last, step * 100), Some(FileTime::MAX.ticks()));
        assert_eq!(at(last, step * 100 + 100), None);
        assert_eq!([i64::MIN, i64::MAX].map(|second| at(second, 0)), [None; 2]);
        let words = FileTime(0x1234_5678_9ABC_DEF0);
        assert_eq!((words.high(), words.low()), (0x1234_5678, 0x9ABC_DEF0));
    }

    /// Day by day through more than 400 years on both sides of the epoch and of the year 0, and to
    /// the last year of four digits.
    #[test]
    fn it_matches_a_walk_from_day_to_day() {
        let start = days(-801, 1, 1).unwrap();
        let (mut year, mut month, mut day) = (-801, 1, 1);
        let end = days(10_000, 1, 1).unwrap();
        for n in start..=end {
            assert_eq!(date(n), (year, month, day));
            assert_eq!(days(year, month, day), Some(n));
            let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
            let length = match month {
                2 if leap => 29,
                2 => 28,
                4 | 6 | 9 | 11 => 30,
                _ => 31,
            };
            day += 1;
            if day > length {
                assert_eq!(days(year, month, day), None);
                (month, day) = (month + 1, 1);
            }
            if month > 12 {
                (year, month) = (year + 1, 1);
            }
        }
        assert_eq!(date(end), (10_000, 1, 1));
        assert_eq!((days(1970, 1, 1), date(-1)), (Some(0), (1969, 12, 31)));
    }

    #[test]
    fn a_date_that_does_not_exist_has_no_day() {
        for (month, day) in [
            (0, 1),
            (13, 1),
            (255, 1),
            (1, 0),
            (1, 32),
            (1, 255),
            (4, 31),
        ] {
            assert_eq!(days(2024, month, day), None, "{month} {day}");
        }
        for (year, leap) in [
            (2024, true),
            (2025, false),
            (1900, false),
            (2000, true),
            (0, true),
        ] {
            assert_eq!(days(year, 2, 29).is_some(), leap, "{year}");
        }
    }

    #[test]
    fn every_count_of_days_is_a_date() {
        for n in [i64::MIN, i64::MIN + 1, i64::MAX - 1, i64::MAX] {
            let (year, month, day) = date(n);
            assert_eq!(days(year, month, day), Some(n));
        }
        // The two ends as such, in what the compiler computes too, and the days beyond them.
        const FIRST: Option<i64> = days(-25_252_734_927_764_585, 6, 7);
        const LAST: Option<i64> = days(25_252_734_927_768_524, 7, 27);
        assert_eq!((FIRST, LAST), (Some(i64::MIN), Some(i64::MAX)));
        assert_eq!(days(-25_252_734_927_764_585, 6, 6), None);
        assert_eq!(days(25_252_734_927_768_524, 7, 28), None);
        // And not every date is a count of days that fits.
        let ((first, ..), (last, ..)) = (date(i64::MIN), date(i64::MAX));
        for year in [i64::MIN, first - 1, last + 1, i64::MAX] {
            for month in 1..=12 {
                assert_eq!(days(year, month, 1), None, "{year} {month}");
            }
        }
    }
}
