//! The Gregorian calendar, also for the time before there was one, as days before and after
//! 1970-01-01. The arithmetic is Howard Hinnant's: a year begins in March, so that a leap day is
//! the last day of one, and 400 years are always as long.

/// Unix seconds in one calendar day.
pub const SECONDS_PER_DAY: u64 = 86_400;
/// Last Unix second with a four-digit Gregorian year.
pub const LAST_FOUR_DIGIT_SECOND: u64 = 253_402_300_799;

/// Windows FILETIME ticks since 1601, truncating fractions of 100 ns.
/// The caller chooses how to handle readings beyond the unsigned range.
pub const fn filetime(unix: core::time::Duration) -> Option<u64> {
    let Some(seconds) = unix.as_secs().checked_add(11_644_473_600) else {
        return None;
    };
    let Some(ticks) = seconds.checked_mul(10_000_000) else {
        return None;
    };
    ticks.checked_add((unix.subsec_nanos() / 100) as u64)
}

#[test]
fn filetime_bounds_and_precision() {
    use core::time::Duration;
    let epoch = 116_444_736_000_000_000;
    assert_eq!(filetime(Duration::ZERO), Some(epoch));
    assert_eq!(filetime(Duration::new(1, 199)), Some(epoch + 10_000_001));
    let delta = u64::MAX - epoch;
    let last = Duration::new(delta / 10_000_000, ((delta % 10_000_000) as u32) * 100);
    assert_eq!(filetime(last), Some(u64::MAX));
    assert_eq!(filetime(last + Duration::from_nanos(100)), None);
    assert_eq!(filetime(Duration::MAX), None);
}

/// Days in 400 years.
const ERA: i64 = 146_097;
/// From the first of March of the year 0 to 1970-01-01.
const EPOCH: i64 = 719_468;

/// A signed count from 1970-01-01.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EpochDay(pub i64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidDate {
    Month,
    Day,
    Range,
}

/// A Gregorian date representable as an epoch day.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CivilDate(EpochDay);

impl CivilDate {
    pub const fn new(year: i64, month: u8, day: u8) -> Result<Self, InvalidDate> {
        if month == 0 || month > 12 {
            return Err(InvalidDate::Month);
        }
        if day == 0 || day > days_in_month(year, month) {
            return Err(InvalidDate::Day);
        }
        match days(year, month, day) {
            Some(value) => Ok(Self(EpochDay(value))),
            None => Err(InvalidDate::Range),
        }
    }

    pub const fn epoch(self) -> EpochDay {
        self.0
    }

    pub const fn fields(self) -> (i64, u8, u8) {
        date(self.0.0)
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

    #[expect(
        clippy::cast_possible_truncation,
        reason = "ordinary clock fields are below 60"
    )]
    pub const fn fields(self) -> (u8, u8, u8) {
        (
            (self.0 / 3600) as u8,
            (self.0 / 60 % 60) as u8,
            (self.0 % 60) as u8,
        )
    }
}

impl EpochDay {
    pub const fn civil(self) -> CivilDate {
        CivilDate(self)
    }
    pub const fn at(self, time: TimeOfDay) -> i128 {
        self.0 as i128 * SECONDS_PER_DAY as i128 + time.0 as i128
    }

    #[expect(
        clippy::cast_possible_truncation,
        reason = "checked day and Euclidean remainder below 86400"
    )]
    pub const fn split(seconds: i128) -> Option<(Self, TimeOfDay)> {
        let day = seconds.div_euclid(SECONDS_PER_DAY as i128);
        if day < i64::MIN as i128 || day > i64::MAX as i128 {
            return None;
        }
        Some((
            Self(day as i64),
            TimeOfDay(seconds.rem_euclid(SECONDS_PER_DAY as i128) as u32),
        ))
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
            let (y, m, d) = day.civil().fields();
            assert_eq!(CivilDate::new(y, m, d).unwrap().epoch(), day);
            let time = TimeOfDay::new(23, 59, 59).unwrap();
            assert_eq!(EpochDay::split(day.at(time)), Some((day, time)));
        }
        assert_eq!(EpochDay::split(-1).unwrap().1.fields(), (23, 59, 59));
        assert_eq!(TimeOfDay::new(23, 59, 60), None);
        assert_eq!(CivilDate::new(1, 13, 1), Err(InvalidDate::Month));
        assert_eq!(CivilDate::new(1, 2, 29), Err(InvalidDate::Day));
        assert_eq!(CivilDate::new(i64::MAX, 1, 1), Err(InvalidDate::Range));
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
