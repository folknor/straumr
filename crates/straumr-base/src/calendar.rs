//! The Gregorian calendar, also for the time before there was one, as days before and after
//! 1970-01-01. The arithmetic is Howard Hinnant's: a year begins in March, so that a leap day is
//! the last day of one, and 400 years are always as long.

/// Days in 400 years.
const ERA: i128 = 146_097;
/// From the first of March of the year 0 to 1970-01-01.
const EPOCH: i128 = 719_468;

/// The days from 1970-01-01 to this date. `None` if there is no such date, or if it is too far away
/// to be counted.
#[must_use]
pub const fn days(year: i64, month: u8, day: u8) -> Option<i64> {
    if month < 1 || month > 12 || day < 1 || day > 31 {
        return None;
    }
    let month_from_march = (month as i128 + 9) % 12;
    let y = year as i128 - (month <= 2) as i128;
    let year_of_era = y.rem_euclid(400);
    let day_of_year = (153 * month_from_march + 2) / 5 + day as i128 - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = y.div_euclid(400) * ERA + day_of_era - EPOCH;
    if days < i64::MIN as i128 || days > i64::MAX as i128 {
        return None;
    }
    #[expect(clippy::cast_possible_truncation, reason = "it was compared just now")]
    let days = days as i64;
    // The 30th of February is a day in March.
    let (y, m, d) = date(days);
    if y == year && m == month && d == day {
        Some(days)
    } else {
        None
    }
}

/// The year, the month and the day that is so many days from 1970-01-01.
#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a year is longer than a day, and the others are below 32"
)]
pub const fn date(days: i64) -> (i64, u8, u8) {
    let z = days as i128 + EPOCH;
    let day_of_era = z.rem_euclid(ERA);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = (month_from_march + 2) % 12 + 1;
    let year = z.div_euclid(ERA) * 400 + year_of_era + (month <= 2) as i128;
    (year as i64, month as u8, day as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        // And not every date is a count of days that fits.
        let ((first, ..), (last, ..)) = (date(i64::MIN), date(i64::MAX));
        for year in [i64::MIN, first - 1, last + 1, i64::MAX] {
            assert_eq!(days(year, 1, 1), None, "{year}");
        }
    }
}
