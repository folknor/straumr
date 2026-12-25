//! The `Date` field: IMF-fixdate formatting and a per-second cache.
//!
//! The caller supplies the time as Unix seconds. The civil calendar comes
//! from `parse-net`. The fixed layout and cache let both constructors stay
//! `const`.

use crate::grammar::{parse_decimal, trim_ows};
use core::fmt;

/// A Retry-After value before conversion against the driver's clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryAfter {
    DelaySeconds(u64),
    UnixSeconds(u64),
}
impl RetryAfter {
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let s = trim_ows(value.as_bytes());
        if let Some(delay) = parse_decimal(s) {
            Some(Self::DelaySeconds(delay))
        } else {
            HttpDate::parse_date(s).map(Self::UnixSeconds)
        }
    }
}

/// A formatted `Date` value: an IMF-fixdate such as
/// `Sun, 06 Nov 1994 08:49:37 GMT` (always 29 bytes).
///
/// # Examples
///
/// ```
/// use straumr_http_core::HttpDate;
///
/// let d = HttpDate::from_unix_seconds(784_111_777);
/// assert_eq!(d.as_str(), "Sun, 06 Nov 1994 08:49:37 GMT");
/// assert_eq!(d.as_bytes().len(), 29);
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct HttpDate([u8; 29]);

// ISO 8601 order, as parse-net's `weekday_from_days` counts (1 = Monday).
const WEEKDAYS: [&[u8; 3]; 7] = [b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat", b"Sun"];
const MONTHS: [&[u8; 3]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

fn decimal(value: &[u8]) -> Option<i32> {
    value.iter().try_fold(0, |n, &b| {
        b.is_ascii_digit().then(|| n * 10 + i32::from(b - b'0'))
    })
}

impl HttpDate {
    /// The last second IMF-fixdate can show, 9999-12-31T23:59:59Z.
    pub const MAX_SECONDS: u64 = 253_402_300_799;

    /// Parses IMF-fixdate, RFC 850 or asctime into seconds after the Unix epoch.
    /// RFC 850 dates use the 1970 through 2069 window for compatibility with existing callers.
    #[must_use]
    pub fn parse_unix_seconds(value: &str) -> Option<u64> {
        Self::parse_date(trim_ows(value.as_bytes()))
    }

    fn parse_date(value: &[u8]) -> Option<u64> {
        let (weekday, day, month, year, time) = match value {
            [
                _,
                _,
                _,
                b',',
                b' ',
                d1,
                d2,
                b' ',
                m1,
                m2,
                m3,
                b' ',
                y1,
                y2,
                y3,
                y4,
                b' ',
                time @ ..,
            ] if time.len() == 12 => (
                &value[..3],
                [*d1, *d2],
                [*m1, *m2, *m3],
                decimal(&[*y1, *y2, *y3, *y4])?,
                time.strip_suffix(b" GMT")?,
            ),
            _ => {
                if let Some(comma) = value.iter().position(|&b| b == b',') {
                    let weekday = match &value[..comma] {
                        b"Monday" => b"Mon",
                        b"Tuesday" => b"Tue",
                        b"Wednesday" => b"Wed",
                        b"Thursday" => b"Thu",
                        b"Friday" => b"Fri",
                        b"Saturday" => b"Sat",
                        b"Sunday" => b"Sun",
                        _ => return None,
                    };
                    let [
                        b',',
                        b' ',
                        d1,
                        d2,
                        b'-',
                        m1,
                        m2,
                        m3,
                        b'-',
                        y1,
                        y2,
                        b' ',
                        time @ ..,
                    ] = &value[comma..]
                    else {
                        return None;
                    };
                    let year = decimal(&[*y1, *y2])?;
                    (
                        weekday.as_slice(),
                        [*d1, *d2],
                        [*m1, *m2, *m3],
                        year + if year < 70 { 2000 } else { 1900 },
                        time.strip_suffix(b" GMT")?,
                    )
                } else {
                    let [
                        _,
                        _,
                        _,
                        b' ',
                        m1,
                        m2,
                        m3,
                        b' ',
                        d1,
                        d2,
                        b' ',
                        time @ ..,
                        b' ',
                        y1,
                        y2,
                        y3,
                        y4,
                    ] = value
                    else {
                        return None;
                    };
                    (
                        &value[..3],
                        [if *d1 == b' ' { b'0' } else { *d1 }, *d2],
                        [*m1, *m2, *m3],
                        decimal(&[*y1, *y2, *y3, *y4])?,
                        time,
                    )
                }
            }
        };
        let [h1, h2, b':', m1, m2, b':', s1, s2] = time else {
            return None;
        };
        let hour = decimal(&[*h1, *h2])?;
        let minute = decimal(&[*m1, *m2])?;
        let second = decimal(&[*s1, *s2])?;
        let day = u8::try_from(decimal(&day)?).ok()?;
        let month_index = MONTHS.iter().position(|m| **m == month)?;
        let month = u8::try_from(month_index + 1).ok()?;
        // The time of day goes to 23:59:60, a leap second. Unix time has no
        // number of its own for that, and it reads as the next midnight.
        let leap = (hour, minute, second) == (23, 59, 60);
        if year < 1970 || day == 0 || day > 31 || hour > 23 || minute > 59 || (second > 59 && !leap)
        {
            return None;
        }
        let days = days_from_civil(year, month, day);
        if civil_from_days(days) != (year, month, day)
            || WEEKDAYS[usize::from(weekday_from_days(days) - 1)] != weekday
        {
            return None;
        }
        u64::try_from(days * 86400 + i64::from(hour * 3600 + minute * 60 + second)).ok()
    }

    /// Formats `secs` seconds after the Unix epoch. Times after the year
    /// 9999 are shown as its last second, the latest the format can hold.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::HttpDate;
    ///
    /// assert_eq!(HttpDate::from_unix_seconds(0).as_str(), "Thu, 01 Jan 1970 00:00:00 GMT");
    /// assert_eq!(HttpDate::from_unix_seconds(u64::MAX).as_str(), "Fri, 31 Dec 9999 23:59:59 GMT");
    /// ```
    #[must_use]
    pub const fn from_unix_seconds(secs: u64) -> Self {
        let secs = if secs > Self::MAX_SECONDS {
            Self::MAX_SECONDS
        } else {
            secs
        };
        // At most 2,932,896 days after the clamp, so the cast is exact.
        #[expect(clippy::cast_possible_wrap, reason = "at most 2,932,896 days")]
        let days = (secs / 86_400) as i64;
        let rem = secs % 86_400;
        let (year, month, day) = civil_from_days(days);
        let weekday = weekday_from_days(days);
        let mut out = *b"Thu, 01 Jan 1970 00:00:00 GMT";
        copy3(&mut out, 0, WEEKDAYS[(weekday - 1) as usize]);
        two_digits(&mut out, 5, day as u64);
        copy3(&mut out, 8, MONTHS[(month - 1) as usize]);
        // Years 1970 to 9999 after the clamp.
        #[expect(clippy::cast_sign_loss, reason = "years 1970 to 9999")]
        let year = year as u64;
        two_digits(&mut out, 12, year / 100);
        two_digits(&mut out, 14, year % 100);
        two_digits(&mut out, 17, rem / 3600);
        two_digits(&mut out, 20, rem % 3600 / 60);
        two_digits(&mut out, 23, rem % 60);
        Self(out)
    }

    /// The 29 bytes of the value.
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(straumr_http_core::HttpDate::from_unix_seconds(0).as_bytes().ends_with(b" GMT"));
    /// ```
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 29] {
        &self.0
    }

    /// The value as text.
    ///
    /// # Examples
    ///
    /// ```
    /// assert!(straumr_http_core::HttpDate::from_unix_seconds(0).as_str().starts_with("Thu, "));
    /// ```
    #[must_use]
    pub fn as_str(&self) -> &str {
        // Built only from ASCII digits, names, and separators.
        core::str::from_utf8(&self.0).unwrap_or("")
    }
}

impl fmt::Debug for HttpDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("HttpDate").field(&self.as_str()).finish()
    }
}

impl fmt::Display for HttpDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A `Date` value reformatted at most once per second.
///
/// A server writes `date` on every response; formatting it once per second
/// instead of once per response saves the calendar arithmetic on all but the
/// first response of each second. Keep one per thread or per connection
/// driver: it is plain data, not shared state.
///
/// # Examples
///
/// ```
/// use straumr_http_core::DateCache;
///
/// let mut cache = DateCache::new();
/// assert_eq!(cache.update(784_111_777).as_str(), "Sun, 06 Nov 1994 08:49:37 GMT");
/// // Same second: the stored value, no formatting.
/// assert_eq!(cache.update(784_111_777).as_str(), "Sun, 06 Nov 1994 08:49:37 GMT");
/// assert_eq!(cache.update(784_111_778).as_str(), "Sun, 06 Nov 1994 08:49:38 GMT");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DateCache {
    /// The second `date` shows; `None` before the first update.
    second: Option<u64>,
    date: HttpDate,
}

impl Default for DateCache {
    fn default() -> Self {
        Self::new()
    }
}

impl DateCache {
    /// An empty cache; [`current`](Self::current) shows the epoch until the
    /// first [`update`](Self::update).
    ///
    /// # Examples
    ///
    /// ```
    /// let cache = straumr_http_core::DateCache::new();
    /// assert_eq!(cache.current().as_str(), "Thu, 01 Jan 1970 00:00:00 GMT");
    /// ```
    #[must_use]
    pub const fn new() -> Self {
        Self {
            second: None,
            date: HttpDate::from_unix_seconds(0),
        }
    }

    /// The value for `unix_seconds`, reformatted only when the second
    /// differs from the last update.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut cache = straumr_http_core::DateCache::new();
    /// assert!(cache.update(1_000_000_000).as_str().contains("2001"));
    /// ```
    pub fn update(&mut self, unix_seconds: u64) -> &HttpDate {
        if self.second != Some(unix_seconds) {
            self.date = HttpDate::from_unix_seconds(unix_seconds);
            self.second = Some(unix_seconds);
        }
        &self.date
    }

    /// The value from the last update.
    ///
    /// # Examples
    ///
    /// ```
    /// let mut cache = straumr_http_core::DateCache::new();
    /// let _ = cache.update(86_400);
    /// assert_eq!(cache.current().as_str(), "Fri, 02 Jan 1970 00:00:00 GMT");
    /// ```
    #[must_use]
    pub const fn current(&self) -> &HttpDate {
        &self.date
    }
}

const fn copy3(dst: &mut [u8; 29], at: usize, src: &[u8; 3]) {
    dst[at] = src[0];
    dst[at + 1] = src[1];
    dst[at + 2] = src[2];
}

const fn two_digits(dst: &mut [u8; 29], at: usize, v: u64) {
    dst[at] = b'0' + (v / 10 % 10) as u8;
    dst[at + 1] = b'0' + (v % 10) as u8;
}

pub(crate) const fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let m = month as i64;
    let y = if m <= 2 { year as i64 - 1 } else { year as i64 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

const DAYS_MIN: i64 = days_from_civil(i32::MIN, 1, 1);
const DAYS_MAX: i64 = days_from_civil(i32::MAX, 12, 31);

#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the clamp keeps every part in range"
)]
pub(crate) const fn civil_from_days(days: i64) -> (i32, u8, u8) {
    let days = if days > DAYS_MAX {
        DAYS_MAX
    } else if days < DAYS_MIN {
        DAYS_MIN
    } else {
        days
    };
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    // The clamp keeps `y` in `i32`; `m` is 1 to 12 and `d` is 1 to 31 by
    // construction.
    (y as i32, m as u8, d as u8)
}

#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the result is 1 to 7"
)]
pub(crate) const fn weekday_from_days(days: i64) -> u8 {
    // 1970-01-01 was a Thursday (4); the result is 1 to 7.
    ((days.rem_euclid(7) + 3) % 7 + 1) as u8
}

#[cfg(test)]
mod tests {
    use super::*;
    const MAX_SECONDS: u64 = HttpDate::MAX_SECONDS;

    #[test]
    fn retry_after_distinguishes_relative_and_absolute_time() {
        assert_eq!(
            RetryAfter::parse(" \t00123 "),
            Some(RetryAfter::DelaySeconds(123))
        );
        assert_eq!(
            RetryAfter::parse("Thu, 01 Jan 1970 00:02:03 GMT"),
            Some(RetryAfter::UnixSeconds(123))
        );
        for value in ["", "+1", "-1", "1,2", "18446744073709551616"] {
            assert_eq!(RetryAfter::parse(value), None);
        }
    }
    #[test]
    fn date_and_retry_after_trim_only_http_whitespace() {
        let date = "Thu, 01 Jan 1970 00:00:00 GMT";
        assert_eq!(HttpDate::parse_unix_seconds(&format!("\t{date} ")), Some(0));
        for pad in ["\r", "\n", "\x0b", "\x0c", "\u{a0}", "\u{2003}"] {
            for padded in [format!("{pad}{date}"), format!("{date}{pad}")] {
                assert_eq!(HttpDate::parse_unix_seconds(&padded), None);
                assert_eq!(RetryAfter::parse(&padded), None);
            }
            assert_eq!(RetryAfter::parse(&format!("{pad}42")), None);
            assert_eq!(RetryAfter::parse(&format!("42{pad}")), None);
        }
    }

    /// RFC 9110 section 5.6.7: `time-of-day` is 00:00:00 to 23:59:60.
    #[test]
    fn a_leap_second_is_a_time_of_day_only_at_the_end_of_a_day() {
        for date in [
            "Sat, 31 Dec 2016 23:59:60 GMT",
            "Saturday, 31-Dec-16 23:59:60 GMT",
            "Sat Dec 31 23:59:60 2016",
        ] {
            assert_eq!(HttpDate::parse_unix_seconds(date), Some(1_483_228_800));
        }
        for time in ["23:59:61", "23:58:60", "22:59:60", "00:00:60", "24:00:00"] {
            let date = format!("Sat, 31 Dec 2016 {time} GMT");
            assert_eq!(HttpDate::parse_unix_seconds(&date), None, "{date}");
        }
    }

    #[test]
    fn test_shared_http_date_input_formats() {
        for date in [
            "Sun, 06 Nov 1994 08:49:37 GMT",
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
        ] {
            assert_eq!(HttpDate::parse_unix_seconds(date), Some(784_111_777));
        }
        for date in [
            "Mon, 06 Nov 1994 08:49:37 GMT",
            "Wed, 31 Feb 2027 00:00:00 GMT",
            "Sun, 06 Nov 1994 08:49:60 GMT",
        ] {
            assert_eq!(HttpDate::parse_unix_seconds(date), None);
        }
    }

    #[test]
    fn test_http_date_known_values() {
        for (secs, text) in [
            (0, "Thu, 01 Jan 1970 00:00:00 GMT"),
            (784_111_777, "Sun, 06 Nov 1994 08:49:37 GMT"),
            (951_782_400, "Tue, 29 Feb 2000 00:00:00 GMT"),
            (1_791_072_000, "Sun, 04 Oct 2026 00:00:00 GMT"),
            (4_107_542_400, "Mon, 01 Mar 2100 00:00:00 GMT"),
            (MAX_SECONDS, "Fri, 31 Dec 9999 23:59:59 GMT"),
            (MAX_SECONDS + 1, "Fri, 31 Dec 9999 23:59:59 GMT"),
        ] {
            assert_eq!(HttpDate::from_unix_seconds(secs).as_str(), text, "{secs}");
        }
    }

    /// The calendar matches a day-by-day walk from the epoch, so no month or
    /// leap-year boundary between 1970 and 2400 is off by one.
    #[test]
    #[expect(
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        reason = "days and years since 1970 are small and positive"
    )]
    fn test_civil_from_days_matches_a_day_by_day_walk() {
        let (mut y, mut m, mut d) = (1970u64, 1u64, 1u64);
        for days in 0..157_000u64 {
            let (py, pm, pd) = civil_from_days(days as i64);
            assert_eq!((py as u64, pm as u64, pd as u64), (y, m, d), "day {days}");
            let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
            let len = match m {
                2 if leap => 29,
                2 => 28,
                4 | 6 | 9 | 11 => 30,
                _ => 31,
            };
            d += 1;
            if d > len {
                d = 1;
                m += 1;
                if m > 12 {
                    m = 1;
                    y += 1;
                }
            }
        }
    }

    /// The http-net 0.7 formatter, copied verbatim as the reference for the
    /// section 7.9 equality test.
    mod old {
        use super::super::{copy3, two_digits};
        use super::MAX_SECONDS;

        #[expect(clippy::cast_possible_truncation, reason = "indexes below 12")]
        pub(super) const fn from_unix_seconds(secs: u64) -> [u8; 29] {
            const WEEKDAYS: [&[u8; 3]; 7] =
                [b"Thu", b"Fri", b"Sat", b"Sun", b"Mon", b"Tue", b"Wed"];
            const MONTHS: [&[u8; 3]; 12] = [
                b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct",
                b"Nov", b"Dec",
            ];
            let secs = if secs > MAX_SECONDS {
                MAX_SECONDS
            } else {
                secs
            };
            let days = secs / 86_400;
            let rem = secs % 86_400;
            let (year, month, day) = civil_from_days(days);
            let mut out = *b"Thu, 01 Jan 1970 00:00:00 GMT";
            copy3(&mut out, 0, WEEKDAYS[(days % 7) as usize]);
            two_digits(&mut out, 5, day);
            copy3(&mut out, 8, MONTHS[(month - 1) as usize]);
            two_digits(&mut out, 12, year / 100);
            two_digits(&mut out, 14, year % 100);
            two_digits(&mut out, 17, rem / 3600);
            two_digits(&mut out, 20, rem % 3600 / 60);
            two_digits(&mut out, 23, rem % 60);
            out
        }

        /// Days since 1970-01-01 to (year, month 1..=12, day 1..=31), after Howard
        /// Hinnant's `civil_from_days`, for dates on or after the epoch.
        pub(super) const fn civil_from_days(days: u64) -> (u64, u64, u64) {
            let z = days + 719_468;
            let era = z / 146_097;
            let doe = z - era * 146_097;
            let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
            let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
            let mp = (5 * doy + 2) / 153;
            let day = doy - (153 * mp + 2) / 5 + 1;
            let month = if mp < 10 { mp + 3 } else { mp - 9 };
            let year = yoe + era * 400 + (month <= 2) as u64;
            (year, month, day)
        }
    }

    /// Every day from 1970 to 9999, at a second that moves through every
    /// hour, minute, and second value: the new formatter writes the bytes
    /// the 0.7 one wrote.
    #[test]
    fn test_formatter_matches_07_on_every_day_to_9999() {
        let last_day = MAX_SECONDS / 86_400;
        for day in 0..=last_day {
            let secs = day * 86_400 + (day * 7_919) % 86_400;
            let new = *HttpDate::from_unix_seconds(secs).as_bytes();
            assert_eq!(new, old::from_unix_seconds(secs), "{secs}");
        }
        for secs in [
            0,
            1,
            86_399,
            MAX_SECONDS - 1,
            MAX_SECONDS,
            MAX_SECONDS + 1,
            u64::MAX / 2,
            u64::MAX,
        ] {
            assert_eq!(
                *HttpDate::from_unix_seconds(secs).as_bytes(),
                old::from_unix_seconds(secs),
                "{secs}"
            );
        }
        for secs in 0..86_400 * 2 {
            assert_eq!(
                *HttpDate::from_unix_seconds(secs).as_bytes(),
                old::from_unix_seconds(secs),
                "{secs}"
            );
        }
    }

    #[test]
    fn test_date_cache_reformats_only_on_a_new_second() {
        let mut cache = DateCache::new();
        let a = *cache.update(10);
        assert_eq!(cache.second, Some(10));
        assert_eq!(*cache.update(10), a);
        let b = *cache.update(11);
        assert_ne!(a, b);
        // Going back in time is a new second too.
        assert_eq!(*cache.update(10), a);
        assert_eq!(cache.current(), &a);
    }
}
