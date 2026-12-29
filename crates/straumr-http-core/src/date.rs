//! The `Date` field: IMF-fixdate formatting and a per-second cache.
//!
//! The caller supplies the time as Unix seconds. The fixed layout and cache let both constructors stay `const`.

use crate::grammar::{parse_decimal, trim_ows};
use std::fmt;
use straumr_base::calendar;

/// A Retry-After value before conversion against the driver's clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryAfter {
    DelaySeconds(u64),
    UnixSeconds(u64),
}
impl RetryAfter {
    #[must_use]
    pub fn parse(value: &str, now: u64) -> Option<Self> {
        let s = trim_ows(value.as_bytes());
        if let Some(delay) = parse_decimal(s) {
            Some(Self::DelaySeconds(delay))
        } else {
            HttpDate::parse_date(s, Some(now)).map(Self::UnixSeconds)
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

// ISO 8601 order (1 = Monday).
const WEEKDAYS: [&[u8; 3]; 7] = [b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat", b"Sun"];
const MONTHS: [&[u8; 3]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

fn decimal(value: &[u8]) -> Option<i64> {
    value.iter().try_fold(0, |n, &b| {
        b.is_ascii_digit().then(|| n * 10 + i64::from(b - b'0'))
    })
}

impl HttpDate {
    /// The last second IMF-fixdate can show, 9999-12-31T23:59:59Z.
    pub const MAX_SECONDS: u64 = calendar::LAST_FOUR_DIGIT_SECOND;

    /// Parses IMF-fixdate, RFC 850 or asctime into seconds after the Unix epoch.
    /// RFC 850 years resolve to the latest matching year in which the date is at most
    /// 50 years ahead of `now` (Unix seconds), to the second, per RFC 9110 section 5.6.7.
    /// Parsing returns Unix time, which may exceed [Self::MAX_SECONDS] when a
    /// leap second rolls into the next year or a two-digit year resolves past
    /// 9999. Formatting clamps both cases to the last printable second.
    /// Without the time now, such a year says no century, and the value is no date.
    #[must_use]
    pub fn parse_unix_seconds(value: &str, now: impl Into<Option<u64>>) -> Option<u64> {
        Self::parse_date(trim_ows(value.as_bytes()), now.into())
    }

    fn parse_date(value: &[u8], now: Option<u64>) -> Option<u64> {
        // Set if the year has two digits.
        let mut clock = None;
        let (weekday, day, month, mut year, time) = match value {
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
                    clock = Some(i64::try_from(now?.min(Self::MAX_SECONDS)).ok()?);
                    (
                        weekday.as_slice(),
                        [*d1, *d2],
                        [*m1, *m2, *m3],
                        decimal(&[*y1, *y2])?,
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
        let leap = (hour, minute, second) == (23, 59, 60);
        let time = calendar::TimeOfDay::new(
            hour.try_into().ok()?,
            minute.try_into().ok()?,
            (second - i64::from(leap)).try_into().ok()?,
        )?;
        let second_of_day = i64::from(time.seconds()) + i64::from(leap);
        if let Some(now) = clock {
            let (today_epoch, current) = calendar::EpochDay::split(i128::from(now))?;
            let (this_year, this_month, today) = today_epoch.civil().fields();
            let latest = this_year + 50;
            year = latest - (latest - year).rem_euclid(100);
            // Later in that very year than it is now is more than 50 years ahead.
            if year == latest
                && (month, day, second_of_day) > (this_month, today, i64::from(current.seconds()))
            {
                year -= 100;
            }
        }
        // The time of day goes to 23:59:60, a leap second. Unix time has no
        // number of its own for that, and it reads as the next midnight.
        if year < 1970 {
            return None;
        }
        let days = calendar::CivilDate::new(year, month, day).ok()?.epoch();
        if WEEKDAYS[usize::from(weekday_from_days(days.0) - 1)] != weekday {
            return None;
        }
        u64::try_from(days.at(time) + i128::from(leap)).ok()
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
        let (days, time) = calendar::EpochDay::split(secs as i128).expect("four digit year fits");
        let (hour, minute, second) = time.fields();
        let (year, month, day) = days.civil().fields();
        let weekday = weekday_from_days(days.0);
        let mut out = *b"Thu, 01 Jan 1970 00:00:00 GMT";
        copy3(&mut out, 0, WEEKDAYS[(weekday - 1) as usize]);
        two_digits(&mut out, 5, day as u64);
        copy3(&mut out, 8, MONTHS[(month - 1) as usize]);
        // Years 1970 to 9999 after the clamp.
        #[expect(clippy::cast_sign_loss, reason = "years 1970 to 9999")]
        let year = year as u64;
        two_digits(&mut out, 12, year / 100);
        two_digits(&mut out, 14, year % 100);
        two_digits(&mut out, 17, hour as u64);
        two_digits(&mut out, 20, minute as u64);
        two_digits(&mut out, 23, second as u64);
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
        std::str::from_utf8(&self.0).expect("validated ASCII text")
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
    fn parsed_time_can_exceed_the_printable_year() {
        for date in [
            "Fri, 31 Dec 9999 23:59:60 GMT",
            "Saturday, 01-Jan-00 00:00:00 GMT",
        ] {
            assert_eq!(
                HttpDate::parse_unix_seconds(date, MAX_SECONDS),
                Some(MAX_SECONDS + 1)
            );
        }
    }

    #[test]
    fn rolling_century() {
        let date = "Thursday, 01-Jan-70 00:00:00 GMT";
        assert_eq!(HttpDate::parse_unix_seconds(date, 1_577_836_799), Some(0));
        assert_eq!(HttpDate::parse_unix_seconds(date, 1_577_836_800), None);
        assert_eq!(
            RetryAfter::parse("Wednesday, 01-Jan-70 00:00:00 GMT", 1_577_836_800),
            Some(RetryAfter::UnixSeconds(3_155_760_000))
        );
    }

    /// The limit of 50 years is one to the second, and not to the year.
    #[test]
    fn a_date_later_in_the_fiftieth_year_is_in_the_past() {
        // 2020-03-01T12:00:00Z.
        let now = 1_583_064_000;
        for (date, seconds) in [
            ("Saturday, 01-Mar-70 12:00:00 GMT", Some(3_160_900_800)),
            ("Sunday, 01-Mar-70 12:00:01 GMT", Some(5_140_801)),
            ("Saturday, 01-Mar-70 12:00:01 GMT", None),
            ("Monday, 02-Mar-70 00:00:00 GMT", Some(5_184_000)),
            ("Friday, 28-Feb-70 23:59:60 GMT", Some(3_160_857_600)),
            ("Thursday, 31-Dec-70 23:59:60 GMT", Some(31_536_000)),
        ] {
            assert_eq!(HttpDate::parse_unix_seconds(date, now), seconds, "{date}");
        }
    }

    #[test]
    fn retry_after_distinguishes_relative_and_absolute_time() {
        assert_eq!(
            RetryAfter::parse(" \t00123 ", 1_577_836_800),
            Some(RetryAfter::DelaySeconds(123))
        );
        assert_eq!(
            RetryAfter::parse("Thu, 01 Jan 1970 00:02:03 GMT", 1_577_836_800),
            Some(RetryAfter::UnixSeconds(123))
        );
        for value in ["", "+1", "-1", "1,2", "18446744073709551616"] {
            assert_eq!(RetryAfter::parse(value, 1_577_836_800), None);
        }
    }
    #[test]
    fn date_and_retry_after_trim_only_http_whitespace() {
        let date = "Thu, 01 Jan 1970 00:00:00 GMT";
        assert_eq!(
            HttpDate::parse_unix_seconds(&format!("\t{date} "), 1_577_836_800),
            Some(0)
        );
        for pad in ["\r", "\n", "\x0b", "\x0c", "\u{a0}", "\u{2003}"] {
            for padded in [format!("{pad}{date}"), format!("{date}{pad}")] {
                assert_eq!(HttpDate::parse_unix_seconds(&padded, 1_577_836_800), None);
                assert_eq!(RetryAfter::parse(&padded, 1_577_836_800), None);
            }
            assert_eq!(RetryAfter::parse(&format!("{pad}42"), 1_577_836_800), None);
            assert_eq!(RetryAfter::parse(&format!("42{pad}"), 1_577_836_800), None);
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
            assert_eq!(
                HttpDate::parse_unix_seconds(date, 1_577_836_800),
                Some(1_483_228_800)
            );
        }
        for time in ["23:59:61", "23:58:60", "22:59:60", "00:00:60", "24:00:00"] {
            let date = format!("Sat, 31 Dec 2016 {time} GMT");
            assert_eq!(
                HttpDate::parse_unix_seconds(&date, 1_577_836_800),
                None,
                "{date}"
            );
        }
    }

    #[test]
    fn test_shared_http_date_input_formats() {
        for date in [
            "Sun, 06 Nov 1994 08:49:37 GMT",
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
        ] {
            assert_eq!(
                HttpDate::parse_unix_seconds(date, 1_577_836_800),
                Some(784_111_777)
            );
        }
        for date in [
            "Mon, 06 Nov 1994 08:49:37 GMT",
            "Wed, 31 Feb 2027 00:00:00 GMT",
            "Sun, 06 Nov 1994 08:49:60 GMT",
        ] {
            assert_eq!(HttpDate::parse_unix_seconds(date, 1_577_836_800), None);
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
            (MAX_SECONDS - 1, "Fri, 31 Dec 9999 23:59:58 GMT"),
            (MAX_SECONDS, "Fri, 31 Dec 9999 23:59:59 GMT"),
            (MAX_SECONDS + 1, "Fri, 31 Dec 9999 23:59:59 GMT"),
        ] {
            assert_eq!(HttpDate::from_unix_seconds(secs).as_str(), text, "{secs}");
        }
    }

    /// The calendar matches a day-by-day walk from the epoch, so no month or
    /// leap-year boundary between 1970 and 9999 is off by one.
    #[test]
    #[expect(
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        reason = "days and years since 1970 are small and positive"
    )]
    fn test_civil_from_days_matches_a_day_by_day_walk() {
        let (mut y, mut m, mut d) = (1970u64, 1u64, 1u64);
        for days in 0..=MAX_SECONDS / 86_400 {
            let secs = days * 86_400 + (days * 7_919) % 86_400;
            let date = HttpDate::from_unix_seconds(secs);
            assert_eq!(
                HttpDate::parse_unix_seconds(date.as_str(), 1_577_836_800),
                Some(secs)
            );
            let (py, pm, pd) = calendar::EpochDay(days as i64).civil().fields();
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
