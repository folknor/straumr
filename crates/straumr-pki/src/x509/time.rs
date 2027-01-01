//! X.509 time values and the validity period.

use alloc::vec::Vec;
use core::fmt;
use core::ops::Bound;

use super::Error;
use super::fault::{TimeField, TimeRule};
use straumr_base::{calendar, time::UnixSecond};
use straumr_crypto::der::{Reader, encode_sequence, tag};

/// A validated UTC instant with one-second precision. The signed offset
/// preserves pre-epoch dates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Time {
    second: UnixSecond,
}

impl Time {
    /// Unix timestamp of 9999-12-31 23:59:59 UTC.
    #[cfg(any(test, feature = "system-trust"))]
    pub(crate) const LAST_UTC_SECOND: UnixSecond = calendar::LAST_FOUR_DIGIT_SECOND;

    const UTC_YEARS: core::ops::RangeInclusive<i64> = 1950..=2049;
    /// Those that can be written with four digits, and read.
    const YEARS: core::ops::RangeInclusive<i64> = 1..=9999;

    /// A known UTC calendar date.
    ///
    /// # Panics
    /// Panics for an invalid date. Use [Self::utc_checked] for input data.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    #[expect(
        clippy::expect_used,
        reason = "test fixture with a documented panic for invalid dates"
    )]
    pub fn utc(year: u64, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> Self {
        Self::utc_checked(year, month, day, hour, minute, second).expect("valid UTC date")
    }

    /// Reject dates outside years 1..=9999, impossible dates and times,
    /// and leap seconds.
    pub fn utc_checked(
        year: u64,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
    ) -> Result<Self, Error> {
        Self::from_calendar(year, [month, day, hour, minute, second])
            .map_err(|rule| TimeField::Time.breaks(rule))
    }

    fn from_calendar(
        year: u64,
        [month, day, hour, minute, second]: [u8; 5],
    ) -> Result<Self, TimeRule> {
        let year = u16::try_from(year).map_err(|_| TimeRule::Year)?;
        if !Self::YEARS.contains(&i64::from(year)) {
            return Err(TimeRule::Year);
        }
        let month = calendar::Month::new(month).ok_or(TimeRule::Month)?;
        let date =
            calendar::CivilDate::new(i64::from(year), month, day).map_err(|error| match error {
                calendar::InvalidDate::Day => TimeRule::Day,
                calendar::InvalidDate::Range => TimeRule::Year,
            })?;
        let time = calendar::TimeOfDay::new(hour, minute, second).ok_or(TimeRule::TimeOfDay)?;
        let second = date.at(time).ok_or(TimeRule::Year)?;
        Ok(Self { second })
    }

    /// What a clock says. Readings beyond the years 1 to 9999 compare with
    /// all wire dates and cannot be issued in DER.
    pub fn from_unix(second: UnixSecond) -> Self {
        Self { second }
    }

    fn calendar(self) -> (calendar::CivilDate, calendar::TimeOfDay) {
        let (day, time) = calendar::EpochDay::split(self.second);
        (day.civil(), time)
    }

    /// As a second of Unix time, which is negative before 1970.
    pub fn unix_second(self) -> UnixSecond {
        self.second
    }

    fn from_repr(b: &[u8]) -> Result<Self, TimeRule> {
        if b.last() != Some(&b'Z') {
            return Err(TimeRule::UtcSuffix);
        }
        let pair = |i| two(b, i).ok_or(TimeRule::Digits);
        let (year, off) = match b.len() {
            13 => {
                let yy = u64::from(pair(0)?);
                let first = Self::UTC_YEARS.start().unsigned_abs();
                (first + (yy + 100 - first % 100) % 100, 2)
            }
            15 => (u64::from(pair(0)?) * 100 + u64::from(pair(2)?), 4),
            _ => return Err(TimeRule::Length),
        };
        Self::from_calendar(
            year,
            [
                pair(off)?,
                pair(off + 2)?,
                pair(off + 4)?,
                pair(off + 6)?,
                pair(off + 8)?,
            ],
        )
    }

    /// OCSP always requires a four-digit year.
    pub(crate) fn to_generalized_time(self, field: TimeField) -> Result<Vec<u8>, Error> {
        self.encode(field, false)
    }

    pub(crate) fn to_der_choice(self, field: TimeField) -> Result<Vec<u8>, Error> {
        self.encode(field, true)
    }

    fn encode(self, field: TimeField, allow_short: bool) -> Result<Vec<u8>, Error> {
        let (date, time) = self.calendar();
        let year = date.year();
        if !Self::YEARS.contains(&year) {
            return Err(field.breaks(TimeRule::Year));
        }
        let mut text = [b'0'; 15];
        text[14] = b'Z';
        for (pair, n) in text[..14].as_chunks_mut::<2>().0.iter_mut().zip([
            u8::try_from(year / 100).map_err(|_| field.breaks(TimeRule::Year))?,
            u8::try_from(year % 100).map_err(|_| field.breaks(TimeRule::Year))?,
            date.month().number(),
            date.day(),
            time.hour(),
            time.minute(),
            time.second(),
        ]) {
            *pair = two_digits(n);
        }
        let (kind, start) = if allow_short && Self::UTC_YEARS.contains(&year) {
            (tag::Tag::fixed::<{ tag::UTC_TIME }>(), 2)
        } else {
            (tag::Tag::fixed::<{ tag::GENERALIZED_TIME }>(), 0)
        };
        Ok(straumr_crypto::der::encode_tlv(kind, &text[start..]))
    }
}

/// UTC with a full year, including for instants written as UTCTime on the wire.
impl fmt::Display for Time {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (date, time) = self.calendar();
        write!(
            f,
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            date.year(),
            date.month().number(),
            date.day(),
            time.hour(),
            time.minute(),
            time.second()
        )
    }
}

fn digit(b: &[u8], i: usize) -> Option<u8> {
    let c = *b.get(i)?;
    // Use `then` (lazy) rather than `then_some` (eager): `c - b'0'` would
    // underflow for a non-digit byte (debug panic / release wrap) if computed
    // unconditionally.
    c.is_ascii_digit().then(|| c - b'0')
}

fn two(b: &[u8], i: usize) -> Option<u8> {
    Some(digit(b, i)? * 10 + digit(b, i + 1)?)
}

/// The digits of a number below 100: half of a year up to 9999, or a part of a day.
fn two_digits(n: u8) -> [u8; 2] {
    [b'0' + n / 10, b'0' + n % 10]
}

/// A time window with an inclusive start and an explicit upper bound.
pub(crate) struct Window {
    start: UnixSecond,
    end: Bound<UnixSecond>,
}

impl Window {
    pub(crate) fn check(&self, now: &Time) -> Result<(), ValidityError> {
        let now = now.second;
        if now < self.start {
            return Err(ValidityError::NotYetValid);
        }
        match &self.end {
            Bound::Included(end) if now > *end => Err(ValidityError::Expired),
            Bound::Excluded(end) if now >= *end => Err(ValidityError::Expired),
            _ => Ok(()),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum MissingNextUpdate {
    AtMost(core::time::Duration),
    Unbounded,
}

// Certificate validity and CRLs include the last second. An undated CRL
// can revoke, but cannot vouch for a missing serial (see Expiry). RFC 6960
// requires OCSP nextUpdate to be later than now. Without it the caller
// supplies an inclusive maximum age, 24 hours by default.
impl Window {
    fn certificate(validity: &Validity) -> Self {
        Self {
            start: validity.not_before.second,
            end: Bound::Included(validity.not_after.second),
        }
    }
    pub(crate) fn crl(start: &Time, end: Option<&Time>) -> Self {
        Self {
            start: start.second,
            end: end.map_or(Bound::Unbounded, |t| Bound::Included(t.second)),
        }
    }
    pub(crate) fn ocsp(start: &Time, next: Option<&Time>, age: MissingNextUpdate) -> Self {
        let end = match (next, age) {
            (Some(next), _) => Bound::Excluded(next.second),
            (None, MissingNextUpdate::AtMost(limit)) => {
                // An age that leads beyond all times leaves none out.
                let end = start.second.checked_add(limit.as_secs());
                end.map_or(Bound::Unbounded, Bound::Included)
            }
            (None, MissingNextUpdate::Unbounded) => Bound::Unbounded,
        };
        Self {
            start: start.second,
            end,
        }
    }
}

/// A certificate validity period.
#[derive(Clone, Debug)]
pub struct Validity {
    /// Not valid before this time.
    not_before: Time,
    /// Not valid after this time.
    not_after: Time,
}

/// Which bound excludes the evaluation time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidityError {
    /// Before the inclusive start.
    NotYetValid,
    /// After the inclusive end.
    Expired,
}

impl Validity {
    /// Check both inclusive bounds and distinguish early from late.
    pub fn check(&self, now: &Time) -> Result<(), ValidityError> {
        Window::certificate(self).check(now)
    }

    /// Creates an inclusive period, rejecting an inverted range.
    pub fn new(not_before: Time, not_after: Time) -> Result<Self, Error> {
        let validity = Self {
            not_before,
            not_after,
        };
        validity
            .check(&not_before)
            .map_err(|_| Error::Malformed(super::Fault::ValidityOrder))?;
        Ok(validity)
    }

    pub fn not_before(&self) -> Time {
        self.not_before
    }
    pub fn not_after(&self) -> Time {
        self.not_after
    }

    #[cfg(test)]
    pub(crate) fn reversed_fixture(&self) -> Self {
        Self {
            not_before: self.not_after,
            not_after: self.not_before,
        }
    }

    /// Whether `now` falls within `[not_before, not_after]` (inclusive).
    pub fn accepts(&self, now: &Time) -> bool {
        self.check(now).is_ok()
    }

    pub(crate) fn to_der(&self) -> Result<Vec<u8>, Error> {
        Ok(encode_sequence(
            &[
                self.not_before.to_der_choice(TimeField::NotBefore)?,
                self.not_after.to_der_choice(TimeField::NotAfter)?,
            ]
            .concat(),
        ))
    }

    pub(crate) fn decode(reader: &mut Reader) -> Result<Self, Error> {
        Self::decode_for_issuer(reader, false)
    }

    pub(super) fn decode_for_issuer(reader: &mut Reader, empty: bool) -> Result<Self, Error> {
        let mut seq = reader.read_sequence()?;
        let not_before = read_time(TimeField::NotBefore, &mut seq)?;
        let not_after = read_time(TimeField::NotAfter, &mut seq)?;
        // Strict DER (X.690 §11): the Validity SEQUENCE holds exactly the two
        // Times. Trailing bytes inside it would otherwise be silently ignored,
        // letting two parsers disagree about what was signed.
        seq.finish()?;
        if empty {
            return Err(super::fault::NameField::Issuer.breaks(super::fault::NameRule::Empty));
        }
        Self::new(not_before, not_after)
    }
}

/// Reads one RFC 5280 `Time` (`UTCTime` or `GeneralizedTime`) from `reader`,
/// keying the expected body format off the ASN.1 tag rather than the body
/// length: `UTCTime` (0x17) must be exactly the 13-byte `YYMMDDHHMMSSZ` form
/// and `GeneralizedTime` (0x18) exactly the 15-byte `YYYYMMDDHHMMSSZ` form.
/// RFC 5280 §4.1.2.5 binds each format to its tag, so a mismatched pair -
/// e.g. a 13-byte body under the GeneralizedTime tag - is rejected up front.
pub(super) fn read_time(field: TimeField, reader: &mut Reader) -> Result<Time, Error> {
    let tag = reader
        .peek_tag()
        .ok_or_else(|| field.breaks(TimeRule::Missing))?;
    read_time_as(field, reader, tag)
}

pub(super) fn read_time_as(field: TimeField, reader: &mut Reader, t: u8) -> Result<Time, Error> {
    let (actual, value) = reader.read_element()?.parts();
    let expected_len = match t {
        tag::UTC_TIME if actual == t => 13,
        tag::GENERALIZED_TIME if actual == t => 15,
        _ => return Err(field.breaks(TimeRule::Type)),
    };
    if value.len() != expected_len {
        return Err(field.breaks(TimeRule::Length));
    }
    Time::from_repr(value).map_err(|rule| field.breaks(rule))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use straumr_crypto::der::encode_string;

    #[test]
    fn ocsp_age_does_not_round_up() {
        let age = MissingNextUpdate::AtMost(core::time::Duration::from_millis(1500));
        let window = Window::ocsp(&unix(10), None, age);
        assert_eq!(window.check(&unix(11)), Ok(()));
        assert_eq!(window.check(&unix(12)), Err(ValidityError::Expired));
    }

    fn unix(second: i64) -> Time {
        Time::from_unix(UnixSecond::new(second))
    }

    #[test]
    fn window_respects_each_upper_bound() {
        let closed = Window {
            start: UnixSecond::new(10),
            end: Bound::Included(UnixSecond::new(20)),
        };
        let exclusive = Window {
            start: UnixSecond::new(10),
            end: Bound::Excluded(UnixSecond::new(20)),
        };
        let unbounded = Window {
            start: UnixSecond::new(10),
            end: Bound::Unbounded,
        };

        for window in [&closed, &exclusive, &unbounded] {
            assert!(!window.check(&unix(9)).is_ok());
            assert!(window.check(&unix(10)).is_ok());
            assert!(window.check(&unix(19)).is_ok());
        }
        assert!(closed.check(&unix(20)).is_ok());
        assert!(!closed.check(&unix(21)).is_ok());
        assert!(!exclusive.check(&unix(20)).is_ok());
        assert!(unbounded.check(&unix(21)).is_ok());
    }

    #[test]
    fn wire_years_and_negative_days() {
        for (year, kind) in [
            (1, tag::GENERALIZED_TIME),
            (1949, tag::GENERALIZED_TIME),
            (1950, tag::UTC_TIME),
            (1969, tag::UTC_TIME),
            (2049, tag::UTC_TIME),
            (2050, tag::GENERALIZED_TIME),
            (9999, tag::GENERALIZED_TIME),
        ] {
            let start = Time::utc(year, 1, 1, 0, 0, 0);
            let encoded = start.to_der_choice(TimeField::Time).unwrap();
            assert_eq!(encoded[0], kind);
            assert_eq!(
                read_time(TimeField::Time, &mut Reader::new(&encoded)),
                Ok(start)
            );
            let time = Time::utc(year, 12, 31, 23, 59, 59);
            let encoded = time.to_der_choice(TimeField::Time).unwrap();
            assert_eq!(encoded[0], kind);
            assert_eq!(
                read_time(TimeField::Time, &mut Reader::new(&encoded)),
                Ok(time)
            );
            let full = time.to_generalized_time(TimeField::Time).unwrap();
            assert_eq!(full[0], tag::GENERALIZED_TIME);
            assert_eq!(&full[2..], time.to_string().as_bytes());
            assert_eq!(
                read_time(TimeField::Time, &mut Reader::new(&full)),
                Ok(time)
            );
        }
        assert_eq!(
            Time::utc(1969, 12, 31, 23, 59, 59).to_string(),
            "19691231235959Z"
        );
    }

    #[test]
    fn utc_formatting() {
        assert_eq!(
            Time::utc(2024, 1, 31, 12, 0, 0).to_string(),
            "20240131120000Z"
        );
        assert_eq!(
            Time::utc(2005, 3, 9, 8, 7, 6).to_string(),
            "20050309080706Z"
        );
    }

    #[test]
    fn from_unix_epoch_and_known_dates() {
        assert_eq!(unix(0).to_string(), "19700101000000Z");
        // 2021-01-01 00:00:00 UTC = 1609459200.
        assert_eq!(unix(1_609_459_200).to_string(), "20210101000000Z");
        // 2024-02-29 (leap day) 23:59:59 UTC = 1709251199.
        assert_eq!(unix(1_709_251_199).to_string(), "20240229235959Z");
    }

    #[test]
    fn to_unix_roundtrips() {
        for s in [
            0,
            1_609_459_200,
            1_709_251_199,
            2_524_608_000,
            Time::LAST_UTC_SECOND.get(),
        ] {
            let time = unix(s);
            let der = time.to_der_choice(TimeField::Time).unwrap();
            let parsed = read_time(TimeField::Time, &mut Reader::new(&der)).unwrap();
            assert_eq!(parsed, time);
            assert_eq!(parsed.unix_second().get(), s);
        }
        // GeneralizedTime path: 4-digit year reaches beyond the UTCTime
        // window.
        assert_eq!(Time::from_repr(b"20210101000000Z"), Ok(unix(1_609_459_200)));
        assert_eq!(Time::from_repr(b"20500101000000Z"), Ok(unix(2_524_608_000)));
    }

    #[test]
    fn validity_accepts_window() {
        let v = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        )
        .unwrap();
        assert!(v.accepts(&Time::utc(2026, 5, 26, 12, 0, 0)));
        assert!(v.accepts(&Time::utc(2024, 1, 1, 0, 0, 0))); // boundary
        assert!(v.accepts(&Time::utc(2034, 1, 1, 0, 0, 0))); // boundary
        assert!(!v.accepts(&Time::utc(2023, 12, 31, 23, 59, 59))); // too early
        assert!(!v.accepts(&Time::utc(2034, 1, 1, 0, 0, 1))); // expired
    }

    #[test]
    fn to_der_choice_picks_utctime_or_generalized() {
        // 1950-2049 ⇒ UTCTime (tag 0x17). 13-byte body.
        let utc = Time::utc(2024, 1, 1, 0, 0, 0)
            .to_der_choice(TimeField::Time)
            .unwrap();
        assert_eq!(utc[0], tag::UTC_TIME);
        assert_eq!(utc[1] as usize, 13);
        // 2050+ ⇒ GeneralizedTime (tag 0x18). 15-byte body.
        let g = Time::from_repr(b"20500101000000Z")
            .unwrap()
            .to_der_choice(TimeField::Time)
            .unwrap();
        assert_eq!(g[0], tag::GENERALIZED_TIME);
        assert_eq!(g[1] as usize, 15);
        // A Time built as a 4-digit-year string but inside the UTCTime window
        // emits UTCTime per RFC 5280 §5.1.2.4.
        let utc2 = Time::from_repr(b"20240101000000Z")
            .unwrap()
            .to_der_choice(TimeField::Time)
            .unwrap();
        assert_eq!(utc2[0], tag::UTC_TIME);
        assert_eq!(utc2[1] as usize, 13);
    }

    #[test]
    fn utc_year_2080_round_trips_as_generalized_time() {
        // Years outside 1950-2049 must be stored / emitted as
        // GeneralizedTime. The old behavior stored "80...Z" (UTCTime form),
        // which re-parses as 1980.
        let t = Time::utc(2080, 1, 31, 12, 0, 0);
        assert_eq!(t.to_string(), "20800131120000Z");
        let der = t.to_der_choice(TimeField::Time).unwrap();
        assert_eq!(der[0], tag::GENERALIZED_TIME);
        assert_eq!(der[1] as usize, 15);
        let parsed = read_time(TimeField::Time, &mut Reader::new(&der)).unwrap();
        assert_eq!(parsed, t);
        assert_eq!(parsed.to_string(), "20800131120000Z");
        // 1900 (below the UTCTime window) also takes the GeneralizedTime form.
        assert_eq!(
            Time::utc(1900, 1, 1, 0, 0, 0).to_string(),
            "19000101000000Z"
        );
        // A full Validity round-trips through DER with a 2050+ notAfter.
        let v = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2080, 1, 1, 0, 0, 0),
        )
        .unwrap();
        let der = v.to_der().unwrap();
        let parsed = Validity::decode(&mut Reader::new(&der)).unwrap();
        assert_eq!(parsed.not_before.to_string(), "20240101000000Z");
        assert_eq!(parsed.not_after.to_string(), "20800101000000Z");
        // ...and accepts a 2060 instant, which the century-shifted encoding
        // would have rejected.
        assert!(parsed.accepts(&Time::utc(2060, 6, 1, 0, 0, 0)));
    }

    #[test]
    fn utc_checked_rejects_impossible_dates() {
        assert!(Time::utc_checked(2024, 1, 1, 25, 0, 0).is_err());
        // Large fields must not reduce modulo 100 into valid dates.
        assert!(Time::utc_checked(2024, 1, 101, 0, 0, 0).is_err());
        assert!(Time::utc_checked(12024, 1, 1, 0, 0, 0).is_err());
        assert!(Time::utc_checked(2024, 1, 132, 0, 0, 0).is_err());

        assert!(Time::utc_checked(2024, 2, 30, 0, 0, 0).is_err());
        assert!(Time::utc_checked(2025, 2, 29, 0, 0, 0).is_err()); // not a leap year
        assert!(Time::utc_checked(2024, 13, 1, 0, 0, 0).is_err());
        assert!(Time::utc_checked(2024, 0, 1, 0, 0, 0).is_err());
        assert!(Time::utc_checked(2024, 1, 0, 0, 0, 0).is_err());
        assert!(Time::utc_checked(2024, 1, 1, 24, 0, 0).is_err());
        assert!(Time::utc_checked(2024, 1, 1, 0, 60, 0).is_err());
        assert!(Time::utc_checked(2024, 1, 1, 0, 0, 60).is_err());
        assert!(Time::utc_checked(0, 1, 1, 0, 0, 0).is_err());
        assert!(Time::utc_checked(10_000, 1, 1, 0, 0, 0).is_err());

        // And what it accepts always round-trips through the parser.
        for t in [
            Time::utc_checked(2024, 2, 29, 23, 59, 59).unwrap(),
            Time::utc_checked(2049, 12, 31, 0, 0, 0).unwrap(),
            Time::utc_checked(2050, 1, 1, 0, 0, 0).unwrap(),
            Time::utc_checked(1950, 1, 1, 0, 0, 0).unwrap(),
            Time::utc_checked(1900, 1, 1, 0, 0, 0).unwrap(),
        ] {
            assert_eq!(Time::from_repr(t.to_string().as_bytes()).unwrap(), t);
        }
    }

    #[test]
    fn components_rejects_out_of_range_fields() {
        // Month 13 is impossible.
        assert!(Time::from_repr(b"240001000000Z").is_err());
        assert!(Time::from_repr(b"241301000000Z").is_err());
        // Day 32 is impossible.
        assert!(Time::from_repr(b"240132000000Z").is_err());
        // Hour 25, minute 60, second 60 are all out of range.
        assert!(Time::from_repr(b"240101250000Z").is_err());
        assert!(Time::from_repr(b"240101006000Z").is_err());
        assert!(Time::from_repr(b"240101000060Z").is_err());
        // April has 30 days, not 31.
        assert!(Time::from_repr(b"240431000000Z").is_err());
        // Feb 29 is valid in leap years, invalid otherwise.
        assert!(Time::from_repr(b"240229000000Z").is_ok()); // 2024 leap
        assert!(Time::from_repr(b"250229000000Z").is_err()); // 2025 not leap
        // GeneralizedTime form: 1900 is not a leap year (century not /400).
        assert!(Time::from_repr(b"20240229000000Z").is_ok());
        assert!(Time::from_repr(b"19000229000000Z").is_err());
        // 2000 is a leap year (divisible by 400).
        assert!(Time::from_repr(b"20000229000000Z").is_ok());
        let invalid = encode_sequence(
            &[
                encode_string(tag::TextTag::UTC_TIME, "240101000000Z"),
                encode_string(tag::TextTag::UTC_TIME, "241301000000Z"),
            ]
            .concat(),
        );
        assert!(Validity::decode(&mut Reader::new(&invalid)).is_err());
    }

    /// Which of two times it is, and what is wrong with it.
    #[test]
    fn a_time_says_which_rule_it_breaks() {
        use TimeRule::{Day, Digits, Length, Month, TimeOfDay, Type, UtcSuffix, Year};
        let good = encode_string(tag::TextTag::UTC_TIME, "240101000000Z");
        let read = |times: &[&[u8]]| {
            let der = encode_sequence(&times.concat());
            Validity::decode(&mut Reader::new(&der)).err()
        };
        assert_eq!(read(&[&good, &good]), None);
        for (tag, text, rule) in [
            (tag::UTC_TIME, "241301000000Z", Month),
            (tag::UTC_TIME, "240001000000Z", Month),
            (tag::UTC_TIME, "240230000000Z", Day),
            (tag::UTC_TIME, "240100000000Z", Day),
            (tag::UTC_TIME, "240101240000Z", TimeOfDay),
            (tag::UTC_TIME, "240101000060Z", TimeOfDay),
            (tag::UTC_TIME, "2401010000Z", Length),
            (tag::UTC_TIME, "20240101000000Z", Length),
            (tag::UTC_TIME, "2401010000000", UtcSuffix),
            (tag::UTC_TIME, "24010100000xZ", Digits),
            (tag::GENERALIZED_TIME, "00000101000000Z", Year),
            (tag::GENERALIZED_TIME, "20241301000000Z", Month),
            (tag::GENERALIZED_TIME, "20240101000000.5Z", Length),
            (tag::UTF8_STRING, "240101000000Z", Type),
        ] {
            let bad = encode_string(straumr_crypto::der::tag::TextTag::new(tag).unwrap(), text);
            let not_before = Some(TimeField::NotBefore.breaks(rule));
            assert_eq!(read(&[&bad, &good]), not_before, "{text}");
            assert_eq!(read(&[&bad, &bad]), not_before, "{text}");
            let not_after = Some(TimeField::NotAfter.breaks(rule));
            assert_eq!(read(&[&good, &bad]), not_after, "{text}");
        }
        let missing = |field: TimeField| Some(field.breaks(TimeRule::Missing));
        assert_eq!(read(&[]), missing(TimeField::NotBefore));
        assert_eq!(read(&[&good]), missing(TimeField::NotAfter));

        // One that is written, and one that is made from numbers.
        let after = |by| Time::from_unix(Time::LAST_UTC_SECOND.checked_add(by).unwrap());
        let (early, late) = (unix(0), after(1));
        for (validity, field) in [
            (Validity::new(late, late).unwrap(), TimeField::NotBefore),
            (Validity::new(early, late).unwrap(), TimeField::NotAfter),
        ] {
            assert_eq!(validity.to_der(), Err(field.breaks(Year)));
        }
        let made = Time::utc_checked(2024, 2, 30, 0, 0, 0);
        assert_eq!(made, Err(TimeField::Time.breaks(Day)));
    }

    #[test]
    fn utctime_century_rule_and_generalized() {
        // UTCTime: YY < 50 => 20YY, so 49 (2049) sorts after 24 (2024).
        let v = Validity::new(
            Time::from_repr(b"240101000000Z").unwrap(),
            Time::from_repr(b"490101000000Z").unwrap(),
        )
        .unwrap();
        assert!(v.accepts(&Time::utc(2030, 6, 1, 0, 0, 0)));
        // A GeneralizedTime instant compares correctly against UTCTime bounds.
        assert!(v.accepts(&Time::from_repr(b"20300601000000Z").unwrap()));
        assert!(!v.accepts(&Time::from_repr(b"20500101000000Z").unwrap()));
    }

    #[test]
    fn non_digit_year_is_rejected_before_widening() {
        assert!(Time::from_repr(b"--0101000000Z").is_err());
    }

    #[test]
    fn read_time_binds_format_to_tag() {
        // RFC 5280 §4.1.2.5 binds the body format to the tag. The correct
        // pairings parse...
        let ok_utc = encode_string(tag::TextTag::UTC_TIME, "240101000000Z");
        assert!(
            read_time_as(
                TimeField::Time,
                &mut Reader::new(&ok_utc),
                tag::GENERALIZED_TIME
            )
            .is_err()
        );
        let t = read_time(TimeField::Time, &mut Reader::new(&ok_utc)).unwrap();
        assert_eq!(t, unix(1_704_067_200)); // 2024-01-01
        let ok_gen = encode_string(tag::TextTag::GENERALIZED_TIME, "20240101000000Z");
        let t = read_time(TimeField::Time, &mut Reader::new(&ok_gen)).unwrap();
        assert_eq!(t, unix(1_704_067_200));
        // ...a 13-byte (UTCTime-shaped) body under the GeneralizedTime tag is
        // rejected up front - otherwise the century rule would silently apply
        // to a GeneralizedTime, shifting the year by ±100...
        let bad_gen = encode_string(tag::TextTag::GENERALIZED_TIME, "240101000000Z");
        assert!(read_time(TimeField::Time, &mut Reader::new(&bad_gen)).is_err());
        // ...a 15-byte (GeneralizedTime-shaped) body under the UTCTime tag is
        // rejected too...
        let bad_utc = encode_string(tag::TextTag::UTC_TIME, "20240101000000Z");
        assert!(read_time(TimeField::Time, &mut Reader::new(&bad_utc)).is_err());
        // ...and any other tag (here UTF8String) never parses as a Time.
        let other = encode_string(tag::TextTag::UTF8_STRING, "240101000000Z");
        assert!(read_time(TimeField::Time, &mut Reader::new(&other)).is_err());
    }

    #[test]
    fn validity_decode_rejects_tag_format_mismatch() {
        // A Validity whose notAfter is a UTCTime-shaped body under the
        // GeneralizedTime tag must fail to decode.
        let body = [
            encode_string(tag::TextTag::UTC_TIME, "240101000000Z"),
            encode_string(tag::TextTag::GENERALIZED_TIME, "340101000000Z"),
        ]
        .concat();
        let der = encode_sequence(&body);
        assert!(Validity::decode(&mut Reader::new(&der)).is_err());
        // The well-formed mixed-tag variant still decodes.
        let body = [
            encode_string(tag::TextTag::UTC_TIME, "240101000000Z"),
            encode_string(tag::TextTag::GENERALIZED_TIME, "20340101000000Z"),
        ]
        .concat();
        let der = encode_sequence(&body);
        let v = Validity::decode(&mut Reader::new(&der)).unwrap();
        assert!(v.accepts(&Time::utc(2026, 5, 26, 12, 0, 0)));
    }

    /// Strict DER: the Validity SEQUENCE holds exactly notBefore + notAfter.
    /// Anything after them (a third Time, junk) must be rejected, not ignored.
    #[test]
    fn validity_rejects_trailing_bytes() {
        let body = [
            encode_string(tag::TextTag::UTC_TIME, "240101000000Z"),
            encode_string(tag::TextTag::UTC_TIME, "340101000000Z"),
            encode_string(tag::TextTag::UTC_TIME, "300101000000Z"),
        ]
        .concat();
        let der = encode_sequence(&body);
        assert!(Validity::decode(&mut Reader::new(&der)).is_err());
    }

    #[test]
    fn only_real_instants_reach_unix_conversion() {
        assert!(Time::from_repr(b"garbage").is_err());
        assert_eq!(Time::utc(1969, 12, 31, 23, 59, 59), unix(-1));
        // The first second of the year 1, and the last of 9999.
        let first = Time::utc(1, 1, 1, 0, 0, 0).unix_second().get();
        let last = Time::LAST_UTC_SECOND.get();
        for seconds in [i64::MIN, -100_000_000_000, first - 1, last + 1, i64::MAX] {
            let year = Err(TimeField::Time.breaks(TimeRule::Year));
            assert_eq!(unix(seconds).to_der_choice(TimeField::Time), year);
            assert_eq!(unix(seconds).to_generalized_time(TimeField::Time), year);
        }
        for seconds in [first, last] {
            let der = unix(seconds).to_der_choice(TimeField::Time).unwrap();
            let read = read_time(TimeField::Time, &mut Reader::new(&der));
            assert_eq!(read, Ok(unix(seconds)));
        }
        // A clock can say it all the same, and then a year has more than four digits.
        let last = Time::from_unix(Time::LAST_UTC_SECOND);
        assert_eq!(last.to_string(), "99991231235959Z");
        let next = unix(Time::LAST_UTC_SECOND.get() + 1);
        assert_eq!(next.to_string(), "100000101000000Z");
    }

    /// Both ends count, before 1970 as after it.
    #[test]
    fn a_certificate_is_valid_across_the_epoch() {
        use crate::x509::{CertSigner, Certificate, DistinguishedName};
        let key = straumr_test_crypto::p384_key(b"epoch");
        let before = |second| Time::utc(1969, 12, 31, 23, 59, second);
        let cert = Certificate::fixture_self_hosts(
            &CertSigner::Ecdsa(&key),
            &DistinguishedName::common_name("epoch"),
            &Validity::new(before(50), unix(10)).unwrap(),
            1,
            crate::x509::DeclaredRole::EndEntity,
            &[],
        )
        .unwrap();
        let read = Certificate::decode_checked(cert.to_der()).unwrap();
        for validity in [read.fields.validity, cert.validity()] {
            for (now, valid) in [
                (before(49), false),
                (before(50), true),
                (before(59), true),
                (unix(0), true),
                (unix(10), true),
                (unix(11), false),
            ] {
                assert_eq!(validity.accepts(&now), valid, "{now}");
            }
        }
    }
}
