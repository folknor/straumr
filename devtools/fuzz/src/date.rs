//! `HttpDate` and `RetryAfter`. The second reading takes the numbers from where a form has them,
//! whatever is there, and counts to that second. Then it writes the date of it in the same form,
//! and only the same text was a date. The calendar is a walk from year to year.
//!
//! An input is the clock and the text: a byte that is 0 for no clock, five for its seconds, and
//! what follows.
use crate::fields::bare;
use straumr_fuzz_engine::{Marks, Rng, Seed, Target, edit};
use straumr_http_core::{HttpDate, RetryAfter};

const DAY: u64 = 86_400;
/// 9999-12-31T23:59:59Z, which is as late as a clock is taken to be.
const LAST: u64 = 253_402_300_799;
/// In the order of the days since 1970-01-01.
const WEEKDAYS: [&str; 7] = [
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn months(year: u64) -> [u64; 12] {
    let leap = year.is_multiple_of(4) && !year.is_multiple_of(100) || year.is_multiple_of(400);
    let february = if leap { 29 } else { 28 };
    [31, february, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
}

/// The days before this month. The month counts from 0.
fn days_before(year: u64, month: usize) -> u64 {
    let years = (1970..year).map(|year| months(year).iter().sum::<u64>());
    years.sum::<u64>() + months(year)[..month].iter().sum::<u64>()
}

/// The year, the month from 0, and the day from 1.
fn civil(mut days: u64) -> (u64, usize, u64) {
    let mut year = 1970;
    loop {
        for (month, length) in months(year).into_iter().enumerate() {
            if days < length {
                return (year, month, days + 1);
            }
            days -= length;
        }
        year += 1;
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Form {
    Fixdate,
    Rfc850,
    Asctime,
}

fn clock(second: u64) -> String {
    let (hours, minutes) = (second / 3600, second / 60 % 60);
    format!("{hours:02}:{minutes:02}:{:02}", second % 60)
}

fn write(form: Form, days: u64, time: &str) -> String {
    let (year, month, day) = civil(days);
    let month = MONTHS[month];
    let weekday = WEEKDAYS[usize::try_from(days % 7).expect("under 7")];
    let short = &weekday[..3];
    match form {
        Form::Fixdate => format!("{short}, {day:02} {month} {year:04} {time} GMT"),
        Form::Rfc850 => format!("{weekday}, {day:02}-{month}-{:02} {time} GMT", year % 100),
        Form::Asctime => format!("{short} {month} {day:2} {time} {year:04}"),
    }
}

/// Some number, and the right one if these are digits.
fn number(digits: &[u8]) -> u64 {
    digits.iter().fold(0, |n, b| n * 10 + u64::from(b & 15))
}

/// The latest year with these two digits in which the date is not more than 50 years after `now`,
/// by the text of both.
fn century(digits: &[u8], month: usize, day: &[u8], time: &str, now: u64) -> Option<u64> {
    let key = |year, month, day, time: &str| format!("{year:05} {month:02} {day:02} {time}");
    let (year, now_month, now_day) = civil(now.min(LAST) / DAY);
    let limit = key(year + 50, now_month, now_day, &clock(now.min(LAST) % DAY));
    (year - 100.min(year)..=year + 50).rev().find(|&year| {
        format!("{:02}", year % 100).as_bytes() == digits
            && key(year, month, number(day), time) <= limit
    })
}

/// Which form it is, and the second.
fn date(text: &[u8], now: Option<u64>) -> Option<(Form, u64)> {
    let text = std::str::from_utf8(bare(text)).ok()?;
    let comma = text.find(',');
    let (form, year, month, day, time) = match (comma, text.len()) {
        (Some(3), 29) => (Form::Fixdate, 12..16, 8, 5, 17),
        (None, 24) => (Form::Asctime, 20..24, 4, 8, 11),
        (Some(at), _) => (Form::Rfc850, at + 9..at + 11, at + 5, at + 2, at + 12),
        _ => return None,
    };
    let year = text.get(year)?.as_bytes();
    let day = text.get(day..day + 2)?.as_bytes();
    let time = text.get(time..time + 8)?;
    let month = text.get(month..month + 3)?;
    let month = MONTHS.iter().position(|name| *name == month)?;
    let year = match form {
        Form::Rfc850 => century(year, month, day, time, now?)?,
        Form::Fixdate | Form::Asctime => number(year),
    };
    if year < 1970 {
        return None;
    }
    let days = days_before(year, month) + number(day).checked_sub(1)?;
    let [hour, minute, second] = [0, 3, 6].map(|at| number(&time.as_bytes()[at..at + 2]));
    let second = hour * 3600 + minute * 60 + second;
    // It belongs to the day that it ends, and has the number of the next midnight.
    let same = if time == "23:59:60" {
        write(form, days, time)
    } else {
        write(form, days + second / DAY, &clock(second % DAY))
    };
    // The day has two digits, or one after a space.
    let zero = form == Form::Asctime && text.as_bytes()[8] == b'0';
    let same = if zero {
        same.replacen("  ", " 0", 1)
    } else {
        same
    };
    (text == same).then_some((form, days * DAY + second))
}

/// Digits that are a number of 64 bits, by their text.
fn delay(text: &[u8]) -> Option<u64> {
    const MOST: &str = "18446744073709551615";
    let text = std::str::from_utf8(bare(text)).ok()?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let digits = text.trim_start_matches('0');
    let fits = (digits.len(), digits) <= (MOST.len(), MOST);
    fits.then(|| digits.parse().unwrap_or(0))
}

fn split(data: &[u8]) -> (Option<u64>, &[u8]) {
    let Some(([given, seconds @ ..], text)) = data.split_first_chunk::<6>() else {
        return (None, &[]);
    };
    let seconds = seconds.iter().fold(0, |n, &b| n << 8 | u64::from(b));
    ((*given != 0).then_some(seconds), text)
}

fn join(now: Option<u64>, text: &str) -> Vec<u8> {
    let mut input = now.unwrap_or(0).to_be_bytes()[2..].to_vec();
    input[0] = now.is_some().into();
    input.extend(text.as_bytes());
    input
}

fn http_date(data: &[u8], marks: &mut Marks) {
    let (now, text) = split(data);
    let text = crate::text::text(text);
    let expected = date(text.as_bytes(), now);
    let seconds = expected.map(|(_, seconds)| seconds);
    assert_eq!(HttpDate::parse_unix_seconds(text, now), seconds);
    let clockless = date(text.as_bytes(), None).map(|(_, seconds)| seconds);
    assert_eq!(HttpDate::parse_unix_seconds(text, None), clockless);

    if let Some((form, seconds)) = expected {
        marks.reached(match form {
            Form::Fixdate => "fixdate",
            Form::Rfc850 => "RFC 850",
            Form::Asctime => "asctime",
        });
        if text.contains(":60") {
            marks.reached("leap second");
        }
        if form == Form::Rfc850 && civil(seconds / DAY).0 + 50 == civil(now.unwrap_or(0) / DAY).0 {
            marks.reached("fifty years ago");
        }
    }

    let now = now.unwrap_or(0);
    let answer = match (delay(text.as_bytes()), date(text.as_bytes(), Some(now))) {
        (Some(delay), _) => {
            marks.reached("delay");
            Some(RetryAfter::DelaySeconds(delay))
        }
        (None, date) => date.map(|(_, seconds)| RetryAfter::UnixSeconds(seconds)),
    };
    assert_eq!(RetryAfter::parse(text, now), answer);

    for second in [now, seconds.unwrap_or(0)] {
        let shown = second.min(LAST);
        let shown = write(Form::Fixdate, shown / DAY, &clock(shown % DAY));
        assert_eq!(HttpDate::from_unix_seconds(second).as_str(), shown);
    }
}

/// A date near the end of a month in any of the forms, with a clock that is often just about 50
/// years before or after it. Now and then it is broken again.
fn mutate(input: &mut Vec<u8>, other: &[u8], rng: &mut Rng) {
    let some = |rng: &mut Rng, n: usize| rng.below(n) as u64;
    let year = match rng.below(3) {
        0 => 1970 + some(rng, 8030),
        1 => 1970 + 100 * some(rng, 81) + 30 * some(rng, 2),
        _ => 1970 + some(rng, 160),
    };
    let month = [0, 1, 2, rng.below(12)][rng.below(4)];
    let first = days_before(year, month);
    let days = (first + some(rng, 3)).saturating_sub(some(rng, 3));
    let second = [0, DAY - 1, some(rng, 86_400)][rng.below(3)];

    let (year, month, day) = civil(days);
    // The date is in the century to come if that is no more than 50 years ahead, and has the
    // weekday that it has there. Otherwise it is 50 years ago, with the one from then.
    let around = [year.saturating_sub(50), year + 50][rng.below(2)];
    let now = if around >= 1970 && rng.below(4) != 0 {
        // As many days into the month, also where that is the next one.
        let then = (days_before(around, month) + day - 1) * DAY + second;
        (then + some(rng, 3)).saturating_sub(1)
    } else {
        some(rng, 1 << 30) << rng.below(9)
    };
    let form = [Form::Fixdate, Form::Rfc850, Form::Asctime][rng.below(3)];
    let time = match rng.below(8) {
        0 => "23:59:60".to_owned(),
        _ => clock(second),
    };
    let mut text = write(form, days, &time).into_bytes();
    if rng.below(4) == 0 {
        edit(&mut text, other, WORDS, rng);
    }
    *input = join((rng.below(16) != 0).then_some(now), "");
    input.extend(text);
}

const WORDS: &[&[u8]] = &[
    b"Mon",
    b"Tuesday",
    b"Sun, ",
    b"Feb",
    b"Dec",
    b"29",
    b"31",
    b" 6",
    b"06",
    b"1969",
    b"1970",
    b"2100",
    b"9999",
    b"23:59:60",
    b"24:00:00",
    b" GMT",
    b"GMT",
    b"-",
    b" ",
    b"\t",
    b"0",
    b"18446744073709551615",
];

/// 2020-01-01T00:00:00Z.
const NOW: u64 = 1_577_836_800;

pub const TARGETS: &[Target] = &[Target {
    name: "http_date",
    run: http_date,
    words: WORDS,
    seeds: || {
        let at = |name, now, text, reaches| Seed::new(name, join(now, text), reaches);
        vec![
            at(
                "fixdate",
                None,
                "Sun, 06 Nov 1994 08:49:37 GMT",
                &["fixdate"],
            ),
            at(
                "RFC 850",
                Some(NOW),
                "Sunday, 06-Nov-94 08:49:37 GMT",
                &["RFC 850"],
            ),
            at("asctime", None, "\tSun Nov  6 08:49:37 1994 ", &["asctime"]),
            at(
                "a zero in asctime",
                None,
                "Sun Nov 06 08:49:37 1994",
                &["asctime"],
            ),
            at(
                "a leap second",
                None,
                "Fri, 31 Dec 9999 23:59:60 GMT",
                &["fixdate", "leap second"],
            ),
            at(
                "the 29th of February",
                None,
                "Tue, 29 Feb 2000 00:00:00 GMT",
                &["fixdate"],
            ),
            at(
                "no 29th of February",
                None,
                "Mon, 29 Feb 2100 00:00:00 GMT",
                &[],
            ),
            at(
                "50 years ahead",
                Some(NOW),
                "Wednesday, 01-Jan-70 00:00:00 GMT",
                &["RFC 850"],
            ),
            at(
                "a second more",
                Some(NOW),
                "Thursday, 01-Jan-70 00:00:01 GMT",
                &["RFC 850", "fifty years ago"],
            ),
            at("no clock", None, "Sunday, 06-Nov-94 08:49:37 GMT", &[]),
            at("a delay", None, " 000123", &["delay"]),
            at(
                "the longest delay",
                None,
                "18446744073709551615",
                &["delay"],
            ),
            at("one too long", None, "18446744073709551616", &[]),
        ]
    },
    mutate: Some(mutate),
}];
