//! `HttpDate` and `RetryAfter`. The second reading takes the numbers from where a form has them,
//! whatever is there, and counts to that second. Then it writes the date of it in the same form,
//! and only the same text was a date. The calendar is a walk from year to year.
//!
//! An input is the clock and the text: a byte that is 0 for no clock, five for its seconds, and
//! what follows.
use straumr_base::time::UnixSecond;
use straumr_fuzz_engine::{Marks, Rng, Seed, Target, edit};
use straumr_http_core::{HttpDate, RetryAfter};
use straumr_test_support::http_date::{
    DAY, Form, LAST, civil, clock, date, days_before, delay, write,
};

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

/// A second that fits: the clock has five bytes, and a year at most four digits.
fn at(second: u64) -> UnixSecond {
    UnixSecond::new(second.try_into().expect("a clock or a date"))
}

fn http_date(data: &[u8], marks: &mut Marks) {
    let (now, text) = split(data);
    let text = crate::text::text(text);
    let expected = date(text.as_bytes(), now);
    let seconds = expected.map(|(_, seconds)| seconds);
    assert_eq!(HttpDate::parse(text, now.map(at)), seconds.map(at));
    let clockless = date(text.as_bytes(), None).map(|(_, seconds)| seconds);
    assert_eq!(HttpDate::parse(text, None), clockless.map(at));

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
            Some(RetryAfter::Delay(std::time::Duration::from_secs(delay)))
        }
        (None, date) => date.map(|(_, seconds)| RetryAfter::At(at(seconds))),
    };
    assert_eq!(RetryAfter::parse(text, at(now)), answer);

    for second in [now, seconds.unwrap_or(0)] {
        let shown = second.min(LAST);
        let shown = write(Form::Fixdate, shown / DAY, &clock(shown % DAY));
        assert_eq!(HttpDate::clamped(at(second)).as_str(), shown);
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
