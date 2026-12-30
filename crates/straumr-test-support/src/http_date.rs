//! HTTP dates by calendar traversal and exact reconstruction of the text.
fn bare(mut bytes: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = bytes {
        bytes = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = bytes {
        bytes = rest;
    }
    bytes
}

pub const DAY: u64 = 86_400;
/// 9999-12-31T23:59:59Z, which is as late as a clock is taken to be.
pub const LAST: u64 = 253_402_300_799;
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
pub fn days_before(year: u64, month: usize) -> u64 {
    let years = (1970..year).map(|year| months(year).iter().sum::<u64>());
    years.sum::<u64>() + months(year)[..month].iter().sum::<u64>()
}

/// The year, the month from 0, and the day from 1.
pub fn civil(mut days: u64) -> (u64, usize, u64) {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    Fixdate,
    Rfc850,
    Asctime,
}

pub fn clock(second: u64) -> String {
    let (hours, minutes) = (second / 3600, second / 60 % 60);
    format!("{hours:02}:{minutes:02}:{:02}", second % 60)
}

pub fn write(form: Form, days: u64, time: &str) -> String {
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
pub fn date(text: &[u8], now: Option<u64>) -> Option<(Form, u64)> {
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
pub fn delay(text: &[u8]) -> Option<u64> {
    const MOST: &str = "18446744073709551615";
    let text = std::str::from_utf8(bare(text)).ok()?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let digits = text.trim_start_matches('0');
    let fits = (digits.len(), digits) <= (MOST.len(), MOST);
    fits.then(|| digits.parse().unwrap_or(0))
}
