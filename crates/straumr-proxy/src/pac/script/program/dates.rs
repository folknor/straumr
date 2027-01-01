//! Date getters and the PAC range predicates. These use civil fields so
//! malformed or enormous components never overflow a timestamp calculation.
use super::RUNTIME;
use super::{Text, Value};
use straumr_base::calendar::EpochDay;

pub(super) fn now() -> i64 {
    RUNTIME.with_borrow(|r| (r.tuning.inputs.dates.millis)())
}
fn offset(ms: i64) -> i32 {
    RUNTIME.with_borrow(|r| (r.tuning.inputs.dates.offset)(ms.div_euclid(1000)))
}
struct Date {
    ymd: [i64; 3],
    hms: [i64; 3],
    weekday: i64,
}
impl Date {
    fn at(ms: i64, gmt: bool) -> Self {
        let seconds = ms.div_euclid(1000) + if gmt { 0 } else { i64::from(offset(ms)) };
        let day = seconds.div_euclid(86400);
        let civil = EpochDay(day).civil();
        let time = seconds.rem_euclid(86400);
        Self {
            ymd: [
                civil.year(),
                civil.month().number().into(),
                civil.day().into(),
            ],
            hms: [time / 3600, time / 60 % 60, time % 60],
            weekday: (day + 4).rem_euclid(7),
        }
    }
}
pub(super) fn getter(ms: i64, key: &str) -> Option<Value> {
    let value = match key {
        "getTime" | "valueOf" => ms,
        "getTimezoneOffset" => -i64::from(offset(ms)) / 60,
        _ => {
            let k = key.strip_prefix("get")?;
            let d = Date::at(ms, k.starts_with("UTC"));
            match k.strip_prefix("UTC").unwrap_or(k) {
                "FullYear" => d.ymd[0],
                "Month" => d.ymd[1] - 1,
                "Date" => d.ymd[2],
                "Day" => d.weekday,
                "Hours" => d.hms[0],
                "Minutes" => d.hms[1],
                "Seconds" => d.hms[2],
                _ => return None,
            }
        }
    };
    Some(Value::Num(value as f64))
}
fn within<T: Ord + Copy>(start: T, end: T, value: T) -> bool {
    if start <= end {
        start <= value && value <= end
    } else {
        start <= value || value <= end
    }
}
fn named(names: &[&str], s: &str) -> Option<i64> {
    names
        .iter()
        .position(|n| n.eq_ignore_ascii_case(s))
        .and_then(|i| i.try_into().ok())
}
pub(super) fn range(name: &str, args: &[Text]) -> Option<bool> {
    let gmt = args.last().is_some_and(|a| a.eq_ignore_ascii_case("GMT"));
    let values = &args[..args.len() - usize::from(gmt)];
    let d = Date::at(now(), gmt);
    match name {
        "weekdayRange" => {
            let day = |s: &Text| named(&["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"], s);
            let start = day(values.first()?)?;
            let end = if let Some(s) = values.get(1) {
                day(s)?
            } else {
                start
            };
            Some(within(start, end, d.weekday))
        }
        "timeRange" => {
            let mut fields = [0i64; 6];
            for (i, v) in values.iter().enumerate() {
                *fields.get_mut(i)? = v.trim().parse().ok()?;
            }
            match fields.get(..values.len())? {
                [h] => Some(*h == d.hms[0]),
                [a, b] => Some((*a..=*b).contains(&d.hms[0])),
                [a, b, c, e] => Some(within([*a, *b, 0], [*c, *e, 59], d.hms)),
                [a, b, c, e, f, g] => Some(within([*a, *b, *c], [*e, *f, *g], d.hms)),
                _ => None,
            }
        }
        _ => {
            let months = [
                "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
            ];
            let mut start = [d.ymd[0], 1, 1];
            let mut end = [d.ymd[0], 12, 31];
            let mut current = false;
            for (i, v) in values.iter().enumerate() {
                let (part, n) = if let Ok(n) = v.trim().parse::<i64>() {
                    (if n < 32 { 2 } else { 0 }, n)
                } else {
                    (1, named(&months, v.trim())? + 1)
                };
                if values.len() == 1 {
                    return Some(d.ymd[part] == n);
                }
                if i < values.len() / 2 {
                    start[part] = n;
                    current |= part == 2 && values.len() <= 2;
                } else {
                    end[part] = n;
                }
            }
            if current {
                start[1] = d.ymd[1];
                end[1] = d.ymd[1];
            }
            Some(!values.is_empty() && within(start, end, d.ymd))
        }
    }
}
