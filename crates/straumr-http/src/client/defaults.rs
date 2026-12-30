//! Every setting has its default in three places: in the code, in the rustdoc of the field,
//! and in the table of `docs/timeouts-and-errors.md`. The code is what counts, and the
//! other two are held to it here, in its words.
use super::*;

/// Setting and default.
type Row = (String, String);

const DOCUMENT: &str = include_str!("../../../../docs/timeouts-and-errors.md");

fn time(time: straumr_time::Timeout) -> String {
    let straumr_time::Timeout::After(time) = time else {
        return "off".to_owned();
    };
    if time.subsec_nanos() == 0 {
        format!("{} s", time.as_secs())
    } else {
        format!("{} ms", time.as_millis())
    }
}

fn count(n: u64) -> String {
    let digits = n.to_string();
    let mut grouped = String::new();
    for (i, digit) in digits.char_indices() {
        if i != 0 && (digits.len() - i).is_multiple_of(3) {
            grouped.push(',');
        }
        grouped.push(digit);
    }
    grouped
}

fn bytes(n: u64) -> String {
    for (bits, unit) in [(30, "GiB"), (20, "MiB"), (10, "KiB")] {
        if n >= 1 << bits && n.trailing_zeros() >= bits {
            return format!("{} {unit}", n >> bits);
        }
    }
    format!("{} bytes", count(n))
}

mod inventory;

fn actual() -> Vec<Row> {
    use inventory::Value;
    inventory::settings()
        .into_iter()
        .map(|(name, value)| {
            let rendered = match value {
                Value::Bytes(n) => bytes(n),
                Value::Count(n) => count(n),
                Value::Time(t) => time(t),
                Value::PositiveTime(t) => time(t.get()),
                Value::Description(text) => text,
            };
            (name.to_owned(), rendered)
        })
        .collect()
}

/// The table under its heading.
fn table() -> Vec<Row> {
    let mut lines = DOCUMENT.lines();
    assert!(lines.any(|line| line == "### HTTP client defaults"));
    lines
        .take_while(|line| !line.starts_with('#'))
        .filter_map(|line| line.strip_prefix("| `")?.strip_suffix(" |"))
        .map(|row| {
            let (name, default) = row.split_once("` | ").unwrap();
            (name.to_owned(), default.to_owned())
        })
        .collect()
}

/// The fields of a struct, each with what follows `Default:` in its rustdoc.
fn rustdoc(source: &str, item: &str, prefix: &str) -> Vec<Row> {
    let mut lines = source.lines();
    let head = format!("pub struct {item} {{");
    assert!(lines.any(|line| line == head));
    let mut rows = Vec::new();
    let mut default = None;
    for line in lines.take_while(|line| {
        if item == "ClientLimits" {
            !line.starts_with("impl Default for ClientLimits")
        } else {
            *line != "}"
        }
    }) {
        let line = line.trim();
        if let Some(text) = line.strip_prefix("/// Default: ") {
            default = Some(text.strip_suffix('.').unwrap().to_owned());
        } else if let Some(field) = line.strip_prefix("pub ") {
            let name = field
                .strip_prefix("fn ")
                .unwrap_or(field)
                .split([':', '('])
                .next()
                .unwrap();
            let default = default.take();
            let default = default.unwrap_or_else(|| panic!("{name} has no default"));
            rows.push((format!("{prefix}{name}"), default));
        }
    }
    rows
}

#[test]
fn documented_defaults_are_those_of_the_code() {
    let actual = actual();
    assert_eq!(table(), actual);
    let mut fields = rustdoc(include_str!("config.rs"), "Config", "");
    let limits = include_str!("../limits.rs");
    fields.extend(rustdoc(limits, "ClientLimits", "limits."));
    fields.extend(rustdoc(
        include_str!("../socket/options.rs"),
        "DialOptions",
        "dial.",
    ));
    let mut actual = actual;
    fields.sort();
    actual.sort();
    assert_eq!(fields, actual);
}

#[test]
fn settings_tables() {
    use crate::{
        limits::EXCESS_TIME,
        socket::tuning::{KNOWN_PATH_BYTES, KNOWN_PATHS},
    };
    let cfg = Config::default();
    let dial = crate::socket::DialOptions::default();
    assert!(dial.dns.shares_with(&cfg.dial.dns));
    assert_eq!(
        rustdoc(include_str!("../socket/options.rs"), "DialOptions", ""),
        vec![
            ("resolver".into(), "none".into()),
            (
                "dns".into(),
                format!("the {} that are shared", dial.dns.capacity())
            ),
            ("attempt_delay".into(), time(dial.attempt_delay)),
            ("keepalive".into(), time(dial.keepalive)),
        ]
    );
    let table = DOCUMENT
        .split_once("### `straumr-http`")
        .unwrap()
        .1
        .split_once("While the body")
        .unwrap()
        .0;
    for (key, value) in actual() {
        if matches!(
            key.as_str(),
            "head_timeout"
                | "idle_timeout"
                | "connect_timeout"
                | "total_timeout"
                | "continue_timeout"
                | "dial.keepalive"
                | "dial.attempt_delay"
        ) {
            assert!(table.contains(&format!("| `{key}` | {value} |")));
        }
    }
    assert!(table.contains(&format!(
        "| `ping_interval` / `ping_timeout` | {} / {} |",
        time(cfg.ping_interval.get()),
        time(cfg.ping_timeout.get())
    )));
    assert!(table.contains(&format!(
        "(`IdlePool::timeout`) | {} |",
        time(cfg.idle_pool.unwrap().timeout.get())
    )));
    assert_eq!(EXCESS_TIME, Duration::from_secs(1));
    assert!(table.contains("at most one second"));
    assert!(include_str!("config.rs").contains("stays for a second"));
    let guide = include_str!("../../../../docs/proxy-discovery.md");
    assert!(guide.contains(&format!("{KNOWN_PATHS} paths of an origin")));
    assert!(guide.contains(&format!("than {} bytes", count(KNOWN_PATH_BYTES as u64))));
    let readme = include_str!("../../README.md");
    assert!(readme.contains(&format!("default {} lookups", dial.dns.capacity())));
    assert!(readme.contains(&format!("and {} loads", crate::socket::tuning::LOADS)));
    assert!(readme.contains(&format!("all {} loads hang", crate::socket::tuning::LOADS)));
}
