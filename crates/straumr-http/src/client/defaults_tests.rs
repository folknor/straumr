//! Every setting has its default in three places: in the code, in the rustdoc of the field,
//! and in the table of `docs/timeouts-and-errors.md`. The code is what counts, and the
//! other two are held to it here, in its words.
//!
//! Keep these independent. Defaults include values computed by other crates,
//! choices that depend on features, and prose about shared resources. Generating
//! both documents from the same descriptions would still require a separate
//! comparison against the compiled client. DialOptions here is the one the
//! HTTP client embeds and promises in its own table.
use super::*;

/// Setting and default.
type Row = (String, String);

const DOCUMENT: &str = include_str!("../../../../docs/timeouts-and-errors.md");

use straumr_test_support::guide::{count, render_bytes, time};

fn bytes(n: u64) -> String {
    render_bytes(n, |n| format!("{} bytes", count(n)))
}

#[path = "defaults/inventory.rs"]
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
    let heading = "### HTTP client defaults";
    assert_eq!(lines.clone().filter(|line| *line == heading).count(), 1);
    assert!(lines.any(|line| line == heading));
    assert_eq!(
        lines.find(|line| !line.is_empty()),
        Some("| Setting | Default |")
    );
    assert_eq!(lines.next(), Some("| --- | --- |"));
    lines
        .take_while(|line| !line.starts_with('#'))
        .filter(|line| line.starts_with('|'))
        .map(|line| {
            line.strip_prefix("| `")
                .unwrap()
                .strip_suffix(" |")
                .unwrap()
        })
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
    assert!(!rows.is_empty(), "no documented fields in {item}");
    rows
}

#[test]
fn documented_defaults_are_those_of_the_code() {
    let actual = actual();
    assert!(!actual.is_empty(), "no client settings");
    assert_eq!(table(), actual);
    let mut fields = rustdoc(include_str!("config.rs"), "Config", "");
    let limits = include_str!("../limits.rs");
    fields.extend(rustdoc(limits, "ClientLimits", "limits."));
    fields.extend(rustdoc(
        include_str!("../../../straumr-dial/src/socket/options.rs"),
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
    use crate::tuning::pool::{EXCESS_TIME, KNOWN_PATH_BYTES, KNOWN_PATHS};
    let cfg = Config::default();
    let dial = crate::socket::DialOptions::default();
    assert!(dial.dns.shares_with(&cfg.dial.dns));
    assert_eq!(
        rustdoc(
            include_str!("../../../straumr-dial/src/socket/options.rs"),
            "DialOptions",
            ""
        ),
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
    use straumr_test_support::guide::contains_in;
    let excess = straumr_test_support::guide::time(EXCESS_TIME);
    contains_in(
        DOCUMENT,
        "| `idle_pool` (`IdlePool::timeout`) |",
        &format!("at most {excess} to find room"),
    );
    straumr_test_support::guide::contains_once(
        include_str!("config.rs"),
        &format!("stays for {excess}, for the next"),
    );
    let guide = include_str!("../../../../docs/proxy-discovery.md");
    let paths = "A connection can be reused for any path";
    contains_in(guide, paths, &format!("{KNOWN_PATHS} paths of an origin"));
    contains_in(
        guide,
        paths,
        &format!("than {} bytes", count(KNOWN_PATH_BYTES as u64)),
    );
    let readme = include_str!("../../README.md");
    contains_in(
        readme,
        "**Threads for blocking calls**",
        &format!("default {} lookups", dial.dns.capacity()),
    );
}

#[test]
fn guide_http() {
    use straumr_test_support::guide::{
        SECURITY, TIMEOUTS, bytes, contains_in, contains_once, tables,
    };
    let c = Config::default();
    macro_rules! field {
        ($field:ident) => {
            (concat!("`", stringify!($field), "`"), time(c.$field))
        };
    }
    tables(
        "http",
        &[(
            TIMEOUTS,
            &[
                ("`connect_timeout`", time(c.connect_timeout.get())),
                field!(head_timeout),
                field!(idle_timeout),
                field!(total_timeout),
                field!(continue_timeout),
                (
                    "`ping_interval` / `ping_timeout`",
                    format!(
                        "{} / {}",
                        time(c.ping_interval.get()),
                        time(c.ping_timeout.get())
                    ),
                ),
                (
                    "`idle_pool` (`IdlePool::timeout`)",
                    time(c.idle_pool.unwrap().timeout.get()),
                ),
                ("`dial.keepalive`", time(c.dial.keepalive)),
                ("`dial.attempt_delay`", time(c.dial.attempt_delay)),
            ],
        )],
    );
    let limits = c.limits;
    let buffered = bytes(limits.buffered_body.0);
    contains_in(
        include_str!("../../README.md"),
        "**Limits**",
        &format!("`ClientLimits::buffered_body` (default {buffered})"),
    );
    for (anchor, claim) in [
        (
            "**HTTP parsing, redirects, and limits",
            format!("`ClientLimits::buffered_body` ({buffered} default)"),
        ),
        (
            "**Header lists:**",
            format!(
                "may take {} on the client (`ClientLimits::h2_response_header_list_size`)",
                bytes(limits.get_h2_response_header_list_size().0)
            ),
        ),
        (
            "**Concurrent streams**",
            format!(
                "`ClientLimits::h2_streams` ({} by default)",
                limits.get_h2_streams().0
            ),
        ),
        // The security overview rounds to KiB. The client table gives exact bytes.
        (
            "**Received body data**",
            format!(
                "The client starts with {} KiB and {} (`ClientLimits::h2_stream_window` and `h2_connection_window`)",
                (u64::from(limits.get_h2_stream_window().0) + 512) / 1024,
                bytes(limits.get_h2_connection_window().0)
            ),
        ),
        (
            "**Received body data**",
            format!(
                "Across {} live HTTP/2 connections (the default client limit)",
                limits.connections.get()
            ),
        ),
    ] {
        contains_in(SECURITY, anchor, &claim);
    }
    let lines = straumr_http_core::Limits::default();
    assert_eq!(lines.max_start_line().0, lines.max_field_line().0);
    let permits = crate::socket::DnsPool::default().capacity();
    contains_once(
        include_str!("../../../straumr-dial/src/socket/dns.rs"),
        &format!("standalone socket lookups share {permits} permits."),
    );
}
