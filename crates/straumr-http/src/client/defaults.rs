//! Every setting has its default in three places: in the code, in the rustdoc of the field,
//! and in the table of `docs/timeouts-and-errors.md`. The code is what counts, and the
//! other two are held to it here, in its words.
use super::*;
use crate::ClientLimits;

/// Setting and default.
type Row = (String, String);

const DOCUMENT: &str = include_str!("../../../../docs/timeouts-and-errors.md");

fn time(time: Duration) -> String {
    if time == Duration::MAX {
        "off".to_owned()
    } else if time.subsec_nanos() == 0 {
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

/// What the code has. Every field is named, so that a new one is added here.
fn actual() -> Vec<Row> {
    let Config {
        limits,
        clock,
        protocol,
        connect_timeout,
        head_timeout,
        idle_timeout,
        total_timeout,
        continue_timeout,
        dial,
        ping_interval,
        ping_timeout,
        idle_pool,
        max_connections_per_host,
        addresses,
        connector,
        redirects,
        replay,
        scheme_policy,
        wire_limit,
        decode,
        decoded_limit,
        user_agent,
    } = Config::default();
    let ClientLimits {
        origins: OriginCount(origins),
        request_fields,
        url_bytes,
        request_field_bytes,
        h1_response_head_bytes,
        h1_response_fields,
        interim,
        h2_response_header_list_size,
        h1_read_ahead: ReadAheadBytes(h1_read_ahead),
        h2_streams: StreamCount(h2_streams),
        h2_stream_window: StreamWindow(h2_stream_window),
        h2_connection_window: ConnectionWindow(h2_connection_window),
        buffered_body,
        connections: ConnectionCount(connections),
        pending_dials: PendingDialCount(pending_dials),
    } = limits;
    let crate::DialOptions {
        resolver,
        dns,
        attempt_delay,
        keepalive,
    } = dial;
    assert_eq!(connector.concrete_type(), std::any::type_name::<Direct>());
    assert!(dns.shares_with(&crate::socket::DnsPool::default()));
    assert_eq!(dns.capacity(), crate::socket::tuning::DEFAULT_LOOKUPS);
    assert_eq!(protocol, ProtocolPolicy::default());
    assert_eq!(redirects, Redirect::default());
    assert_eq!(replay, Replay::default());
    assert_eq!(scheme_policy, SchemePolicy::default());
    assert!(clock.is_none() && resolver.is_none() && user_agent.is_none());
    assert!(addresses.is_empty());
    let protocol = match protocol {
        ProtocolPolicy::Http1 => "HTTP/1.1",
        ProtocolPolicy::NegotiateHttp2OverTls => "HTTP/2 by ALPN",
        ProtocolPolicy::Http2PriorKnowledgeOnHttp => "HTTP/2 by ALPN or prior knowledge",
    };
    let redirects = match redirects {
        Redirect::Manual => "manual",
        Redirect::SameOrigin(_) => "same origin",
        Redirect::Follow(_) => "followed",
    };
    let replay = match replay {
        Replay::Never => "never",
        Replay::StaleConnection => "once",
    };
    let scheme_policy = match scheme_policy {
        SchemePolicy::Any => "any HTTP or HTTPS origin",
        SchemePolicy::HttpsOnly => "HTTPS",
        SchemePolicy::HttpsOrLoopback => "HTTPS or loopback",
    };
    let idle_pool = idle_pool.map_or_else(
        || "no reuse".to_owned(),
        |pool| {
            format!(
                "{}, up to {} idle connections per host",
                time(pool.timeout.get()),
                pool.max_per_host
            )
        },
    );
    let per_host = max_connections_per_host;
    [
        ("limits", "`ClientLimits::default()`".to_owned()),
        (
            "clock",
            "system clock for blocking, current runtime clock for Tokio".to_owned(),
        ),
        ("protocol", protocol.to_owned()),
        ("connect_timeout", time(connect_timeout.get())),
        ("head_timeout", time(head_timeout)),
        ("idle_timeout", time(idle_timeout)),
        ("total_timeout", time(total_timeout)),
        ("continue_timeout", time(continue_timeout)),
        ("dial", "`DialOptions::default()`".to_owned()),
        ("ping_interval", time(ping_interval.get())),
        ("ping_timeout", time(ping_timeout.get())),
        ("idle_pool", idle_pool),
        (
            "max_connections_per_host",
            format!("{per_host} across the {connections} total connections allowed by default"),
        ),
        ("addresses", "empty".to_owned()),
        ("connector", "direct".to_owned()),
        ("redirects", redirects.to_owned()),
        ("replay", replay.to_owned()),
        ("scheme_policy", scheme_policy.to_owned()),
        ("wire_limit", bytes(wire_limit.0)),
        (
            "decode",
            if decode { "enabled" } else { "disabled" }.to_owned(),
        ),
        ("decoded_limit", bytes(decoded_limit.0)),
        ("user_agent", "none".to_owned()),
        ("limits.origins", count(origins as u64)),
        ("limits.request_fields", count(request_fields as u64)),
        ("limits.url_bytes", bytes(url_bytes as u64)),
        (
            "limits.request_field_bytes",
            bytes(request_field_bytes as u64),
        ),
        (
            "limits.h1_response_head_bytes",
            bytes(h1_response_head_bytes as u64),
        ),
        (
            "limits.h1_response_fields",
            count(h1_response_fields as u64),
        ),
        ("limits.interim", count(interim.into())),
        (
            "limits.h2_response_header_list_size",
            bytes(h2_response_header_list_size.into()),
        ),
        ("limits.h1_read_ahead", bytes(h1_read_ahead as u64)),
        ("limits.h2_streams", count(h2_streams.into())),
        ("limits.h2_stream_window", bytes(h2_stream_window.into())),
        (
            "limits.h2_connection_window",
            bytes(h2_connection_window.into()),
        ),
        ("limits.buffered_body", bytes(buffered_body.0)),
        (
            "limits.connections",
            format!("{connections} total, with {per_host} per host by default"),
        ),
        ("limits.pending_dials", count(pending_dials as u64)),
        ("dial.resolver", "none".to_owned()),
        (
            "dial.dns",
            format!("the {} that are shared", dns.capacity()),
        ),
        ("dial.attempt_delay", time(attempt_delay)),
        ("dial.keepalive", time(keepalive)),
    ]
    .map(|(name, default)| (name.to_owned(), default))
    .into()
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
    let head = if item == "ClientLimits" {
        "limits! {".to_owned()
    } else {
        format!("pub struct {item} {{")
    };
    assert!(lines.any(|line| line == head));
    let mut rows = Vec::new();
    let mut default = None;
    for line in lines.take_while(|line| *line != "}") {
        let line = line.trim();
        if let Some(text) = line.strip_prefix("/// Default: ") {
            default = Some(text.strip_suffix('.').unwrap().to_owned());
        } else if let Some(field) = line.strip_prefix("pub ") {
            let (name, _) = field.split_once(':').unwrap();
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
    assert_eq!(fields, actual);
}

#[test]
fn settings_tables() {
    use crate::{
        client::pool::{KNOWN_PATH_BYTES, KNOWN_PATHS},
        limits::EXCESS_TIME,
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
