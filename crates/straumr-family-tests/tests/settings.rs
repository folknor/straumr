//! Hold the guide to the settings visible to a caller. The HTTP client's own
//! test covers its longer, two-column table and the rustdoc of those fields.
//! For private defaults we check the source of the initializer and its inputs.
//! That checks the binding, not what happens on the wire.
use std::time::Duration;

const GUIDE: &str = include_str!("../../../docs/timeouts-and-errors.md");
const SECURITY: &str = include_str!("../../../docs/security.md");
const TIMEOUTS: &str = "| Setting | Default | What it counts |";

type Row = (&'static str, String);

fn tables(name: &str, expected: &[(&str, &[Row])]) {
    let heading = format!("### `straumr-{name}`");
    assert_eq!(
        GUIDE.lines().filter(|line| *line == heading).count(),
        1,
        "{heading}"
    );
    let mut lines = GUIDE
        .lines()
        .skip_while(|line| *line != heading)
        .skip(1)
        .take_while(|line| !line.starts_with("##"));

    for &(header, rows) in expected {
        assert_eq!(
            lines.find(|line| line.starts_with('|')),
            Some(header),
            "{heading}"
        );
        assert!(matches!(
            lines.next(),
            Some("| --- | --- | --- |" | "|---|---:|---|")
        ));
        for &(setting, ref value) in rows {
            let line = lines
                .next()
                .unwrap_or_else(|| panic!("{heading} missing {setting}"));
            let cells: Vec<_> = line.split('|').map(str::trim).collect();
            let ["", actual, default, description, ""] = cells[..] else {
                panic!("{heading} malformed row {line}");
            };
            assert!(!description.is_empty(), "{line}");
            assert_eq!(actual, setting, "{heading} {line}");
            assert_eq!(default, value, "{heading} {setting}");
        }
        assert!(
            lines.next().is_none_or(str::is_empty),
            "{heading} extra row after {header}"
        );
    }
    assert!(
        !lines.any(|line| line.starts_with('|')),
        "{heading} unexpected table"
    );
}

fn time(d: Duration) -> String {
    if d == Duration::MAX {
        return "off".into();
    }
    assert_eq!(d.subsec_nanos() % 1_000_000, 0, "{d:?}");
    if d.subsec_nanos() == 0 {
        format!("{} s", d.as_secs())
    } else {
        format!("{} ms", d.as_millis())
    }
}

fn optional(d: Option<Duration>) -> String {
    d.map_or_else(|| "`None`".into(), |d| format!("`Some({})`", time(d)))
}

fn bytes(n: impl TryInto<u64>) -> String {
    let Ok(n) = n.try_into() else {
        panic!("byte count must fit in u64")
    };
    if n == 0 {
        "0 B".into()
    } else if n.is_multiple_of(1 << 20) {
        format!("{} MiB", n >> 20)
    } else if n.is_multiple_of(1024) {
        format!("{} KiB", n >> 10)
    } else {
        format!("{n} B")
    }
}

fn contains_once(text: &str, claim: &str) {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    assert_eq!(flat.matches(claim).count(), 1, "expected once: {claim}");
}

// Bind the printed name to the same tokens Rust resolves.
macro_rules! method {
    ($path:path) => {{
        let _ = $path;
        concat!("`", stringify!($path), "`")
    }};
}

#[test]
fn guide_http() {
    let c = straumr_http::Config::default();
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
                field!(tcp_keepalive),
                ("`limits.attempt_delay`", time(c.limits.attempt_delay)),
            ],
        )],
    );
    let limits = c.limits;
    let buffered = bytes(limits.buffered_body.0);
    contains_once(
        include_str!("../../straumr-http/README.md"),
        &format!("`ClientLimits::buffered_body` (default {buffered})"),
    );
    for claim in [
        format!("`ClientLimits::buffered_body` ({buffered} default)"),
        format!(
            "may take {} on the client (`ClientLimits::h2_response_header_list_size`)",
            bytes(limits.h2_response_header_list_size)
        ),
        format!(
            "`ClientLimits::h2_streams` ({} by default)",
            limits.h2_streams
        ),
        // The security overview rounds to KiB. The client table gives exact bytes.
        format!(
            "The client starts with {} KiB and {} (`ClientLimits::h2_stream_window` and `h2_connection_window`)",
            (u64::from(limits.h2_stream_window) + 512) / 1024,
            bytes(limits.h2_connection_window)
        ),
        format!(
            "Across {} live HTTP/2 connections (the default client limit)",
            limits.connections
        ),
    ] {
        contains_once(SECURITY, &claim);
    }
    let lines = straumr_http_core::Limits::default();
    assert_eq!(lines.max_start_line(), lines.max_field_line());
    contains_once(
        include_str!("../../straumr-http/src/error.rs"),
        &format!(
            "response, {} each. Not a setting.",
            bytes(lines.max_start_line())
        ),
    );
    let dns = include_str!("../../straumr-http/src/socket/tuning.rs");
    contains_once(dns, "const DEFAULT_LOOKUPS: usize = 16;");
    contains_once(dns, "standalone socket lookups share 16 permits.");
    // The socket delay now lives on DialOptions, not in dial's prose.
    let dial = straumr_http::socket::DialOptions::default();
    let options = include_str!("../../straumr-http/src/socket/options.rs");
    contains_once(options, "Default: the 16 that are shared.");
    contains_once(
        options,
        &format!("Default: {}. pub attempt_delay:", time(dial.attempt_delay)),
    );
}

#[test]
fn guide_sftp() {
    let options = straumr_sftp::SessionOptions::default();
    macro_rules! field {
        ($field:ident) => {
            (
                concat!("`", stringify!($field), "`"),
                time(options.$field.get()),
            )
        };
    }
    tables(
        "sftp",
        &[(
            TIMEOUTS,
            &[
                field!(connect_timeout),
                field!(idle_timeout),
                field!(shutdown_timeout),
                field!(last_words_timeout),
            ],
        )],
    );
}

#[test]
fn guide_http_core() {
    use straumr_http_core::{Limits, h2::conn::Config};
    let l = Limits::new();
    let c = Config::new();
    let (resets, controls) = (c.get_reset_budget(), c.get_control_budget());
    assert_eq!(c.get_request_limits(), l);
    assert!(!c.get_auto_release() && !c.get_connect_protocol());
    tables(
        "http-core",
        &[
            (
                "| Limit | Default | What determines it |",
                &[
                    (
                        method!(Limits::try_with_max_start_line),
                        bytes(l.max_start_line()),
                    ),
                    (
                        method!(Limits::try_with_max_header_bytes),
                        bytes(l.max_header_bytes()),
                    ),
                    (
                        method!(Limits::try_with_max_headers),
                        l.max_headers().to_string(),
                    ),
                    (
                        method!(Limits::try_with_max_field_line),
                        bytes(l.max_field_line()),
                    ),
                    (
                        method!(Limits::try_with_max_head_bytes),
                        bytes(l.max_head_bytes()),
                    ),
                    (
                        method!(Limits::try_with_max_trailer_bytes),
                        bytes(l.max_trailer_bytes()),
                    ),
                    (
                        method!(Limits::try_with_max_trailer_fields),
                        l.max_trailer_fields().to_string(),
                    ),
                    (
                        method!(Limits::try_with_max_chunk_line),
                        bytes(l.max_chunk_line()),
                    ),
                    (
                        method!(Limits::try_with_max_chunk_extension_bytes),
                        bytes(l.max_chunk_extension_bytes()),
                    ),
                    (
                        method!(Limits::try_with_max_interim_bytes),
                        bytes(l.max_interim_bytes()),
                    ),
                    (
                        method!(Limits::with_max_interim),
                        l.max_interim().to_string(),
                    ),
                    (method!(Limits::with_max_body), bytes(l.max_body().0)),
                    (
                        method!(Limits::try_with_pipeline_depth),
                        l.pipeline_depth().to_string(),
                    ),
                ],
            ),
            (
                "| HTTP/2 setting | Default | What determines it |",
                &[
                    (method!(Config::request_limits), "`Limits::new()`".into()),
                    (
                        method!(Config::try_max_concurrent_streams),
                        c.get_max_concurrent_streams().to_string(),
                    ),
                    (
                        method!(Config::try_stream_window),
                        bytes(c.get_stream_window()),
                    ),
                    (
                        method!(Config::try_connection_window),
                        bytes(c.get_connection_window()),
                    ),
                    (
                        method!(Config::try_max_frame_size),
                        bytes(c.get_max_frame_size()),
                    ),
                    (
                        method!(Config::try_header_table_size),
                        bytes(c.get_header_table_size()),
                    ),
                    (
                        method!(Config::try_encoder_table_size),
                        bytes(c.get_encoder_table_size()),
                    ),
                    (
                        method!(Config::try_max_header_list_size),
                        bytes(c.get_max_header_list_size()),
                    ),
                    (
                        method!(Config::try_max_header_block),
                        bytes(c.get_max_header_block()),
                    ),
                    (
                        method!(Config::max_continuations),
                        c.get_max_continuations().to_string(),
                    ),
                    (
                        method!(Config::max_interim),
                        c.get_max_interim().to_string(),
                    ),
                    (
                        method!(Config::reset_budget),
                        format!("{}, {} for each response", resets.0, resets.1),
                    ),
                    (
                        method!(Config::control_budget),
                        format!("{}, {} for each piece of work", controls.0, controls.1),
                    ),
                    (
                        method!(Config::try_max_unread_answers),
                        c.get_max_unread_answers().to_string(),
                    ),
                    (method!(Config::try_max_output), bytes(c.get_max_output())),
                ],
            ),
        ],
    );
}

/// What the last column of those two tables says of the defaults that go by another setting.
#[test]
fn guide_http_core_dependent_defaults() {
    use straumr_http_core::{Limits, h2::conn::Config};
    let l = Limits::new();
    let bytes = |l: Limits| {
        [
            l.max_trailer_bytes(),
            l.max_chunk_extension_bytes(),
            l.max_interim_bytes(),
        ]
    };
    for (header, dependent) in [(200, 200), (1 << 20, 16 << 10)] {
        let changed = l.try_with_max_header_bytes(header).unwrap();
        assert_eq!(bytes(changed), [dependent; 3]);
        assert_eq!(changed.max_head_bytes(), (8 << 10) + header);
        let set = changed.try_with_max_trailer_bytes(300).unwrap();
        assert_eq!(set.max_trailer_bytes(), 300);
    }
    for (fields, dependent) in [(7, 7), (1000, 100)] {
        let changed = l.try_with_max_headers(fields).unwrap();
        assert_eq!(changed.max_trailer_fields(), dependent);
    }
    for (line, dependent) in [(100, 100), (1 << 20, 8 << 10)] {
        let changed = l.try_with_max_start_line(line).unwrap();
        assert_eq!(changed.max_chunk_line(), dependent);
    }
    for (head, effective) in [(1000, 1000), (1 << 20, 24 << 10)] {
        let changed = l.try_with_max_head_bytes(head).unwrap();
        assert_eq!(changed.max_head_bytes(), effective);
    }

    let c = Config::new();
    let small = c.request_limits(l.try_with_max_header_bytes(200).unwrap());
    let large = c.request_limits(l.try_with_max_header_bytes(1 << 20).unwrap());
    let list = |c: Config| c.get_max_header_list_size();
    assert!(list(small) < list(c) && list(c) < list(large));
    assert_eq!(
        c.request_limits(l.with_max_interim(1)).get_max_interim(),
        16
    );
    for (size, block, continuations) in [(100, 64 << 10, 36), (1 << 20, 1 << 20, 96)] {
        let changed = c.try_max_header_list_size(size).unwrap();
        assert_eq!(changed.get_max_header_block(), block);
        assert_eq!(changed.get_max_continuations(), continuations);
    }
    for (streams, counted) in [(1, 100), (150, 150)] {
        let changed = c.try_max_concurrent_streams(streams).unwrap();
        assert_eq!(changed.get_reset_budget(), (2 * counted, 4));
        assert_eq!(changed.get_control_budget(), (10 * counted, 10));
        assert_eq!(changed.get_max_unread_answers(), 10 * counted);
    }
}

#[test]
fn guide_server() {
    use straumr_server::{
        Admission, BodyLimit, ExchangeConfig, HeadTimeouts, Limits, TcpOptions, TransportConfig,
        blocking, stub, tls, web,
    };
    let t = TransportConfig::default();
    let a = Admission::default();
    let b = blocking::Config::default();
    let w = web::Config::default();
    let sync = web::blocking::Server::new(web::App::default());
    let runtime = web::runtime::Server::new(web::App::default());
    let normal: HeadTimeouts = ExchangeConfig::default().head_timeouts;
    let streaming = ExchangeConfig::streaming().head_timeouts;
    assert_eq!(ExchangeConfig::default().limits, Limits::new());
    assert_eq!(
        ExchangeConfig::streaming().limits,
        Limits::new().with_max_body(BodyLimit(u64::MAX))
    );
    assert_eq!(t.tcp.keepalive, Duration::MAX);
    assert_eq!(t.tcp.user_timeout_floor, Duration::MAX);
    let tcp = w.transport.tcp;
    for config in [&w, &sync.config, &runtime.config] {
        assert_eq!(config.transport.tcp.keepalive, tcp.keepalive);
        assert_eq!(
            config.transport.tcp.user_timeout_floor,
            tcp.user_timeout_floor
        );
        assert_eq!(config.exchange.head_timeouts.head, streaming.head);
        assert_eq!(config.exchange.head_timeouts.idle, streaming.idle);
        assert_eq!(config.exchange.limits, ExchangeConfig::streaming().limits);
    }

    // Every field is named, and the rows are made of what is bound here: a new one does not
    // compile until somebody has decided about it. Those with a `_` are no time, size or count.
    // `straumr-server` does the same for its two web servers, which have private fields.
    let TransportConfig {
        clocks: _,
        connection_timeout,
        read_slice,
        write_timeout,
        linger_timeout,
        linger_bytes,
        // In one row, together with what the web servers have.
        tcp: TcpOptions {
            keepalive: _,
            user_timeout_floor: _,
        },
    } = t;
    let ExchangeConfig {
        limits: _,
        head_errors: _,
        // In rows with both kinds of defaults.
        head_timeouts: HeadTimeouts { head: _, idle: _ },
        keep_alive: _,
        route_unknown_expectations: _,
    } = ExchangeConfig::default();
    let Admission {
        max_connections,
        max_pending,
        admission_timeout,
        handshake_timeout,
        head_grace,
        accept_retry,
        drain_timeout,
    } = a;
    let blocking::Config {
        transport: _,
        exchange: _,
        admission: _,
        collection_limit,
        body_timeout,
        cancel_on_disconnect: _,
        disconnect_poll_interval,
    } = b;
    let web::Config {
        transport: _,
        exchange: _,
        idle_buffer_timeout,
        idle_buffer_bytes,
        upload_timeout,
        upload_total,
        upload_yield_every,
        silence,
        heartbeat,
        on_disconnect: _,
        http2,
    } = w;
    let web::multipart::Limits {
        parts,
        header,
        part,
        total,
    } = web::multipart::Limits::default();
    let web::Compression {
        // It can be set and not asked for.
        zstd_level: _,
        // These two go into the header of gzip.
        gzip_mtime: _,
        gzip_os: _,
        min_length,
        worth_compressing: _,
    } = web::Compression::default();
    let (worker_idle_timeout, poll_retry) = (sync.worker_idle_timeout, sync.poll_retry);
    let session_output = sync.session_output;
    assert_eq!(runtime.worker_idle_timeout, worker_idle_timeout);

    macro_rules! name {
        ($owner:path, $field:ident) => {{
            fn _it_has_this_field(it: &$owner) {
                let _ = &it.$field;
            }
            concat!("`", stringify!($owner), "::", stringify!($field), "`")
        }};
    }
    macro_rules! field {
        ($owner:path, $field:ident $(.$get:ident())?) => {
            (name!($owner, $field), time($field$(.$get())?))
        };
    }
    macro_rules! size {
        ($owner:path, $field:ident $(.$of:tt)?) => {
            (name!($owner, $field), bytes($field$(.$of)?))
        };
    }
    macro_rules! count {
        ($owner:path, $field:ident) => {
            (name!($owner, $field), $field.to_string())
        };
    }
    // What no getter gives, by the source.
    let tuning = include_str!("../../straumr-server/src/tuning.rs");
    contains_once(
        tuning,
        "const DEFAULT_TAKEN_OVER_TIMEOUT: Duration = MAX_WAIT;",
    );
    assert_eq!(straumr_time::MAX_WAIT, Duration::from_secs(24 * 60 * 60));
    let day = || "1 day".to_owned();
    let _ = (
        tls::Stream::set_read_timeout,
        tls::Stream::set_write_timeout,
    );
    for (source, binding, times) in [
        (
            include_str!("../../straumr-server/src/tls/stream.rs"),
            "read: crate::tuning::DEFAULT_TAKEN_OVER_TIMEOUT, write: crate::tuning::DEFAULT_TAKEN_OVER_TIMEOUT,",
            1,
        ),
        (
            include_str!("../../straumr-server/src/web/blocking.rs"),
            "read: crate::tuning::DEFAULT_TAKEN_OVER_TIMEOUT, write: self.config.transport.write_timeout,",
            1,
        ),
    ] {
        let flat = source.split_whitespace().collect::<Vec<_>>().join(" ");
        assert_eq!(flat.matches(binding).count(), times, "{binding}");
    }
    let workers = 256;
    contains_once(
        tuning,
        &format!("const DEFAULT_MAX_WORKERS: usize = {workers};"),
    );
    contains_once(tuning, &format!("const SHARED_WORKERS: usize = {workers};"));
    let _: fn(usize, usize, Duration) -> web::Concurrency = web::Concurrency::with_queue;
    // Threads of one's own have the default of those of a server.
    let threads = include_str!("../../straumr-server/src/web/sync.rs");
    contains_once(
        threads,
        "Self::new(crate::tuning::web::DEFAULT_WORKER_IDLE_TIMEOUT)",
    );
    contains_once(
        threads,
        "Self::new(crate::tuning::web::DEFAULT_MAX_WORKERS)",
    );
    contains_once(
        threads,
        "Workers::new(crate::tuning::web::SHARED_WORKERS, Threads::shared())",
    );
    contains_once(threads, "LazyLock::new(Threads::default)");
    tables(
        "server",
        &[
            (
                TIMEOUTS,
                &[
                    field!(TransportConfig, connection_timeout),
                    field!(TransportConfig, write_timeout),
                    field!(TransportConfig, linger_timeout),
                    (
                        "`TransportConfig::tcp` (`keepalive`, `user_timeout_floor`)",
                        format!(
                            "off (`TransportConfig::default`) / {}, {} (`web::Config::default`, both web servers)",
                            time(tcp.keepalive),
                            time(tcp.user_timeout_floor)
                        ),
                    ),
                    (
                        "`HeadTimeouts::head`",
                        format!(
                            "{} (`ExchangeConfig::default`) / {} (`ExchangeConfig::streaming`, used by `web::Config`)",
                            time(normal.head),
                            time(streaming.head)
                        ),
                    ),
                    (
                        "`HeadTimeouts::idle`",
                        format!(
                            "{} / {} (`streaming`)",
                            optional(normal.idle),
                            optional(streaming.idle)
                        ),
                    ),
                    field!(Admission, admission_timeout),
                    field!(Admission, handshake_timeout),
                    field!(Admission, head_grace),
                    field!(Admission, drain_timeout),
                    field!(blocking::Config, body_timeout),
                    field!(web::Config, upload_timeout),
                    field!(web::Config, upload_total),
                    (
                        method!(web::App::request_timeout),
                        "not installed".into(),
                    ),
                    (method!(web::blocking::Stream::set_read_timeout), day()),
                    (
                        "`tls::Stream` (`set_read_timeout`, `set_write_timeout`)",
                        day(),
                    ),
                    (
                        "`web::Concurrency::with_queue` (`timeout`)",
                        "set by the caller".into(),
                    ),
                    field!(web::Config, silence),
                    field!(web::Config, heartbeat.get()),
                    field!(web::Config, idle_buffer_timeout),
                    field!(web::blocking::Server, worker_idle_timeout),
                    field!(web::runtime::Server, worker_idle_timeout),
                    (
                        method!(web::Threads::new),
                        format!(
                            "{} (`Threads::default`, and `Threads::shared` of the process)",
                            time(worker_idle_timeout)
                        ),
                    ),
                ],
            ),
            (
                "| Interval | Default | What it controls |",
                &[
                    field!(TransportConfig, read_slice.get()),
                    // Admission has a retry delay. Disconnect polling belongs to blocking::Config.
                    field!(Admission, accept_retry),
                    field!(blocking::Config, disconnect_poll_interval.get()),
                    field!(web::blocking::Server, poll_retry.get()),
                ],
            ),
            (
                "| Limit | Default | What it bounds |",
                &[
                    size!(TransportConfig, linger_bytes),
                    count!(Admission, max_connections),
                    count!(Admission, max_pending),
                    (
                        name!(ExchangeConfig, limits),
                        "`Limits::new()`; without a limit on the body in `ExchangeConfig::streaming`, used by `web::Config`"
                            .into(),
                    ),
                    size!(blocking::Config, collection_limit.0),
                    size!(web::Config, idle_buffer_bytes),
                    count!(web::Config, upload_yield_every),
                    (
                        name!(web::Config, http2),
                        if http2.is_some() { "on" } else { "off" }.into(),
                    ),
                    size!(web::blocking::Server, session_output),
                    (method!(web::App::max_workers), workers.to_string()),
                    (
                        method!(web::Workers::new),
                        format!("{workers} (what a reply gets that no app has yet)"),
                    ),
                    count!(web::multipart::Limits, parts),
                    size!(web::multipart::Limits, header),
                    size!(web::multipart::Limits, part),
                    size!(web::multipart::Limits, total),
                    size!(web::Compression, min_length),
                    (
                        method!(stub::DEFAULT_RETAINED_CALLS),
                        stub::DEFAULT_RETAINED_CALLS.to_string(),
                    ),
                ],
            ),
        ],
    );
    contains_once(
        SECURITY,
        &format!(
            "`Admission` limits ({} concurrent connections, {} queued, {} handshake timeout, {} admission timeout, {} head grace, {} drain timeout by default)",
            max_connections,
            max_pending,
            time(handshake_timeout),
            time(admission_timeout),
            time(head_grace),
            time(drain_timeout)
        ),
    );
    contains_once(
        include_str!("../../straumr-server/README.md"),
        &format!(
            "`Admission` ({max_connections} active connections and {max_pending} queued by default)"
        ),
    );
}

#[test]
fn guide_signer() {
    let mut signer = straumr_tls::SignerPause::default();
    let longest = Duration::from_millis(10);
    let mut expected = Duration::from_micros(50);
    while expected < longest {
        assert_eq!(signer.pause(), expected);
        expected += expected / 8;
    }
    assert_eq!(signer.pause(), longest);
    assert_eq!(signer.pause(), longest);
    contains_once(
        GUIDE,
        "| Signer polling | 50 µs to 10 ms | Without a descriptor the driver waits 50 µs before asking again. Each pause grows by an eighth up to 10 ms. |",
    );
    let _ = straumr_tls::tls::Readiness::wait_timeout;
    contains_once(
        GUIDE,
        "`Readiness::wait_timeout(Duration::MAX)` waits indefinitely for the signer.",
    );
}

#[test]
fn guide_websocket() {
    use straumr_ws::{
        AcceptPolicy, ClientHandshake, Connection, Dialer, Keepalive, Limits, OPENING_TIMEOUT,
        blocking, tokio,
    };
    let dial = straumr_http::socket::DialOptions::default();
    let source = include_str!("../../straumr-ws/src/dial.rs");
    contains_once(
        source,
        "timeout: Self::DEFAULT_TIMEOUT, options: DialOptions::default(),",
    );
    let keep = Keepalive::default();
    assert_eq!(keep.ping_interval(), None);
    assert_eq!(keep.idle_timeout(), None);
    assert_eq!(keep.close_timeout(), Some(Keepalive::DEFAULT_CLOSE_TIMEOUT));
    assert_eq!(
        keep.message_timeout(),
        Some(Keepalive::DEFAULT_MESSAGE_TIMEOUT)
    );
    macro_rules! dialer {
        ($name:ident) => {{
            let _ = Dialer::$name;
            concat!(
                "`Dialer::",
                stringify!($name),
                "` (`straumr-ws/dial` feature)"
            )
        }};
    }
    macro_rules! opening {
        ($($name:ident),+) => {{
            $(
                let _ = blocking::$name::<straumr_time::TimedSocket>;
                let _ = tokio::$name::<::tokio::io::DuplexStream>;
            )+
        }};
    }
    opening!(
        accept,
        accept_with,
        connect,
        connect_with,
        accept_until,
        connect_until
    );
    let tuning = include_str!("../../straumr-ws/src/tuning.rs");
    contains_once(
        tuning,
        "const GOODBYE_TIME: core::time::Duration = core::time::Duration::from_secs(1);",
    );
    contains_once(tuning, "const GOODBYE_BYTES: usize = 1024 * 1024;");
    contains_once(
        include_str!("../../straumr-ws/src/blocking/handshake.rs"),
        "self.end = self.whole.min(Deadline::after(Instant::now(), time));",
    );
    contains_once(
        include_str!("../../straumr-ws/src/tokio/handshake.rs"),
        "self.1 = self.1.within(time);",
    );
    let opening = include_str!("../../straumr-ws/src/opening.rs");
    contains_once(opening, "io.cap(crate::tuning::GOODBYE_TIME)");
    contains_once(opening, "let mut left = crate::tuning::GOODBYE_BYTES;");
    let refusal = GUIDE
        .lines()
        .find(|line| line.starts_with("| The end of a refused opening,"))
        .unwrap();
    contains_once(refusal, "1 MiB at most");
    let _ = (
        AcceptPolicy::with_write_timeout,
        ClientHandshake::with_write_timeout,
        Connection::with_write_timeout,
    );
    assert_eq!(
        AcceptPolicy::new(),
        AcceptPolicy::new().with_write_timeout(Duration::MAX)
    );
    contains_once(
        include_str!("../../straumr-ws/src/conn/settings.rs"),
        "write_timeout: None,",
    );
    contains_once(
        include_str!("../../straumr-ws/src/conn/timers.rs"),
        "write: Timeout::Off,",
    );
    let (policy, client) = (AcceptPolicy::new(), ClientHandshake::template());
    assert_eq!(policy.max_request_head(), client.max_request_head());
    contains_once(
        GUIDE,
        &format!(
            "A server reads a request of {} (`AcceptPolicy::try_with_max_request_head`), and so much does a client send (`ClientHandshake::try_with_max_request_head`). For the answer a client has {}, with all informational responses in front of it (`ClientHandshake::try_with_max_response_head`)",
            bytes(policy.max_request_head()),
            bytes(client.max_response_head())
        ),
    );
    contains_once(
        SECURITY,
        &format!(
            "A server that reads the opening request itself takes {} of it, and a client {} of response heads",
            bytes(policy.max_request_head()),
            bytes(client.max_response_head())
        ),
    );
    let l = Limits::default();
    macro_rules! limit {
        ($setter:ident, $getter:ident) => {{
            let _ = Limits::$setter;
            (concat!("`", stringify!($setter), "`"), bytes(l.$getter()))
        }};
    }
    tables(
        "ws",
        &[
            (
                TIMEOUTS,
                &[
                    (dialer!(with_timeout), time(Dialer::DEFAULT_TIMEOUT)),
                    (
                        "`accept`, `accept_with`, `connect`, `connect_with`",
                        format!("{} (`OPENING_TIMEOUT`)", time(OPENING_TIMEOUT)),
                    ),
                    (
                        "The end of a refused opening, after any `accept`",
                        "1 s, not adjustable".into(),
                    ),
                    (dialer!(with_tcp_keepalive), time(dial.keepalive)),
                    (dialer!(with_attempt_delay), time(dial.attempt_delay)),
                    (method!(Keepalive::with_ping_interval), "off".into()),
                    (method!(Keepalive::with_idle_timeout), "off".into()),
                    (
                        method!(Keepalive::with_close_timeout),
                        format!(
                            "{} (`Keepalive::DEFAULT_CLOSE_TIMEOUT`)",
                            time(Keepalive::DEFAULT_CLOSE_TIMEOUT)
                        ),
                    ),
                    (
                        "`with_write_timeout` on `AcceptPolicy`, `ClientHandshake` or `Connection`",
                        "off".into(),
                    ),
                    (
                        method!(Keepalive::with_message_timeout),
                        format!(
                            "{} (`Keepalive::DEFAULT_MESSAGE_TIMEOUT`)",
                            time(Keepalive::DEFAULT_MESSAGE_TIMEOUT)
                        ),
                    ),
                ],
            ),
            (
                "| Setter | Default | Controls |",
                &[
                    limit!(try_with_max_frame, max_frame),
                    limit!(with_max_message, max_message),
                    limit!(try_with_send_frame, send_frame),
                    limit!(with_max_output, max_output),
                    limit!(try_with_input_buffer, input_buffer),
                    limit!(with_retain, retain),
                    limit!(with_send_ahead, send_ahead),
                    limit!(with_close_search, close_search),
                ],
            ),
        ],
    );
    let _settings = (
        Dialer::with_address,
        Dialer::with_resolver,
        Dialer::with_dns_pool,
        Dialer::with_clock,
        Dialer::with_entropy,
        Dialer::with_connector,
        Dialer::with_tls,
    );
    contains_once(
        GUIDE,
        "`Dialer` also accepts `with_address`, `with_resolver`, `with_dns_pool`, `with_clock`, `with_entropy`, `with_connector` and `with_tls`.",
    );
    contains_once(
        SECURITY,
        &format!(
            "`Limits` default to {} per message and a {} output buffer",
            bytes(l.max_message()),
            bytes(l.max_output())
        ),
    );
    contains_once(
        SECURITY,
        &format!(
            "An incomplete message times out after {} (`Keepalive::DEFAULT_MESSAGE_TIMEOUT`), and the wait for the peer's Close after {} (`Keepalive::DEFAULT_CLOSE_TIMEOUT`)",
            time(Keepalive::DEFAULT_MESSAGE_TIMEOUT),
            time(Keepalive::DEFAULT_CLOSE_TIMEOUT)
        ),
    );
}

const TUNING: &str = include_str!("../../straumr-proxy/src/tuning.rs");
const CONNECTOR: &str = include_str!("../../straumr-proxy/src/connector.rs");
const RESOLVER: &str = include_str!("../../straumr-proxy/src/resolver.rs");
const DISCOVERY: &str = include_str!("../../../docs/proxy-discovery.md");

// Private tuning values. Make a change to the definition or to the
// constructor that selects it fail here, even if the old number survives elsewhere.
fn seconds(name: &str, n: u64) -> Duration {
    contains_once(
        TUNING,
        &format!("const {name}: Duration = Duration::from_secs({n});"),
    );
    Duration::from_secs(n)
}

#[test]
fn guide_proxy() {
    use straumr_http::socket::{DEFAULT_CONNECT_TIMEOUT, DEFAULT_TCP_KEEPALIVE};
    use straumr_proxy::{PacTuning, ProxyConnector, ResolverBuilder};

    for binding in [
        "timeout: straumr_http::socket::DEFAULT_CONNECT_TIMEOUT .saturating_sub(crate::tuning::CONNECT_MARGIN),",
        "keepalive: straumr_http::socket::DEFAULT_TCP_KEEPALIVE,",
        "down_ttl: crate::tuning::DOWN_TTL,",
        "login_backoff: crate::tuning::LOGIN_BACKOFF,",
        "socks_addresses: crate::tuning::SOCKS_ADDRESSES,",
        "limits: Limits::default(),",
    ] {
        contains_once(CONNECTOR, binding);
    }
    for binding in [
        "source: SettingsSource::Desktop, options: Options::default(),",
        "#[derive(Default)] struct Options {",
        "self.lookup_timeout.unwrap_or(crate::tuning::LOOKUP_TIMEOUT)",
        "self.refresh.unwrap_or(crate::tuning::SETTINGS_REFRESH)",
        "self.failure_ttl .unwrap_or(crate::tuning::SETTINGS_FAILURE_TTL)",
    ] {
        contains_once(RESOLVER, binding);
    }
    let margin = seconds("CONNECT_MARGIN", 1);
    let timeout = DEFAULT_CONNECT_TIMEOUT.saturating_sub(margin);
    let down = seconds("DOWN_TTL", 300);
    let backoff = seconds("LOGIN_BACKOFF", 64);
    let lookup = seconds("LOOKUP_TIMEOUT", 3);
    let refresh = seconds("SETTINGS_REFRESH", 60);
    let failure = seconds("SETTINGS_FAILURE_TTL", 30);
    let limits = straumr_proxy::Limits::default();
    let pac = PacTuning::default();
    let script = &pac.script;
    macro_rules! pac_fields {
        ($of:ident: $($field:ident),+) => {
            [$(format!("`{}` {}",stringify!($field),time($of.$field))),+].join(", ")
        };
    }
    tables(
        "proxy",
        &[(
            TIMEOUTS,
            &[
                (method!(ProxyConnector::with_timeout), time(timeout)),
                (method!(ProxyConnector::with_down_ttl), time(down)),
                (method!(ProxyConnector::with_login_backoff), time(backoff)),
                (
                    method!(ProxyConnector::with_limits),
                    format!(
                        "{} bytes per head, {} bytes total, {} requests",
                        limits.head_bytes(),
                        limits.total_bytes(),
                        limits.login_requests()
                    ),
                ),
                (method!(ProxyConnector::with_socks_addresses), "4".into()),
                (
                    method!(ProxyConnector::with_keepalive),
                    time(DEFAULT_TCP_KEEPALIVE),
                ),
                (method!(ResolverBuilder::lookup_timeout), time(lookup)),
                (method!(ResolverBuilder::refresh), time(refresh)),
                (
                    method!(ResolverBuilder::settings_failure_ttl),
                    time(failure),
                ),
                (
                    "`PacScriptTuning` (`straumr-proxy/pac` feature)",
                    pac_fields!(script: dns_timeout, dns_ttl, quarantine),
                ),
                (
                    "`PacTuning` (`straumr-proxy/pac` feature)",
                    pac_fields!(pac: script_ttl, failure_ttl),
                ),
            ],
        )],
    );
    contains_once(
        GUIDE,
        &format!(
            "Default is {} under `straumr-http`'s {} `connect_timeout`",
            time(margin),
            time(straumr_http::Config::default().connect_timeout.get())
        ),
    );
    // The README's socket read timeout is set by the example itself.
    contains_once(
        CONNECTOR,
        &format!(
            "For everything from the lookup to the open stream, {} seconds by /// default.",
            timeout.as_secs()
        ),
    );
    contains_once(
        CONNECTOR,
        &format!(
            "Idle time before TCP probes the peer, {} seconds by default.",
            DEFAULT_TCP_KEEPALIVE.as_secs()
        ),
    );
    contains_once(
        RESOLVER,
        "How long successful settings reads are kept, one minute by default.",
    );
    assert_eq!(refresh, Duration::from_secs(60));
    contains_once(
        RESOLVER,
        &format!(
            "after at most {} seconds by default. pub fn refresh",
            failure.as_secs()
        ),
    );
    contains_once(
        RESOLVER,
        &format!(
            "For reading settings or getting a script, {} seconds by default.",
            lookup.as_secs()
        ),
    );
    assert_eq!(script.quarantine.subsec_nanos(), 0);
    for claim in [
        format!("`refresh`, default {} seconds", refresh.as_secs()),
        format!(
            "`settings_failure_ttl`, default {} seconds",
            failure.as_secs()
        ),
        format!(
            "`PacScriptTuning::quarantine`, default {} seconds",
            script.quarantine.as_secs()
        ),
        format!("`with_down_ttl` (default {} seconds)", down.as_secs()),
        format!(
            "`ProxyConnector::with_login_backoff` (default {} seconds)",
            backoff.as_secs()
        ),
    ] {
        contains_once(DISCOVERY, &claim);
    }
}

#[test]
fn guide_proxy_limits() {
    for definition in [
        "const BYTES: usize = 1 << 20;",
        "const SCRIPT_BYTES: usize = 1 << 20;",
        "const LOOP_ITERATIONS: u64 = 20_000_000;",
        "const RECURSION: usize = 400;",
        "const LOOKUPS_PER_CALL: u32 = 32;",
        "const DOWN_CAPACITY: usize = 1024;",
        "const FAIR_WAIT: Duration = Duration::from_millis(1500);",
        "const SOCKS_ADDRESSES: usize = 4;",
        "const LOOKUP_CAPACITY: usize = 16;",
        "const LOOKUP_PLACES: usize = 4;",
        "const BLOCKING_READERS: usize = 64;",
        "const CF_EVALUATIONS: usize = 256;",
        "const SCRIPT_WORKERS: usize = 64;",
        "const DNS_WORKERS: usize = 16;",
        "const SCRIPT_STACK: usize = 16 << 20;",
        "const LOGIN_CAPACITY: usize = 1024;",
        "const LOGIN_SWEEP: usize = 64;",
    ] {
        contains_once(TUNING, definition);
    }
    contains_once(
        include_str!("../../straumr-proxy/src/error.rs"),
        "It has more than 1 MiB, or the settings files have together.",
    );
    contains_once(
        include_str!("../../straumr-proxy/src/error.rs"),
        "The server has more than 1 MiB.",
    );
    contains_once(
        CONNECTOR,
        "silent counts as that after 1.5 seconds, whoever's limit",
    );
    let logins = include_str!("../../straumr-proxy/src/logins.rs");
    contains_once(logins, "login.doubts = login.doubts.saturating_add(1);");
    contains_once(
        logins,
        "let wait = crate::tuning::login_delay(login.doubts, self.max_backoff);",
    );
    for claim in [
        "16 places per process and 4 per resolver",
        "separate pools of 64 readers each",
        "256 concurrent CFNetwork evaluations",
        "64 script workers with 16 MiB of stack each",
        "16 DNS workers",
        "All `kioslaverc` files combined are capped at 1 MiB",
        "scripts directly (up to 1 MiB, without proxy credentials)",
        "Each file is capped at 1 MiB",
        "loop iterations (20,000,000), recursion depth (400)",
        "DNS lookups per call (32)",
        "memory of down proxies (up to 1,024 entries)",
        "after 1.5 seconds of silence, whoever's limit ended the wait",
        "Shorter waits add up to 1.5 seconds",
        "up to `with_socks_addresses` (default 4) origin addresses",
        "Up to 1,024 logins are tracked (swept starting at 64 entries)",
        "If all 1,024 slots are pinned",
        "the next attempt waits longer: 2 s, 4 s, 8 s, ... up to",
    ] {
        contains_once(DISCOVERY, claim);
    }
}
