use std::time::Duration;
use straumr_base::time::Timeout;
use straumr_test_support::guide::{SECURITY, TIMEOUTS, bytes, contains_in, optional, tables, time};
macro_rules! method {
    ($path:path) => {{
        let _ = $path;
        concat!("`", stringify!($path), "`")
    }};
}

#[test]
fn guide_server() {
    use crate::{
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
    assert_eq!(t.tcp.keepalive, Timeout::After(Duration::from_secs(60)));
    assert_eq!(t.tcp.user_timeout_floor, Duration::from_secs(90));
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
        unknown_expectations: _,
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
        stop: _,
        transport: _,
        exchange: _,
        admission: _,
        worker_idle_timeout,
        collection_limit,
        body_timeout,
        retries:
            blocking::HostRetries {
                listener_poll_retry,
                worker_retry,
            },
    } = b;
    let web::Config {
        transport: _,
        exchange: _,
        idle_buffer_bytes,
        upload_timeout,
        upload_total,
        upload_events: _,
        silence,
        heartbeat,
        on_disconnect: _,
        http2,
    } = w;
    let web::multipart::Limits {
        parts: web::multipart::PartCount(parts),
        header: web::multipart::HeaderBytes(header),
        part: BodyLimit(part),
        total: BodyLimit(total),
    } = web::multipart::Limits::default();
    let web::Compression {
        pool: _,
        // It can be set and not asked for.
        zstd_level: _,
        // These two go into the header of gzip.
        gzip_mtime: _,
        gzip_os: _,
        min_length,
        worth_compressing: _,
    } = web::Compression::default();
    let blocking::Disconnect { poll_interval } = blocking::Disconnect::default();
    assert_eq!(sync.retries, b.retries);
    let poll_retry = sync.poll_retry;
    assert_eq!(sync.worker_idle_timeout, worker_idle_timeout);
    let session_output = sync.session_output;
    assert_eq!(
        session_output as u64,
        straumr_ws::Limits::DEFAULT_MAX_OUTPUT
    );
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
    let day = || {
        let limit = straumr_base::time::MAX_WAIT;
        if limit == Duration::from_secs(86_400) {
            "1 day".to_owned()
        } else {
            time(limit)
        }
    };
    let _ = (
        tls::Stream::set_read_timeout,
        tls::Stream::set_write_timeout,
    );
    use crate::tuning::streaming::{DEFAULT_MAX_WORKERS, SHARED_WORKERS};
    let _: fn(web::Concurrency, usize, Timeout) -> web::Concurrency = web::Concurrency::queue;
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
                            "{}, {}",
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
                        // One argument of it. The other is the length of the queue.
                        "`web::Concurrency::queue` (`timeout`)",
                        "set by the caller".into(),
                    ),
                    field!(web::Config, silence),
                    field!(web::Config, heartbeat.get()),
                    field!(blocking::Config, worker_idle_timeout),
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
                    field!(Admission, accept_retry.get()),
                    field!(blocking::HostRetries, listener_poll_retry.get()),
                    field!(blocking::HostRetries, worker_retry.get()),
                    field!(blocking::Disconnect, poll_interval.get()),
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

                    (
                        name!(web::Config, http2),
                        if http2.is_some() { "on" } else { "off" }.into(),
                    ),
                    size!(web::blocking::Server, session_output),
                    (method!(web::App::max_workers), DEFAULT_MAX_WORKERS.to_string()),
                    (
                        method!(web::Workers::new),
                        format!("{SHARED_WORKERS} (what a reply gets that no app has yet)"),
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
    contains_in(
        SECURITY,
        "**HTTP server (`straumr-server`):**",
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
    contains_in(
        include_str!("../../README.md"),
        "Listeners share `Admission`",
        &format!(
            "`Admission` ({max_connections} active connections and {max_pending} queued by default)"
        ),
    );
}
