//! Settings shared across crates and checks of public configurations.
use std::time::Duration;
use straumr_base::time::Timeout;
use straumr_test_support::guide::{GUIDE, SECURITY, TIMEOUTS, bytes, contains_once, tables, time};

// Bind the printed name to the same tokens Rust resolves.
macro_rules! method {
    ($path:path, $arg:ty) => {{
        let _: fn(Keepalive, $arg) -> Keepalive = $path;
        concat!("`", stringify!($path), "`")
    }};
    ($path:path) => {{
        let _ = $path;
        concat!("`", stringify!($path), "`")
    }};
}

/// What the last column of those two tables says of the defaults that go by another setting.
#[test]
fn guide_http_core_dependent_defaults() {
    use straumr_http_core::{
        Limits,
        h2::conn::{ClientConfig, ServerConfig as Config},
    };
    let l = Limits::new();
    let bytes = |l: Limits| {
        [
            l.max_trailer_bytes().0,
            l.max_chunk_extension_bytes().0,
            l.max_interim_bytes().0,
        ]
    };
    for (header, dependent) in [(200, 200), (1 << 20, 16 << 10)] {
        let changed = l
            .try_with_max_header_bytes(straumr_http_core::ByteCount(header))
            .unwrap();
        assert_eq!(bytes(changed), [dependent; 3]);
        assert_eq!(changed.max_head_bytes().0, (8 << 10) + header);
        let set = changed
            .try_with_max_trailer_bytes(straumr_http_core::ByteCount(300))
            .unwrap();
        assert_eq!(set.max_trailer_bytes().0, 300);
    }
    for (fields, dependent) in [(7, 7), (1000, 100)] {
        let changed = l
            .try_with_max_headers(straumr_http_core::FieldCount(fields))
            .unwrap();
        assert_eq!(changed.max_trailer_fields().0, dependent);
    }
    for (line, dependent) in [(100, 100), (1 << 20, 8 << 10)] {
        let changed = l
            .try_with_max_start_line(straumr_http_core::ByteCount(line))
            .unwrap();
        assert_eq!(changed.max_chunk_line().0, dependent);
    }
    for (head, effective) in [(1000, 1000), (1 << 20, 24 << 10)] {
        let changed = l
            .try_with_max_head_bytes(straumr_http_core::ByteCount(head))
            .unwrap();
        assert_eq!(changed.max_head_bytes().0, effective);
    }

    let c = Config::new();
    let small = c.message_limits(
        l.try_with_max_header_bytes(straumr_http_core::ByteCount(200))
            .unwrap(),
    );
    let large = c.message_limits(
        l.try_with_max_header_bytes(straumr_http_core::ByteCount(1 << 20))
            .unwrap(),
    );
    let list = |c: Config| c.get_max_header_list_size();
    for limits in [
        l,
        l.try_with_max_trailer_bytes(straumr_http_core::ByteCount(16 << 20))
            .unwrap(),
        Limits::ceilings(),
    ] {
        let size = list(c.message_limits(limits));
        straumr_server::web::Http2::default()
            .try_max_header_list_size(size)
            .unwrap();
    }
    assert!(list(small) < list(c) && list(c) < list(large));
    assert_eq!(
        ClientConfig::new()
            .message_limits(l.with_max_interim(straumr_http_core::InterimCount(1)))
            .get_max_interim(),
        16
    );
    for (size, block, continuations) in [(100, 64 << 10, 36), (1 << 20, 1 << 20, 96)] {
        let changed = c.try_max_header_list_size(size).unwrap();
        assert_eq!(changed.get_max_header_block(), block);
        assert_eq!(changed.get_max_continuations(), continuations);
    }
    for (streams, counted) in [(1, 100), (150, 150)] {
        let changed = c.try_max_concurrent_streams(streams).unwrap();
        assert_eq!(
            changed.get_reset_budget(),
            straumr_http_core::h2::conn::ResetBudget {
                burst: 2 * counted,
                per_response: 4
            }
        );
        assert_eq!(
            changed.get_control_budget(),
            straumr_http_core::h2::conn::ControlBudget {
                burst: 10 * counted,
                per_work: 10
            }
        );
        assert_eq!(changed.get_max_unread_answers(), 10 * counted);
    }
}

#[test]
fn guide_websocket() {
    use straumr_ws::{
        AcceptPolicy, ClientHandshake, ConnectionOptions, Dialer, Keepalive, Limits,
        OPENING_TIMEOUT, ServerOpening, blocking, tokio,
    };
    let dial = straumr_dial::socket::DialOptions::default();
    let keep = Keepalive::default();
    assert_eq!(keep.ping_interval(), Timeout::Off);
    assert_eq!(keep.idle_timeout(), Timeout::Off);
    assert_eq!(
        keep.close_timeout(),
        Timeout::After(Keepalive::DEFAULT_CLOSE_TIMEOUT)
    );
    assert_eq!(
        keep.message_timeout(),
        Timeout::After(Keepalive::DEFAULT_MESSAGE_TIMEOUT)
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
                let _ = blocking::$name::<straumr_host::socket::TimedSocket>;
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
    let drain = straumr_host::socket::DrainBudget::DEFAULT;
    let transport = straumr_server::TransportConfig::default();
    assert_eq!(
        drain.timeout,
        transport.linger_timeout.expect("finite default")
    );
    assert_eq!(drain.bytes, transport.linger_bytes);
    let refusal = GUIDE
        .lines()
        .find(|line| line.starts_with("| The end of a refused opening,"))
        .unwrap();
    contains_once(refusal, &format!("{} at most", bytes(drain.bytes)));
    assert_eq!(
        AcceptPolicy::new(),
        AcceptPolicy::new()
            .with_connection(ConnectionOptions::new().with_write_timeout(Timeout::Off))
    );
    let (server, client) = (ServerOpening::new(), ClientHandshake::template());
    assert_eq!(server.max_request_head(), client.max_request_head());
    contains_once(
        GUIDE,
        &format!(
            "A server reads a request of {} (`ServerOpening::try_new`, and `accept_until` takes one), and so much does a client send (`ClientOptions::try_with_max_request_head`). For the answer a client has {}, with all informational responses in front of it (`ClientOptions::try_with_max_response_head`)",
            bytes(server.max_request_head()),
            bytes(client.max_response_head())
        ),
    );
    contains_once(
        SECURITY,
        &format!(
            "A server that reads the opening request itself takes {} of it, and a client {} of response heads",
            bytes(server.max_request_head()),
            bytes(client.max_response_head())
        ),
    );
    contains_once(
        GUIDE,
        &format!(
            "Past the close timeout the peer's Close is still looked for in {} of input (`ConnectionOptions::with_close_search`)",
            bytes(ConnectionOptions::new().close_search())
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
                        format!("{}, not adjustable", time(drain.timeout)),
                    ),
                    (dialer!(with_tcp_keepalive), time(dial.keepalive)),
                    (dialer!(with_attempt_delay), time(dial.attempt_delay)),
                    (
                        method!(
                            Keepalive::with_ping_interval,
                            straumr_base::time::NonZeroDuration
                        ),
                        "off".into(),
                    ),
                    (
                        method!(Keepalive::with_idle_timeout, Duration),
                        "off".into(),
                    ),
                    (
                        method!(Keepalive::with_close_timeout, Duration),
                        format!(
                            "{} (`Keepalive::DEFAULT_CLOSE_TIMEOUT`)",
                            time(Keepalive::DEFAULT_CLOSE_TIMEOUT)
                        ),
                    ),
                    (
                        {
                            let _options =
                                ConnectionOptions::new().with_write_timeout(Duration::MAX);
                            "`ConnectionOptions::with_write_timeout`"
                        },
                        "off".into(),
                    ),
                    (
                        method!(Keepalive::with_message_timeout, Duration),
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
    );
    contains_once(
        GUIDE,
        "`Dialer` also accepts `with_address`, `with_resolver`, `with_dns_pool`, `with_clock`, `with_entropy` and `with_connector`.",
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

const CONNECTOR: &str = include_str!("../../straumr-proxy/src/connector/settings.rs");
const RESOLVER: &str = include_str!("../../straumr-proxy/src/resolver/builder.rs");
const DISCOVERY: &str = include_str!("../../../docs/proxy-discovery.md");

#[test]
fn guide_proxy() {
    use straumr_dial::socket::{DEFAULT_CONNECT_TIMEOUT, DEFAULT_TCP_KEEPALIVE};
    use straumr_proxy::{PacTuning, ProxyConnector, ResolverBuilder};

    let builder = straumr_proxy::Resolver::builder();
    let times = builder.times();
    let config = ProxyConnector::new(builder.build()).settings();
    let timeout = config.timeout;
    let margin = DEFAULT_CONNECT_TIMEOUT
        .checked_sub(timeout.expect("finite connector timeout"))
        .unwrap();
    assert_eq!(config.keepalive, Timeout::After(DEFAULT_TCP_KEEPALIVE));
    let down = config.down_ttl;
    let backoff = config.login_backoff;
    let lookup = times.lookup_timeout;
    let refresh = times.refresh;
    let failure = times.failure_ttl;
    let limits = config.limits;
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
                (
                    method!(ProxyConnector::with_socks_addresses),
                    config.socks_addresses.to_string(),
                ),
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
            timeout.expect("finite test budget").as_secs()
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
        &format!(
            "How long successful settings reads are kept, {} by default.",
            time(refresh)
        ),
    );
    contains_once(
        RESOLVER,
        &format!(
            "after at most {} seconds by default. pub fn refresh",
            failure.expect("finite test budget").as_secs()
        ),
    );
    contains_once(
        RESOLVER,
        &format!(
            "For reading settings or getting a script, {} seconds by default.",
            lookup.expect("finite test budget").as_secs()
        ),
    );
    assert_eq!(
        script
            .quarantine
            .expect("finite test budget")
            .subsec_nanos(),
        0
    );
    for claim in [
        format!(
            "`refresh`, default {} seconds",
            refresh.expect("finite test budget").as_secs()
        ),
        format!(
            "`settings_failure_ttl`, default {} seconds",
            failure.expect("finite test budget").as_secs()
        ),
        format!(
            "`PacScriptTuning::quarantine`, default {} seconds",
            script.quarantine.expect("finite test budget").as_secs()
        ),
        format!(
            "`with_down_ttl` (default {} seconds)",
            down.expect("finite test budget").as_secs()
        ),
        format!(
            "`ProxyConnector::with_login_backoff` (default {} seconds)",
            backoff.expect("finite test budget").as_secs()
        ),
    ] {
        contains_once(DISCOVERY, &claim);
    }
}

/// These drivers must refuse the clock before spawning work, opening a connection
/// or parking the only thread that can run its timers.
#[tokio::test(flavor = "current_thread")]
async fn a_blocking_driver_refuses_a_clock_that_needs_its_executor() {
    use std::sync::Arc;
    use straumr_http::{BlockingClient, ContextError};
    use straumr_proxy::{Resolver, Target, UnsupportedFeature};
    use straumr_sftp::{SessionOptions, SettingFault, Sftp};
    use straumr_ws::{ClientHandshake, DialError, Dialer, blocking};

    let clock: Arc<dyn straumr_base::time::Clock> =
        Arc::new(straumr_host::TokioClock::try_current().unwrap());
    let config = straumr_http::Config {
        clock: Some(Arc::clone(&clock)),
        ..Default::default()
    };
    let error = BlockingClient::try_new(config).err().unwrap();
    assert_eq!(
        std::error::Error::source(&error)
            .unwrap()
            .downcast_ref::<ContextError>(),
        Some(&ContextError::BlockingClock)
    );

    let mut server = straumr_server::blocking::Config::default();
    server.transport.clocks.monotonic = Some(Arc::clone(&clock));
    assert_eq!(
        server.validate(),
        Err(straumr_server::InvalidSetting::BlockingClock)
    );

    let resolver = Resolver::builder().clock(Arc::clone(&clock)).build();
    let target = Target::parse("http://example.invalid/").unwrap();
    assert!(matches!(
        resolver.lookup(&target),
        Err(straumr_proxy::LookupError::Unsupported(
            UnsupportedFeature::BlockingClock
        ))
    ));

    let dialer = Dialer::new().with_clock(Arc::clone(&clock));
    let failure = blocking::dial(
        "ws://example.invalid/",
        &ClientHandshake::template(),
        &dialer,
    )
    .unwrap_err();
    assert!(matches!(failure.reason, DialError::BlockingClock));

    let options = SessionOptions {
        clock: Some(clock),
        ..Default::default()
    };
    let result = Sftp::from_io(std::io::empty(), std::io::sink(), None, options);
    assert!(
        matches!(result, Err(straumr_sftp::Error::InvalidConfig(error)) if error.fault()==SettingFault::BlockingClock)
    );
}
