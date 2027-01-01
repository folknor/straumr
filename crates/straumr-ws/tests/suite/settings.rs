//! WebSocket limits promised by the settings guide.
use straumr_ws::{ClientHandshake, ConfigError, ConnectionOptions, Limits};

#[test]
fn settings_guide() {
    use straumr_test_support::guide::{GUIDE, contains_in};
    let ConfigError::Limit(head) = ClientHandshake::template()
        .try_with_max_request_head(0)
        .unwrap_err()
    else {
        panic!("expected the request head bounds")
    };
    contains_in(
        GUIDE,
        "The HTTP heads of the opening",
        &format!("from {} B to {} MiB", head.min, head.max >> 20),
    );
    contains_in(
        GUIDE,
        "| `try_with_input_buffer` |",
        &format!(
            "Input buffer ({} B to {} MiB)",
            Limits::MIN_INPUT_BUFFER,
            Limits::MAX_INPUT_BUFFER >> 20
        ),
    );
    contains_in(
        GUIDE,
        "Past the close timeout",
        &format!(
            "at least {} KiB per read",
            ConnectionOptions::MIN_CLOSE_SEARCH_READ >> 10
        ),
    );
}

#[cfg(all(feature = "dial", feature = "tokio"))]
mod drivers {
    use std::time::Duration;
    use straumr_base::time::Timeout;
    use straumr_test_support::guide::{
        GUIDE, SECURITY, TIMEOUTS, bytes, contains_in, contains_once, tables, time,
    };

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
        contains_in(
            GUIDE,
            "The HTTP heads of the opening",
            &format!(
                "A server reads a request of {} (`ServerOpening::try_new`, and `accept_until` takes one), and so much does a client send (`ClientOptions::try_with_max_request_head`). For the answer a client has {}, with all informational responses in front of it (`ClientOptions::try_with_max_response_head`)",
                bytes(server.max_request_head()),
                bytes(client.max_response_head())
            ),
        );
        contains_in(
            SECURITY,
            "**WebSocket (`straumr-ws`):**",
            &format!(
                "A server that reads the opening request itself takes {} of it, and a client {} of response heads",
                bytes(server.max_request_head()),
                bytes(client.max_response_head())
            ),
        );
        contains_in(
            GUIDE,
            "charged at least",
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
        contains_in(
            GUIDE,
            "`Dialer` also accepts",
            "`Dialer` also accepts `with_address`, `with_resolver`, `with_dns_pool`, `with_clock`, `with_entropy` and `with_connector`.",
        );
        contains_in(
            SECURITY,
            "**WebSocket (`straumr-ws`):**",
            &format!(
                "`Limits` default to {} per message and a {} output buffer",
                bytes(l.max_message()),
                bytes(l.max_output())
            ),
        );
        contains_in(
            SECURITY,
            "**WebSocket (`straumr-ws`):**",
            &format!(
                "An incomplete message times out after {} (`Keepalive::DEFAULT_MESSAGE_TIMEOUT`), and the wait for the peer's Close after {} (`Keepalive::DEFAULT_CLOSE_TIMEOUT`)",
                time(Keepalive::DEFAULT_MESSAGE_TIMEOUT),
                time(Keepalive::DEFAULT_CLOSE_TIMEOUT)
            ),
        );
    }
}
