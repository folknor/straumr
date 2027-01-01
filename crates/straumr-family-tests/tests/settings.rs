//! Settings shared across crates and checks of public configurations.
use straumr_test_support::guide::{GUIDE, contains_in, time};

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
fn websocket_drain_agrees_with_server_linger() {
    let drain = straumr_host::socket::DrainBudget::DEFAULT;
    let transport = straumr_server::TransportConfig::default();
    assert_eq!(
        drain.timeout,
        transport.linger_timeout.expect("finite default")
    );
    assert_eq!(drain.bytes, transport.linger_bytes);
}

#[test]
fn proxy_leaves_room_in_the_http_connect_timeout() {
    use straumr_dial::socket::DEFAULT_CONNECT_TIMEOUT;
    let timeout = straumr_proxy::ProxyConnector::new(straumr_proxy::Resolver::direct())
        .settings()
        .timeout;
    let margin = DEFAULT_CONNECT_TIMEOUT
        .checked_sub(timeout.expect("finite connector timeout"))
        .unwrap();
    contains_in(
        GUIDE,
        "| `ProxyConnector::with_timeout` |",
        &format!(
            "Default is {} under `straumr-http`'s {} `connect_timeout`",
            time(margin),
            time(straumr_http::Config::default().connect_timeout.get())
        ),
    );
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
        clock: Some(straumr_base::Shared::new(Arc::clone(&clock))),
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
    server.transport.clocks.monotonic = Some(straumr_base::Shared::new(Arc::clone(&clock)));
    assert_eq!(
        server.validate(),
        Err(straumr_server::InvalidSetting::BlockingClock)
    );

    let resolver = Resolver::builder()
        .clock(straumr_base::Shared::new(Arc::clone(&clock)))
        .build();
    let target = Target::parse("http://example.invalid/").unwrap();
    assert!(matches!(
        resolver.lookup(&target),
        Err(straumr_proxy::LookupError::Unsupported(
            UnsupportedFeature::BlockingClock
        ))
    ));

    let dialer = Dialer::new().with_clock(straumr_base::Shared::new(Arc::clone(&clock)));
    let failure = blocking::dial(
        "ws://example.invalid/",
        &ClientHandshake::template(),
        &dialer,
    )
    .unwrap_err();
    assert!(matches!(failure.reason, DialError::BlockingClock));

    let options = SessionOptions {
        clock: Some(straumr_base::Shared::new(clock)),
        ..Default::default()
    };
    let result = Sftp::from_io(std::io::empty(), std::io::sink(), None, options);
    assert!(
        matches!(result, Err(straumr_sftp::Error::InvalidConfig(error)) if error.fault()==SettingFault::BlockingClock)
    );
}

#[test]
fn http_documents_the_process_limit_on_root_loads() {
    let loads = straumr_dial::tls::RootPool::PROCESS_LIMIT;
    for claim in [
        format!("and {loads} loads"),
        format!("all {loads} loads hang"),
    ] {
        contains_in(
            include_str!("../../straumr-http/README.md"),
            "**Threads for blocking calls**",
            &claim,
        );
    }
}
