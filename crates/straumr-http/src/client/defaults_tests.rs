use super::*;
use straumr_base::time::Timeout;

#[test]
fn client_defaults() {
    Config::default().validate().unwrap();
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
    limits.check_inventory();
    let crate::DialOptions {
        resolver,
        dns,
        attempt_delay,
        keepalive,
    } = dial;
    let _: fn() -> Direct = super::config::direct;
    assert!(connector.allows_loopback_bypass());
    assert!(dns.shares_with(&crate::socket::DnsPool::default()));
    assert_eq!(protocol, ProtocolPolicy::default());
    assert_eq!(redirects, Redirect::default());
    assert_eq!(replay, Replay::default());
    assert_eq!(scheme_policy, SchemePolicy::default());
    assert!(clock.is_none() && resolver.is_none() && user_agent.is_none());
    assert!(addresses.is_empty());
    assert_eq!(protocol, ProtocolPolicy::Http1);
    assert_eq!(redirects, Redirect::Manual);
    assert_eq!(replay, Replay::Never);
    assert_eq!(scheme_policy, SchemePolicy::Any);
    assert!(decode);
    assert_eq!(wire_limit.0, 2 << 30);
    assert_eq!(decoded_limit.0, 2 << 30);
    let idle = idle_pool.unwrap();
    assert_eq!(idle.max_per_host.get(), 8);
    assert_eq!(max_connections_per_host.get(), 64);
    assert_eq!(limits.origins.get(), 256);
    assert_eq!(limits.request_fields.0, 1024);
    assert_eq!(limits.url_bytes.get(), 65536);
    assert_eq!(limits.request_field_bytes.0, 65536);
    assert_eq!(limits.get_response_head_bytes().0, 65536);
    assert_eq!(limits.get_response_fields().0, 100);
    assert_eq!(limits.get_interim().0, 16);
    assert_eq!(limits.get_h2_response_header_list_size().0, 65536);
    assert_eq!(limits.h1_read_ahead.get(), 65535);
    assert_eq!(limits.get_h2_streams().0, 32);
    assert_eq!(limits.get_h2_stream_window().0, 65535);
    assert_eq!(limits.get_h2_connection_window().0, 8 << 20);
    assert_eq!(limits.buffered_body.0, 32 << 20);
    assert_eq!(limits.connections.get(), 256);
    assert_eq!(limits.pending_dials.0, 1024);
    assert_eq!(dns.capacity(), 16);
    assert!(dns.shares_with(&DialOptions::default().dns));
    assert_eq!(
        attempt_delay,
        Timeout::After(std::time::Duration::from_millis(250))
    );
    for (actual, seconds) in [
        (connect_timeout.get(), 10),
        (head_timeout, 120),
        (idle_timeout, 30),
        (total_timeout, 600),
        (continue_timeout, 1),
        (ping_interval.get(), 30),
        (ping_timeout.get(), 10),
        (idle.timeout.get(), 60),
        (keepalive, 60),
    ] {
        assert_eq!(
            actual,
            Timeout::After(std::time::Duration::from_secs(seconds))
        );
    }
    let lines = straumr_http_core::Limits::default();
    assert_eq!(lines.max_start_line().0, lines.max_field_line().0);
}
