//! Typed values before rendering the consumer documentation.
use super::*;

pub(super) enum Value {
    Bytes(u64),
    Count(u64),
    Time(Duration),
    PositiveTime(NonZeroDuration),
    Description(String),
}

/// What the code has. Every field is named, so that a new one is added here.
pub(super) fn settings() -> Vec<(&'static str, Value)> {
    use Value::{Bytes, Count, Description, PositiveTime, Time};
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
        (
            "limits",
            Description("`ClientLimits::default()`".to_owned()),
        ),
        (
            "clock",
            Description("system clock for blocking, current runtime clock for Tokio".to_owned()),
        ),
        ("protocol", Description(protocol.to_owned())),
        ("connect_timeout", PositiveTime(connect_timeout)),
        ("head_timeout", Time(head_timeout)),
        ("idle_timeout", Time(idle_timeout)),
        ("total_timeout", Time(total_timeout)),
        ("continue_timeout", Time(continue_timeout)),
        ("dial", Description("`DialOptions::default()`".to_owned())),
        ("ping_interval", PositiveTime(ping_interval)),
        ("ping_timeout", PositiveTime(ping_timeout)),
        ("idle_pool", Description(idle_pool)),
        (
            "max_connections_per_host",
            Description(format!(
                "{per_host} across the {connections} total connections allowed by default"
            )),
        ),
        ("addresses", Description("empty".to_owned())),
        ("connector", Description("direct".to_owned())),
        ("redirects", Description(redirects.to_owned())),
        ("replay", Description(replay.to_owned())),
        ("scheme_policy", Description(scheme_policy.to_owned())),
        ("wire_limit", Bytes(wire_limit.0)),
        (
            "decode",
            Description(if decode { "enabled" } else { "disabled" }.to_owned()),
        ),
        ("decoded_limit", Bytes(decoded_limit.0)),
        ("user_agent", Description("none".to_owned())),
        ("limits.origins", Count(origins as u64)),
        ("limits.request_fields", Count(request_fields as u64)),
        ("limits.url_bytes", Bytes(url_bytes as u64)),
        (
            "limits.request_field_bytes",
            Bytes(request_field_bytes as u64),
        ),
        (
            "limits.h1_response_head_bytes",
            Bytes(h1_response_head_bytes as u64),
        ),
        (
            "limits.h1_response_fields",
            Count(h1_response_fields as u64),
        ),
        ("limits.interim", Count(interim.into())),
        (
            "limits.h2_response_header_list_size",
            Bytes(h2_response_header_list_size.into()),
        ),
        ("limits.h1_read_ahead", Bytes(h1_read_ahead as u64)),
        ("limits.h2_streams", Count(h2_streams.into())),
        ("limits.h2_stream_window", Bytes(h2_stream_window.into())),
        (
            "limits.h2_connection_window",
            Bytes(h2_connection_window.into()),
        ),
        ("limits.buffered_body", Bytes(buffered_body.0)),
        (
            "limits.connections",
            Description(format!(
                "{connections} total, with {per_host} per host by default"
            )),
        ),
        ("limits.pending_dials", Count(pending_dials as u64)),
        ("dial.resolver", Description("none".to_owned())),
        (
            "dial.dns",
            Description(format!("the {} that are shared", dns.capacity())),
        ),
        ("dial.attempt_delay", Time(attempt_delay)),
        ("dial.keepalive", Time(keepalive)),
    ]
    .into()
}
