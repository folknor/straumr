//! Typed values before rendering the consumer documentation.
use super::*;

pub(super) enum Value {
    Bytes(u64),
    Count(u64),
    Time(straumr_time::Timeout),
    PositiveTime(straumr_time::Timeout<NonZeroDuration>),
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
    let origins = limits.origins.get();
    let request_fields = limits.request_fields.0;
    let url_bytes = limits.url_bytes.get();
    let request_field_bytes = limits.request_field_bytes.0;
    let h1_response_head_bytes = limits.get_h1_response_head_bytes().0;
    let h1_response_fields = limits.get_h1_response_fields().0;
    let interim = limits.get_interim().0;
    let h2_response_header_list_size = limits.get_h2_response_header_list_size().0;
    let h1_read_ahead = limits.h1_read_ahead.get();
    let h2_streams = limits.get_h2_streams().0;
    let h2_stream_window = limits.get_h2_stream_window().0;
    let h2_connection_window = limits.get_h2_connection_window().0;
    let buffered_body = limits.buffered_body;
    let connections = limits.connections.get();
    let pending_dials = limits.pending_dials.0;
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
    let per_host = max_connections_per_host.get();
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
