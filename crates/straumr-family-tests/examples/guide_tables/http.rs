use super::{Tables, bytes, count, time};
pub(super) fn tables(out: &mut Tables) {
    use straumr_http::{Config, ProtocolPolicy, Redirect, Replay, SchemePolicy};
    let c = Config::default();
    let l = &c.limits;
    let d = &c.dial;
    let idle = c.idle_pool.unwrap();
    let per_host = c.max_connections_per_host.get();
    let total = l.connections.get();
    assert!(c.clock.is_none() && c.addresses.is_empty() && c.user_agent.is_none());
    assert!(c.connector.allows_loopback_bypass());
    assert_eq!(c.protocol, ProtocolPolicy::Http1);
    assert_eq!(c.redirects, Redirect::Manual);
    assert_eq!(c.replay, Replay::Never);
    assert_eq!(c.scheme_policy, SchemePolicy::Any);
    assert!(d.resolver.is_none() && d.dns.shares_with(&straumr_dial::socket::DnsPool::default()));

    let table = format!(
        "| Setting | Default | What it counts |
| --- | --- | --- |
| `connect_timeout` | {connect_timeout} | Pool wait, DNS lookup, dial, TLS handshake, and proxy handshake (capped by `total_timeout` and any caller `Cutoff`). |
| `head_timeout` | {head_timeout} | Time from admission on a connection until the final response head arrives. Overridable per request with `RequestBuilder::head_timeout`. |
| `idle_timeout` | {idle_timeout} | Time without progress during a request upload or response body (bytes sent, received, or released by the body reader). Waiting only for the final head uses `head_timeout`. |
| `total_timeout` | {total_timeout} | Whole call: queueing, DNS, dial, redirects, response head, and reading the response body to EOF. Overridable per request with `RequestBuilder::timeout`. |
| `continue_timeout` | {continue_timeout} | With `RequestBuilder::expect_continue`, the wait for `100 Continue` starts when the connection takes the request. If the wait expires while the head is still going out, the body can follow immediately. |
| `ping_interval` / `ping_timeout` | {ping_interval} | HTTP/2 only, on idle pooled connections too. After `ping_interval` without any incoming byte the client sends a `PING`. `ping_timeout` is the time for its answer, and starts again with each write until the `PING` has gone out. Nothing else that comes in counts as the answer. Without one the connection ends (`ErrorKind::PingTimeout`). A `ping_interval` of `Timeout::Off` sends none. |
| `idle_pool` (`IdlePool::timeout`) | {idle_pool} | How long an idle connection may stay in the pool. `Timeout::Off` removes this time limit. Pool limits still apply. A connection over `IdlePool::max_per_host` has at most {excess} to find room or be used again. Setting `idle_pool` to `None` disables reuse. |
| `dial.keepalive` | {dial_keepalive} | OS TCP keepalive idle time (not on `Config::clock`). `Timeout::Off` keeps the OS default. Finite settings fail as unsupported on OpenBSD, Haiku and Vita. Elsewhere the idle time is rounded up to a positive whole second (Windows: millisecond) and capped at {cap} s, the most that Linux takes. Windows also sets a one-second probe interval. A failed idle setter can leave probes enabled. |
| `dial.attempt_delay` | {dial_attempt_delay} | Delay before starting the next concurrent attempt at another address of the origin or, through `HttpConnector`, of a proxy. With `Timeout::Off` the next attempt waits for a failure. |",
        excess = time(straumr_http::IdlePool::EXCESS_TIME),
        cap = count(straumr_host::socket::KEEPALIVE_MAX.as_secs()),
        connect_timeout = time(c.connect_timeout.get()),
        head_timeout = time(c.head_timeout),
        idle_timeout = time(c.idle_timeout),
        total_timeout = time(c.total_timeout),
        continue_timeout = time(c.continue_timeout),
        ping_interval = format_args!("{} / {}",time(c.ping_interval.get()),time(c.ping_timeout.get())),
        idle_pool = time(idle.timeout.get()),
        dial_keepalive = time(d.keepalive),
        dial_attempt_delay = time(d.attempt_delay)
    );
    out.push(("http", table));
    out.push((
        "client",
        format!(
            "| Setting | Default |
| --- | --- |
| `limits` | `ClientLimits::default()` |
| `clock` | system clock for blocking, current runtime clock for Tokio |
| `protocol` | HTTP/1.1 |
| `connect_timeout` | {connect_timeout} |
| `head_timeout` | {head_timeout} |
| `idle_timeout` | {idle_timeout} |
| `total_timeout` | {total_timeout} |
| `continue_timeout` | {continue_timeout} |
| `dial` | `DialOptions::default()` |
| `ping_interval` | {ping_interval} |
| `ping_timeout` | {ping_timeout} |
| `idle_pool` | {idle_pool} |
| `max_connections_per_host` | {max_connections_per_host} |
| `addresses` | empty |
| `connector` | direct |
| `redirects` | manual |
| `replay` | never |
| `scheme_policy` | any HTTP or HTTPS origin |
| `wire_limit` | {wire_limit} |
| `decode` | {decode} |
| `decoded_limit` | {decoded_limit} |
| `user_agent` | none |
| `limits.origins` | {limits_origins} |
| `limits.request_fields` | {limits_request_fields} |
| `limits.url_bytes` | {limits_url_bytes} |
| `limits.request_field_bytes` | {limits_request_field_bytes} |
| `limits.response_head_bytes` | {limits_response_head_bytes} |
| `limits.response_fields` | {limits_response_fields} |
| `limits.interim` | {limits_interim} |
| `limits.h2_response_header_list_size` | {limits_h2_response_header_list_size} |
| `limits.h1_read_ahead` | {limits_h1_read_ahead} |
| `limits.h2_streams` | {limits_h2_streams} |
| `limits.h2_stream_window` | {limits_h2_stream_window} |
| `limits.h2_connection_window` | {limits_h2_connection_window} |
| `limits.buffered_body` | {limits_buffered_body} |
| `limits.connections` | {limits_connections} |
| `limits.pending_dials` | {limits_pending_dials} |
| `dial.resolver` | none |
| `dial.dns` | {dial_dns} |
| `dial.attempt_delay` | {dial_attempt_delay} |
| `dial.keepalive` | {dial_keepalive} |",
            connect_timeout = time(c.connect_timeout.get()),
            head_timeout = time(c.head_timeout),
            idle_timeout = time(c.idle_timeout),
            total_timeout = time(c.total_timeout),
            continue_timeout = time(c.continue_timeout),
            ping_interval = time(c.ping_interval.get()),
            ping_timeout = time(c.ping_timeout.get()),
            idle_pool = format_args!(
                "{} for up to {} idle connections per host",
                time(idle.timeout.get()),
                idle.max_per_host
            ),
            max_connections_per_host =
                format_args!("{per_host} across the {total} total connections allowed by default"),
            wire_limit = bytes(c.wire_limit.0),
            decode = if c.decode { "enabled" } else { "disabled" },
            decoded_limit = bytes(c.decoded_limit.0),
            limits_origins = count(l.origins.get()),
            limits_request_fields = count(l.request_fields.0),
            limits_url_bytes = bytes(l.url_bytes.get()),
            limits_request_field_bytes = bytes(l.request_field_bytes.0),
            limits_response_head_bytes = bytes(l.get_response_head_bytes().0),
            limits_response_fields = count(l.get_response_fields().0),
            limits_interim = count(l.get_interim().0),
            limits_h2_response_header_list_size = bytes(l.get_h2_response_header_list_size().0),
            limits_h1_read_ahead = bytes(l.h1_read_ahead.get()),
            limits_h2_streams = count(l.get_h2_streams().0),
            limits_h2_stream_window = bytes(l.get_h2_stream_window().0),
            limits_h2_connection_window = bytes(l.get_h2_connection_window().0),
            limits_buffered_body = bytes(l.buffered_body.0),
            limits_connections = format_args!("{total} total, with {per_host} per host by default"),
            limits_pending_dials = count(l.pending_dials.0),
            dial_dns = format_args!("the {} that are shared", d.dns.capacity()),
            dial_attempt_delay = time(d.attempt_delay),
            dial_keepalive = time(d.keepalive)
        ),
    ));
    use straumr_http_core::{
        Limits,
        h2::conn::{ClientConfig, ServerConfig},
    };
    let l = Limits::new();
    use straumr_http_core::h2;
    let h = ServerConfig::new();
    assert_eq!(h.get_message_limits(), l);
    let resets = h.get_reset_budget();
    let controls = h.get_control_budget();
    let table = format!(
        "| Limit | Default | What determines it |
| --- | --- | --- |
| `Limits::try_with_max_start_line` | {max_start_line} | The setting. |
| `Limits::try_with_max_header_bytes` | {max_header_bytes} | The setting, for all field lines of a head together. |
| `Limits::try_with_max_headers` | {max_headers} | The setting. |
| `Limits::try_with_max_field_line` | {max_field_line} | The setting, for each line in a head or in trailers. |
| `Limits::try_with_max_head_bytes` | {max_head_bytes} | The start line and the header bytes together, or what is set if that is less. |
| `Limits::try_with_max_trailer_bytes` | {max_trailer_bytes} | Until it is set, no more than the header bytes. |
| `Limits::try_with_max_trailer_fields` | {max_trailer_fields} | Until it is set, no more than the headers. |
| `Limits::try_with_max_chunk_line` | {max_chunk_line} | Until it is set, no more than the start line. |
| `Limits::try_with_max_chunk_extension_bytes` | {max_chunk_extension_bytes} | For one message. Until it is set, no more than the header bytes. |
| `Limits::try_with_max_interim_bytes` | {max_interim_bytes} | For one request, on HTTP/1.1. Until it is set, no more than the header bytes. |
| `Limits::with_max_interim` | {max_interim} | The setting, for one request. |
| `Limits::with_max_body` | {max_body} | HTTP/1.1 bodies and HTTP/2 request bodies, including requests without a declared length. |",
        max_start_line = bytes(l.max_start_line().0),
        max_header_bytes = bytes(l.max_header_bytes().0),
        max_headers = count(l.max_headers().0),
        max_field_line = bytes(l.max_field_line().0),
        max_head_bytes = bytes(l.max_head_bytes().0),
        max_trailer_bytes = bytes(l.max_trailer_bytes().0),
        max_trailer_fields = count(l.max_trailer_fields().0),
        max_chunk_line = bytes(l.max_chunk_line().0),
        max_chunk_extension_bytes = bytes(l.max_chunk_extension_bytes().0),
        max_interim_bytes = bytes(l.max_interim_bytes().0),
        max_interim = count(l.max_interim().0),
        max_body = bytes(l.max_body().0)
    );
    out.push(("messages", table));
    let table = format!(
        "| HTTP/2 setting | Default | What determines it |
| --- | --- | --- |
| `Config::message_limits` | `Limits::new()` | Both roles apply section limits to incoming heads and trailers alongside the HPACK list size limit. |
| `Config::try_max_concurrent_streams` | {max_concurrent_streams} | Server admission and default budget sizing. Client admission defaults to the peer limit. |
| `Config::try_stream_window` | {stream_window} | The setting. With `Connection::poll_at` it is where the adaptive window starts. |
| `Config::try_connection_window` | {connection_window} | As the stream window. |
| `Config::try_max_frame_size` | {max_frame_size} | The setting. |
| `Config::try_header_table_size` | {header_table_size} | The setting. |
| `Config::try_encoder_table_size` | {encoder_table_size} | The setting. |
| `Config::try_max_header_list_size` | {max_header_list_size} | Until it is set, as much as the request limits need. |
| `Config::try_max_header_block` | {max_header_block} | Until it is set, {floor}, or the header list size if that is more. |
| `Config::max_continuations` | {max_continuations} | Until it is set, {spare} and one more for each full {frame} of the header block. |
| `ClientConfig::max_interim` | {max_interim} | The setting. It does not follow the request limits. |
| `Config::reset_budget` | {reset_budget} | Until it is set, {per_reset} for each concurrent stream, as if there were at least {least}. |
| `Config::control_budget` | {control_budget} | Until it is set, {per_control} for each concurrent stream, as if there were at least {least}. |
| `Config::try_max_unread_answers` | {max_unread_answers} | As the control budget. |
| `Config::try_max_output` | {max_output} | The setting. Body data has to fit. A field section, of up to {section} decoded, may begin below it and go over it. |",
        floor = bytes(h2::LEAST_HEADER_BLOCK),
        spare = h2::SPARE_CONTINUATIONS,
        frame = bytes(h2::frame::DEFAULT_MAX_FRAME_SIZE),
        per_reset = h2::RESETS_PER_STREAM,
        per_control = h2::CONTROLS_PER_STREAM,
        least = h2::LEAST_STREAMS,
        section = bytes(h2::OUTGOING_SECTION),
        max_concurrent_streams = h.get_max_concurrent_streams(),
        stream_window = bytes(h.get_stream_window()),
        connection_window = bytes(h.get_connection_window()),
        max_frame_size = bytes(h.get_max_frame_size()),
        header_table_size = bytes(h.get_header_table_size()),
        encoder_table_size = bytes(h.get_encoder_table_size()),
        max_header_list_size = bytes(h.get_max_header_list_size()),
        max_header_block = bytes(h.get_max_header_block()),
        max_continuations = h.get_max_continuations(),
        max_interim = ClientConfig::new().get_max_interim(),
        reset_budget = format_args!("{}, {} for each response",resets.burst,resets.per_response),
        control_budget = format_args!("{}, {} for each piece of work",controls.burst,controls.per_work),
        max_unread_answers = h.get_max_unread_answers(),
        max_output = bytes(h.get_max_output())
    );
    out.push(("h2", table));
}
