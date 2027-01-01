use super::{Tables, bytes, time};
pub(super) fn tables(out: &mut Tables) {
    use straumr_ws::{
        ClientHandshake, ConnectionOptions, Dialer, Keepalive, Limits, OPENING_TIMEOUT,
        ServerOpening,
    };
    let d = straumr_dial::socket::DialOptions::default();
    let k = Keepalive::default();
    let o = ConnectionOptions::new();
    let l = Limits::default();
    let drain = straumr_host::socket::DrainBudget::DEFAULT;
    let client = ClientHandshake::template();
    let table = format!(
        "| Setting | Default | What it counts |
| --- | --- | --- |
| `Dialer::with_timeout` (`straumr-ws/dial` feature) | {timeout} | Opening handshake from DNS lookup through proxy, TLS, and verified `101` response. (A connector such as `ProxyConnector` may enforce a shorter limit.) |
| `accept`, `accept_with`, `connect`, `connect_with` | {opening} | The whole opening handshake on a stream of your own. `accept_until` and `connect_until` take any other time. Blocking servers take a `Punctual` stream. Blocking clients take any `BoundedIo`, including an explicit `blocking::Untimed` wrapper for streams without deadline support. |
| The end of a refused opening, after any `accept` | {refusal} | Once the refusal is out, the server ends its output and throws away what still comes until the client closes too: {drain_bytes} at most, as the socket has it on the blocking driver, and as the stream you gave does on Tokio. Without that a reset could take the refusal along, as it still can for a client that goes on past these limits. It counts towards the time for the opening. The call returns `Error::Request` when it is over, also if either time ran out. |
| `Dialer::with_tcp_keepalive` (`straumr-ws/dial` feature) | {tcp_keepalive} | OS TCP keepalive idle time on dialled sockets. |
| `Dialer::with_attempt_delay` (`straumr-ws/dial` feature) | {attempt_delay} | As `dial.attempt_delay` of `straumr-http`. |
| `Keepalive::with_ping_interval` | {ping_interval} | Silence without any incoming byte before queueing a Ping. Never zero, by its type. |
| `Keepalive::with_idle_timeout` | {idle_timeout} | Silence without any incoming byte before failing with `WsError::IdleTimeout` (queues Close 1001). |
| `Keepalive::with_close_timeout` | {close_timeout} | Wait for the closing handshake, final writes, or shutdown after either side starts closing or a failure occurs (`WsError::CloseTimeout`). |
| `ConnectionOptions::with_write_timeout` | {write_timeout} | Output, or a flush, for which the stream has no room and has taken nothing meanwhile: `WsError::WriteTimeout`, and nothing more is sent. It covers the Pongs and Pings that a receive writes. Over TLS it can last up to twice as long. |
| `Keepalive::with_message_timeout` | {message_timeout} | Time a data message, frame header, or control frame may remain incomplete (`WsError::MessageTimeout`, queues Close 1008). Raise it along with `Limits::with_max_message`. |",
        timeout = time(Dialer::DEFAULT_TIMEOUT),
        opening = format_args!("{} (`OPENING_TIMEOUT`)",time(OPENING_TIMEOUT)),
        refusal = format_args!("{}, not adjustable",time(drain.timeout)), drain_bytes = bytes(drain.bytes),
        tcp_keepalive = time(d.keepalive),
        attempt_delay = time(d.attempt_delay),
        ping_interval = time(k.ping_interval()),
        idle_timeout = time(k.idle_timeout()),
        close_timeout = format_args!("{} (`Keepalive::DEFAULT_CLOSE_TIMEOUT`)",time(k.close_timeout())),
        write_timeout = time(o.write_timeout()),
        message_timeout = format_args!("{} (`Keepalive::DEFAULT_MESSAGE_TIMEOUT`)",time(k.message_timeout()))
    );
    out.push(("ws", table));
    let table = format!(
        "| Setter | Default | Controls |
|---|---:|---|
| `try_with_max_frame` | {max_frame} | Incoming frame payload |
| `with_max_message` | {max_message} | Reassembled message |
| `try_with_send_frame` | {send_frame} | Outgoing data fragment |
| `with_max_output` | {max_output} | Pending output before control headroom |
| `try_with_input_buffer` | {input_buffer} | Input buffer ({min_buffer} to {max_buffer}) |
| `with_retain` | {retain} | Capacity that the input, reassembly and output buffers each keep after use |
| `with_send_ahead` | {send_ahead} | Tokio queued message allowance |
| `ConnectionOptions::with_close_search` | {close_search} | Input searched for Close after the close timeout, charged at least {minimum} per read |
| `ServerOpening::try_new` | {request_head} | Request head received |
| `ClientOptions::try_with_max_request_head` | {max_request_head} | Request head sent |
| `ClientOptions::try_with_max_response_head` | {max_response_head} | Response head including informational responses |",
        max_frame = bytes(l.max_frame()),
        max_message = bytes(l.max_message()),
        send_frame = bytes(l.send_frame()),
        max_output = bytes(l.max_output()),
        input_buffer = bytes(l.input_buffer()),
        min_buffer = bytes(Limits::MIN_INPUT_BUFFER),
        max_buffer = bytes(Limits::MAX_INPUT_BUFFER),
        retain = bytes(l.retain()),
        send_ahead = bytes(l.send_ahead()),
        minimum = bytes(ConnectionOptions::MIN_CLOSE_SEARCH_READ),
        close_search = bytes(o.close_search()),
        request_head = bytes(ServerOpening::new().max_request_head()),
        max_request_head = bytes(client.max_request_head()),
        max_response_head = bytes(client.max_response_head())
    );
    out.push(("frames", table));
}
