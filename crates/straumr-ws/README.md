# straumr-ws

**Security review** - We have made no attempt at formal verification
(machine-checked proofs in Lean, for example). The code has never been
independently audited and never will be. We do rudimentary fuzzing with
fuzzers in this repository.

WebSocket (RFC 6455) for clients and servers in pure Rust: a sans-IO engine
(`Connection`), a blocking driver over `BoundedIo`, and a Tokio driver.

## Features

The handshake uses HTTP/1.1. With `dial`, `straumr_ws::straumr_dial` supplies
`Connector`, `Direct`, `TlsPolicy` and the rest of opening a connection. A WebSocket always asks for an origin stream
speaking HTTP/1.1, even when another client enables HTTP/2. The HTTP client
is not a dependency.

| Feature | What it adds |
| --- | --- |
| `tokio` | `straumr_ws::tokio`, over any `AsyncRead + AsyncWrite`, with split halves for two tasks |
| `dial` | `blocking::dial` and, with `tokio`, `tokio::dial` for `ws://` and `wss://` URLs, with TLS, proxies, and a deadline |
| `tls` | A blocking `straumr_tls::TlsStream` over a `TimedSocket` for `WebSocket::shutdown` and `blocking::accept`. Part of `dial` |
| `webpki-roots`, `native-roots` | Bundled Mozilla roots and installed OS certificate files, respectively, for `dial` |
| `system-trust` | With `dial`, enables `straumr_tls::tls::Trust::system` for `TlsPolicy::with_trust` and `Dialer::with_connector` |
| `public-suffix` (default) | With `tls` or `dial`, enables the ICANN Public Suffix List in `straumr-pki` so `*.co.uk` cannot match `example.co.uk` |

Without `dial` and `tls` this crate depends on neither `straumr-tls` nor `straumr-pki`. The blocking client
and `from_upgraded` use the stream's `straumr_host::stream::BoundedIo` implementation to decide
whether a read can wait for a peer's explanation after a failed write. Wrap a plain
`Read + Write` in `blocking::Untimed(stream)` to check deadlines only between calls and
skip that wait. The Tokio driver accepts any `AsyncRead + AsyncWrite + Unpin` stream.

Both drivers take a `&Cutoff` in `connect_until` and `accept_until`, and keep its clock.
The blocking driver returns `Error::Io` with `InvalidInput` before I/O if the clock
requires an executor. Its `WebSocket::from_upgraded_with_clock` takes a validated
`straumr_host::BlockingClock`.
Both support `feed` to queue output, `flush` to send queued bytes, and `send` to do both.
Pass a message, a borrowed prepared message, or an `Outgoing` fragment. Tokio's
`WebSocket::from_upgraded` returns `Error::Runtime` if it cannot get a timer.

The three trust source options apply only to `dial`. With `tls` alone you supply
the TLS stream and choose its trust policy. With other TLS implementations,
wildcard checks depend on that implementation.

`dial` enables no trust roots on its own. By default it uses whichever root
sources are enabled on `straumr-pki` in your dependency graph (on non-Unix
systems `native-roots` requires `SSL_CERT_FILE` or `SSL_CERT_DIR`). Without
usable roots, `wss://` fails before dialling with `DialError::TlsSetup` unless
you pass a custom policy via `Dialer::with_connector` or `Dialer::with_direct_tls`.

To dial `wss://` with the bundled Mozilla roots:

```toml
straumr-ws = { version = "0.0.3", features = ["dial", "webpki-roots"] }
```

## A client

```rust,no_run
use std::time::Duration;
use straumr_ws::{ClientHandshake, Dialer, Message, blocking};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // For everything from the lookup to the server's answer.
    let dialer = Dialer::new().with_timeout(Duration::from_secs(10).into());
    let request = ClientHandshake::template();
    let (mut ws, _protocol) = blocking::dial("wss://echo.example/", &request, &dialer)?;
    ws.get_mut().set_read_timeout(Duration::from_secs(30).into());
    ws.get_mut().set_write_timeout(Duration::from_secs(30).into());

    ws.send_text("hello")?;
    loop {
        // Pings are answered by themselves, and are messages too.
        match ws.read()? {
            Message::Text(text) => {
                println!("{text}");
                break;
            }
            Message::Close(_) => break,
            _ => {}
        }
    }
    // The closing handshake, and then the end of TLS and of the socket.
    ws.shutdown()?;
    Ok(())
}
```

`ClientHandshake::template()` returns reusable `ClientOptions`. The dialer and
`connect_with` generate a fresh challenge for each opening. Use
`ClientHandshake::try_new()` to prepare a single challenge when writing the
request and verifying the response yourself.

The dialer timeout covers only the opening handshake. After that, a `Keepalive` in the
`ConnectionOptions` that `ClientOptions::with_connection` takes sends pings and lets a silent server go while `read` waits, in both
drivers, and `with_write_timeout` ends a connection whose peer has stopped reading. Both
work without any timeout on the stream. On the blocking driver that takes a stream which can be
interrupted: that of `dial`, a `TimedSocket`, also under a blocking `TlsStream`, or one that a
session of `straumr-server` has taken over. The timeouts
set here are for calls that are to return before that. `set_keepalive` changes the timers of an
open connection.

## A server

```rust,no_run
use std::{net::TcpListener, thread, time::Duration};
use straumr_ws::{
    AcceptPolicy, ConnectionOptions, Endpoint, Keepalive, Transport, blocking::{self, TimedSocket},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A client that is silent for longer is let go, and one that does not read.
    let options = ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_idle_timeout(Duration::from_secs(300)))
        .with_write_timeout(Duration::from_secs(30));
    let policy = AcceptPolicy::new()
        .with_hosts(&["localhost:8081", "127.0.0.1:8081"])?
        .with_endpoint(Endpoint::Known(Transport::Plain))
        .with_connection(options);
    let listener = TcpListener::bind("127.0.0.1:8081")?;
    for stream in listener.incoming() {
        // The timers cannot interrupt a bare `TcpStream`.
        let (stream, policy) = (TimedSocket::new(stream?)?, policy.clone());
        thread::spawn(move || -> Result<(), straumr_ws::Error> {
            // It has 10 seconds. `accept_until` takes a `Cutoff` for any other time, or for none.
            let (mut ws, _request) = blocking::accept_with(stream, &policy)?;
            while let Ok(message) = ws.read() {
                if message.is_data() {
                    ws.send(&message)?;
                }
            }
            ws.shutdown()
        });
    }
    Ok(())
}
```

Cross-origin requests are refused by default: `Origin` is compared against
`Host`, while requests without an `Origin` header are accepted. Set both
`with_endpoint` (to distinguish `http` from `https`) and `with_hosts` on any
server reachable from a browser.

To run behind `straumr-server` or another HTTP server, validate the upgrade
with `AcceptPolicy` and `ServerHandshake::from_request`, then hand the upgraded
stream and any leftover bytes to `WebSocket::from_upgraded`.

If you read the request yourself, feed it to a `ServerOpening`. It gives you the
request before anything is decided, so the `AcceptPolicy` can depend on its target.

## Settings of a connection

`ConnectionOptions` has all of them: `Limits`, `Keepalive`, the write timeout and the search for a late
Close. Give it to `AcceptPolicy::with_connection` or `ClientOptions::with_connection`, or make an engine
from it with `server()` and `client()`. `set_limits` and `set_keepalive` change an open
connection.

A URL goes to `dial` as text. For a stream that you opened yourself, `connect` takes a `Destination`:
make it with `Destination::new(authority, target)`, or with `WsUrl::over(transport)`, which refuses a
`wss` URL over a stream that you say is plain.

## Errors

Only a failed WebSocket has a close code. The engine returns `WsError` for that
case and the drivers wrap it in `Error::Protocol`. A `SendRefusal` queues nothing.
Drain pending output before retrying `Busy`. A `TooLarge` send exceeds the limit
even when the queue is empty. If `Event::to_message` returns `AllocationFailed`,
the borrowed event is still available and the connection is unchanged.

Each error describes one layer, so `error.to_string()` leaves out what caused it.
`OperatorError` prints it for a log, with every cause behind it on one short line:

```rust
fn report(error: &straumr_ws::Error) {
    eprintln!("{}", straumr_ws::OperatorError::new(error));
}
```

`WithCauses` prints the sentences of the whole chain, for whoever may read all of them: an error of
somebody else in it, such as that of a stream of yours, prints whatever its author wrote. [Reading errors](https://github.com/folknor/straumr/blob/main/docs/timeouts-and-errors.md#reading-errors)
says more about that.

## Limits

`Limits` bounds per-connection memory. An incoming message may have 16 MiB by
default (`with_max_message`), in one frame or in many: the frame limit follows
the message limit unless you set it with `try_with_max_frame`.
`try_with_max_frame`, `try_with_send_frame` and `try_with_input_buffer` return
`InvalidLimit` with the requested value and inclusive bounds on error. A message that is
still incomplete after 60 s times out (`Keepalive::DEFAULT_MESSAGE_TIMEOUT`), so raise
`Keepalive::with_message_timeout` as well for large messages on slow
connections. WebSocket extensions (including compression) are not supported.

The heads of the opening handshake are limited to 16 KiB on a server and to 64 KiB on a client.
`ServerOpening::try_new` takes another limit for the first, for a stream of your own and for
`accept_until`, and `ClientOptions::try_with_max_response_head` for the second.
Raise the second if a server refuses with a very large page of headers.

When writing an opening into your own vector, handle the result before sending it.
A failure leaves the vector unchanged. `HeadError` distinguishes invalid settings
from allocation failure. The plain `Decision::write_response` can fail only for
allocation. A refusal needs no heap storage. Send `refused.head().as_slice()` or
use `RefusalHead::new(status, retry_after_seconds)` for a status of your own.
Building settings and constructing a structured HTTP response can still allocate
in the ordinary way.

## Guides

- [Timeouts and errors](https://github.com/folknor/straumr/blob/main/docs/timeouts-and-errors.md):
  also for what to call after a timeout
- [TLS trust](https://github.com/folknor/straumr/blob/main/docs/tls-trust.md)
- [Proxy discovery](https://github.com/folknor/straumr/blob/main/docs/proxy-discovery.md)
- [Security](https://github.com/folknor/straumr/blob/main/docs/security.md)

## License and borrowed code

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).

The sans-IO engine and parts of the blocking driver and grammar are adapted
from `ws-net` and `parse-net` (MIT OR Apache-2.0). See [NOTICE](NOTICE).
