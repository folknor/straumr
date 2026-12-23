# straumr-ws

WebSocket (RFC 6455) for clients and servers: a sans-IO engine, `Connection`, a
blocking driver over any `Read + Write`, and one for Tokio.

| Feature | What it adds |
| --- | --- |
| `tokio` | `straumr_ws::tokio`, over any `AsyncRead + AsyncWrite`, with halves for two tasks |
| `dial` | `dial` in both drivers: from a `ws://` or `wss://` URL to an open connection, with TLS, proxies and a deadline |
| `webpki-roots`, `native-roots` | whom `dial` trusts by default: the bundled Mozilla roots, or those installed on a Unix system |
| `system-trust` | `TlsPolicy::with_system_trust`, to be given to `Dialer::with_tls` |
| `public-suffix`, on by default | a wildcard certificate matches no name directly under a public suffix such as `co.uk` |

`dial` alone trusts nobody, so it refuses every `wss` server until it has roots or
`Dialer::with_tls` says whom to trust. A client for public servers needs both:

```toml
straumr-ws = { version = "0.0.1", features = ["dial", "webpki-roots"] }
```

## A client

```rust,no_run
use std::time::Duration;
use straumr_ws::{ClientHandshake, CloseCode, Dialer, Message, blocking};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // For everything from the lookup to the server's answer.
    let dialer = Dialer::new().with_timeout(Duration::from_secs(10));
    let request = ClientHandshake::template();
    let (mut ws, _protocol) = blocking::dial("wss://echo.example/", &request, &dialer)?;
    ws.get_mut().set_read_timeout(Some(Duration::from_secs(30)));
    ws.get_mut().set_write_timeout(Some(Duration::from_secs(30)));

    ws.send_text("hello")?;
    loop {
        // Pings are answered by themselves, and are messages too.
        match ws.read()? {
            Message::Text(text) => {
                println!("{text}");
                break;
            }
            Message::Close(_) => return Ok(()),
            _ => {}
        }
    }
    ws.close(CloseCode::NORMAL, "")?;
    ws.finish()?;
    Ok(())
}
```

The deadline of the dialer ends with the opening. After that the blocking driver waits
as long as its stream does, and nothing ticks in the meantime. Pings and an idle timeout,
which `Keepalive` turns on, need a read timeout of at most the ping interval and another
`read` after each. The Tokio driver has a timer of its own.

If writing or flushing the opening request fails with `BrokenPipe`,
`ConnectionReset` or `ConnectionAborted`, the client still checks for an
HTTP refusal or a TLS alert. Either can explain why the server closed.
Otherwise the write error stands, even if the server sent a 101. A reset
can discard the reply. Pollable streams are read only while ready, on Tokio
after its reactor had a turn to hear of the reply. On a
blocking stream supplied to `connect_with`, the stream's own read timeout
applies to this check too. A blocking `straumr_tls::TlsStream` does not ask
its transport again after a failed write, so there only what it had already
decrypted can explain the end.

## A server

```rust,no_run
use std::{net::TcpListener, thread, time::{Duration, Instant}};
use straumr_ws::{AcceptPolicy, Endpoint, Transport, blocking};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let policy = AcceptPolicy::new()
        .with_hosts(&["localhost:8081", "127.0.0.1:8081"])?
        .with_endpoint(Endpoint::Known(Transport::Plain));
    let listener = TcpListener::bind("127.0.0.1:8081")?;
    for stream in listener.incoming() {
        let (stream, policy) = (stream?, policy.clone());
        // For after the opening. A client that is silent for longer is let go.
        stream.set_read_timeout(Some(Duration::from_secs(300)))?;
        stream.set_write_timeout(Some(Duration::from_secs(30)))?;
        thread::spawn(move || -> Result<(), straumr_ws::Error> {
            let deadline = Instant::now() + Duration::from_secs(10);
            let (mut ws, _request) = blocking::accept_tcp_until(stream, &policy, deadline)?;
            loop {
                let message = ws.read()?;
                if message.is_data() {
                    ws.send(&message)?;
                }
            }
        });
    }
    Ok(())
}
```

A page of another origin is refused by default. By itself that compares the `Origin` with
the `Host` of the request and nothing else: a request without an `Origin`, as programs send
it, is accepted, `http` and `https` are told apart only with `with_endpoint`, and without
`with_hosts` every `Host` is accepted that is well formed and has no empty port. In a
server that a browser can reach, set both.

With straumr-server, or behind any other HTTP server, `AcceptPolicy` and
`ServerHandshake::from_request` judge the upgrade, and the driver takes the stream after
the `101`.

## Limits

`Limits` bounds what a peer can make this side keep. A frame and a message may each have
16 MiB. They are separate: `with_max_message` does not permit a larger frame, which
`with_max_frame` does. A message has 60 seconds to arrive in full, which the blocking
driver looks at only before and after a read. There are no extensions, so nothing is
compressed.
