# straumr-server

An HTTP/1.1 server in pure Rust. The protocol engine does no I/O of its own.
On top of it sit a blocking listener with one thread per connection and a
Tokio listener, plus a router with streaming bodies, middleware and upgrades.

The default build has no dependencies and gives you the engine, the router
and the blocking listener. Everything else is a feature:

| Feature | Adds |
|---|---|
| `web` | `web::App`: async and sync handlers, streaming bodies, layers, event streams, upgrades |
| `tokio` | `web::runtime::Server`: TCP and Unix listeners, graceful shutdown. Implies `web` |
| `tls` | HTTPS on both listeners, over straumr-tls |
| `json`, `form`, `multipart` | Request and response formats for `web` |
| `files` | Static files with ranges and precompressed variants |
| `compression` | gzip and zstd responses |
| `stub` | A loopback server with expectations, for tests |

## Blocking

The handler sees the head first and decides whether to read the body.

```rust,no_run
use straumr_server::{Response, blocking::{BodyError, Config, Decision, Server}};

fn main() -> std::io::Result<()> {
    let server = Server::bind("127.0.0.1:8080", Config::default())?;
    server.serve(|head| {
        if head.method_str() != "POST" {
            return Decision::Respond(Response::new(405).header("allow", "POST"));
        }
        Decision::ReadBody(|body| match body {
            Ok(bytes) => Response::new(200).body(bytes),
            Err(BodyError::Timeout) => Response::new(408),
            Err(_) => Response::new(400),
        })
    })?;
    Ok(())
}
```

`Config` holds the limits and one time budget per phase. Take a
`shutdown_handle()` before serving to stop the server from another thread.

## Async

With `tokio`. The second argument stops the server when it completes, and
active requests then get `drain_timeout` to finish.

```rust,ignore
use straumr_server::{Response, web::{App, runtime::Server}};

let mut app = App::default();
app.route("GET", "/hello/:name", 0, |req| async move {
    Response::text(200, req.param("name").unwrap()).into()
});
let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
Server::new(app).tcp(listener, async { stop.await.unwrap() }).await?;
```

## WebSocket

A route validates the handshake and replies with an upgrade. The listener's
callback then owns the connection. This uses straumr-ws.

```rust,ignore
use straumr_server::{Response, web::Reply};
use straumr_ws::{Connection, ServerHandshake, tokio::WebSocket};

app.route("GET", "/ws", 0, |req| async move {
    let h = req.head.view();
    match ServerHandshake::from_request(h.method_str(), h.target(), h.headers()) {
        Ok(ws) => Reply::upgrade(
            Response::switching_protocols("websocket")
                .header("sec-websocket-accept", ws.accept_key().as_bytes()),
            (),
        ),
        Err(_) => Response::new(400).into(),
    }
});
Server::new(app)
    .tcp_with(listener, stop, |s| async { Ok(s) }, |up| async move {
        let mut ws = WebSocket::from_upgraded(up.stream, &up.leftover, Connection::server());
        while let Some(Ok(message)) = ws.recv().await {
            if message.as_text().is_some() && ws.send(message).await.is_err() {
                break;
            }
        }
        Ok(())
    })
    .await?;
```

The callback should also watch `up.info.shutdown`. What is still running when
`drain_timeout` ends is cut off.

## TLS

With `tls`, make an identity and hand an acceptor to either listener.

```rust,ignore
use straumr_server::tls::{Acceptor, Identity};

let identity = Identity::self_signed(&["localhost"])?;
std::fs::write("localhost.pem", identity.certificate_pem())?;
let acceptor = Acceptor::new(identity)?;

// Blocking
blocking::Server::bind("127.0.0.1:8443", config)?.with_tls(acceptor.clone()).serve(handler)?;
// Tokio
Server::new(app).tls(listener, acceptor.clone(), stop).await?;
// Tokio with WebSockets. The callback is the same as for tcp_with.
Server::new(app).tls_with(listener, acceptor.clone(), stop, callback).await?;
```

`Identity::from_pem(chain, key)` loads a real certificate, and
`acceptor.set_identity(identity)` replaces it while the server runs. Use
`Acceptor::with_config` for client certificates or to limit the versions.
Handlers read the server name, ALPN answer and client certificates from
`Context::tls()` or `request.info.tls`.

Handshakes count against `max_connections` and have their own
`handshake_timeout`. The blocking listener does not do upgrades. For those,
call `Acceptor::accept` on each connection's thread and pass the stream to
`web::serve_connection`.

## Borrowed code

Parts of the engine come from other MIT and Apache-2.0 projects. See
[NOTICE](NOTICE).
