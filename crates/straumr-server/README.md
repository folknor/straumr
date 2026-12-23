# straumr-server

An HTTP/1.1 server in pure Rust. The protocol engine does no I/O of its own.
On top of it sit a small blocking server, and an application layer with a
router, streaming bodies, middleware and upgrades that runs on plain threads or
on Tokio.

The default build gives you the engine, the router and the small blocking
server. Everything else is a feature.

| Feature | Adds |
|---|---|
| `web` | `web::App` with blocking and async handlers, and `web::blocking::Server` to run it on threads |
| `tokio` | Tokio driver support. Enable `web` as well for `web::runtime::Server` |
| `tls` | HTTPS over straumr-tls, on every listener that is given an acceptor |
| `json`, `form`, `multipart` | Request and response formats for `web` |
| `files` | Static files with ranges and precompressed variants |
| `compression` | gzip and zstd responses |
| `stub` | A loopback server with expectations and transport faults (delays, cut-offs, resets), for tests |

## A small blocking server

The handler sees the head first and decides whether to read the body.

```rust,no_run
use straumr_server::{BodyError, Response, blocking::{Config, Decision, Server}};

fn main() -> std::io::Result<()> {
    let server = Server::bind("127.0.0.1:8080", Config::default())?;
    server.serve(|head| {
        if head.method_str() != "POST" {
            return Decision::Respond(Response::new(straumr_server::FinalStatus::METHOD_NOT_ALLOWED).header("allow", "POST"));
        }
        Decision::ReadBody(|body: Result<Vec<u8>, BodyError>| match body {
            Ok(bytes) => Response::new(straumr_server::FinalStatus::OK).body(bytes),
            // 400, 408 or 413, as it was.
            Err(error) => Response::new(error.status()),
        })
    })?;
    Ok(())
}
```

`Config` holds the parser limits, a collection limit for admitted bodies,
and a time budget per phase. Use the `Limits::try_with_*` setters for
configuration values that need range validation. The blocking server and
stub both use `Config::collection_limit`. Set this, each web route limit, and
the cap passed to `Body::collect` in decoded bytes with `BodyLimit(n)`. A route's
limit is on the whole body, from its first byte and whoever reads it, and on one that
a layer puts in its place. An upload passed on to another `App` keeps the limits it
has met, so the narrowest one applies, whether its length was declared or not.

Both server configurations group clocks, TCP options and connection, write
and linger budgets under `transport`. A zero linger timeout skips discarding
unread input while retaining the write budget for shutdown. Under `exchange`,
the callback server defaults to a single request with parser body limits.
Web servers use `ExchangeConfig::streaming()` for persistent connections with
per-route limits. Set `exchange.route_unknown_expectations` to pass unknown
expectations to the handler. Otherwise the server answers 417. An expected
`100 Continue` is sent when the body is wanted and none of it has arrived.
A 101, or a 2xx to CONNECT, from a server that has nobody to give the
connection to becomes a 500. `Response::upgrade_required` makes a 426 that
names the protocols to ask for, which a 426 has to, and switches nothing.

All three drivers use `HeadErrors::Detailed` by default. Set `exchange.head_errors` to
`HeadErrors::Empty` for empty error bodies and silent close on partial head
timeout, incomplete EOF or HTTP/2 preface.

The listener drivers share `Admission`, with a default of 256 active
connections and 16 more that wait up to 5 seconds for a place. While somebody waits,
others make room: first a connection between two requests, whichever has been idle for longest, and
if there is none, a peer that has taken longer than `head_grace`, 2 seconds, over a
handshake or a request head. It is closed without an answer, and nothing of its request was
acted on. A request that the application has is never given up. A client that sends slowly
is safe as long as nobody waits. So a few hundred silent peers no longer keep others
out, but enough new ones every second still do: limit those in front of the server.
With `max_pending` or `admission_timeout` at zero nobody waits, so whoever comes to a
full server is turned away at once and nobody makes room. `tcp_with` runs its accept hook
within the same grace: making room drops its future at an `await`, as `handshake_timeout`
does.
`HeadTimeouts` supports either one budget for the entire head or a
separate keep-alive wait for the first byte. Empty lines before a request,
which old clients send, are none of it and extend no budget. On every driver the time for the
first head starts when the server is ready to read it. Waiting for a slot has
`admission_timeout`, and a TLS handshake has `handshake_timeout`, which starts
once the connection has its slot. Only `connection_timeout` counts from
acceptance and covers all of them. It ends every wait for the peer, also that
of a session between two messages, but not application code that is running on
a thread. Take a `shutdown_handle()`
before serving to stop a blocking listener from another thread.

A timeout of `Duration::MAX` is off, in every configuration here. Any other is
finite, however long. A pause before another try, such as `accept_retry`,
always ends, after a day at most.

The configurable monotonic clock measures elapsed time and deadlines.
Readiness polling, condition-variable waits and Tokio wakeups use their
driver timers. An injected clock does not wake an operating-system wait.

The listeners support `TcpOptions` for keepalive and, on Linux,
`TCP_USER_TIMEOUT`. The latter bounds the time TCP may keep data
unacknowledged using at least the HTTP write budget, up to the 24 days that
are the most the kernel takes.

To serve a connection of your own, hand `blocking::serve_connection` or
`web::serve_connection` a `blocking::Socket`, made from a TCP or Unix socket.
It is non-blocking while the driver has it, and `into_inner` gives it back
blocking after an upgrade. Any other transport implements `blocking::Stream`.

## An application on threads

With `web`. A connection has a thread while it has work, and handlers run on
it. Between requests it waits on the system's readiness poller (epoll, kqueue,
or `poll` elsewhere) without one, so thousands of idle keep-alive peers cost
little more than their sockets.

```rust,no_run
use std::{io, net::TcpListener};
use straumr_server::{BodyLimit, Response, web::{App, Request, blocking::Server, headers}};

fn upload(req: Request) -> io::Result<Response> {
    let mut file = std::fs::File::create("upload")?;
    let size = io::copy(&mut req.body.blocking(), &mut file)?;
    Ok(Response::text(straumr_server::FinalStatus::OK, &format!("{size} bytes\n")))
}

fn main() -> io::Result<()> {
    let mut app = App::default();
    app.permissive_cors();
    app.sync_layer(|req, next| {
        if req.head.view().method_str() == "PUT"
            && headers::bearer(&req.head.view()) != Some("secret")
        {
            return Response::new(straumr_server::FinalStatus::UNAUTHORIZED).into();
        }
        next.run(req)
    });
    app.blocking_route(straumr_server::Method::GET, "/hello/:name", BodyLimit(0), |req| {
        Response::text(straumr_server::FinalStatus::OK, req.param("name").unwrap().as_str())
    });
    app.blocking_route(straumr_server::Method::PUT, "/upload", BodyLimit(1 << 30), upload);

    let mut server = Server::new(app).tcp(TcpListener::bind("127.0.0.1:8080")?);
    server.admission.max_connections = 128;
    let stop = server.shutdown_handle();
    std::thread::spawn(move || {
        let _ = io::stdin().read_line(&mut String::new());
        stop.shutdown();
    });
    server.serve()?;
    Ok(())
}
```

A handler returns a `Response`, a `Reply`, or a `Result` of either with an
`io::Error` or a `BodyError`, async ones and layers included. An
error becomes a 500, or the right 4xx if the request body was at fault, and a
logging layer finds it in `Reply::error()`.

`BodyError` is what every read of a body fails with. `collect`, `json`, `form` and
the multipart reader return it, and `BodyError::of` finds it in the `io::Error` of a
plain read. It tells a slow client from one that sent too much, broke HTTP or sent
the wrong content, which says the format, and line and column for JSON, but nothing
of what a parser said: that may quote the client. `Request::query` fails with
the `ContentError` that a `BodyError` holds for the wrong content, and quotes nothing
either. An `io::Error` of the application's own is always a 500, whatever its kind.

`tcp`, `tls`, `unix` and `bind_unix` each add a listener, as many as you want.
They share the connection limit and the shutdown. A request's `info.listener`
says which one it came in on, counting from zero in the order they were added,
so that each listener can trust its own forwarding header. `shutdown()` lets requests
in progress finish within `drain_timeout`, `abort()` does not wait.

`bind_unix` and Tokio's `runtime::Local::bind` replace a socket file that a crash
has left behind, and remove their own at the end. The directory has to be owned by
the server user or root, with no group or world write access, or they refuse it. It
need not be readable. Servers that start and stop at the same moment take turns with
a lock file beside the socket, `.NAME.straumr-lock`, which is there only meanwhile. If
it cannot be made or locked, or not within a second, the server goes on without it, and
two that start at that very moment could then both replace the same stale file.

If an upload has failed by the time a reply is there, middleware sees the status
that the client gets for it. A layer further out can still change that, or was given another upload that has failed
itself and then counts, and a reply
that cannot be sent becomes a 500 or 503 after them all, with the headers of
`permissive_cors` if the app has that, but none that a layer has added. `reply.timed_out()` says that a request deadline made it (503), and
`reply.upload_failure()` how the upload failed, if it did. Both can be true of one
request. An upload failure forces close. A
buffered application error keeps its status and content. For other replies,
including streams and handler I/O errors, the upload failure sets the status.

Middleware inspects a reply with `reply.response()` and adds fields with
`reply.header(name, value)`. Unknown-length streams use chunked framing on
HTTP/1.1 and end at connection close on HTTP/1.0.

`Reply::stream` sends an `AsyncRead`, and `Reply::chunks` a `Stream` of pieces such as
`Bytes`, `Vec<u8>` or `String`. `Reply::sse` and `Reply::sse_chunks` do the same for
server-sent events.
`Reply::reader` streams from any `Read`, `Reply::writer` from a closure, and
`Reply::events` does the same for server-sent events. When the driver must
offload these sources, they share the application's `App::max_workers`
limit with synchronous handlers and middleware. The worker is reserved before
the head goes out, with its thread, so a reply that finds none is a 503 rather
than a 200 without its body.

A layer that changes or watches a body adds a `web::BodyFilter` with
`Reply::filter_body`. Nothing starts there, so neither the body nor the filter
runs for HEAD, for a reply that is refused, or for one that another layer
replaces. It takes no worker of its own and works the same for a buffered body,
a reader and a writer. `Reply::compress` is one. A filter must not block. It
announces how long the body will be if it can, and is held to that. The other
headers are the layer's: `Reply::without_header` takes away an `etag` or a
digest of the original bytes. A buffered error that answers a failed upload is
the exception: its filters run before the application returns it.

A layer that wants the bytes itself, or has to wait for something in between,
takes the body out with `Reply::into_reader`. That starts it there and then,
under the same limit, and passes the error on to give the same 503.

An upload counts as read once the handler has every byte of its declared
length, or has read a chunked body to EOF. A reply sent before that closes the
connection, cannot upgrade it, and takes the rest of the body away from
whoever still holds it. How much of the upload had already arrived makes no
difference.

```rust
use std::time::Duration;
use straumr_server::{BodyLimit, web::{App, Reply, sse}};

let mut app = App::default();
app.blocking_route(straumr_server::Method::GET, "/events", BodyLimit(0), |req| {
    let info = req.info;
    Reply::events(move |out| {
        // True when the server stops.
        while !info.wait_stop(Duration::from_secs(15)) {
            out.write_all(sse::HEARTBEAT)?;
            out.flush()?;
        }
        Ok(())
    })
});
```

An asynchronous event stream, from `Reply::sse`, `Reply::sse_chunks` or `runtime::sse()`,
needs no such timer. The server sends the heartbeat itself, and only between two events, when nothing
has come for 15 seconds or whatever `Config::heartbeat` says, or for half of
`Config::silence` if that is shorter. Any other asynchronous source that says nothing for `Config::silence` has failed, and
the reply is cut off. That goes for an event stream too that stops in the
middle of an event, or if `heartbeat` is `Duration::MAX`.

A server that waits for the application does not notice that the client has
left: a reply that is quiet stays until something is sent, if only a heartbeat.
`Config::on_disconnect` changes that. With `OnDisconnect::EndReply` the source of
a reply is dropped soon after, which a channel behind it tells the producer. With
`EndRequest` the Tokio server also drops a handler that is still pending, so work
that must be finished belongs in a task of its own. Neither interrupts synchronous
code: on Tokio a producer as the one above finds out by its next flush, and on the
blocking server, where it has the connection's thread, once a write fails. Both take the end of the
client's input for its departure. A client that closes only its sending side
and goes on reading loses what they end, so neither is the default.

```rust
use straumr_server::web::{Config, OnDisconnect};

let config = Config { on_disconnect: OnDisconnect::EndReply, ..Config::default() };
```

## What goes wrong

Every server takes a bounded channel with `with_events` and sends it a
`ListenerEvent` for what it turned away, what failed, and what panicked. It never
waits for room: `dropped_events` counts what found none. A failure has the
`Phase` the connection was in and a `FailureCause`, which says whose it was. That is
decided where it happened. An error of a reply's own source is `Application`, even
if it looks like one of a socket, and so is a source that is silent for too long.
When the server stops waiting for a request, to stop or to give the place to another
client, an unfinished head has not failed, even if its time is up as well. Input that the
server had already accepted is still judged, and reported if it breaks HTTP.

```rust,no_run
use std::{net::TcpListener, sync::mpsc};
use straumr_server::{FailureCause, ListenerEvent, web::{App, blocking::Server}};

# fn main() -> std::io::Result<()> {
let (tx, events) = mpsc::sync_channel(64);
let server = Server::new(App::default())
    .tcp(TcpListener::bind("127.0.0.1:8080")?)
    .with_events(tx);
std::thread::spawn(move || {
    // Ends with the server. Printing an error is up to you: its text is
    // whatever the application or a library of its put there.
    for event in events {
        if let ListenerEvent::Failure { id, phase, cause: FailureCause::Application, error, .. } = event {
            eprintln!("connection {id}, {phase:?}: {error}");
            let mut cause = std::error::Error::source(&error);
            while let Some(next) = cause {
                eprintln!("  because {next}");
                cause = next.source();
            }
        }
    }
});
server.serve()?;
# Ok(())
# }
```

The channel closes once the server is done, whatever the application has kept of
its requests. What still holds it open is a connection that outlives the server, a
worker thread that is still busy, and the outcome of one that nobody has asked for,
in a future of `Next::run` or a reader of `Reply::into_reader` that a layer has
started and put aside. `Debug` of these types shows only the kind of an
error that is not from here, since it may quote anything.

The drivers of a single connection, all named `serve_connection`, take an
`EventSink` for what they have dealt with themselves. They return what ended the
connection as a `ConnectionError`, with the same phase and cause.

## Async

With `tokio`, the same `App` runs on tasks. `route` takes async handlers.
Blocking handlers work here too, on worker threads, and `route` works on the
blocking server for futures that need no Tokio. Reading a request body there
never blocks the task or timer beside it, also in a runtime of your own that
the request was given to: a second thread of the server waits for the peer.
`Body::blocking` reads on the thread that calls it. Work that moves to a worker
thread enters the runtime its request was called in, here as well as under
`App::exchange` and `App::call`. A synchronous layer and the synchronous code
behind it share one worker, unless an async layer in between moves the request
to a task of its own. The rest then runs where that task does, and its
synchronous code needs a worker of its own. The second argument stops the
server when it completes. The listeners close at once, and active requests then
get `drain_timeout` to finish. Pass an array or vector of TCP listeners to `Server::tcp` to share
admission and shutdown. For mixed transports, pass `runtime::Listener`
values to `Server::serve`. In both cases `info.listener` counts up from
`Server::listener` in registration order.

```rust,no_run
use straumr_server::{BodyLimit, Response, web::{App, runtime::Server}};

# async fn run(stop: tokio::sync::oneshot::Receiver<()>) -> std::io::Result<()> {
let mut app = App::default();
app.route(straumr_server::Method::GET, "/hello/:name", BodyLimit(0), |req| async move {
    Response::text(straumr_server::FinalStatus::OK, req.param("name").unwrap().as_str())
});
let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
Server::new(app).tcp(listener, async { stop.await.unwrap() }).await?;
# Ok(())
# }
```

## WebSocket

Use `straumr_ws::AcceptPolicy::upgrade` to check the handshake, apply the
Origin, Host and subprotocol policy, and build the response. The default
allows a missing Origin and checks a supplied Origin against Host. These
plain HTTP examples use `with_endpoint(Endpoint::Known(Transport::Plain))`.
Use `Transport::Tls` on a TLS endpoint and `with_hosts` to restrict the
server names. A refusal supplies its own response, including the supported
version for a 426.

On the blocking server `Reply::takeover` runs the session as a
closure on the connection's thread. `Reply::session` keeps it on the poller
instead and calls it when the peer sends something, when its `Notify` is rung
from another thread, and when the server stops; its reads never wait for the
peer to send something. That is the one for many mostly idle sockets. Plain,
TLS and Unix connections look the same to either.

A `Reply::session` holds no thread for a peer that is slow to read, or that
stops reading on purpose. What the peer has no room for stays with the server,
which sends it when there is and calls the session again once the system has
taken all of it.
Meanwhile the session hears neither the peer nor its `Notify`. A peer that takes
nothing for `write_timeout` has lost the connection. `Server::session_output`
says how much one call may leave that way, 32 MiB unless told otherwise. Past
it the call waits on its thread. To send more, send a part, ring the session's
own `Notify` and return `Next::Wait`: the next call comes when that part is out.

```rust
use std::io;
use straumr_server::{BodyLimit, web::{App, Reply, Upgraded, blocking::Stream}};
use straumr_ws::{AcceptPolicy, Endpoint, Transport, CloseCode, Connection, blocking::WebSocket};

fn echo(up: Upgraded<Stream>, connection: Connection) -> io::Result<()> {
    let mut ws = WebSocket::from_upgraded(up.stream, &up.leftover, connection);
    loop {
        match ws.read() {
            Ok(message) if message.is_data() => ws.send(&message).map_err(io::Error::other)?,
            Ok(_) => {}
            // Also how a read ends when the server stops.
            Err(e) if e.is_timeout() => {
                if up.info.stopping() {
                    ws.close(CloseCode::GOING_AWAY, "").map_err(io::Error::other)?;
                    ws.finish().map_err(io::Error::other)?;
                    break;
                }
            }
            Err(_) => break,
        }
    }
    ws.get_mut().close()
}

let mut app = App::default();
app.blocking_route(straumr_server::Method::GET, "/ws", BodyLimit(0), |req| {
    let policy = AcceptPolicy::new().with_endpoint(Endpoint::Known(Transport::Plain));
    match policy.upgrade(&req.head.view()) {
        Ok(upgrade) => {
            let (head, connection) = upgrade.into_parts();
            Reply::takeover(head, move |up| echo(up, connection))
        }
        Err(refused) => refused.response().into(),
    }
});
```

On Tokio the route replies with `Reply::upgrade` and the listener's callback
owns the connection:

```rust,no_run
use straumr_server::{BodyLimit, web::{App, Reply, runtime::Server}};
use straumr_ws::{AcceptPolicy, Endpoint, Transport, Upgrade, tokio::WebSocket};

# async fn run(listener: tokio::net::TcpListener, stop: impl Future<Output = ()>) -> std::io::Result<()> {
let mut app = App::default();
app.route(straumr_server::Method::GET, "/ws", BodyLimit(0), |req| async move {
    let policy = AcceptPolicy::new().with_endpoint(Endpoint::Known(Transport::Plain));
    match policy.upgrade(&req.head.view()) {
        Ok(upgrade) => {
            let (head, connection) = upgrade.into_parts();
            Reply::upgrade(head, connection)
        }
        Err(refused) => refused.response().into(),
    }
});
Server::new(app)
    .tcp_with(listener, stop, |s| async { Ok(s) }, |up| async move {
        let connection = Upgrade::recover(up.state)?;
        let mut ws = WebSocket::from_upgraded(up.stream, &up.leftover, connection);
        while let Some(Ok(message)) = ws.recv().await {
            if message.as_text().is_some() && ws.send(message).await.is_err() {
                break;
            }
        }
        Ok(())
    })
    .await?;
# Ok(())
# }
```

The callback should also watch `up.info.shutdown`. What is still running when
`drain_timeout` ends is cut off, and reported as `Cancelled::DrainExpired`.

## TLS

With `tls`, make an identity and hand an acceptor to any of the servers.

```rust,no_run
use std::net::TcpListener;
use straumr_server::{BodyLimit, Response, tls::{Acceptor, Identity}};
use straumr_server::web::{App, blocking::Server, runtime};

# async fn run(listener: tokio::net::TcpListener, stop: impl Future<Output = ()>) -> std::io::Result<()> {
let identity = Identity::self_signed(&["localhost"])?;
print!("{}", identity.certificate_pem());
let acceptor = Acceptor::new(identity)?;

let mut app = App::default();
app.blocking_route(straumr_server::Method::GET, "/", BodyLimit(0), |_| Response::text(straumr_server::FinalStatus::OK, "hello\n"));

// Threads. Plain HTTP and HTTPS side by side.
let server = Server::new(app)
    .tcp(TcpListener::bind("127.0.0.1:8080")?)
    .tls(TcpListener::bind("127.0.0.1:8443")?, acceptor.clone());
let app = server.app.clone();
std::thread::spawn(move || server.serve());

// Tokio. `tls_with` also takes the upgrade callback of `tcp_with`.
let mut server = runtime::Server::new(App::default());
server.app = app;
server.tls(listener, acceptor, stop).await?;
# Ok(())
# }
```

The small blocking server takes it with `with_tls(acceptor)`.

`Identity::from_pem(chain, key)` loads a real certificate, and
`acceptor.set_identity(identity)` replaces it while the server runs.
`Acceptor::new` serves whoever comes. Where all clients are yours, `Acceptor::private`
takes only a post-quantum hybrid key exchange and P-384 certificates over TLS 1.3, which
`ClientPolicy::private()` of straumr-tls is made for. Use
`Acceptor::with_config` with a `ServerConfig` of your own for client certificates, a
narrower policy or a key in a device. If a chain or a key cannot be used, `IdentityError::of` finds the part at
fault in the error.
Handlers read the server name, ALPN answer and client certificates from
`request.info.tls` or `Context::tls()`, and in its `handshake` the version, the
cipher suite and the group of the key exchange. A client that supports only P-256
there is refused.

Handshakes count against `max_connections` and have their own
`handshake_timeout`. For an accept loop of your own, call `Acceptor::accept` on
each connection's thread and pass the stream to `web::serve_connection`.

## Memory allocator

The server never sets a global allocator and needs none in particular. It
avoids allocating per request by reusing buffers, which works the same under
any allocator:

- By default the web servers reuse the parse buffer, field index and response
  buffers until a connection has been idle for a second after a reply. Empty
  lines leave that timer running. Even a lone CR can be kept while freeing
  the buffers. Set `idle_buffer_timeout` to change the wait and
  `idle_buffer_bytes` to keep smaller buffers. The blocking
  `web::serve_connection` frees buffers as soon as it has to wait.
- An upload's body chunks go back to the connection to be filled again
  rather than being copied into a new buffer each.
- A compressed reply takes its gzip or zstd encoder from a small per-thread
  cache and gives it back, instead of building a few hundred KiB of tables
  each time.
- Each server keeps one pool of threads (`web::Threads`) and reuses them: the
  blocking server's connections run on it, and so do offloaded
  `blocking_route` and `sync_layer` calls and synchronous body sources, at
  most the app's `max_workers` of those at once across every server sharing
  the app. A pooled thread that has had nothing to do for the server's
  `worker_idle_timeout` (ten seconds by default) ends. Work no server drives,
  such as `App::call` from your own code, uses a process-wide pool unless
  given one with `Request::set_threads`. A thread reserved for a body whose
  head is being sent does not end meanwhile.

A request handed to a worker thread is still freed there, and a reply
crosses back. If a profile of a busy service shows glibc's `malloc` and
`free` contending, choose another allocator in the application
(`tikv-jemallocator`, `mimalloc`) or tune glibc with `GLIBC_TUNABLES`. That
is the application's decision, never this library's.

## Borrowed code

Parts of the engine come from other MIT and Apache-2.0 projects. See
[NOTICE](NOTICE).
