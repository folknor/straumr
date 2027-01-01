# straumr-server

**Security review** - We have made no attempt at formal verification
(machine-checked proofs in Lean, for example). The code has never been
independently audited and never will be. We do rudimentary fuzzing with
fuzzers in this repository.

A pure-Rust HTTP server built on the sans-IO core of `straumr-http-core`. The
small server speaks HTTP/1.1, the `web` layer HTTP/1.1 and optionally HTTP/2.
The default build gives you a small blocking callback server.
Optional features add the `web` application layer (`router::Router`, streaming bodies,
middleware, SSE, and upgrades on plain threads or Tokio), TLS, request/response
formats, static files, compression, and a loopback test stub.

## Moving away from elliptic curves

**What is on its way out.** On 2026-12-30 ODNI, ONCD, NSA, CISA and NIST urged a move to
post-quantum cryptography on an accelerated timeline for prime-field curves other than P-384
and P-521. NIST deprecates P-256 and Ed25519 now and disallows new protection with
them after 2027-12-31. X25519 is not named. We read NIST's rules as already excluding it
where it stands alone, and as allowing it beside ML-KEM. P-384 is an interim choice:
NIST deprecates it after 2028-12-31 and plans a general ban on quantum-vulnerable
public-key algorithms after 2032-12-31.

**What we do by default.** The public TLS profiles prefer X25519MLKEM768, then
SecP384r1MLKEM1024, then P-384. A server accepts no other key exchange. A client also offers
X25519 and P-256 alone, last, because some public servers still have nothing better.
`ClientPolicy::public().no_256_bit_key_exchange()` turns those two off. In our tests
of 2026-12-31 that cost access to github.com, ghcr.io and directory.peppol.eu.

**What is not protected.** Traffic recorded today can be read later if it went over a
curve without ML-KEM and that curve falls. No update repairs that. `hybrid_only()` requires
ML-KEM. It costs the same three hosts, TLS 1.2, and every other peer without a hybrid.
Neither setting changes signatures: both public profiles still accept
P-256 there. Private authentication defaults to P-384. Choose ML-DSA for new private trust
anchors needed beyond 2028. See [transition dates and primary sources](https://github.com/folknor/straumr/blob/main/docs/crypto-transition.md).

## Features

All features are off by default. `json`, `form`, `multipart`, `extract`,
`files`, and `compression` each enable `web`.

| Feature | Adds |
|---|---|
| `h2` | Enables `web` and adds HTTP/2 over TLS or by prior knowledge |
| `web` | `web::App` and `router::Router`, with blocking and async handlers, and `web::blocking::Server` on plain threads |
| `tokio` | Tokio driver support; enable `web` as well for `web::runtime::Server` |
| `tls` | HTTPS over `straumr-tls` on any listener given a `tls::Acceptor` |
| `json` | Read JSON requests and send JSON replies |
| `form` | Decode URL-encoded forms and query strings |
| `multipart` | Read multipart form uploads |
| `extract` | Typed arguments for the handlers of `web` |
| `files` | Static files with byte ranges and precompressed variants |
| `compression` | gzip and zstd responses |
| `stub` | Loopback test server with expectations and transport faults (delays, cut-offs, resets) |

The error types follow the readers. `FieldError` comes with `web`, `BodyFormat` and
`DeclarationError` with `json`, `form` or `multipart`, and `ContentError` and `Format` with any
of these or `extract`. `JsonPosition` needs `json`, and `MultipartLimit` and
`MultipartProblem` need `multipart`. So do the variants of `BodyError` that hold them.

## A small blocking server

With default features, the handler inspects the request head and decides whether
to respond immediately or collect the body:

```rust,no_run
use straumr_server::{ReceiveError, Response, blocking::{Config, Decision, Server}};

fn main() -> std::io::Result<()> {
    let server = Server::bind("127.0.0.1:8080", Config::default())?;
    server.serve(|head| {
        if head.method_str() != "POST" {
            return Decision::Respond(Response::new(straumr_server::FinalStatus::METHOD_NOT_ALLOWED).header("allow", "POST"));
        }
        Decision::ReadBody(|body: Result<Vec<u8>, ReceiveError>| match body {
            Ok(bytes) => Response::new(straumr_server::FinalStatus::OK).body(bytes),
            // Preserve the status and fields of the body error.
            Err(error) => error.response(),
        })
    })?;
    Ok(())
}
```

`Config` groups transport settings (`transport`), HTTP policy
(`exchange`), listener limits (`admission`), host retries (`retries`), and body collection limits
(`collection_limit` and `body_timeout`). With `serve_with_context(monitoring, handler)` a handler can
give its work to other threads and wait for the answer, with `reply_channel` and
`Context::wait`. Pass `Monitoring::Off` or, with `exchange.keep_alive` off,
`Monitoring::Disconnect(Disconnect::default())` to end that wait when the client
leaves. Check the choice before binding with `Config::validate_context(monitoring)`.
Listeners share `Admission` (256 active
connections and 16 queued by default). Call `shutdown_handle()` before serving
to stop a blocking listener from another thread. Throughout this crate, a
timeout of `Timeout::Off` disables that limit. To drive a connection of your
own, use `blocking::serve_connection` or `web::serve_connection`.

When wrapping a `blocking::Stream`, forward the operation's `Bounds` intact.
Use `capped` for a shorter wait that keeps the driver's clock and deadline.
Forward `has_left` and `write_policy` too. A `WritePolicy::Paced` stream needs
`write_paced` so the transport counts bytes on the wire once per write.

## Web application on threads

With `web`, a connection holds a thread only while it has work. Between
requests, idle keep-alive connections wait on the OS readiness poller (epoll,
kqueue, or `poll`). An async handler that waits for something has no thread
either, and is dropped if the connection's time or the drain time ends first, or
with `OnDisconnect::EndRequest` if its client leaves.

```rust,no_run
use std::{fs, io, net::TcpListener, sync::atomic::{AtomicU64, Ordering}};
use straumr_server::{BodyLimit, Response, web::{App, Request, blocking::Server, headers}};

fn upload(req: Request) -> io::Result<Response> {
    // Each has a name of its own until it is whole, so one that breaks off replaces nothing.
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let part = format!("upload.{}.part", NEXT.fetch_add(1, Ordering::Relaxed));
    let received = fs::File::create(&part)
        .and_then(|mut file| io::copy(&mut req.body().blocking(), &mut file))
        .and_then(|size| fs::rename(&part, "upload").map(|()| size));
    if received.is_err() {
        let _ = fs::remove_file(&part);
    }
    let size = received?;
    Ok(Response::text(straumr_server::FinalStatus::OK, &format!("{size} bytes\n")))
}

fn main() -> io::Result<()> {
    let mut app = App::default();
    app.permissive_cors();
    app.routes.sync_layer(|req, next| {
        if req.head().method_str() == "PUT"
            && let Err(reply) = headers::require_bearer(&req.head(), b"secret")
        {
            return reply;
        }
        next.run(req)
    });
    app.routes.add(straumr_server::Method::GET, "/hello/:name", BodyLimit(0), straumr_server::web::Handler::blocking(|req| {
        Response::text(straumr_server::FinalStatus::OK, req.param("name").unwrap().as_str())
    }));
    app.routes.add(straumr_server::Method::PUT, "/upload", BodyLimit(1 << 30), straumr_server::web::Handler::blocking(upload));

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

- **Handlers and errors:** Handlers and middleware return `Response`, `Reply`, a
  bare `FinalStatus` or `RefusalStatus`, or a `Result` of these. Its error can be one of
  these too, or an `io::Error`, `BodyError`, `NoValue`, `NoPlace` or `NoWorker`. So
  `.ok_or(FinalStatus::NOT_FOUND)?` works in a handler that returns
  `Result<Response, FinalStatus>`, and a check can return `Result<(), Reply>`.
  A `BodyError`, also inside the
  `io::Error` of a failed read, gives its `BodyError::status()`: a 4xx if the
  client is at fault, such as 408 for a slow upload, 413 for one that is too
  large and 415 for one of another type, and otherwise 500. If the system
  had no thread to receive the upload, that is a 503 and a `Refusal`, not an error. Ordinary application I/O errors give 500. If the upload has failed by
  the time a handler answers, its own answer is sent only if that is a buffered
  4xx or 5xx, and otherwise the one for the failure. Middleware can inspect
  returned errors with `Reply::outcome().failure()`, upload failures with
  `Reply::outcome().upload`, and with `Reply::outcome().refusal()` why the server had no room for a
  request, which tells its 503 from one of your own.
- A web route answers QUERY with 400 unless the request has one nonempty
  `Content-Type`, even for an empty body. The layers see the refusal. Check the
  syntax, supported types and consistency with the content in your handler.
  A layer answering directly or a service outside the web app must also
  enforce the required field itself.
- **JSON and forms:** `Request::json`, `Request::form` and `Request::multipart` look at
  the `content-type` and answer another one with 415. They take the body and leave the
  rest of the request, such as its captures. `Multipart::next` gives the parts of
  a form: a small field is read whole with `Part::text` or `Part::collect` under a cap of
  its own, a large one piece by piece with `Part::data`, and one that is dropped is
  passed over. Synchronous handlers have the same with `_blocking` behind the name. For
  senders that get the type wrong there are `Request::json_any_type` and
  `Request::form_any_type`. `ContentError::is_malformed` tells content that breaks its format,
  such as a missing brace, from content that is something else than was asked for.
- **Uploads in a content coding:** The server decodes no request. Content that is
  compressed, or in any other `content-encoding` than `identity`, is answered with 415 and
  `accept-encoding: identity` in place of the handler, behind all layers. A layer can
  decode it before that, bound the output and call `req.replace_content(bytes, None)?`.
  This updates framing and coding while retaining the media type. Even an empty
  upload with a coding needs opt-in. For a
  handler that wants the bytes as they are, such as that of an object store, register the
  route with `.any_content_coding()`. `Request::json` and its kin refuse them there too.
- **Listeners:** Add as many listeners as needed with `tcp`, `tls`, `unix`, and
  `bind_unix`. They share admission and shutdown (`shutdown()` drains within
  `drain_timeout`; `abort()` stops immediately). `request.info().connection.listener`
  identifies which listener accepted the connection.
- **Reply bodies:** Return `Response::text(FinalStatus::OK, "hello")` for text or
  `Reply::reader(FinalStatus::OK, Some(size), file)` for a file. A stream with
  headers starts with `Head::new(status).header(name, value)`. For HEAD or
  304, `Reply::promised(status, size)` gives the length without a source.
  `reply.response()` exposes the head and `reply.body_bytes()` the buffered bytes.
- **Streaming, SSE, and filters:** Stream responses with `Reply::stream`,
  `Reply::chunks`, `Reply::reader`, or `Reply::writer`, and server-sent events
  with `Reply::events`, `Reply::sse`, or `Reply::sse_chunks` (async event
  streams send automatic heartbeats configured by `Config::heartbeat` and
  `Config::silence`). Transform bodies with `Reply::filter_body`. Set
  `Config::on_disconnect` to end a quiet reply or a pending request when its
  client disconnects or, on HTTP/2, cancels it.
- **Limits on concurrency:** `Concurrency::new(parallel).queue(waiting, timeout)` lets so many run at once,
  and so many more wait, for a time you set, before the answer is 503. Give the
  same one to as many routes as should share it: `Handler::collected_bytes` receives
  the upload before the wait, and refuses one before it is sent if there is no
  room to wait, so that no more uploads are in memory than may run and wait.
  Use `Handler::collected` to give the remaining bytes back to a request for
  a typed blocking handler. Its new body keeps the coding and collection caps.
  `Handler::limited` leaves the upload to the handler, and
  `Concurrency::acquire` is for handlers and layers. A request that waits has no
  thread, unless it is behind a `sync_layer`.
- **Compression:** `App::compress` sends the replies of an app with gzip or
  zstd, `Reply::compress` a single one. `Compression` has a minimum length and
  the media types that are worth it, by default all but images other than SVG,
  audio, video and what is compressed already. The predicate sees a checked
  `MediaType`. Missing types pass. Malformed or repeated types skip compression
  when the client accepts identity. A reply with
  `cache-control: no-transform`, a coding other than identity, a `last-modified` or a digest stays as it
  is, and so does one with a strong `etag`, which stands for these very bytes. A single weak
  one (`W/"..."`) is no obstacle: it says that the forms are equivalent, and the compressed form
  keeps it. Say `no-transform` on pages that have a secret beside
  something reflected from the request. A small buffered reply is compressed ahead of
  its head and keeps a length, or is sent as it is if it would get no shorter. A
  live stream gives what it has when it flushes or pauses, compressed or not. It
  keeps an encoder until it ends: 250 KiB for gzip, and more than a MiB for zstd. For
  another encoder there are
  `Reply::filter_body` and `web::coding::ranked`. A client that sends no
  `accept-encoding` gets the plain form, and only what `files::Embedded` has in no
  plain form is sent to it compressed.

### Routes of a module, and layers for some of them

`app.routes.layer(..)` covers everything that the app answers, except for the preflights of
`permissive_cors`. What the server answers without the app, such as a malformed head, meets no
layer. The page of `Routes::layer` lists these answers and the events that tell of them. `Routes` are a set of routes with
layers of its own, which a module makes and `Routes::mount` adds below a prefix. Sets
can be mounted in sets. `Routes::add` and `Routes::try_add` return the `Route`, for a layer around
that one alone:

```rust
use straumr_server::{BodyLimit, FinalStatus, Method, Response};
use straumr_server::web::{App, NoValue, Request, Routes, headers};

struct Tenant(String);

fn orders() -> Routes {
    let mut routes = Routes::default();
    routes.sync_layer(|mut req, next| {
        if let Err(reply) = headers::require_bearer(&req.head(), b"secret") {
            return reply;
        }
        req.values.insert(Tenant("acme".into()));
        next.run(req)
    });
    // The root of the set is the prefix itself: /customers/7/orders.
    routes.add(Method::GET, "/", BodyLimit(0), straumr_server::web::Handler::blocking(|req| {
        let tenant = req.value::<Tenant>()?;
        let customer = req.param("customer").unwrap();
        Ok::<_, NoValue>(Response::text(
            FinalStatus::OK,
            &format!("{} {}", tenant.0, customer.as_str()),
        ))
    }));
    routes
}

# fn main() -> std::io::Result<()> {
let mut app = App::default();
app.routes.add(Method::GET, "/health", BodyLimit(0), straumr_server::web::Handler::blocking(|_| Response::new(FinalStatus::OK)));
app.routes.mount("/customers/:customer/orders", orders());

let request = Request::build(Method::GET, "/customers/7/orders").header("host", "localhost");
assert_eq!(app.call_blocking(request.body("")?).response().status(), 401);
# Ok(())
# }
```

- **Credentials:** `headers::require_bearer` answers everything but the one right token with 401
  and a challenge, a malformed or repeated `Authorization` included. `headers::bearer` and
  `headers::basic` are for tokens and accounts that you look up. They tell a field that is
  missing from one that is refused, compare in constant time with `Bearer::matches` and
  `Basic::password_matches`, and show no credential in `Debug`. Put what `expose` gives into no
  reply and no log.
- **Order:** the layers of the app run first, then those of the sets from the outermost
  to the innermost, then those of the route. In each of these the first registered
  runs first, and it covers routes registered before and after it. (In axum the last
  one added runs first.)
- **Requests without a route:** an unknown path gets 404 and a known one without this
  method 405 with `allow`. The layers of the app see both, and those of sets and
  routes see neither, so they do not hide which paths there are.
- **Values:** `Request::values` holds one value of each type for the layers and the
  handler to come, `Reply::with_value` one for the layers around the reply. A missing
  one is the error `NoValue`, which becomes a 500 with `?`.
- **Slashes at the end:** `/news` and `/news/` are two paths, unless
  `app.rewrite_path(|path| path.trim_end_matches('/').into())` makes them one. It comes before
  the routes and all layers, and they and the handler see the new path. There is no redirect.
- **Bytes of an upload:** `req.watch(watcher)` in a layer has a `BodyWatch` see them as
  they are read, to count or to hash them. `Reply::filter_body` does it for replies.

### Handlers with typed arguments

With the `extract` feature, `typed` makes a handler out of an async function whose arguments
say what it needs, and `typed_blocking` one out of a plain function. Both go wherever a
handler goes, on `App` and `Routes`:

```rust
# #[cfg(all(feature = "extract", feature = "json", feature = "form"))] {
use std::sync::Arc;
use straumr_server::{BodyError, BodyLimit, FinalStatus, Method, web::App};
use straumr_server::web::extract::{Json, Path, Query, State, typed};

struct Names(Vec<String>);
type Page = Query<std::collections::HashMap<String, usize>>;

async fn list(State(names): State<Arc<Names>>, Query(page): Page) -> Json<Vec<String>> {
    let from = page.get("from").copied().unwrap_or(0);
    Json(names.0.iter().skip(from).cloned().collect())
}
async fn rename(Path(id): Path<u64>, name: Result<Json<String>, BodyError>) -> FinalStatus {
    match name {
        Ok(Json(name)) if id > 0 && !name.is_empty() => FinalStatus::NO_CONTENT,
        // Its own answer to JSON that is none, or that is something else.
        _ => FinalStatus::CONFLICT,
    }
}
let names = Arc::new(Names(vec!["Kari".into()]));
let mut app = App::default();
app.routes.add(Method::GET, "/names", BodyLimit(0), straumr_server::web::Handler::future(typed(&names, list)));
app.routes.add(Method::PUT, "/names/:id", BodyLimit(4096), straumr_server::web::Handler::future(typed(&(), rename)));
# }
```

- **Arguments:** `State`, `Path`, `Query`, `Extension` for a value of a layer, the head,
  `ContextInfo` and `Peer`, and as the last one `Json`, `Form`, `Multipart`, `Body` or the
  whole `Request`. For your own implement `FromRequestParts`, or `FromRequest` for one that
  takes the body. (The names are those of axum. `FromRequestParts` gets a `Parts`, whose
  `values` are the extensions.)
- **Failures:** the arguments are made from left to right, and the first that fails answers
  with its `Rejection`. `Result<Json<T>, BodyError>` as an argument hands the failure to the
  handler. A body that is declared to be longer than the limit of the route never gets
  there: that 413 is for a layer to change.
- **`Json` as a reply** is a 200 with this content.

### Without a connection

A test or a tool asks the app in the same process. `Request::build` refuses
what a server would refuse to read, `App::call_blocking` needs no async runtime,
and `Reply::write_to` runs the body on the calling thread:

```rust
use straumr_server::{BodyLimit, FinalStatus, Method, Response, web::{App, Request}};

# fn main() -> std::io::Result<()> {
let mut app = App::default();
app.routes.add(Method::GET, "/hello/:name", BodyLimit(0), straumr_server::web::Handler::blocking(|req| {
    Response::text(FinalStatus::OK, req.param("name").unwrap().as_str())
}));
let request = Request::build(Method::GET, "/hello/you").header("host", "localhost").body("")?;
let reply = app.call_blocking(request);
assert_eq!(reply.response().status(), 200);
let mut body = Vec::new();
reply.write_to(&mut body)?;
assert_eq!(body, b"you");
# Ok(())
# }
```

`Reply::into_blocking_reader` is an `io::Read` for whoever has to pull the bytes.
Async code has `App::call` and `Reply::into_reader`. `App::exchange` takes and
returns the bytes of whole HTTP messages.

## Async with Tokio

With `web` and `tokio`, the same `App` runs on Tokio tasks. `Handler::future` wraps
async handlers, while `Handler::blocking` and `sync_layer` offload to worker
threads bounded by `App::max_workers`. Pass one or more TCP listeners to
`Server::tcp`, or mixed `runtime::Listener` values to `Server::serve`.

```rust,no_run
use straumr_server::{BodyLimit, Response, web::{App, runtime::Server}};

# async fn run(stop: tokio::sync::oneshot::Receiver<()>) -> std::io::Result<()> {
let mut app = App::default();
app.routes.add(straumr_server::Method::GET, "/hello/:name", BodyLimit(0), straumr_server::web::Handler::future(|req| async move {
    Response::text(straumr_server::FinalStatus::OK, req.param("name").unwrap().as_str())
}));
let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
Server::new(app).tcp(listener, async { stop.await.unwrap() }).await?;
# Ok(())
# }
```

## TLS

With `tls`, create an `Identity` and pass an `Acceptor` to any server (including
`with_tls` on the small blocking server):

```rust,no_run
use std::net::TcpListener;
use straumr_server::{BodyLimit, Response, tls::{Acceptor, Identity}};
use straumr_server::web::{App, blocking::Server, runtime};

# async fn run(listener: tokio::net::TcpListener, stop: impl Future<Output = ()>) -> std::io::Result<()> {
let identity = Identity::self_signed_loopback(&["localhost"])?;
print!("{}", identity.certificate_pem());
let acceptor = Acceptor::new(identity)?;

let mut app = App::default();
app.routes.add(straumr_server::Method::GET, "/", BodyLimit(0), straumr_server::web::Handler::blocking(|_| Response::text(straumr_server::FinalStatus::OK, "hello\n")));

// Threads. Plain HTTP and HTTPS side by side.
let server = Server::new(app)
    .tcp(TcpListener::bind("127.0.0.1:8080")?)
    .tls(TcpListener::bind("127.0.0.1:8443")?, acceptor.clone());
let app = server.app.clone();
std::thread::spawn(move || server.serve());

// Tokio.
let mut server = runtime::Server::new(App::default());
server.app = app;
server.tls(listener, acceptor, stop).await?;
# Ok(())
# }
```

With `h2` the web servers offer HTTP/2 there, see below. Use `Identity::from_pem(chain, key)` for real certificates and
`acceptor.set_identity(identity)` to reload them while running. An `Identity` is that
of `straumr-tls`, so its key can also be in a device. `set_identity` takes a `ServerIdentity`
with a stapled response too. To renew a staple, or the CRLs and roots for client
certificates, take an `acceptor.snapshot()` first and hand the changed
configuration to `acceptor.replace`, which refuses it if somebody else has
changed the acceptor meanwhile. Without such a replacement,
Construction and replacement report `AcceptorError` for invalid settings, TLS
configuration errors and manual signing errors.

`Acceptor::private` restricts connections to TLS 1.3 with `SecP384r1MLKEM1024`
and P-384 certificates (matching `straumr_tls::tls::ClientPolicy::private()`, and
public clients can connect after a retry),
and `Acceptor::with_config` accepts a custom `ServerConfig` for client
certificates or custom policies. Handlers read negotiated TLS details from
`request.info().tls` or `Context::tls()`.

## HTTP/2 and gRPC

Enable the `h2` feature for this section. Both web servers then prefer `h2` over `http/1.1` in TLS 1.3. On TLS 1.2
they offer only `http/1.1`. A client that omits ALPN gets HTTP/1.1. If it sends
an ALPN list, the handshake needs a common protocol. For example, a client
offering only `h2` cannot connect over TLS 1.2.

With `Acceptor::with_config`, HTTP/2 needs `h2` in the ALPN list of the
`ServerConfig`, and still TLS 1.3. List the protocols in server preference
order. An empty list (the `ServerConfig` default) offers only `http/1.1`. A
nonempty list must include `http/1.1`.

Both versions use the same routes, middleware and handlers. Set `Config::http2`
to `None` to disable HTTP/2, or change its limits with the `try_*` setters of
`Http2`, such as `try_max_concurrent_streams` for the requests that one
connection may have open. Behind a proxy that speaks cleartext
HTTP/2 to the server, turn on `Http2::prior_knowledge`. For a stream of your
own, `web::runtime::serve_connection` takes what a `web::runtime::Opening` makes of it: `accept_tls`
offers HTTP/2 if both the configuration and the acceptor allow it, `foreign_tls` is for a handshake by another
stack, and `cleartext` for the rest. The hook of `Server::tcp_with` gets such an opening
for each connection. `web::serve_connection` speaks only HTTP/1.1.

On HTTP/2, synchronous handlers, layers and body sources run on worker threads,
on `web::blocking::Server` too. `App::max_workers` bounds them, but for the body of a reply
that was given `Workers` of its own, and a request that finds no free worker gets 503.

On HTTP/2 a handler can read on in the request while its reply is being sent, and
`Reply::trailers` says how it went behind the last byte. That is what a gRPC
service needs. Its framing and messages are for a crate of your choice, or your
own code:

```rust
use futures_lite::{AsyncReadExt, stream};
use straumr_server::{BodyLimit, FinalStatus, Method, Head, web::{App, Reply, Trailers}};

let mut app = App::default();
app.routes.add(Method::POST, "/echo.Echo/Talk", BodyLimit(1 << 30), straumr_server::web::Handler::future(|req| async move {
    let head = Head::new(FinalStatus::OK).header("content-type", "application/grpc");
    let messages = stream::unfold(req.body(), |mut body| async move {
        let mut block = vec![0; 8192];
        match body.read(&mut block).await {
            Ok(0) => None,
            Ok(n) => Some((Ok(block[..n].to_vec()), body)),
            Err(error) => Some((Err(error), body)),
        }
    });
    Reply::chunks(head, None, messages)
        .trailers(async { Ok(Trailers::new().field("grpc-status", "0")) })
}));
```

This example needs HTTP/2. On HTTP/1.1 nothing more can be read of the request
body once the app has returned its reply. If a read fails in the example, the
stream is reset and the client gets no trailers. A reply that is known to have
no body ends with its headers and drops its trailers. If a call fails before its
first message, answer without a body and put `grpc-status` among the headers.

On success, the blocking and Tokio servers return a `DrainReport`. Its `reason()` tells
why the drain ended. Its `survivors()` counts the connections still present
at that instant, before the runtime can cancel lingering work.

A server whose last listener has failed drains its connections too, and then returns that error.
`ServeFailure::of` finds both in it, for either server: `drain` is the report, and `error` what ended the
accepting, with a `ListenerError` as its payload. An error from before the server began to serve has no
`ServeFailure`:

```rust,no_run
use straumr_server::{WithCauses, web::blocking::{ServeFailure, Server}};

# fn run(server: Server) {
match server.serve() {
    Ok(drain) => println!("{:?}, {} left", drain.reason(), drain.survivors()),
    Err(error) => match ServeFailure::of(&error) {
        Some(failure) => eprintln!("{}, {} left", WithCauses(&failure.error), failure.drain.survivors()),
        None => eprintln!("{}", WithCauses(&error)),
    },
}
# }
```

Graceful shutdown tells HTTP/2 clients to stop sending new requests and gives
existing requests up to the drain timeout to finish. There are no upgrades on
HTTP/2. A WebSocket client uses HTTP/1.1 on the same listener.

## WebSocket

Use `straumr_ws::AcceptPolicy::upgrade` to validate the handshake and build the
`101` response. For browser-facing servers, set both `with_endpoint` (plain or
TLS) and `with_hosts`.

Use `app.routes.require_upgrade(UpgradeKind::Session, &[UpgradeKind::Takeover])`
to require either form of threaded upgrade. Import `UpgradeKind` from
`straumr_server`. Each declaration needs one supported alternative. Server
validation and single-connection setup check the whole app, including
mounted routes and layers. Declare any requirements of a dynamically called
app on the outer app. In-process exchanges can inspect replies directly.
The driver still checks the actual handoff and protocol at request time.

On `web::blocking::Server`, `Reply::takeover` runs the upgraded session on the
connection's thread, while `Reply::session` parks idle sessions on the OS
poller. The timers of a blocking WebSocket run in a session that took over, with no timeout set
on its stream, and `ws.shutdown()` ends both. On Tokio, `Reply::takeover_tokio` awaits the session in the connection's task, on
every listener (await `up.info.stop.stopped()` for a stop). So each route has a session of its
own, and what it captures is dropped if the upgrade never comes about:

```rust,no_run
use straumr_server::{BodyLimit, web::{App, Reply, runtime::Server}};
use straumr_ws::{AcceptPolicy, Endpoint, Transport, tokio::WebSocket};

# async fn run(listener: tokio::net::TcpListener, stop: impl Future<Output = ()>) -> std::io::Result<()> {
let mut app = App::default();
app.routes.add(straumr_server::Method::GET, "/ws", BodyLimit(0), straumr_server::web::Handler::future(|req| async move {
    let policy = AcceptPolicy::new().with_endpoint(Endpoint::Known(Transport::Plain));
    let Some(wire) = req.http1() else {
        return straumr_server::Response::new(straumr_server::FinalStatus::BAD_REQUEST).into();
    };
    let (head, connection) = match policy.upgrade(&wire, req.info().connection.id) {
        Ok(upgrade) => upgrade.into_parts(),
        Err(refused) => return refused.response().into(),
    };
    Reply::takeover_tokio(head, |up| async move {
        let mut ws = WebSocket::from_upgraded(up.stream, &up.leftover, connection).map_err(std::io::Error::other)?;
        while let Some(Ok(message)) = ws.recv().await {
            if message.as_text().is_some() && ws.send(message).await.is_err() {
                break;
            }
        }
        Ok(())
    })
}));
Server::new(app).tcp(listener, stop).await?;
# Ok(())
# }
```

## Events and errors

Every listener accepts a bounded `SyncSender<ListenerEvent>` via `with_events`
to report rejected connections, failures (with `Phase` and `FailureCause`), panics, and
requests that the web server had no worker, place, stream or thread for, without blocking the server.
It also hears what the server listens on, that the system cannot accept or wait for sockets and that it
can again, which connections had to make room, that
the server stops, and how many connections were left when it had drained. The `id` of a connection is
unique in the process, whichever server it is from.
`stats()` of the shutdown handle, or of the Tokio server, gives a `ServerStats` with
`rejected`, `refused` and `dropped_events`, and with `connections`: how many are open now, and how many of
those are idle. Each event the server cannot send because
the channel is full or the receiver has been dropped adds one to `dropped_events`, and the
diagnostics warn of a channel that is full. Settings that
cannot be used are found before anybody is served, and `InvalidSetting::of` has the reason. Each error's
`Display` describes its own layer, and `WithCauses` prints it with every cause behind it:

```rust,no_run
use std::{net::TcpListener, sync::mpsc};
use straumr_server::{FailureCause, ListenerEvent, WithCauses, web::{App, blocking::Server}};

# fn main() -> std::io::Result<()> {
let (tx, events) = mpsc::sync_channel(64);
let server = Server::new(App::default())
    .tcp(TcpListener::bind("127.0.0.1:8080")?)
    .with_events(tx);
std::thread::spawn(move || {
    // Ends with the server. Printing such an error is up to you: its text is
    // whatever the application or a library of its put there, line breaks included.
    for event in events {
        if let ListenerEvent::Failure { info, phase, cause: FailureCause::Application, error, .. } = event {
            eprintln!("connection {:?}, {phase:?}: {}", info.id, WithCauses(&*error));
        }
    }
});
server.serve()?;
# Ok(())
# }
```

Single-connection drivers (`serve_connection`) return a `ConnectionError`. For the rest
`blocking::serve_connection` takes an `EventSink`, and those of `web` and `web::runtime` take
`web::Resources`, which also has the threads for synchronous work.

## Stopping

Every web request has a `StopToken` in `ContextInfo::stop`. Async code
awaits `stopped()` on any executor, and synchronous code sleeps in
`ContextInfo::wait_stop`. A blocking server exposes its token through
`ShutdownHandle::token()`. You can use a `StopSource` of your own for the
shutdown future of a Tokio server.

For a stream you drive yourself, pass the token from `StopSource::token()` in
`blocking::Config::stop` for the callback driver or `web::ContextInfo::stop` for
either web driver. A stop lets claimed requests finish, including their uploads.
On HTTP/1.1 it ends a wait for a head, even a partial one, and prevents the
driver from taking another request even if it is buffered. On a blocking stream
`TransportConfig::read_slice` bounds the wait between checks for a stop.

## Guides

- [Timeouts and errors](https://github.com/folknor/straumr/blob/main/docs/timeouts-and-errors.md):
  every timeout and its default, and the server's events
- [TLS trust](https://github.com/folknor/straumr/blob/main/docs/tls-trust.md):
  also for client certificates
- [Security](https://github.com/folknor/straumr/blob/main/docs/security.md)

## License and borrowed code

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).

Parts of this crate are adapted from MIT-licensed projects (`serve-net`,
`web-net`, `net-io`, `rama`, and `compress-lib`). See [NOTICE](NOTICE).
