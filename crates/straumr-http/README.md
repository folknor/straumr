# straumr-http

**Security review** - We have made no attempt at formal verification
(machine-checked proofs in Lean, for example). The code has never been
independently audited and never will be. We do rudimentary fuzzing with
fuzzers in this repository.

Pure-Rust pooled HTTP/1.1 and HTTP/2 client built on `straumr-http-core` and
`straumr-dial`, with blocking and optional Tokio drivers.

The default client speaks HTTP/1.1 over plain TCP or authenticated TLS. Set
`Config::protocol` to `ProtocolPolicy::NegotiateHttp2OverTls` to offer HTTP/2 to
`https` servers via ALPN, with HTTP/1.1 fallback. It speaks
HTTP/1.1 to `http` servers, so one client can talk to both.
Neither driver consults proxy settings (pair with `straumr-proxy` for that), and
neither makes a request again unless `Config::replay` or `RequestBuilder::replay` asks for it.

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

## Quick start

Blocking request with default features:

```rust,no_run
#[cfg(feature = "blocking")]
fn download() -> straumr_http::Result<()> {
    use straumr_http::{BlockingClient, Request};
    let client = BlockingClient::default();
    let mut response = client.send(Request::get("https://example.com/archive").build()?)?;
    if response.status.is_success() {
        std::io::copy(&mut response, &mut std::io::stdout())?;
    }
    Ok(())
}
```

Start a `RequestBuilder` with `Request::builder` or `Request::get`, or on a client
with `get`, `post` or `request`. Inspect the request with `so_far`. The first
mistake stops further changes and comes out of `build` or the client's builder
method `send`. Use `into_builder` to change a finished request, for example to
add a signature.

```rust,no_run
#[cfg(feature = "blocking")]
fn upload(client: &straumr_http::BlockingClient) -> straumr_http::Result<()> {
    use straumr_http::{Body, Multipart};
    let form = Multipart::new()
        .text("title", "Notes")
        .part("file", Some("notes.txt"), "text/plain", Body::bytes("text"));
    client
        .post("https://example.com/files")
        .bearer("token")
        .multipart(form)
        .send()?;
    Ok(())
}
```

Async HTTP/2 request with `tokio` and `h2` (requires a Tokio runtime
with IO and time drivers enabled):

```rust,no_run
# #[cfg(all(feature = "tokio", feature = "h2"))]
async fn fetch() -> straumr_http::Result<()> {
    use straumr_http::{Client, Config, Method, ProtocolPolicy, Request};
    let client = Client::try_tokio(Config {
        protocol: ProtocolPolicy::NegotiateHttp2OverTls,
        ..Config::default()
    })?;
    let request = Request::builder(Method::POST, "https://example.com/events")
        .json(&["one", "two"]).build()?;
    let mut response = client.send(request).await?;
    while let Some(chunk) = response.chunk().await? {
        println!("{} bytes", chunk.len());
    }
    Ok(())
}
```

## Features

| Feature | Default | What it enables |
| --- | --- | --- |
| `h2` | yes | HTTP/2 policies, ALPN, connection engine and stream errors |
| `blocking` | yes | Blocking driver. Adds `BlockingClient`, `BlockingResponse`, and `Body::reader` |
| `webpki-roots` | yes | Bundled Mozilla root certificates |
| `public-suffix` | yes | Wildcard certificates do not match names directly under a public suffix (such as `co.uk`) |
| `tokio` | no | Tokio driver. Adds `Client::try_tokio`, and `Body::tokio` |
| `native-roots` | no | System root bundle and certificate directories on Unix (elsewhere, only `SSL_CERT_FILE` / `SSL_CERT_DIR`; does not read the Windows certificate store) |
| `system-trust` | no | `straumr_tls::tls::Trust::system`, for `TlsPolicy::with_trust` (OS verification on Windows and macOS, installed root bundle elsewhere) |

For a Tokio-only client, disable default features and enable
`tokio`, `public-suffix`, and the root feature(s) you need.
Add `h2` for HTTP/2. For a blocking HTTP/1.1 client with the usual trust settings,
disable defaults and select `blocking`, `webpki-roots` and `public-suffix`.
Either driver includes the pooled client, builders, JSON, forms, multipart,
decompression and `resume`. The connectors, sockets, lookups and the TLS policy are those of
`straumr-dial`, which this crate exports whole: `straumr_http::straumr_dial` has `Connector`,
`Direct`, `Unix`, `TlsPolicy`, `DialOptions` and the rest, and needs no dependency of its own. The
sans-IO protocol engines live in `straumr-http-core`.

## Configuration and TLS

Pass the narrowed client policy to `TlsPolicy::with_client_policy`.
With HTTP/2 and TLS 1.2, `no_256_bit_key_exchange()` substitutes P-384
for the P-256 required by RFC 9113 section 9.2.2. The client still requires
`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`.

Limit constructors, protocol setters and address insertion return an
`InvalidSetting` for invalid input. A failed update leaves the old setting
in place. Client construction checks combinations such as a loopback name
pinned to a remote address under `SchemePolicy::HttpsOrLoopback`.
`Config::validate` runs those checks without building a client.

```rust
# fn settings() -> Result<(), Box<dyn std::error::Error>> {
use straumr_http::{Config, ConnectionsPerHost, RequestFields};

let mut cfg = Config::default();
cfg.max_connections_per_host = ConnectionsPerHost::new(4)?;
cfg.limits.request_fields = RequestFields(128);
# #[cfg(feature = "h2")]
cfg.limits.h2_streams(straumr_http::StreamCount(8))?;
cfg.addresses.insert("localhost", "127.0.0.1:8080".parse()?)?;
# Ok(())
# }
```

- **TLS roots and policy**: Enabled root features combine across the dependency
  graph. Without any root source, the default `TlsPolicy` fails every TLS
  connection with `ErrorKind::TlsSetup` before dialing. For a fixed trust store,
  build a `RootCertStore` of `straumr_http::straumr_dial::straumr_pki` and set `Config::connector` to
  `straumr_base::Shared::new(Arc::new(Direct(TlsPolicy::with_trust(Trust::roots(roots)?))))`. Use
  `TlsPolicy::with_client_policy` (for example `ClientPolicy::private()`),
  another `straumr_tls::tls::Trust`, or `TlsPolicy::custom` for further control.
- **Transports and proxies**: `Direct` handles TCP and TLS, `Tcp` handles plain
  HTTP only, and on Unix `Unix::new(path)?` prepares an absolute Unix socket path.
  For HTTP/SOCKS/PAC proxy support, pass `straumr-proxy`'s `HttpConnector` in
  `Config::connector`. Use separate clients for different trust or proxy
  policies.
- **Timeouts and clocks**: `Config` sets `connect_timeout`, `head_timeout`,
  `idle_timeout`, `total_timeout`, `continue_timeout`, and `ping_timeout` on
  `Config::clock` (OS clock for blocking, runtime clock for Tokio). Setting any
  timeout to `Timeout::Off` disables it without arming a timer, and there is no
  other way to say so. Those that cannot be zero take a `Timeout<NonZeroDuration>`. Pass a caller
  deadline with `BlockingClient::send_within` or `Client::send_within` on Tokio.
  For Tokio, call `Driver::Tokio.try_clock()` in the same runtime and handle a missing timer driver or share an explicit clock.
- **Threads for blocking calls**: Every name lookup by the system and every load of the
  roots of a default `TlsPolicy` runs on a thread of its own, `straumr-offload`, with either
  driver and whatever features other crates enable. So neither needs a thread of Tokio's
  blocking pool, and a runtime can be dropped while the system still looks a name up. The limits are
  `DialOptions::dns` (by default 16 lookups for all clients together) and 16 loads for the
  process. A call that has begun counts until the system returns, also after a timeout:
  nothing can interrupt it, and if all 16 loads hang, no other policy can load. Tokio's
  paused test clock does not stand still for these calls. Set `Config::dial.resolver` in such a test.
- `Body::reader`, with the `blocking` feature, starts a dedicated `straumr-read`
  thread on first read under either driver. If the thread cannot start, the request
  fails with `LocalKind::ReaderThread` and the OS error. By default all clients share
  64 active readers and 1,024 waiting registrations. Excess reads fail with
  `LocalKind::ReaderAdmission` and `QuotaExceeded`. Use `Body::reader_on` with a
  shared `ReaderService` to set both limits. A read that blocks keeps its thread and
  its place even after cancellation.
- Each blocking connection runs on a system thread with the default stack,
  including idle pooled connections, and those that stay for a second beyond
  `IdlePool::max_per_host`. With reuse disabled each new connection
  starts a thread. The default connection limit is 256 per client.

## Streaming, pooling, and policy

- **HTTP versions**: `ProtocolPolicy::Http2PriorKnowledgeOnHttp` negotiates over TLS
  as well, and speaks HTTP/2 without asking to every `http` server the client gets
  to, by a redirect too. Use it only if every one of them accepts that on its
  `http` port.
  `Response::protocol` is what was spoken.
- **Pooling**: Clone a client to share its connection pool. Set
  `Config::idle_pool` to `None` to disable connection reuse. A Tokio connection
  is reused only from the runtime that opened it. Requests that wait for a place
  on an HTTP/2 connection get one in the order in which they came. One whose
  future is not polled when its turn comes loses it to the next after a moment.
  The same goes for the turn to dial, of which there is one at a time where the
  connection could be shared. A dial that others wait for goes on without its
  caller: if that one does not poll it when it could go on, a task on the Tokio
  runtime does, and the connection is for whoever is there first. A request that comes
  after a change of network does not wait for a dial from before it, and has nothing of
  its failure. If the limits leave no room for a second dial, it does wait for the first one to
  end, and then uses a connection that there is or asks for room again.
- **Idle connections**: `IdlePool::max_per_host` is how many an origin keeps. Those beyond that
  stay for a second, for the next of several requests at once. Bursts that come closer than
  that can keep more connections open for as long as they go on.
- **No queue for connections**: A request that needs one more connection than
  `Config::max_connections_per_host` or `ClientLimits::connections` allows fails at once with
  `ErrorKind::PoolFull`. That attempt has sent nothing, though one before it, or a request that was redirected, can have. A connection is free only when somebody has read its
  response to the end or dropped it, which can be the caller that would wait. To have requests wait in line, put a semaphore with as
  many permits in front of the client, and hold a permit until the body has been read. With several origins,
  redirects or HTTP/2 the number of permits is an estimate, so be ready for `PoolFull` all the same.
- **Connections that are gone**: A server can close an idle connection just as a
  request starts on it. With `Config::replay` (or `RequestBuilder::replay`) set to
  `Replay::StaleConnection` the client makes such a request again, once and on a newer
  connection, if the body is replayable and no part of an answer has arrived.
  The method must be idempotent or the client must know the request was unprocessed.
  The server may already have acted on an idempotent request.
  `Response::lost_attempts` tells of it. The default is to report the failure.
- **Streaming responses**: Read a response through EOF to observe framing and
  decoder errors and return its slot to the pool. Dropping an unfinished
  HTTP/1.1 response retires its connection; HTTP/2 cancels the stream. Use
  `chunk_into` to reuse a buffer when streaming.
  When following a same-origin redirect with pooling enabled, the client can
  spend up to 10 ms of the total timeout per hop finishing a persistent HTTP/1
  body of known length up to 8 KiB and within the wire limit. A stall or body
  error gives up the connection and the redirect still proceeds if time remains.
- **Limits**: `Config::wire_limit` caps encoded input, `Config::decoded_limit`
  (overridable per request with `RequestBuilder::decoded_limit`) caps decoded bytes,
  and `ClientLimits::buffered_body` (default 32 MiB) caps the buffering helpers
  (`bytes`, `text`, `json`). `Config::limits` configures request, response,
  pool, and HTTP/2 limits. `Config::dial.dns` limits the lookups.
- **Compression**: Automatic decoding (`Config::decode`, default `true`) handles
  complete responses with a single supported coding (`gzip`, `br`, `zstd`).
  The zstd decoder accepts windows up to 16 MiB and has no external dictionary.
  Like the C decoder of the zstd project, it accepts some Huffman-coded literals
  whose streams do not end exactly where RFC 8878 (4.2.2) requires.
  `HEAD`, `205`, partial responses, range requests, and stacked or unknown
  codings are passed through unchanged.
- **Redirects and schemes**: Redirects default to `Redirect::Manual`.
  `Redirect::Follow` strips credentials and custom headers across origins; a
  redirect that cannot be followed is returned with `Response::redirect_refused`.
  A redirect that preserves the body requires a byte source. A reader is
  single-use even when its declared length is zero. Across origins the
  preserved body must also be empty and the method safe. A redirect
  rewritten to GET can cross origins. A cross-origin GET drops `Range`
  along with other fields outside the forwarding list.
  Use `SchemePolicy::HttpsOnly` or `SchemePolicy::HttpsOrLoopback` to restrict
  cleartext HTTP. The latter always uses direct TCP for loopback HTTP,
  so validation rejects it with the Unix socket connector.
- **Reserved headers**: The client owns framing, hop-by-hop headers, `Host`,
  `Expect`, and `Proxy-Authorization`; supplying them fails with
  `ErrorKind::Invalid` (`ReservedHeader`).
- **Resumable transfers**: The `resume` module provides `download`,
  `download_sized`, `upload`, `drive::probe`, `drive::acknowledged`, and `graph::next_expected` for
  range-based downloads and Drive/Graph-style resumable uploads. Supply
  a `resume::ByteOffset` and, when known, a `resume::CompleteLength`.
  Use `bearer`, `timeout`, `replay` or `header` on the builder, then pass the
  `ResumeRequest` from `build()?` to `send`. The URL, method, body and manual
  redirect policy are fixed. Adding or replacing a pinned header fails at
  build time. A resumed download checks the status, validator, range, coding
  and body length. Empty list elements and any number of identity codings
  leave the bytes unchanged.
- **Lookups and dials**: `Config::dial.resolver`, `DialOptions::dns`,
  `DialOptions::attempt_delay` and `Config::dial.keepalive` reach every connector
  in `Target::context`, with the number that the connection has in the diagnostics. The
  built-in ones and `straumr-proxy`'s go by them. A resolver can select a
  different TCP port for each local dial candidate, including a proxy server.
  The HTTP authority and TLS name stay the same. Local SOCKS destination
  lookups supply only the address for the requested port. Origins, address
  overrides and resolver endpoints must have nonzero ports.
- **Custom connectors**: Implement `Connector` to supply a custom `Transport`.
  The client ends it at the connect timeout. One that wraps another passes the
  target on, and with it the context and the deadline.
  `Target::preferred_protocol` is what to ask for: over TLS the head of the ALPN
  offer, and on `http` what to speak.
  Its `route` is a `TransportRoute`: `Origin` with the negotiated `HttpProtocol` for a
  stream that reaches the origin, or `Forward` with a `ForwardProxy` for a proxy that takes
  requests in absolute form. That one stays with the connection and gives a `ForwardRequest` (and its
  `ForwardExchange`) for each request.
  If the connector hears of changes of the network, return a `RouteSource` with its `RouteChanges` from
  `Connector::routes`. If the way to an origin depends on the path of a request, give that a `Router`
  too (`RouteSource::by_path`). The router sees only the origin and path, without a query or fragment. Requests
  with the same `RouteId` share their connections, and the client remembers the ids of recent paths.
  Call `RouteChanges::advance` when the answers are void, as on another network, and the client asks
  again for each path, and shares no dial from before that with later requests. Open connections stay,
  for the paths that are found to go their way. A connector around another one passes `routes` on.

## Errors

`Error::kind()` classifies failures (`OriginCertificate`, `OriginTls`,
`ProxyCertificate`, `ProxyTls`, `TlsSetup`, `Connect`, `ConnectTimeout`,
`HeadTimeout`, `IdleTimeout`, `TotalTimeout`, `Truncated`, `Limit`, `Local`,
and more). Additional context is available via `origin()`, `stream()`,
`connect_stage()`, `tls()`, and `is_timeout()`.

Match `error.reason()` for the detail. For example, `Reason::Decode` carries
a `DecodeError`, while `Reason::Text` gives the first invalid UTF-8 offset.
`Response::coding` records the decoding decision even after the decoder removes
the encoding and length fields. `BodyCoding::Untouched` explains why the
client passed encoded bytes through.

A resolver reports `straumr_dial::socket::LookupError`. Return `Missing` or an empty list only
for a name known to have no address. Use `Unknown` for an inconclusive lookup
(including a resolver timeout), `Local` for a failure on this host, and
`TooMany` for an oversized answer. Dials and PAC accept at most 64 addresses
before deduplication. An inconclusive lookup gives `DialKind::UnknownName`.

Connectors, routers and forward
hooks return `ConnectResult`. Only the client adds request evidence.
`error.connector()` exposes the connector's reason, including the TLS setup
error or the owner of a timeout. Of the timeouts only `ConnectLimit::Connector` can end a
shared dial for all its waiters. `error.dial()` distinguishes a silent peer
from an unreachable one. `is_timeout()` reports a client or connector limit.
`ran_out()` also includes system and resolver timeouts.
`error.kind().party()` classifies responsibility and `connection_loss()`
distinguishes transport loss, TLS failure, a missed ping and a GOAWAY.

No error kind implies that a request is safe to retry. Check
`Error::unprocessed()` (true only when it is certain nobody acted on the HTTP
request) and `Error::dispatch()` (`NotSent`, `MaybeSent`, `Sent`) to decide
whether to retry. Ask `Error::login_refusal()` as well: a proxy that refused a password refuses it
again, and can lock the account. It tells of that also where the total timeout ran out at the same
time. `Error::lost_attempts()` has the failures behind which the client
itself went on.

Errors produced by this crate omit URLs, header values, and bodies, and `Debug`
on `Request` and `Response` shows up to eight header names and a count of
omitted entries. A sensitive value or a name longer than 64 bytes makes the
name appear as `..`. `Display` describes one
layer. `OperatorError` prints it for a log, with every cause behind it on one short line:

```rust
fn report(error: &straumr_http::Error) {
    eprintln!("{}", straumr_http::OperatorError::new(error));
}
```

`WithCauses` prints the sentences of the whole chain, for whoever may read all of them: an error of
somebody else in it, such as that of a TLS factory, prints whatever its author wrote. [Reading errors](https://github.com/folknor/straumr/blob/main/docs/timeouts-and-errors.md#reading-errors)
says more about that.

## Guides

- [TLS trust](https://github.com/folknor/straumr/blob/main/docs/tls-trust.md):
  choosing roots, and how the features of several crates combine
- [Timeouts and errors](https://github.com/folknor/straumr/blob/main/docs/timeouts-and-errors.md):
  every timeout and its default, and when a request may be sent again
- [Proxy discovery](https://github.com/folknor/straumr/blob/main/docs/proxy-discovery.md)
- [Security](https://github.com/folknor/straumr/blob/main/docs/security.md)

## License

Dual-licensed under `MIT OR Apache-2.0` (`LICENSE-MIT`, `LICENSE-APACHE`).
