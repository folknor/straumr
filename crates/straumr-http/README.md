# straumr-http

The default client speaks HTTP/1.1 over plain TCP or authenticated TLS.
Select `Protocol::Http2` to offer h2 with HTTP/1.1 fallback over TLS or to
use HTTP/2 prior knowledge over plain TCP. Both drivers use `Direct` and
straumr-tls. Neither consults proxy settings or retries requests automatically.

Default features enable the `blocking` driver, `high-level-client`, bundled
Mozilla roots and `public-suffix`, by which a wildcard certificate matches no name
directly under a public suffix such as `co.uk`. For a Tokio-only client, disable default features and enable
`high-level-client` and `tokio`, plus the roots you need. The blocking client
and the synchronous upload reader adapter require `blocking`. Without a driver
there is no client: the engines alone are in straumr-http-core. The
`native-roots` feature adds the root bundle and certificate directories of the
system, and where they give no usable root the default policy fails every TLS
connection. Only Unix systems have them: elsewhere, as on Windows, the feature adds nothing unless `SSL_CERT_FILE` or
`SSL_CERT_DIR` names one. It does not read the Windows certificate store. Without any root source every TLS
connection of the default policy fails as well. Enabled root sources combine across the dependency graph. For a fixed trust policy, build a
`straumr_tls::tls::RootCertStore`, add extra roots with `add_der` or `add_pem`
and set `Config::connector` to `Arc::new(Direct(TlsPolicy::with_roots(roots)))`.
With the `system-trust` feature, `TlsPolicy::with_system_trust` lets the system
decide on Windows and macOS and uses the installed root bundle elsewhere.
`TlsPolicy::with_client_policy` sets which versions, key exchanges and signatures are
permitted: `ClientPolicy::private()` for a server of your own, for example.
`TlsPolicy::with_issuer_policy` sets which keys the authorities above a certificate
may have, for any policy.
`TlsPolicy::custom` supplies the complete config for a name and ALPN offer, with a
`ClientPolicy` of its own, so the two do not go together. Its server name must
match the requested DNS name or IP address, including for a proxy. It may
offer less than it was asked to, and offering more is a setting that cannot be used.
Whatever built the policy, a verifier whose `CertificateVerifier::blocks` is
true runs on the blocking pool, off the executor.

A policy that cannot be used, for example because its roots do not load, fails
with `ErrorKind::TlsSetup`, and the dial it was for is not made. A refusal of the origin's
certificate is `ErrorKind::OriginCertificate`, on direct and tunneled connections,
and any other failure of TLS with the origin is `ErrorKind::OriginTls`, also if it
comes after the handshake: over TLS 1.3 a server that wants another client
certificate says so only then. `ProxyCertificate` and `ProxyTls` are the same for
an `https` proxy. An unexpected end while reading an answer is
`ErrorKind::Truncated`, including when TLS reports the missing close notification.
`Error::tls()` retains the TLS error and whose it is, including the reason and
alert for a refused certificate.

`require_extended_master_secret(false)` lets a policy that permits TLS 1.2
reach servers that predate RFC 7627. The private profile refuses this setting.
The straumr-ws `Dialer::with_tls` and straumr-proxy's
`with_proxy_tls` and `with_origin_tls` take the same policy.
`Tcp` remains available for plain HTTP only. On Unix, `Unix::new(path)` sends
every connection to one Unix socket, such as a local daemon's HTTP API: the
URL's host still goes in `Host`, and the timeouts apply as over TCP. A path that is
empty, too long or has a zero byte in it is `ErrorKind::Invalid`, except that Linux
names sockets outside the file system by a zero byte in front.

```rust,no_run
#[cfg(feature = "blocking")]
fn download() -> straumr_http::Result<()> {
    use straumr_http::{BlockingClient, Request};
    let client = BlockingClient::default();
    let mut response = client.send(Request::get("https://example.com/archive")?)?;
    if response.status.is_success() {
        std::io::copy(&mut response, &mut std::io::stdout())?;
    }
    Ok(())
}
```

Enable the optional `tokio` feature to use the Tokio driver within a runtime
that has its IO and time drivers enabled.

```rust,no_run
# #[cfg(feature = "tokio")]
async fn fetch() -> straumr_http::Result<()> {
    use straumr_http::{Client, Config, Method, Protocol, Request};
    let client = Client::tokio(Config {
        protocol: Protocol::Http2,
        ..Config::default()
    });
    let request = Request::new(Method::POST, "http://localhost/events")?
        .json(&["one", "two"])?;
    let mut response = client.send(request).await?;
    while let Some(chunk) = response.chunk().await? {
        println!("{} bytes", chunk.len());
    }
    Ok(())
}
```

## Streaming and lifetimes

Clone the client to share its pool. A blocking connection has one background
thread. A Tokio connection has one task. Both drive the same HTTP engines.
A Tokio connection is used again only from the runtime its task is in. A
client can be shared by several runtimes, but they do not share connections,
and a runtime that is not run keeps the places of those it has open.
The blocking reader adapter reads ahead on a worker. Dropping an upload
cannot interrupt an arbitrary synchronous read already in progress.
Use an owned, finite reader for a known length, including each multipart
file. The reader must reach EOF at the promised length.

A response implements streaming reads. Keep reading through EOF to observe
framing and decoder errors. A failure of the response is final: every later read gives the same
error, and a byte stream gives it once and ends. Drop the response to abandon the exchange. An unfinished
HTTP/1.1 response retires its connection. HTTP/2 cancels the stream.
Reading a response through EOF gives its place on the connection back at
once. Dropping one unread does the same when it ended with its headers: an
HTTP/1.1 response without a body or with a zero
`Content-Length`, or HTTP/2 headers that carry END_STREAM.
Dropping any other response, or a request that is still being sent, frees its
place at once too, or lets the next request replace the connection. Another
caller can take that place first. With HTTP/2 preferred, requests that can use the same
connection wait for one dial and share its failure. Different runtimes and
paths that the connector routes separately have independent dials. With reuse
disabled every request has its own, and so it does while the pool has a
connection there on which the server chose HTTP/1.1. A request that finds
a free place on a connection takes it and waits for no dial. A timeout
is shared only if the connector says it reached a limit of its own. After
any other timeout the next caller dials within its own time. At the
client-wide cap a new connection waits, within the connect timeout, for
one that is closing, if there is one that nobody else waits for.
Holding an unread response also holds a reservation. The pool opens another
connection on saturation until the per-origin or client-wide cap. At the
origin limit the pool evicts the least recently used eligible origin.
Active connections and pending acquisitions protect an origin from eviction.
Set `Config::idle_pool` to `None` to disable reuse. Each forward-proxy
connection serves one exchange. The `HttpConnectionRetired` diagnostic
records why a connection stopped accepting requests.

`Config::wire_limit` takes `WireBytes` and caps encoded input. The default
decoded ceiling is `Config::body_limit` bytes. Set `Request::decoded_limit`
to `Some(DecodedBytes(n))` to override it across redirects. The `bytes`,
`text` and `json` helpers also enforce `ClientLimits::buffered_body`
(`BufferedBytes`, default 32 MiB) on the bytes they collect. Streaming
callers can reuse a buffer with `chunk_into`.

`Config::limits` sets request, response and connection limits.
`BlockingClient::try_new` and `Client::try_tokio` report invalid settings at
construction, each named by the `InvalidSetting` in the error's source. That
covers the limits of both protocols, whichever is selected. The convenience
constructors panic on invalid settings.
`Config::resolver` supplies DNS for built-in direct connections with no
pinned address. Its errors are `socket::DialError`, which `DialError::lookup` makes of
an `io::Error`. Routed connectors can supply their own DNS policy.
Direct connections use `ClientLimits::attempt_delay` (250 ms by default)
between address attempts. OS lookups share 16 permits by default. Assign
a `socket::DnsPool` to `ClientLimits::dns` to give clients a separate budget.

The connect timeout includes pool admission, DNS, route setup and TLS, also
for a request that finds a connection in the pool.
The head timer starts at dispatch, and no progress starts it again. Set
`Request::head_timeout` for long uploads. Idle time counts during upload and
response body transfer, pausing while the application has buffered bytes. The
total deadline covers the redirect chain and reads. Once it has passed, it is
reported before any other timeout, and no success counts. The continue timer permits upload when a peer ignores the
expectation.

A process or a runtime that stands still can find the head, idle or ping
timeout over while the peer's answer lies in the socket. So before one of them
ends a request, the connection does the work that is ready, up to a fixed
amount. An answer that came late, but before the client got to look, is taken.
Meanwhile a request past its head timeout reads no more of its body unless a
successful answer is found, and no request starts on a connection whose ping is
overdue. The total deadline has no such allowance.

Every one of these can be `Duration::MAX`, which turns it off and arms no
timer. What the timer would have done then never happens: with
`continue_timeout` off an upload waits for the peer's answer until one of the
other limits ends the request, with `attempt_delay` off the next address is tried only when one fails,
and with `ping_timeout` off an unanswered HTTP/2 ping is never followed by
another. Any other value is a limit, however large.

All of them run on `Config::clock`. Without one that is the operating system's
clock for the blocking client, and that of the runtime for the Tokio client.

`BlockingClient::send_within` also ends a request at a `Cutoff` its caller
already has, on that same clock, the reading of the body included. A Tokio
caller runs all of that, from `send` to the last read, inside `Cutoff::race`
instead.

The HTTP/2 control budget counts window updates and limits accumulated credit.
Very long quiet sessions with frequent peer pings can reach the limit.
The default HTTP/2 stream cap is 32. Set `ClientLimits::h2_streams` to raise
or lower it, subject to the peer's limit. The initial `h2_stream_window`
and `h2_connection_window` default to 65,535 bytes and 8 MiB. Adaptive
growth targets the measured bandwidth-delay product up to 16 MiB. An
unread response can hold up to its grown window in memory.

A server can finish its response before the upload. Check
`Response::upload_complete()` to see whether the transport accepted the body.
An early success with missing upload bytes preserves the response status and
reports `UploadCutShort` at body end. Only the server can confirm persistence.
A server that gives its final answer instead of the 100 that the client asked for
does not get the body any more, even if the wait for the 100 was over, unless
some of it was already on its way.
A server can also answer and close while the request is still being written.
After a failed write the client therefore still reads what the transport has
ready, and an answer found there counts. Some systems discard it when the server
resets the connection.
Both clients treat a 204 as empty even when the peer sends a single valid
Content-Length, including a nonzero value. Transfer-Encoding on 204 and
conflicting framing fields are rejected by the protocol engines.

## Policy

Use `SchemePolicy::HttpsOnly` to prohibit cleartext. With `SchemePolicy::HttpsOrLoopback`, cleartext
is limited to direct loopback IPs (including IPv4-mapped loopback),
`localhost` and names below it, with an optional trailing dot. Localhost
names use IPv4 and IPv6 loopback without DNS unless pinned.
That exception bypasses custom connectors and resolvers and rejects nonlocal
overrides.

The client owns framing, hop-by-hop fields, Host, Expect and
Proxy-Authorization. Supplying one of these headers fails admission with
`ErrorKind::Invalid`. Its error source is a `ReservedHeader` describing the
field's role. For most other requests that cannot be sent it is an
`InvalidRequest`, which says what of them breaks which rule.

Redirects default to manual. Follow mode strips credentials and custom headers
across origins. A redirect with a `Location` that it does not follow is returned
as the response, with the reason in `Response::redirect_refused`: following would replay a stream
or send a body to another origin, leave HTTPS, or go past the number of redirects
allowed, the `Location` is no usable URL, or the client's own policy refuses the
request it asks for. One without `Location` is an ordinary response, without a
reason, as is every redirect in manual mode.
`retry_after` takes the caller's clock.

Set `Request::never_index_target` when the URL is itself a credential, such as
a signed download URL. Over HTTP/2 the path, the query and the authority are
then sent as never-indexed literals, which this request adds to no compression
table and which a proxy has to forward the same way. The setting follows
redirects. It does not hide the URL from anyone.

The `Debug` output of a request or a response has the names of its headers and no
values, since any of them can hold a token or a signed URL.

`Response::handshake` has what the TLS handshake with the origin settled: the version,
the cipher suite, the group of the key exchange and whether it took a second hello. It
is `None` for `http`.

Classify failures with `Error::kind()`, which says what happened, also behind a
redirect. For a failed request, `origin()`
identifies the failing hop without credentials, path or query. On HTTP/2,
`stream()` identifies the stream once assigned, including on body errors.
`is_timeout()` is true for each of the client's own time limits.
`Limit` names the limit after its setting, and `Local` is a failure of this host.
`Local(LocalKind::Socket)` is a lookup or a dial that is known to have failed for a
socket or a lookup of this host's, and `Connect` any other. With the built-in connectors
the cause chain includes a `socket::DialError`, which tells a refusal from silence
and from a host that has no route. Through straumr-proxy, the chain first
passes through `straumr_proxy::ConnectError`. `connect_stage()` says what a request without a connection was doing, also
when it ran out of time: waiting in the pool, looking up the host or a proxy, dialling,
setting up TLS, or something in a connector. A total timeout that came with another failure
has that as its source.

The message of an error is about that error alone. The cause is in `source()`:

```rust
fn report(error: &straumr_http::Error) -> String {
    let mut text = error.to_string();
    let mut next = std::error::Error::source(error);
    while let Some(cause) = next {
        text.push_str(&format!(": {cause}"));
        next = cause.source();
    }
    text
}
```

An error made by this crate quotes no URL, header or body, nor what a parser said of
one: a `DecodeError`, `InvalidJson` or `ResumeError` has the position and the
rule. A cause that somebody else made, such as the body's reader, a TLS factory or
a resolver, can quote anything. It is in `source()`, and `Debug` leaves it out.
A connector that knows its own errors to be harmless attaches them with
`Error::with_plain_source`.

As a reader a response gives an `io::Error` with the client's error as its payload,
which `?` turns back. Reading on after it gives the same failure, so its kind is
never `TimedOut`: a timeout is `ConnectionAborted`, and an answer that was cut off
`UnexpectedEof`.

No kind says whether to retry. `Error::unprocessed()` is true if it is certain
that nobody acted on the HTTP request: it could not be made, nothing of it was sent,
or an HTTP/2 server promised, by `REFUSED_STREAM` or a `GOAWAY`, that it did nothing with it.
It is never true after a response, an interim one and a redirect included. False
also means that it is not known, so treat the request as potentially processed.
It says nothing about what came before the request, such as a login at a proxy,
nor whether a second attempt would do better, nor whether the body can be had
again. It is about one request, or one call to send with its redirects: if the second
request of an operation could not be made, that says nothing about the first.

`Error::dispatch()` is the transport progress. `NotSent` rules out writes of the
HTTP request, though a TLS handshake, a `CONNECT` or a proxy login may have gone
out. `MaybeSent` covers partial writes and uncertainty, including queued HTTP/2
headers that can still be written. `Sent` means the transport accepted the whole
request, including framing. After a redirect it is the furthest that any request
of the call came. `connection_reused()` tells whether an earlier request had
begun on the connection.

Every error of `send` and `send_within` and of a `Response` has a `dispatch()`. So has
every error of making a request, with the methods of `Request` and `Multipart` or with
`resume`: it is `NotSent`, and `unprocessed()` is true. A function that makes a request
and sends it, with `?` on both, can therefore judge the one error it gets.

`None` says nothing either way, so do not take it for `NotSent`. The settings of a
client have it, `Error::new`, and `resume::acknowledged` and `resume::next_expected`,
which read the answer to a request that was sent. An `io::Error` from elsewhere that `?`
turns into this type, for example from the file a response is copied to, has the kind `Io`,
no progress, and the `io::Error` as its source. So has one that carries an `Error` that is
`unprocessed()`. No response gives that as a reader, so it is about another request than
the one that was answered. Look for it in the source.

Automatic decoding applies to complete responses with a single supported
coding. If HTTP framing ends cleanly before the first encoded byte, the body
is empty. Once any encoded byte arrives, the decoder requires a complete
stream. Both cases still require complete HTTP framing.

HEAD, 205 and partial responses, range requests and unknown or stacked
codings keep their original headers and bytes. Range requests default to
identity encoding. Each redirect recalculates the policy for its next hop.

`resume::download` sends an identity range with a strong validator and
requires a matching 206, ETag, Content-Range and byte count.
Setting `If-Range` manually leaves response handling to you, including
a possible 200 with the entire representation.
Pass the complete URL including signed query parameters. Changing it after
construction invalidates the request, which is `Invalid`; `Resume` is always about
the server's answer. Prefer `resume::download_sized` to
also pin the original total length. Stage bytes until EOF confirms the size. On a resume
error do not append further. Start over if the representation changed.
For uploads pass a reader restricted to one chunk to `resume::upload`.
Use the server's acknowledged offset after each attempt, with
`resume::probe` for a Drive-style status query or `resume::next_expected`
for Graph. Never advance on the basis of local read progress.

## Integration

`straumr_http_core::ClientConn` and `straumr_http_core::h2::conn::ClientConn` are the sans-IO protocol engines.
A custom `Connector` establishes the route and returns a `Transport` with an
origin stream implementing futures-io and the negotiated protocol. If that stream
runs TLS itself, `Transport::tls_peer` says with whom, or its TLS errors are only
`Transport`, and `Transport::origin_handshake` is what `Response::handshake` gives. `Target::origin_session` builds the session for an `https` origin, best
before anything is dialled, and `OriginSession::open` runs its handshake.
`Error::from_dial` makes the error of a failed lookup or dial.
`Error::from_tls` makes the error of a TLS stream. Use it where that TLS runs, never
around a factory, which can fail with the error of another connection.
HTTP and WebSocket drivers call `Connector::connect_until`, which ends the
attempt at `Target::deadline`. That is a `Cutoff`, a deadline with the clock
it is judged by. A connector with a limit of its own adds it with `Cutoff::cap`, so
that one clock judges both, and is told which of them ends first. If that is its
own, `Limit::Added`, it marks the timeout with `Error::of_own_limit`, and then that counts
for the other requests too that wait for the same dial. One that used up all the time
until the target's deadline is marked with `Error::of_deadline`.

A connection to a proxy that forwards has a `ForwardProxy` in `Transport::forward` and
carries one request in absolute form. `authorize` consumes it and gives the
`Proxy-Authorization` value, if any, and a `ForwardExchange`. If it fails, nothing may be
sent: `None` for the value is a request that is meant to go without a login, never a
failure. The exchange is asked before each write of the head, and what is left of that is not
sent once the final response has come. What counts as gone out is what `Transport::io`
took, and not what waits in a buffer in front of it. None of the head may go out once
the exchange has ended, from such a buffer either. A driver of your own drops either one as soon as it gives up the request, since other connections can wait for
the same login, and uses the connection for nothing else.

The exchange hears of the final response with how much of the request's head had gone
out when that began. Only an answer to all of it says anything about the credentials
that were in it.

Use separate clients for different trust or proxy policies. Address
overrides affect dialing only. The URL retains the logical authority.
