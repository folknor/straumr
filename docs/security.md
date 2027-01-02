# Security

This document is for people deciding whether to adopt the `straumr` crates or
reviewing their security. Version `0.0.1` is the first release.

**There has been no outside security audit** of any crate in this workspace, and
there will be none.

Certificate validation rules, trust roots, pinning, revocation, and verifier
opt-outs are covered in [TLS trust and certificates](tls-trust.md) and are not
repeated here.

## Scope: what the stack does and leaves out

All crates in the workspace are pure Rust. No C or C++ compiler runs during the
build, and no crate wraps a C library (`deny.toml` and `scripts/check_deps.py`
enforce this against every lockfile, permitting only pure-Rust OS bindings such
as `windows-sys` and `linux-raw-sys`).

### `straumr-crypto`, `straumr-pki` and `straumr-tls`

`straumr-crypto` has the primitives and the formats of keys, and says what a key
can do. It decides nothing about what is allowed: it computes SHA-1, for one, and
takes smaller RSA keys than TLS does. `straumr-pki` stands on it with the certificates and the policies for signatures and
issuers, and connects to nobody. `straumr-tls` stands on both and holds the policy of a connection.

`straumr-tls` implements TLS 1.2 and TLS 1.3 for both clients and servers. It delegates X.509 path
validation to `straumr-pki` and provides a sans-IO core with blocking, `tokio`, and `futures-io`
drivers.

- **Included:** AEAD cipher suites only (`AES-128-GCM`, `AES-256-GCM`,
  `ChaCha20-Poly1305`), ECDHE (`P-384`, `X25519`, `P-256`) and hybrid
  post-quantum key exchange (`X25519MLKEM768`, `SecP384r1MLKEM1024`),
  RSA (>= 2048 bits) and ECDSA (`P-256`, `P-384`; `P-521` in certificate chains
  only), and opt-in ML-DSA (`ML-DSA-44`, `-65`, `-87`) for private TLS 1.3
  deployments.
- **Deliberately left out:** TLS 1.0 and 1.1, CBC/RC4/3DES/static-RSA/FFDHE
  suites, TLS 1.2 renegotiation, session resumption, pre-shared keys (PSKs),
  0-RTT early data, raw public keys, and Ed25519 certificates. Every connection
  performs a full handshake. Clients verify the server certificate afresh
  unless configured with a [verification opt-out](tls-trust.md). Servers
  do not request a client certificate by default, even with `ServerPolicy::private()`.
  Use `ServerConfigBuilder::client_auth` with `ClientAuth::new(roots, ClientAuthMode::Required)?`
  to require one. With `ClientAuthMode::Optional`, the server verifies a certificate if
  supplied and accepts clients that send none.

See [HANDSHAKE.md](../crates/straumr-tls/HANDSHAKE.md) for the exact
negotiation rules, key exchange behavior, private profiles, and record-layer
limits.

### The rest of the stack

- **`straumr-http-core` and `straumr-http`:** sans-IO HTTP/1.1 and HTTP/2
  engines and a pooled client. A request is made again by the client only if
  `Config::replay` or `RequestBuilder::replay` asks for it, and then once at most, as is
  each redirect that it follows. `straumr-http` does not read proxy settings on
  its own (pair with `straumr-proxy` when proxies are needed).
- **`straumr-server`:** HTTP/1.1 server and optional web layer, whose servers
  speak HTTP/2 as well with the feature `h2`. The web layer supports neither server push nor extended
  `CONNECT`. The HTTP/2 server engine of `straumr-http-core`, used by itself,
  accepts extended `CONNECT` if `h2::conn::ServerConfig::connect_protocol` is on.
- **`straumr-ws`:** RFC 6455 WebSocket client and server. WebSocket extensions,
  including compression (`permessage-deflate`), are not implemented.
- **`straumr-proxy`:** proxy discovery, `NO_PROXY` matching, HTTP `CONNECT`,
  SOCKS4/4a/5/5h, TLS to `https` proxies, Basic/Digest/NTLM/SSPI proxy
  authentication, and PAC evaluation (native on Windows/macOS, opt-in portable interpreter
  elsewhere).
- **`straumr-ssh` and `straumr-sftp`** provide one authenticated SSH subsystem and an SFTP version 3 client. `over_ssh` authenticates the named
  server through `straumr-ssh` on a caller-connected stream.
- **`straumr-host`** owns timers, waits, socket options, DNS, thread creation and child supervision.
- **`straumr-diagnostics`** provides opt-in structured event reporting. Diagnostic events carry typed fields
  only (connection IDs, stages, counts, error kinds) and omit peer-provided
  text, credentials, URLs, paths, bodies, and raw errors.
- **`straumr-base`:** the rule for what `Debug` shows of an error that somebody else
  made, the wiping of memory, Base64, the calendar, deadlines, clock traits and other code that every crate shares. It has no dependencies by default.
  Its optional `entropy` feature draws OS randomness through `getrandom`.

## Secure defaults and policies

- **TLS policies (`straumr-tls`):** start from `ClientPolicy::public()` /
  `ServerPolicy::public()` for general peers or `private()` / `private_with()`
  when you control both ends (`private()` requires TLS 1.3, key exchange with
  `SecP384r1MLKEM1024`, and P-384 authentication). Both public policies
  allow both hybrids (see [the transition guide](crypto-transition.md)). To use
  `X25519MLKEM768` or ML-DSA in a private profile, choose `private_with()`. Settings must stay within the chosen profile.
  Repeated calls to `issuers` use the last rule. TLS 1.2 requires Extended
  Master Secret (EMS) by default. Failed connections erase their secrets,
  and transport EOF without
  `close_notify` is reported as truncation (`Error::Truncated`). A
  client configuration cannot be made without saying whom it trusts (see
  [tls-trust.md](tls-trust.md)). [Key logging](tls-trust.md#key-logs) is off
  by default. Enabling `key_log` gives the sink secrets that can decrypt
  recorded traffic. Wiping connection state leaves those copies untouched.
- **HTTP parsing, redirects, and limits (`straumr-http-core`, `straumr-http`):**
  client and server share the same HTTP/1.1 grammar and framing rules so
  smuggling shapes are rejected identically. For HTTP/2 see
  [below](#http2-negotiation-and-limits). Redirects default to
  `Redirect::Manual`. `Redirect::Follow` refuses `https` to non-`https`
  downgrades, refuses cross-origin request bodies unless rewritten, and strips
  credentials and custom headers across origins. Only values of `Accept`,
  `Accept-Language`, `Accept-Encoding`, and `User-Agent` that are not marked
  sensitive can carry over. A redirect that keeps the method, as 307 and 308 do, is followed to another
  origin only if the method is safe. So a `DELETE` never reaches a server that it was not
  addressed to, least of all without the `If-Match` that it was sent with. One that turns the
  request into a `GET` is followed. `SchemePolicy` can
  [restrict cleartext](#known-trade-offs). The client limits response body bytes before content
  decoding (`Config::wire_limit`) and after it (`Config::decoded_limit`) to
  2 GiB each by default. `RequestBuilder::decoded_limit` overrides the latter.
  Helpers that buffer a body collect no more than
  `ClientLimits::buffered_body` (32 MiB default). Errors
  and `Debug` output omit URLs, header values, and bodies.
- **HTTP server (`straumr-server`):** listeners share `Admission` limits (256
  concurrent connections, 16 queued, 10 s handshake timeout, 5 s admission
  timeout, 2 s head grace, 30 s drain timeout by default), and routes declare a
  `BodyLimit`. The layers of a mounted set of routes or of a single route run only for a
  request that matches one of these. An unknown path is answered with 404 and a
  known one without the method with 405, ahead of any check in such a layer, so a client
  without credentials can find out which paths there are. A check that is to come
  before that belongs in `app.routes.layer(..)`. The server gives a few answers without any
  layer, such as that to a malformed head, and tells its listener of them.
  The server decodes no request, and content in a coding, such as gzip, does not reach a
  handler: behind the layers of its route it is answered with 415. A handler that is to
  have the encoded bytes says so with `Route::any_content_coding`. The `BodyLimit` of
  the route holds for the encoded input, and again for a body that a layer puts in its place.
  A layer that decodes has to bound its output while it makes it. With
  `App::rewrite_path` the routes, all layers and the handler go by the new path alone. An
  app that is called by another one rewrites it again, after the checks of the first.
  CORS is off by default (`permissive_cors` is opt-in). No layer sees a preflight that
  it answers.
  Compression is too. Once an app has turned it on with `App::compress`, the
  length of a reply can give away a secret that is in it beside input an
  attacker chooses (BREACH), so such a route has to say
  `cache-control: no-transform`.
  `Acceptor::private` applies the private TLS 1.3 profile. Unix socket binding
  refuses non-socket paths, including symlinks.
- **WebSocket (`straumr-ws`):** By default, `AcceptPolicy` accepts a missing
  `Origin`. When present, its host and port must match `Host`. The default
  `Endpoint::BehindProxy` uses the origin scheme's default port when `Host`
  omits the port and skips the scheme check. For example, a page at
  `http://a.example` can open `wss://a.example` with `Host: a.example`.
  Browser-facing servers should restrict hosts with `with_hosts` and set
  `with_endpoint(Endpoint::Known(Transport::Tls))` for public `wss` or
  `Endpoint::Known(Transport::Plain)` for public `ws` to check the scheme.
  `Limits` default to 16 MiB per message and a 32 MiB output buffer. The first is for
  incoming messages. An incoming frame may be as large as a message unless `try_with_max_frame`
  says otherwise. Outgoing messages are split into frames with at most 1 MiB
  of payload by default (`try_with_send_frame`). A server that reads the opening request itself
  takes 16 KiB of it, and a client 64 KiB of response heads. An incomplete message times out after 60 s
  (`Keepalive::DEFAULT_MESSAGE_TIMEOUT`), and the wait for the peer's Close after
  5 s (`Keepalive::DEFAULT_CLOSE_TIMEOUT`). `wss://` fails closed before dialing if no trust roots are
  configured.
- **Proxies (`straumr-proxy`):** malformed proxy environment variables or
  settings fail the targets they cover instead of silently going direct.
  `HTTP_PROXY` is ignored when `REQUEST_METHOD` is set (CGI). Neither holds for a
  `ureq` agent, also not for one of `straumr-tls`: `ureq` reads the variables
  [by its own rule](proxy-discovery.md#ureq-reads-the-variables-by-its-own-rule). `LoginPolicy` for
  Negotiate/NTLM is empty by default and requires explicit opt-in
  (`allow_plain_http`) before authenticating over plain HTTP outside a literal
  loopback address. Reuse a `ProxyConnector` or its clones across retries.
  They [remember refused passwords](proxy-discovery.md#remembered-refusals)
  per proxy address and credentials until cleared. A new connector starts
  with an empty table. The table excludes custom `Proxy-Authorization`
  headers and SOCKS4/4a usernames. Proxy credentials are never forwarded
  to the origin or printed in errors or `Debug`.
- **SSH and SFTP** require a frozen trust store and explicit login plan.
  [Opening an SFTP connection](../crates/straumr-sftp/README.md#connecting)
  shows both file import and a direct pin.

### SSH host identity

The application connects the transport, including any tunnel, and supplies
the intended server separately. SSH reads no default files, configuration,
agent or credentials, runs no command and asks no questions. SSH removes one pair
of outer brackets if present. The resulting host must be 1 to 253 bytes long.
It formats IP literals canonically and lowercases names made of ASCII letters, digits, dots,
hyphens and underscores. The lookup token is
`name` for port 22 and `[name]:port` otherwise. **Another port never
falls back to the bare name**, including for revocations. List each port
or revoke a key everywhere with `Scope::any()`.

`known_hosts` supports comma-separated patterns, `*`, `?`, line-local
negation and hashed names. Globs match the complete token, so `*` can
cover all ports while `[*]:22` covers only port 22. HMAC-SHA1 is used
only to match hashed names. Import consumes the store on failure because
a skipped line could have revoked an earlier grant. Check the line and
reason in `ImportError`. The cumulative limits include skipped lines
(8 MiB, 65,536 lines, 65,536 patterns). Inspect `HostStore::records`
for the disposition and source of each entry.

An unsupported plain key, certificate or `@cert-authority` grants
nothing. An unknown ordinary key still needs valid Base64 and a matching
embedded type. An unknown revoked type fails the import. Revocation
of a recognized certificate covers its subject key. Matching revocations
win across files, encodings and signature algorithms. Without a usable
pin SSH fails before sending identification. Only compatible host
schemes are offered. A match in the store proves no possession by itself.
The exchange also verifies the signature before releasing evidence of the
key, canonical SHA-256 fingerprint and matching entry. Login belongs to
that connection alone. Renewal requires a fresh proof with the same key.
Server key announcements never update the snapshot. Apply a new trust
policy by reconnecting.

### SSH transport and login

The client implements a narrower suite than RFC 4253 requires. There is
no switch to accept a server missing either strict key exchange
(`kex-strict-s-v00@openssh.com`) or `mlkem768x25519-sha256`. The hybrid
protects the key exchange. Authentication remains classical. Both host
and login keys are plain ECDSA P-384 or RSA (3072-16384 bits). Host key preference
is P-384, RSA with SHA-512, then RSA with SHA-256. Login follows the
credential order, preferring SHA-512 to SHA-256 for each RSA identity. No Ed25519, P-256,
SHA-1 signatures, composite signatures or host certificates. The key blob
for both RSA schemes uses `ssh-rsa`. Each direction independently selects
OpenSSH AES-128-GCM then AES-256-GCM, without compression or a separate MAC.

- The client identifies itself as `SSH-2.0-straumr`. It accepts 2.0 and
  compatibility version 1.99, including LF alone for 1.99. Limits include
  terminators. The identification fits 255 bytes and the preceding text
  fits 1,023 lines of up to 8 KiB each, 64 KiB in total.
- The first binary packet must be KEXINIT or a disconnect. Strict ordering
  excludes even DEBUG and IGNORE during initial exchange. A wrong guess
  costs one discarded packet. The hybrid concatenates ML-KEM then X25519
  (1,216 bytes out, 1,120 back), rejects an all-zero curve result and
  encodes the SHA-256 digest of the two secrets in that order as an SSH
  string for the transcript and derivation. The first exchange hash
  remains the session identifier.
- GCM authenticates the clear length and protects a body aligned to 16
  bytes with a 16-byte tag. Each direction switches separately at NEWKEYS,
  resetting its packet sequence and byte count. Its invocation counter
  starts at the low 64 bits of the IV. Renewal starts at 1 GiB in either
  direction, one hour or the reserve of 64 counter increments. Exhaustion
  ends the connection. Each service direction pauses between its KEXINIT
  and NEWKEYS. A sealed packet never changes during a crossing renewal.
- The initial offer includes `ext-info-c`. EXT_INFO may follow the first
  NEWKEYS or immediately precede login success. The later list replaces
  the earlier one. Unknown message numbers outside strict initial exchange
  receive UNIMPLEMENTED with the packet sequence. Known messages in the
  wrong state end the connection. Login-specific numbers depend on the
  pending attempt.
- The application prepares one UTF-8 user and one to six ordered credentials.
  After a refusal the latest method list filters remaining attempts.
  A key credited as a partial success is skipped. `NoCredentials` expressly
  requests the unadvertised method `none`. A successful reply must follow a
  sent request. The client cannot tell whether the server actually checked
  a submitted credential. Password changes and keyboard-interactive login
  are unsupported. Banners, stderr and peer diagnostics are untrusted.
- The client signs directly. Without `server-sig-algs` it tries RSA only
  with SHA-512. An external signer receives the verified destination,
  scheme and full signing input. One operation belongs to one attempt,
  continues across renewals and is dropped on termination. The client
  checks the result before sending. Signer failure ends login.

### SSH progress and SFTP delivery

Neither SSH driver works in the background. A blocking application
must call the driver to advance the connection. Advance the same clock across both
protocols. A parked exchange can expire. An overdue renewal begins before
new application output on resumption. The blocking transport must honor
its bounded I/O contract. A signer must progress independently of a blocked
caller. Blocking retries pending signatures within 10 ms, while Tokio
uses the registered waker. The SSH handshake, login through subsystem
acceptance and each renewal have separate caps of 30, 60 and 30 seconds.
An earlier application deadline wins. The SFTP connection budget starts
at connected handoff and covers VERSION and any initial limits query. Renewal and diagnostic
traffic do not count as SFTP progress.

One session channel requests only `sftp`, even at zero initial credit.
Data waits for acceptance and credit. The 2 MiB receive window covers
data and stderr together. Return credit once for consumed bytes. Channel
data packets are limited to 32 KiB, SSH packet length to 256 KiB, queued
control replies to 32 and 64 KiB together, banners to 16 KiB total and
the retained stderr tail to 16 KiB. Control replies can move without
channel credit. The client refuses extra channels and unsupported requests
in order, replying only when requested and suppressing channel replies
after sending close. Half-closes, exit evidence, both closes and the final
flush are separate observations.

The [SSH drivers](../crates/straumr-ssh/README.md#driving-the-connection)
and the SFTP adapter share the following rules.

- Before a write the packet ledger records how many channel bytes could
  arrive if the offer includes the end of the tag. Even a write that
  never returns may have delivered those bytes. Only a count through the
  tag settles them. Known non-delivery settles zero. Unknown delivery,
  including unwind, ends the offer permanently. Short writes retain the
  exact suffix. Control packets settle no SFTP bytes.
- Capture the read mark at the raw read. The first wire byte determines
  the packet mark through buffering, decryption and partial consumption.
  A fragmented SFTP reply is judged by its own first byte. A later write
  cannot legitimize an early reply. Drain buffered replies before reporting
  failure. Transport truncation differs from channel EOF, and EOF within
  an SFTP frame cannot complete the frame.

### HTTP/2 negotiation and limits
See the [HTTP/2 engine defaults](timeouts-and-errors.md#straumr-http-core) for the limits shared by both roles.

The `h2` feature is on by default in `straumr-http` and off in `straumr-server`.
Without it the client offers and the server accepts only `http/1.1` in ALPN, and a server configuration
naming `h2` is rejected. An HTTP/2 preface gets a 505 and the end of the connection, and nothing behind it is read as HTTP/1.1. The
checks and limits of HTTP/1.1 are the same in both builds. With it the web listeners enable HTTP/2 by default. Set
`web::Config::http2` to `None` to disable it. The blocking helper
`web::serve_connection` always speaks HTTP/1.1.

- **Built-in TLS listeners** select `h2` by ALPN only on TLS 1.3.
  `Acceptor::new` and `Acceptor::private` prefer `h2` over `http/1.1` while HTTP/2 is on.
  `Acceptor::with_config` follows the configured order. An empty list means
  HTTP/1.1 only. A nonempty list must include `http/1.1` and may also include
  `h2`.
- **Cleartext listeners** accept HTTP/2 only with `Http2::prior_knowledge`. This is off by
  default. Enable it only for trusted peers or proxies. It never overrides a TLS handshake.
- **The hook of `tcp_with`, and a stream of your own** in `web::runtime::serve_connection`,
  go through a `web::runtime::Opening`, which says how the stream is secured.
  `Opening::accept_tls` is the built-in handshake. `Opening::foreign_tls` is for one that
  somebody else has made, and takes what ALPN selected there. The server refuses a protocol that
  it does not offer, and knows nothing more of that handshake: whoever hands over a
  connection on HTTP/2 vouches for what RFC 9113 section 9.2 asks of TLS. `Opening::cleartext`
  is for the rest, and there prior knowledge applies. Do not use it for a stream on which TLS was
  negotiated: the server believes it.
- **The scheme that a request names** (`:scheme` in HTTP/2, an absolute target in HTTP/1.1)
  is the client's word, and the server compares it with nothing. A proxy that ends TLS
  forwards `https` requests in clear text, and one that adds TLS forwards `http` requests
  over it. So do not take the scheme for proof that a client came over TLS. The handler
  finds that of an HTTP/2 request in `Request::http2_scheme`, and what is known of the
  connection itself in `ContextInfo::tls`. That has the handshakes of this server alone, and is
  empty for foreign TLS as for cleartext. If no proxy stands before the server and it does
  all TLS itself, a layer can refuse a request where the two disagree.
- **The pooled client** (`straumr-http`) speaks HTTP/1.1 by default. With
  `ProtocolPolicy::NegotiateHttp2OverTls` it offers `h2` and `http/1.1` by ALPN over
  TLS, and still speaks HTTP/1.1 over cleartext. Only
  `ProtocolPolicy::Http2PriorKnowledgeOnHttp` also has it speak HTTP/2 without
  negotiation over cleartext, to every `http` server that it gets to.

The limits below keep a peer from using up memory or processing time. The web
server takes them from the setters on `Http2`. Those with a range begin with `try_`
and return an `InvalidLimit` for a value outside it. To see the effective settings,
call `http2.limits(config.exchange.limits)`. The server sets `max_output`,
`auto_release`, `connect_protocol` and `message_limits` itself. The client has settings for some of them in `ClientLimits`, and uses the same
defaults for the others.

- **Request heads:** the web server holds a request to the same limits over both
  versions of HTTP, those of `ExchangeConfig::limits`: by default 8 KiB for the
  request line, 16 KiB for all header lines and 100 of them, and 8 KiB for one.
  A request over HTTP/2 is measured by the lines it would take in HTTP/1.1, where
  several `cookie` fields are one, and the answer is the same `414` or `431`. It goes by
  `ExchangeConfig::head_errors` and has the headers of `App::permissive_cors` in
  both. Trailers are held to the limits for trailers. The connection goes on.
- **Header lists:** a decoded header list, counting 32 bytes for each field beside
  its name and value, may take 64 KiB on the client
  (`ClientLimits::h2_response_header_list_size`), and informational responses to
  one request no more than that together. On the server the limit
  (`max_header_list_size`) is as large as the limits above need, about 39 KiB
  by default, unless you set a lower one. Three things can take a request over it and
  not over those: more separate cookies than a request may have fields, a long
  `:protocol`, and a `host` beside `:authority` that is longer than a header line may
  be. The other limits do not count the last two. A request over it is
  answered with `431`, or `414` for its target, and one whose response headers
  are over it fails on the client. The client also holds response heads and
  trailers to `ClientLimits::response_head_bytes` and `response_fields`. The
  connection goes on.
- **Header blocks:** one encoded block may take 64 KiB, or as much as the header list
  limit if that is larger (`max_header_block`). It may come in 32 `CONTINUATION`
  frames and one more for each full 16 KiB of that budget, so in 36 by default
  (`max_continuations`). Anything over that ends the connection. The client has the
  same two bounds, from its own header list limit.
- **Concurrent streams** (`max_concurrent_streams`) default to 100 per
  connection on the web server, which refuses requests beyond that. The pooled
  client opens as many as `ClientLimits::h2_streams` (32 by default) or the
  server's advertised limit allows, whichever is lower.
- **Received body data** that the application has not read is bounded by the
  flow-control windows: on the server 256 KiB per request (`stream_window`) and
  1 MiB per connection (`connection_window`). With `Http2::adaptive_window`, which is off by
  default, each can grow to 16 MiB on a fast connection. The client starts with 64 KiB and
  8 MiB (`ClientLimits::h2_stream_window` and `h2_connection_window`) and can
  raise each to 16 MiB on a fast connection. Across 256 live HTTP/2 connections
  (the default client limit), that permits 4 GiB of unread flow-controlled data
  if all windows grow fully and readers stall. This excludes completed bodies
  retained after connections close, decoding buffers and other overhead.
  Lower `ClientLimits::connections` to reduce the aggregate window budget.
- **Uploads that wait for a place** under a `web::Concurrency` limit leave the
  connection's window to those that have one. Each can take up to its
  `stream_window` in a `Handler::limited` and up to the `BodyLimit` of the route with
  `Handler::collected` or `Handler::collected_bytes`, and there are never more of them, across all connections,
  than the limit has places and lets wait. There is no such bound for an async
  handler that collects its upload (`Body::collect`, `Request::json` or an argument
  such as `extract::Json`): that can take the
  `BodyLimit` for every request, so for `max_concurrent_streams` on each of
  `Admission::max_connections`. Take a place with `Concurrency::acquire` before
  you collect, from a limit where nobody waits (`Concurrency::new`): a handler
  that waits with an unread body holds up the other uploads of its connection.
  With typed arguments a layer of the route takes it, or an argument of your own in
  front of the body.
- **Uploads that outlive their requests**: with `OnDisconnect::Ignore` a handler can
  still read an upload that had arrived in full when its client cancelled, which gives
  the client that part of the connection's window back. The server keeps up
  to 1 MiB of memory for these per connection, or one upload of any size that its
  stream's window allowed. When the connection ends, what is unread of the complete uploads still open,
  which its window has bounded, also stays until their handlers are done.
- **Rapid resets** (`reset_budget`): a peer can cause work cheaply by starting
  requests and resetting them at once. By default 200 resets in a row are
  allowed, and every completed response allows four more, but never more than
  200 are left over. With one reset more the connection takes no more requests.
  Those that are open are finished, and then it closes. The server counts
  requests that the client resets before their response is complete, and those
  that it refuses or resets itself for a fault of the client, such as a request
  that is malformed, whose head is too large, or more than may be open at once.
  Until the client has acknowledged the server's first `SETTINGS` it need not know how many
  that is, and a request over it costs a control frame (below) and no reset.
  Each counts once. A `413`, `414` or `431` for an oversized declared body, target
  or head earns no more resets. The client
  counts responses that it gives up for a fault of the server, and sends further
  requests on another connection. This is a policy, and no time gives the credit
  back: a client that does nothing wrong gets there as well if it cancels many
  requests before any response is complete, be it whole pages at once or one long
  poll after another. That does not interrupt the requests that the server has
  taken. Its `GOAWAY` has `NO_ERROR` and names the last of them, so those that were on
  their way can be sent again on a new connection, unless the client no longer has
  the body. The server tells its listener once, with `Http2Error::ResetsSpent`,
  or only of the error if the same frame breaks the connection as well.
  If you count what an address does, count these too, though one alone proves nothing.
- **Control frames** (`control_budget`), such as `PING` and `SETTINGS`, cost work
  but bring no request or body. Requests over the limit that a client may not know yet count as such. By default 1000 in a row are allowed. Every
  request that the server accepts or the client sends allows ten more, and so
  does every body frame that is not empty, in either direction, but never more
  than 1000 are left over. One more ends the connection. Not counted is what
  answers this side: acknowledgments, window updates for the body data it sent,
  and frames that were on their way when it gave up a request. Each of these has
  a bound of its own, described at `Config::control_budget`.
- **Output** that the peer does not read is bounded in two ways. Body data and
  field sections wait while the output is full (`max_output`), at 64 KiB and four frame headers
  on the web server and at 16 KiB and one frame header on the client. Data has to fit. A head or trailers may begin as long as there is
  any room, and go over the mark once. Each such section may take up to 256 KiB, decoded and
  with the overhead of its fields. Control frames can still be queued
  then, but by default the connection ends when more than 1000 answers to the
  peer's own frames wait unread (`max_unread_answers`). Those are `PING` and
  `SETTINGS` acknowledgments, resets, window updates and responses to requests
  that the client has reset. Each counts as one, whatever its size.

If `max_concurrent_streams` is over 100, the defaults of the last three limits
grow with it: two resets, ten control frames and ten unread answers for each
stream. Values that you set yourself stay as they are.

On the web server, a cancelled request keeps its place among the concurrent
streams while the server continues its work, including synchronous code that
cannot be interrupted. So a client cannot pile up work by cancelling requests
and sending new ones. By default (`OnDisconnect::Ignore`) a handler goes on
although its client has cancelled. Tasks spawned by the application do not
count on their own. If such a task later calls a synchronous route or layer for
the request, the request counts again while that code runs. This can temporarily
put the connection over its limit. `App::max_workers` (256 by default)
separately limits the synchronous handlers, layers and body sources that run on
worker threads, across the app. On HTTP/2 all of them do, and a request that
finds no free worker gets a `503`. The body of a reply that the application has given
`web::Workers` of its own counts there and not in the app. The server tells its listener of each request that it
has no room for, see [Timeouts and errors](timeouts-and-errors.md#requests-without-room).

## Testing and verification

### What exists today

- **Cryptographic test vectors (`straumr-crypto`):** Wycheproof vectors (AES-GCM,
  AES-CBC, ChaCha20-Poly1305, ECDH, ECDSA, X25519, RSA PKCS#1/PSS, HKDF, HMAC,
  PBKDF2, PBES2, ML-KEM-768, ML-KEM-1024 and ML-DSA) and NIST ACVP vectors for
  ML-KEM and ML-DSA. For each ML-DSA parameter set, the Wycheproof tests cover
  signing from a seed, signing from an expanded key and verification.
  `straumr-tls` has the RFC 8448 TLS 1.3 handshake vectors.
- **Certificate verification comparisons:** comparison tests against OpenSSL
  and against the pinned `x509-limbo` corpus, with every intentional divergence
  recorded in `crates/straumr-pki/testdata/limbo-policy.txt` (see
  [test-environment.md](test-environment.md)).
- **Interop suites:** automated tests against external peers -- OpenSSL 3.6+
  (including hybrid key exchange, EMS, client certificates, and whole-chain
  OCSP stapling), `curl`, Node.js, `gzip`, `zstd`, manual SSH runs with OpenSSH and Go, and the Autobahn WebSocket test suite (both in-tree derived
  cases and an external runner against pinned upstream cases).
- **Property-based tests:** `proptest` suites in `straumr-http-core` (including
  differential checks against an independent reference HTTP/1.1 parser and
  `httparse`), `straumr-http`, `straumr-ws`, `straumr-proxy`, and
  `straumr-sftp`.
- **Fuzzing:** pure-Rust coverage-guided fuzzers live in `devtools/fuzz` (DER,
  X.509, CSRs, CRLs, OCSP, SCT lists, public and private keys, encrypted keys,
  PEM, TLS ClientHello, the handshakes of both roles and versions, those of our client with a
  scripted server that has X25519 or P-256 alone among them, TLS streams, one TLS within another
  and waits for a signer, ML-DSA, P-384+ML-KEM-1024
  shares, HTTP/1.1, HPACK, HTTP/2, a whole server connection, the forms, queries, JSON, cookies,
  conditions, ranges and forwarding fields it reads, SSH, SFTP, proxy
  replies/URLs/bypass, NTLM challenges, PAC answers, the bodies that the HTTP client decodes, and the gzip
  encoder of replies, whose output `zlib-rs` has to decode) and
  `devtools/fuzz-ws` (WebSocket framing, handshakes, drivers, and differential
  fuzzing against `tungstenite`). They are run by hand before a release, for what
  has changed, and on demand. [The log](../reference/fuzzes.md) has the runs and
  their results. The tests replay the inputs saved under `regressions/` and the seeds of each target,
  which have to get as far into it as they state. They also hold a list of the functions
  that read bytes or text of others, in all published crates, against the source: a new one
  needs a target with a seed that it reads, or a stated reason why it has none.
- **CPU dispatch and constant-time checks:** `straumr-crypto` tests each primitive
  across all CPU capability levels the host can emulate, checks that release
  builds stay within the baseline x86-64 target, and includes ignored tests
  that look with Valgrind Memcheck for branches and addresses that depend on a
  secret, in the unit-test build on Linux x86-64. What they cover, and what a
  pass does not show, is in [CPU.md](../crates/straumr-crypto/CPU.md).
- **Static checks:** strict workspace lints (including integer-cast lints in
  protocol parsers) and offline dependency/license checks (see
  [lints.md](lints.md)).

### What does not exist today

- **No outside audit** or independent cryptographic review.
- **No formal verification** or compiler-level constant-time proofs, no
  measurement of timing, and no check for secret-dependent work in the build that
  an application links, in the AVX-512 and Arm kernels, or in `straumr-tls`
  (`CPU.md` says which claims are made of the source, and that compilers can
  change the timing).
- **No continuous fuzzing** (such as OSS-Fuzz); fuzzers are run by hand.
- **No CI coverage for other targets** beyond Linux x86-64, Windows x86-64, and
  macOS AArch64, and no live PAC/WPAD or SSPI proxy fixtures in CI on Windows
  and macOS.

## Platforms tested and when

- **Linux (`x86_64`):** tested locally with every change.
- **Windows (`x86_64`, `windows-2022`), macOS (`aarch64`, `macos-15`), and
  Linux on the minimum supported Rust version (`1.95`, `ubuntu-24.04`, baseline
  CPU):** tested in GitHub Actions via manual `workflow_dispatch` runs before a
  release, not on every push. Each workflow verifies a required-tests list
  (`scripts/ci_required_tests.py`) to confirm platform-specific paths (such as
  CryptoAPI, Security.framework, `epoll`/`kqueue`, and Arm SHA-512
  instructions) actually ran.
- **Other platforms** (Linux `aarch64`, `riscv64`, BSDs, WebAssembly,
  big-endian targets): some are type-checked manually with clippy sweeps, but
  none are tested in CI.

## Where `unsafe` code is

Every published crate sets either `#![forbid(unsafe_code)]` or
`#![deny(unsafe_code)]` with narrow, module- or item-scoped
`#[allow(unsafe_code)]` or `#[expect(unsafe_code, ...)]` exceptions.

- **No `unsafe` (`#![forbid(unsafe_code)]`):** `straumr-diagnostics`, `straumr-http-core`,
  `straumr-dial`, `straumr-http`, `straumr-ws`, `straumr-ssh`, `straumr-sftp`.
- **`straumr-host` (`#![deny(unsafe_code)]`):** registration of a Linux
  process descriptor with Tokio (`src/process/watch.rs`) and Windows
  `PeekNamedPipe` on child stderr (`src/process/windows_pipe.rs`). It also uses Unix `getaddrinfo` and
  `freeaddrinfo` for system lookups with the `dns` feature (`src/dns.rs`).
- **`straumr-base` (`#![deny(unsafe_code)]`):** memory wiping, with an empty block of inline assembly (`src/wipe.rs`),
  which the other crates use from safe code, and the Core Foundation bindings that the macOS
  adapters share (`src/cf.rs`). Tests inspect wiped spare capacity in `src/wipe/zeroize.rs`.
- **`straumr-crypto` (`#![deny(unsafe_code)]`):** runtime CPU feature dispatch (`src/cpu.rs`), loads,
  stores and wiping of vectors (`src/cpu/memory.rs`), inline-assembly constant-time barrier
  (`src/ct/barrier.rs`), and, in tests, Valgrind Memcheck requests
  (`src/memcheck.rs`). No kernel has any. The rule `crypto-unsafe-owners` of `brokkr.toml`
  refuses it anywhere else.
  See [CPU.md](../crates/straumr-crypto/CPU.md).
- **`straumr-pki` (`#![deny(unsafe_code)]`):** Windows CryptoAPI and
  macOS Security.framework bindings (`src/system/`).
- **`straumr-tls` (`#![deny(unsafe_code)]`):** the owner and permissions of a key log
  file on Windows (`src/tls/keylog/windows.rs`). In tests, a waker whose clone panics
  (`src/stream/tests/sides.rs`).
- **`straumr-proxy` (`#![deny(unsafe_code)]`):** the Windows settings and
  WinHTTP (`src/system/windows.rs`, `src/pac/engine/winhttp.rs`) and the text that both give
  (`src/windows_text.rs`), Windows SSPI (`src/auth/sspi.rs`), macOS System Configuration
  (`src/system/core_foundation.rs`, `src/system/macos/store.rs`) and CFNetwork
  (`src/pac/engine/cfnetwork.rs`), and for PAC scripts `gethostname` on the BSDs
  (`src/pac/wpad.rs`).
- **`straumr-server` (`#![deny(unsafe_code)]`):** `kqueue` calls for idle
  connection parking (`src/blocking/park/kqueue.rs`), an `ioctl` on Linux and Android that asks
  TCP how much it has yet to send (`src/blocking/endpoint.rs`), and Windows `NtOpenFile` to open
  static files without traversing symlinks or junctions
  (`src/web/files/disk/windows.rs`).

Third-party Rust dependencies such as `getrandom`, `rustix`, `socket2`, `tokio`,
and `windows-sys` contain `unsafe` of their own. TLS uses
`straumr_base::entropy::OsRng` by default, which draws from `getrandom`.
Applications can supply their own `EntropySource`. Pass it to
`straumr_base::entropy::SharedEntropy::new`, or use `SharedEntropy::from_arc`
for an existing shared source. The handle contains a panic when it drops
the last reference. A draw must still report failure by returning an error.

## What is wiped

Wiping overwrites memory with zeros in a way that the compiler cannot leave out: by volatile
stores, or by a fill behind which it has to assume that the memory is read. It
shortens the time in which a core dump, swap or a bug that reads freed memory can show a secret. It is no protection from code that runs in the same process.

- **Keys (`straumr-crypto`, `straumr-tls`):** private keys and what is derived from them, in types
  that wipe themselves on drop.
- **Received data (`straumr-tls`):** the buffers in which records are decrypted, and those in which
  a `Connection` or a `TlsStream` keeps the data until it is read. Each is wiped when it
  is dropped or replaced by a larger one, and a part that was read as soon as that is handed out. What nobody read
  goes with the stream. The wiping ends where the data leaves: the buffer that a read fills, and what
  `Connection::recv`, `recv_into` and `TlsStream::into_parts` give, belong to the caller. The data on its way out is
  encrypted from the caller's own memory, and what is kept of handshake messages is not wiped.
- **Proxy logins (`straumr-proxy`):** every allocation that this crate makes for the user and the
  password of a proxy, for the keys that Digest and NTLM derive from them, and for the login
  messages, tokens and fields that it sends. Each is wiped when it is replaced or
  dropped. A tunnel request goes as soon as the stream has taken its last byte, or
  when the attempt is given up. A field value that is shared goes with its last owner. This holds
  for logins from the environment, the settings of the system, `ProxyConfig`,
  `Proxy::parse` and `ResolverBuilder::login`, from the moment the crate has them.
  Configured logins, and those that are remembered as refused or as good, live on after a
  connection.
- **WebSocket messages (`straumr-ws`):** the buffers of a connection for input, reassembly and output, a
  Pong that waits, unused masking keys, and the opening request with its fields. Of the server's answer,
  which can set a cookie, what a `ClientOpening` collects, as every dial and `connect` does, and the
  values of the fields in a `Refusal`.
- **Logins of the HTTP client (`straumr-http`):** what `basic` and `bearer` of a request allocate for
  them, up to the value of the `Authorization` field, which goes with its last owner. This crate has
  no other copy if the request ends before a connection has been made for it. Sending it copies the field
  into buffers that are not wiped. `header` copies its value into ordinary memory, and `headers` takes the
  values as they are.
- **Basic logins at the server (`straumr-server`):** the user and the password that `headers::basic`
  decodes, in the one allocation that it makes for them, also if it refuses the login. The head of the
  request keeps the same login in Base64, and what you copy out of `Basic::expose` is yours.
- **SSH (`straumr-ssh`)** wipes owned passwords, passphrases, decoded private key material,
  signature answers and plaintext login packets.

These stay as they are:

- HTTP messages (`straumr-http-core`, `straumr-http`, `straumr-server`), with the credentials, cookies and
  bodies in them: input and output buffers, the tables of HTTP/2, heads and header maps, their copies,
  and what an upgrade hands over as already read. A buffer that is used for another peer still has the old
  bytes behind the new ones, which the parser never reads. There is no switch, since messages are
  copied and shared between the engines, the drivers and the application, and end at different times;
- the challenges and tokens that a proxy sends;
- what the application has: the text given to `Proxy::parse`, the credentials it copied, and what a
  `LoginProvider` of its own allocated before it made a `LoginToken`;
- the process environment and copies made by the command launcher or child. The resolver wipes its own retained helper values on drop, including values from `helper_environment`;
- the fields given to `ClientHandshake::verify`, and the copy that it makes of them to check them;
- bypass lists such as `no_proxy`, and the locations and texts of PAC scripts;
- a request that `straumr-http` sends to an HTTP proxy without a tunnel: its own buffers have
  the `Proxy-Authorization` field;
- what the transport, the operating system and its libraries (WinHTTP, SSPI, CFNetwork) copy;
- registers, the stack, and pages that were swapped out.

## Known trade-offs

- **SSH private key files** may contain one armored OpenSSH P-384 or two-prime
  RSA key, plain or bcrypt with AES-256-CTR. Limits are 256 KiB, 256 rounds
  and 64 salt bytes. CTR does not authenticate the file. Protect it against
  replacement and wipe the original bytes and any copies made by your signer.
  A wrong passphrase and a failed check of the decrypted key both give
  `WrongPassphraseOrCorruptKey`. A malformed file can fail before decryption,
  and changes to the discarded comment can go undetected.
  **Opening a protected file can be observed through the machine's cache.**
  bcrypt uses secret-dependent table lookups. If local observers are a
  concern, keep the key on an isolated signer and use `Identity::external`.
- **PAC scripts and WPAD (`straumr-proxy`):** on Windows and macOS, system PAC
  scripts are evaluated by WinHTTP and CFNetwork, on macOS also every script given
  as text. Elsewhere, and for a text on Windows, enabling the `pac`
  feature runs a JavaScript subset in-process. Each worker has a 32 MiB
  script heap and [separate bounds on stack, inputs, DNS and execution](proxy-discovery.md#portable-pac-language-and-resource-limits). With WPAD auto-discovery enabled, the script URL may
  come from DHCP or unauthenticated `http://wpad.<domain>/wpad.dat`. If a
  system PAC script is unreachable, resolution falls back to manual proxies and
  then direct unless `PacFailure::Error` is configured. Leave `pac` and
  auto-discovery disabled on untrusted networks.
- **Plaintext proxy logins and legacy digests (`straumr-proxy`):** HTTP Basic
  and SOCKS4/5 credentials cross the network in the clear on plain `http://`
  and SOCKS proxies. `straumr-proxy` enables `straumr-crypto`'s `legacy-digests`
  feature (MD4 and MD5) for HTTP Digest fallback and NTLMv2; TLS itself never
  uses MD4 or MD5.
- **TLS offer fingerprinting and 256-bit key exchange (`straumr-tls`):**
  without an explicit cipher-suite list, default suite order reflects whether
  the CPU has hardware AES-GCM instructions, which an observer can distinguish.
  Both public roles prefer X25519MLKEM768, SecP384r1MLKEM1024 and P-384 in
  that order. Only the client also permits standalone X25519 and P-256.
  Use `no_256_bit_key_exchange()` to exclude them. Traffic recorded today that
  went over any curve alone, P-384 included, can be read if that curve falls.
  Only `hybrid_only()` rules that out. Neither setting changes signature policy.
- **Faults while signing (`straumr-crypto`, `straumr-tls`):** of the built-in
  signing primitives, only RSA checks its result with the public key before it
  returns it. A faulty RSA private operation can expose the private key. TLS
  also verifies its own RSA handshake signatures. ECDSA derives its nonce from
  the private key and the message digest (RFC 6979) and draws no randomness.
  If all 128 deterministic candidates fail, signing returns `NonceExhausted`.
  ML-DSA mixes fresh randomness into every signature. Neither verifies the
  signature that it has just computed, so a fault in the computation can make
  either return an invalid one, and faulty signatures can put the private key
  at risk. There is no setting for a check or for added randomness in the
  built-in ECDSA signer. Where you control the release of a signature, you can
  verify it against the intended message and public key first. TLS 1.3 does so
  with every signature that comes through a `HandshakeSigner`. A signature that
  verifies does not show that the intended nonce was used.
- **Cleartext HTTP by default (`straumr-http`):** `Config::scheme_policy`
  defaults to `SchemePolicy::Any`. Set `SchemePolicy::HttpsOnly` to refuse all
  cleartext HTTP. `SchemePolicy::HttpsOrLoopback` refuses it too, except to `localhost` and
  loopback addresses. The client dials those over TCP itself and past the configured
  connector, so that no proxy sees such a request. A connector for one fixed
  transport, such as `Unix`, cannot be passed over like that, and a configuration
  with both is refused.
- **Static file trees (`straumr-server`):** the `files` feature expects a
  trusted publisher directory (replace files atomically and refresh
  precompressed siblings together).
