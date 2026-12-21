# Structural hunt: http-client (`crates/straumr-http/src/`)

Read from code only: client.rs, request.rs, session.rs, transport.rs, route.rs,
tls.rs, socket.rs, body.rs, decode.rs, resume.rs, limits.rs, clock.rs, h1/mod.rs,
h2/{mod,error}.rs, h2/conn/{mod (in part),error,fields}.rs. I also followed
questions into straumr-http-core `fields.rs` and `status.rs`, straumr-proxy
`http.rs` and `bypass.rs`, and straumr-ws `dial.rs`. I did not read hpack/,
frame/, bdp.rs or priority.rs in depth, and I ran no builds or tests.

Severity tags: **[bug]** wrong today, **[drift]** the sites already disagree,
**[risk]** they agree today only by discipline, **[shape]** structure only.

---

## 0. Headline

1. **The HTTP/2 engine is in the wrong crate.** `h2/` is a full sans-IO
   client *and server* (`Connection<Server>`, `map_request`, `send_head`,
   rapid-reset budgets). It lives in the HTTP *client* crate, and
   straumr-server does not depend on straumr-http, so the server half has
   no in-family user at all. The h2 server cannot be used by the server
   crate without the server pulling in the whole client. `h1/mod.rs` makes
   the same mistake in reverse: it re-exports straumr-http-core's
   `ServerConn`/`ServerEvent` as `straumr_http::h1::*`. The right move is a
   `straumr-h2` crate, or `straumr-http-core::h2`, next to the h1 engine
   it already parses requests through (`fields::map_request` renders HTTP/2
   as HTTP/1.1 and calls `parse_request_head`). straumr-http then becomes
   only the client: pool, session pump, redirect, decode, resume and
   transport.
2. **`session.rs` re-decides response framing.** The engines decide it
   (and http-core's `status_allows_body` is the canonical owner), and the
   session decides it again with a different answer for HTTP/2
   ([drift], see D1).
3. **`Error` and `ErrorKind` are two hand-synced 30-variant enums.** The
   context accessors (`origin()`, `stream()`) silently no-op on every
   variant except `WithSource`, so `Error::Reset(code)` never carries its
   stream id ([bug], see T1).

---

## 1. Axes that should be types

### T1. `Error` / `ErrorKind`: a mirrored enum, and context that gets lost [bug] [risk]
`request.rs:9-85`. Every variant is declared twice, and `kind()` (lines
137-171) is a 30-arm hand mapping. Adding a variant means editing four
places: both enums, `kind()` and `before_dispatch()`. Worse:
- `at_origin` and `on_stream` (lines 113-135) change only `WithSource`.
  `Exchange::finish` (session.rs:214-222) calls `on_stream(key)` on every
  HTTP/2 failure. The errors that matter most per stream are
  `Error::Reset(code)`, `Error::Refused`, `Error::Limit` (interim cap) and
  the timeouts, and they are all plain variants (session.rs:670, 697-699,
  753). So `err.stream()` and `err.origin()` return `None` for them. A
  caller cannot tell which stream was reset, or at which origin a
  timeout happened.
- `PartialEq` compares only `kind()`, so two errors with different origins
  or streams are "equal".
- `Reset(u32)` should carry `h2::ErrorCode`. `ProxyRefused(u16)` should
  carry `StatusCode`. `Socks(u8)` should carry a SOCKS reply enum. These
  are domain codes with existing types, flattened to integers.

Shape: `struct Error { kind: ErrorKind, source: Option<Arc<dyn Error>>,
origin: Option<Origin>, stream: Option<StreamId> }`, with one `ErrorKind`
enum that carries typed payloads. `before_dispatch` becomes a method on
`ErrorKind`, or better a `Dispatch::{NotSent, MaybeSent, Sent}` field set
where the error is minted (see D7).

### T2. Body-related limits: four interchangeable `u64`s [risk]
`Config.wire_limit`, `Config.body_limit`, `ClientLimits.buffered_body` and
`Request.limit` (`client.rs:53-55`, `limits.rs:41`, `request.rs:242`) are
all byte counts, all `u64`, and they apply at different layers: encoded
bytes in `decode::bounded`, decoded bytes in `Response.left`, and the
`bytes()` helper. Nothing stops a caller or a refactor from passing one
for another. Use `WireBytes` / `DecodedBytes` newtypes, or one
`BodyLimits { wire, decoded, buffered }` that `Request` overrides as a
whole.

### T3. Scheme policy as two mutually exclusive bools [risk]
`https_only` and `https_or_loopback` (`client.rs:49-51`) are rejected
together at run time by `validate()` (line 101). Use
`enum SchemePolicy { Any, HttpsOnly, HttpsOrLoopback }`, which cannot hold
the bad pair.

### T4. "Off" with two spellings [risk]
- `pool_idle == 0` is folded into `max_idle_per_host = 0` in `Client::new`
  (client.rs:209-212), so two knobs mean "no reuse".
- `ping_interval: Some(0)` means off in `tick` (session.rs:728), and so
  does `None`. `validate` checks `ping_timeout` only when the interval is
  `Some`, so `Some(0)` with a zero timeout passes.
- `Redirect::Follow(0)` and `SameOrigin(0)` are invalid and are rejected
  at run time.

Use `Option<NonZero…>` / `Option<Duration>` (nonzero only), and
`Redirect::Follow(NonZeroUsize)`.

### T5. The HTTP/1 exchange is keyed by a fake HTTP/2 stream id [shape]
`const H1: StreamId = StreamId::ZERO` (session.rs:25). The active-exchange
map, `finish`, `end` (`if key == H1 { retire }`), `uploads`' stack array and
`readable` all treat stream 0 as "the HTTP/1 exchange", and `finish` checks
`job.protocol` again to decide whether a stream id is meaningful. Use an
`enum ExchangeKey { H1, H2(StreamId) }`, or better, split `Session` per
protocol (S3).

### T6. Pool records as bare tuples and strings [risk]
`Origin.connections: Vec<(Option<String>, Entry)>` and
`failure: Option<(Instant, Option<String>, Error)>` (client.rs:146-150).
The pool key is a `String` from `url.origin().ascii_serialization()`, and
the partition is `Option<String>` (a URL path). `Error::at_origin`
re-serializes the origin separately. Use `OriginKey` and
`RoutePartition(Option<String>)` types, plus a `DialFailure { at, partition, error }`
struct. The partition is currently compared to the failure's partition by
`==` on raw `Option<String>`.

### T7. Header sensitivity as a parallel `&[bool]` [risk]
`send_request_sensitive(parts, end, &sensitive)` (h2/conn/mod.rs:2289;
built in session.rs:374). The flags are indexed by position in
`RequestParts.fields`. The session then pushes `content-length` and
`expect` after the user fields. Those two get no flag only because they
come last, and inserting any synthesized field earlier would shift every
flag onto the wrong field. Carry the flag in the field
(`(name, value, Sensitivity)` or `HeaderField::sensitive`) instead.

### T8. `RequestParts` is `&str` for method, authority and path [shape]
(h2/conn/mod.rs:2454). `send_request_sensitive` then validates the method
as a token with its own inline `token` closure (lines 2312-2334), a third
copy of the tchar table next to `fields::is_tchar` and http-core's grammar.
A `Method`/`Authority`/`OriginForm` triple from http-core would make the
check a matter of construction. The h1 side already has
`straumr_http_core::Method`.

### T9. ALPN identifiers as byte literals [risk]
`transport.rs:238-246` spells `b"h2"` twice. straumr-tls exports only
`ALPN_HTTP_11`. The `Protocol` <-> ALPN mapping should be a method on
`Protocol` (`Protocol::alpn()`, `Protocol::from_alpn()`). See D6 for the
duplicated check.

### T10. Failures that reach the caller only as prose, or not at all
- **Redirect not followed, silently** [risk]. `follow()` (client.rs:540-597):
  under `Redirect::Follow`, if `allowed` is false (cross-origin with a
  body, or `SameOrigin` leaving the origin) or the body cannot be replayed,
  the 3xx comes back as a normal `Response`. The caller cannot tell "the
  policy refused" from "this was the final answer". Return a typed outcome,
  such as `Response::redirect_refused: Option<RedirectRefusal>`, or an
  error kind.
- **TLS certificate failures.** These pass as `io::Error` from
  `TlsPolicy::connect`, are wrapped as `ErrorKind::OriginTls`, and are
  told apart only by downcasting the source chain
  (`tls::is_certificate_error`). The http `Error` should carry
  `OriginTls { certificate: Option<AlertDescription> }` or similar.
- **`RouteError` timeout detection** [bug]. `route.rs:94-96` treats a
  connector error as a stage timeout only if
  `kind == ConnectTimeout && source().is_none()`. straumr-proxy maps its
  own `Error::Timeout` through `HttpError::with_source(ConnectTimeout, error)`
  (proxy/src/http.rs:173,187), which always has a source. So a proxy
  connector timeout under `ConnectRoute::Custom` reports
  `RouteError::Connector(..)`, never `Timeout(Connector)`. The heuristic
  stands in for a typed "this was a deadline" flag.
- **`Direct` connector** (transport.rs:122-125). This wraps every
  `Target::origin` failure as `OriginTls`, including the plain
  `InvalidInput` for an unknown scheme.

---

## 2. Decisions made in more than one place

### D1. "May this response carry a body, and how is it framed?" [drift]
Sites:
- `straumr_http_core::status_allows_body` (status.rs:217): HEAD, 1xx,
  204, 304, CONNECT 2xx.
- `h2/conn/mod.rs:1782` (client receive): `is_head || 204 || 304`, with no
  CONNECT rule. A 204 or 304 with `content-length` is accepted and
  normalized to `Some(0)`.
- `h2/conn/mod.rs:1929` (server send): the same inline triple, again.
- http-core `server.rs:1210` and `response.rs:127`: two more inline copies
  (out of scope, same question).
- `session.rs:237-246` `Exchange::head`, for **both** protocols: rejects
  `TE + CL`, and rejects 204 with `TE` or `CL`. For HTTP/2 this disagrees
  with the engine. The engine accepts 204 + CL (it normalizes it to
  `Some(0)`), and then the session fails the exchange with
  `Error::Protocol`. For HTTP/1 the h1 engine has already framed the body
  by the time the session sees the head, so the session's verdict is a
  second opinion that arrives after the framing decision has been acted on.

Owner: http-core's `status_allows_body` plus one `ResponseFraming` verdict
from each engine. The session should consume the engine's verdict and
never inspect `TRANSFER_ENCODING` or `CONTENT_LENGTH` itself. If 204 + CL
must be fatal, the engine has to say so, for both protocols.

### D2. "Is `content-length` well formed?" [drift]
- h2 `fields::check_response` (fields.rs:309-318): digits only,
  non-empty, a single field.
- h2 `send_request_sensitive` (mod.rs:2366-2374): `str::parse::<u64>()`,
  which **accepts a leading `+`**. `check_regular` lets `+5` through, so
  the public `ClientConn::send_request` API will put `content-length: +5`
  on the wire. The high-level client never produces that, because the
  session writes `n.to_string()`, but the engine's own rule is wrong.
- h2 `map_request`: delegated to http-core's parser (comma lists and
  repeats under http-core's rules).
- resume.rs `decimal(single(h, CONTENT_LENGTH))`: a fourth parse, applied
  to the response headers the engine already validated.

Owner: one `ContentLength::parse(&[u8])` in http-core's grammar, used by
both h2 directions and by resume. Better still, the engines expose a
typed `content_length()` and resume reads that.

### D3. "Which request fields may a caller set?" [drift]
- `client.rs:444-449`: rejects (`Error::Invalid`) `is_h1_managed_field`
  (content-length plus hop-by-hop), `host`, `expect` and
  `proxy-authorization`.
- h2 `send_request_sensitive` (mod.rs:2355): **silently drops**
  connection-specific fields and `host`, and accepts `content-length`
  but cross-checks it.
- h2 `send_head` (mod.rs:1941): silently drops connection-specific fields.
- The h1 path: `h1::Request::header` (http-core), whose policy is
  unknown here.

The answers already differ: reject, drop, or pass. Owner: one
`OutgoingFields` classification in http-core (`Managed`, `Forbidden`,
`Allowed`) that both engines and the client call. The engines should
reject, not drop. Silent dropping is how framing smuggling survives a
refactor.

### D4. "Is this host loopback?" [drift]
- `client.rs:451-465` (`https_or_loopback`): only the literal `localhost`
  (mapped to 127.0.0.1 only) and loopback IP literals.
- `socket.rs:129-132` `loopback_name`: `localhost`, `*.localhost`, a
  trailing dot, any case, resolved to both v4 and v6.
- straumr-proxy `bypass.rs:93-95` and `auth.rs:82`: their own versions.

They disagree today. `http://app.localhost/` resolves to loopback without
DNS, yet `https_or_loopback` rejects it, and `localhost.` is rejected by
the client but resolved as loopback by the socket. Owner: one
`Host::is_loopback()` (on a typed host, T-axis), presumably in http-core,
used by all four.

### D5. "What is the host identity of a URL?" (brackets, trailing dot) [risk]
- `transport.rs:191-196` `Target::host`: trims `[`/`]`.
- `tls.rs:120`: strips the trailing `.` for certificate matching only.
- `socket.rs:130`: strips `.` and lowercases.
- ws `dial.rs:346` and `:821`: trim brackets, again.
- proxy `bypass.rs:139-142`: its own bracket and dot handling.
- `transport::authority` is a third URL slice (host plus port) used for
  `Host` and `:authority`.

Owner: one `OriginHost { dns_name | ip }` built from `Url` once (in
http-core or straumr-tls as `ServerName`), with `.tls_name()`,
`.dial_host()` and `.authority()`.

### D6. "Which ALPN may the server pick, and what does it mean?" [risk]
`tls.rs:136-141` rejects a protocol outside the offer.
`transport.rs:243-246` maps it to `Protocol` and rejects unknown values
again. Two sites answer the same question. Owner: `Protocol::from_alpn`,
plus a TLS-layer guarantee that the result is in the offer (which
straumr-tls should enforce itself, if it does not already).

### D7. "Was the request sent?" (retry safety) [risk]
- `Error::before_dispatch` (request.rs:173-206): a 30-arm table.
- session.rs:390-398: maps `SendError::{Busy, GoingAway, Closed}` to
  `NotSent` and everything else to `Invalid`.
- session.rs:692-699: `Refused` only if `remote && !answered && interim == 0 && REFUSED_STREAM`.
- h2 conn mod.rs:1523-1536: turns streams above GOAWAY's last-stream-id
  into a synthesized `Reset { REFUSED_STREAM, remote: true }`, which the
  session then re-classifies by the rule above.
- `Session::admit` (session.rs:459-469): `NotSent` vs `TotalTimeout`.
- `Client::send` (client.rs:417-422): re-labels `before_dispatch` errors
  after a redirect.

Owner: the engine knows whether bytes of this stream left the socket.
Mint a `Dispatch` fact where the error is created and carry it in
`Error`. Do not reconstruct it from the kind.

### D8. "Is this connection still reusable / retired?" [risk]
`cap.retired.store(true)` is written at nine sites in session.rs (lines
473, 525, 531, 591, 618, 641, 1078 among them). Reuse is also gated by
`Entry.reusable = forward.is_none()` (line 919), by `tick` ending a
forward session when `used == 0` (line 772), by
`max_idle_per_host == 0` in `Session::end` (line 530) *and* in the
client's `acquire` (line 293), and by the folded `pool_idle` (client.rs:210).
"Forward-proxy connections are single use" is therefore stated three
times (`reusable`, `tick`, the `retired` write on the first response).
Owner: one `ConnState { Open, Draining(reason), Closed }` on `Capacity`,
with transitions in one function and the reason kept (it would also feed
diagnostics, which today report only `HttpConnectionRetired`).

### D9. "Interim-response cap" [drift]
HTTP/1: `ClientLimits.h1_interim: u16`, enforced inside the h1 engine
(`with_max_interim`). HTTP/2: `ClientLimits.h2_interim: u8`, enforced in
session.rs:668-671 by counting `Event::Informational`. One limit with two
types and two owners. HTTP/2 counts in the session and fails with
`Error::Limit`; HTTP/1 fails inside the engine with an `HttpError`, which
surfaces as `Protocol`. Owner: one `interim` limit passed to both engines,
with one error kind.

### D10. "Does the response body get decoded?" [risk]
`ACCEPTED_CODINGS` (decode.rs:11) and `coding()`'s match arms
(decode.rs:23-29) are kept in step only by the test
`which_coding_is_undone`, which is a pairwise-agreement test. The
"decode or not" decision is split between `follow` (`cfg.decode && !range`
when advertising, and again `cfg.decode && !range && method != HEAD &&
has_complete_representation` when decoding, client.rs:475, 599-603) and
`Request::range` forcing `accept-encoding: identity` (request.rs:361).
resume.rs then requires `identity` again (resume.rs:69, 93-94). Owner: a
`Coding` enum with `ALL`, from which both the header string and the
matcher derive, and one `DecodePlan` computed once per request.

### D11. "Is this a resumable download?" [risk]
`resume::check` (resume.rs:82) decides it by `pin.is_some() ||
sent.contains_key(IF_RANGE)`. A user who sets `If-Range` by hand gets the
strict resume semantics. It then re-derives the offset by parsing the
`Range` header text it sent (lines 86-89), even when `pin` already holds
the offset. The `Range` text is built in `request.rs:354-360` and parsed
back in `resume.rs:68,86`. Owner: `Download` alone, so a resume is a
resume because the request was built as one, and the offset is never
round-tripped through header text.

### D12. "Deadline racing" [shape]
`client::until` (client.rs:180) and `route::until` (route.rs:129) are two
implementations, and only the route one checks "already expired" first.
`follow` checks `now >= end` itself (line 510), `acquire` checks it after
dialing (line 376), and `Session::admit` checks it a third time. The
re-checks are fine, but the two `until`s should be one
`Deadline::race(fut, on_expiry)` on `clock::Deadline`.

---

## 3. Structure

### S1. Split the crate along the real seam: engines vs client
(Headline 1.) The h2 sans-IO engine (`frame`, `hpack`, `conn`, both roles)
is a peer of http-core's h1 engine and already depends on it through
`map_request`. Move it into `straumr-h2` (or `straumr-http-core::h2`).
After that:
- straumr-server can serve HTTP/2 without depending on the client.
- `h1/mod.rs` disappears. It is a 50-line re-export that publishes server
  types from a client crate.
- `h2::VERSION` and `h1::VERSION` (an alias of the crate version, kept
  "for callers") go.

### S2. Inside h2/conn: one role-parameterized `Stream` with role-specific meanings
`Connection<R: Role>` is a typestate, but `Stream` (mod.rs:492) is
shared. For the client, `responded: true` means "the head left"
(mod.rs:2416). For the server it means "a response was sent". The
`priority`, `protocol` (server) and `send_length`/`response_status`
(client) fields share one struct. The module doc (mod.rs:1-2) still
says "The server side of an HTTP/2 connection". Use
`Stream<R::StreamState>` or split the per-role halves, in the spirit of
`ed029df`'s typestate engine state.

### S3. `session.rs` is three jobs in one 1,087-line file
1. A cross-thread pipe and permit protocol (`Capacity`, `Permit`,
   `Pipe`, `Incoming`, `Reservation`).
2. Protocol adaptation (`Wire::{One, Two}` with
   `match self { One(..) => .., Two(..) => .. }` in `output`, `consume`,
   `reset`, `begin`, `send`, `received` and `drain`).
3. Per-exchange policy (timeouts, expect-continue, interim, upload
   completion, framing re-checks).

`Wire::One(Box<ClientConn>, Vec<u8>, usize)` is a bare tuple that
re-implements an output buffer the h2 engine owns internally. Suggested
shape: a `trait Engine { begin, send, poll -> ExchangeEvent, output,
consume }` with `H1Engine` and `H2Engine` adapters that emit **one**
normalized event enum (`Head { status, headers, framing }`, `Data`,
`End`, `Interim`, `Failed(Dispatch, kind)`). The session pump becomes
protocol-agnostic. D1, D7 and D9 collapse into the adapters, and the
`H1 = StreamId::ZERO` trick (T5) goes away.

### S4. `client.rs::follow` is a 200-line loop holding a sans-IO redirect policy
Request admissibility (scheme, userinfo, CONNECT, managed fields),
loopback pinning, default headers, limit checks, resume validation,
redirect classification (the rewrite rule, cross-origin header scrubbing,
content-header stripping, the downgrade ban, hop counting) and decode
selection are all inline. Extract:
- `RequestPolicy::admit(&Request, &Config) -> Result<Admitted>`, which
  owns D3, D4 and T3.
- `RedirectPolicy::next(&Sent, &Head) -> RedirectStep { Final, Follow(Request), Refused(reason) }`,
  pure and unit-testable without a socket. It fixes the silent fall-through
  in T10.

### S5. `acquire` mixes pool topology with admission and dialing
`client.rs:221-404` takes the pool lock four times and interleaves the
origin LRU, idle eviction, dial-failure caching, per-host caps, the
global semaphore with victim eviction (it evicts an idle connection from
*any* origin, line 333) and the connect itself. The `Pool` type is
`Arc<Mutex<HashMap<String, Origin>>>` with all its logic in `Client`.
Move this into a `Pool` type with `checkout(key, partition) ->
Checkout::{Reused(Reservation), Dial(DialTicket), Failed(Error)}` and
`checkin`, and keep the I/O in `Client`. The state then sits with the
behaviour that acts on it.

### S6. Two connect stacks: `Connector` and `ConnectRoute`
`Direct` (transport.rs:108) and `ConnectRoute::Direct` (route.rs:105)
both do resolve, dial and `Target::origin`, with different error types
(`Error` vs `RouteError`) and different stage attribution. ws uses
`Target { tunnel: true }`, and the proxy implements `Connector`. Make the
stage a field of the one `Error` (`ConnectStage` on the connect kinds) and
implement `ConnectRoute` as a thin wrapper over `Connector`, or drop it.
This also removes T10's timeout heuristic.

### S7. Limits are split across three owners
`limits.rs` holds the client caps. The h2 windows are hard-coded in
session.rs (`stream_window(65535)`, `connection_window(1 << 23)`, line
908). `DEFAULT_CONNECT_TIMEOUT` lives in socket.rs, and
`CONNECTION_ATTEMPT_DELAY` and the DNS semaphore (16) are statics in
socket.rs. `STREAMS = 32` exists partly because `uploads` uses a stack
array `[H1; STREAMS]` (session.rs:796), so an implementation detail caps
a public limit (`validate` rejects `h2_streams > 32`). Collect them in
`ClientLimits` (or a separate `Tuning`), as `81fc0c9` did for peer
limits, and drop the stack-array coupling.

### S8. Misplaced pieces
- `retry_after` and `after` (instant saturation) live in request.rs, next
  to the error type. They belong in http-core (header grammar) and in
  `clock` respectively.
- `request.rs` holds the error type. Error should be its own module.
- `socket::DEFAULT_TCP_KEEPALIVE` is re-exported from http-core, a
  transport constant owned by the grammar crate.
- `tls.rs`'s `TlsPolicy` is used by proxy, ws and the client. It is
  trust-policy glue that might belong in straumr-tls (as a client-config
  factory) rather than in the HTTP client.

### S9. Test layout
`client_tests.rs` and `tests.rs` sit side by side under `h2/conn/`
because the module holds both roles. They will split naturally with S1
and S2. The high-level client has almost no unit tests of its policies
(one clock test in client.rs). Redirect, admission and pool decisions are
only testable end to end, which is a symptom of S4 and S5.

---

## 4. Other things noticed

- **[bug, minor]** `Session::received` on HTTP/1 with no active exchange
  returns `Protocol` for an EOF (`bytes.is_empty()`, session.rs:542-544)
  before `pump` can return `Truncated`. An idle pooled connection closed
  by the server is therefore classified as a protocol error. Nothing
  observes it, but it would mislead any future diagnostics.
- **[smell]** `tick` defaults the next wake to
  `total_timeout.max(1s)` (session.rs:726), a periodic wake per
  connection that no deadline needs.
- **[smell]** `follow` adds `User-Agent` after leaving the origin only if
  the value is *not* sensitive (client.rs:469-473), while the cross-origin
  scrub separately keeps `USER_AGENT` only if not sensitive. That is the
  same rule written twice.
- **[smell]** `Response::poll_read` treats `expected` from resume and
  `left` from the limit as two overlapping countdowns (client.rs:719-750).
  One `BodyBudget` with a typed "short" vs "over" outcome would be
  clearer.
- **[perf, minor]** `Wire::begin` builds a `Vec` of fields plus a
  `Vec<bool>` per HTTP/2 request, and `HeaderMap` to `h1::Request`
  rebuilds via a builder chain per field. These are not hot enough to
  matter, but T7 removes the second `Vec`.
