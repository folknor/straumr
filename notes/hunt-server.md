# Structural hunt: straumr-server

Scope: `crates/straumr-server/src/`. I read every file except `web/multipart.rs`,
`web/local.rs`, `web/compress/{encoder,huffman,crc,progress}.rs`, the second
half of `web/park.rs` and `web/sync.rs`, and the `files/disk/windows` module.
I also read the parts of `straumr-http-core` this crate calls into
(`server.rs` response framing, the `grammar` and `head::ListElements` APIs).
I did not read the integration tests under `tests/`. I ran nothing.

## The shape in one paragraph

The crate has **three HTTP/1.1 connection drivers** over one sans-IO engine:

1. `blocking::Driver`, in `blocking.rs`, which serves `blocking::Server` and
   `blocking::serve_connection`.
2. `web::drive::drive`, generic over the `Wire` trait. It serves the in-memory
   `App::exchange`, `web::serve_connection` (through `adapter::Socket`, which
   wraps a `blocking::Driver`), `web::blocking::Server` (through `Direct`,
   which wraps an `adapter::Link`, which wraps a `blocking::Driver`) and
   `web::runtime` (through a tokio `Socket`).
3. `stub::collect_call`, a third, hand-rolled loop.

There are also **two accept/admission loops**: `blocking::listener::Listen`,
shared by both blocking servers, and `web::runtime::Server::run`. Most of the
findings below come from that multiplicity. The same exchange-level questions
get answered once per driver, and the web layer gets its transport by building
a fake `blocking::Config` and borrowing the blocking driver's private methods.

---

## 1. Axes that should be types

### 1.1 Request-body failure status as `Arc<AtomicU16>` holding raw HTTP codes
`web.rs:203` (`Body::failure`), `web/drive.rs:221,294`, `web/blocking.rs:705,714,730-734`.
Writers store `413`, `408` or `e.status().unwrap_or(400)`. Readers branch on
the integers: `Body::poll_read` checks `== 413` (`web.rs:211`),
`web::blocking::Upload::read` maps `408 => TimedOut, _ => InvalidData`
(`web/blocking.rs:730`), and `App::call` turns any non-zero value into
`Response::new(status)` (`web.rs:697`). Zero means "no failure". So the channel
carries a closed set of outcomes (route limit, upload timeout, malformed
framing with the engine's status), encoded as a `u16` with sentinels.
**Type:** `enum UploadFailure { RouteLimit, Timeout, Malformed(HttpError) }`
in a `OnceLock`, or an `AtomicU8` behind a typed accessor. It should own
`status()` and `io_kind()`. This also settles decision 2.4.

### 1.2 Millisecond `NonZeroU64` next to `Duration`
`blocking::Config::disconnect_poll_interval` and `head_read_slice`
(`blocking.rs:164,167`) and `Admission::accept_poll_interval` (`lib.rs:107`)
are milliseconds as `NonZeroU64`. Every sibling field is a `Duration`, and
`web::Config::read_slice` (`web/drive.rs:27`) is the same concept as a
`Duration`. `web::blocking::Server::serve` then has to reject a zero
`read_slice` at runtime (`web/blocking.rs:199`). **Type:** a
`NonZeroDuration` (or `Slice`) newtype, used everywhere a positive wait is
required. That makes the zero check a constructor fact.

### 1.3 Content codings as `&str`
`web/coding.rs::score(h, name: &str)`, `files.rs` (`Asset::encoding: &'static str`,
the `[("gzip", ".gz"), ("br", ".br"), ("zstd", ".zst")]` table, `coding = "identity"`),
`compress.rs` (`"zstd"`/`"gzip"` literals). On the client side,
`straumr-http/src/decode.rs:25` matches the same names, plus the `x-gzip`
alias. **Type:** `ContentCoding { Identity, Gzip, Br, Zstd }` in
`straumr-http-core`, with parse (including the alias), token, file suffix and
`Accept-Encoding` weight. `Asset::encoding` then cannot be misspelled. Also,
the server's `score` does not treat `x-gzip` as `gzip`, which RFC 9110 §8.4.1.3
asks recipients to do. The client does, so the two ends of the family
already disagree.

### 1.4 Route methods as `String`/`&str`
`router.rs:15` stores `method: String`. Matching compares
`route.method == "GET"` and `request.method_str() == "HEAD"`
(`router.rs:160-165`), even though `Method` and `MethodSet` exist and are
re-exported (`lib.rs:44-45`). The `Allow` header is built from a
`BTreeSet<&str>`. **Type:** `Method` for the known methods plus an
`Extension(token)` arm. The table becomes `Method -> value` per pattern, and
`Allow` becomes a `MethodSet` rendering. The HEAD-for-GET rule (2.6) moves into
`MethodSet`.

### 1.5 Route body limit as a bare positional `u64`
`App::route(method, path, max_body: u64, handler)` (`web.rs:658`), stored as
`Router<(u64, Handler)>`. `Body::collect(cap: usize)` adds a second cap in a
different integer type. `blocking::Config::collection_limit: usize` sits next to
`Limits::max_body: u64`, and `Default` has to `expect` that one fits the other
(`blocking.rs:197`). **Type:** one `BodyLimit(u64)` (or `ByteBudget`) used for
the route limit, the collection limit and `Limits::max_body`. The `(u64, Handler)`
tuple becomes a named `RouteEntry { limit, handler }`.

### 1.6 Route params as `Vec<(String, String)>`
`Request::params` (`web.rs:315`) is a loosely keyed list looked up by linear
scan, and `param()` returns the raw percent-encoded text. The doc on
`decode_component` warns against decoding twice or using it as a path.
**Type:** `Params` holding `RawSegment` values. A raw segment is distinct from
a decoded one, and `files::Directory::serve(raw: &str)` would take a
`RawSegment`/`RawTail` and not a `&str`, so "pass the raw tail" becomes a
type and not a doc sentence.

### 1.7 Body and reply sources as paired `Option`s whose agreement is checked at runtime
`Reply { response, source: Option<Source>, upgrade: Option<Upgrade>, error, offload }`
(`web.rs:362`). `answer()` checks at runtime that
`response.body_bytes().is_none() == source.is_some()` and that `tunnel ==
upgrade.is_some()` (`web/drive.rs:552-561`). If not, it substitutes a 500.
The invariant "a reply is buffered XOR streamed XOR an upgrade" is a sum type:
`enum ReplyBody { Buffered, Stream { len, source }, Upgrade(Upgrade) }`. With
that, the invalid combinations cannot be constructed and the runtime 500
fallback is no longer needed for them.

### 1.8 `Peer` versus `Option<SocketAddr>` versus `RejectedUnix`
The listener carries `peer: Option<SocketAddr>` where `None` means Unix
(`listener.rs:333,580`, `endpoint.rs:153`). It then splits events into
`Rejected` and `RejectedUnix` for that reason (`listener.rs:18-27`). The web
layer has a real `Peer { Tcp, Unix, InProcess }` (`web.rs:285`) and converts
with `map_or(Peer::Unix, Peer::Tcp)` (`web/blocking.rs:290`). Use `Peer`
from the listener up, and fold the two `Rejected` variants into one.

### 1.9 `head: bool, old: bool, upgrade: bool` positional arguments
`answer(w, c, cfg, reply, head, old, upgrade, bufs, info, workers)` has
`#[allow(clippy::too_many_arguments)]` and three adjacent bools
(`web/drive.rs:537`). The 408 and head-error call sites pass
`false, false, false` (`:722,742`). `head` and `old` are facts about the
request the engine already holds (`c.request()`). `upgrade` is a capability of
the wire, which already exists as `Wire::takes`. So drop `head` and `old`, and
derive `upgrade` from `takes`.

### 1.10 Diagnostics outcomes the caller cannot branch on
- `BodyError::Io(io::Error)` folds "unexpected HTTP body state" (an engine
  invariant breach, `blocking.rs:490`) into the same arm as a socket error.
- `Cancelled(io::ErrorKind)` (`blocking/context.rs:6`) carries an `ErrorKind`
  that callers cannot inspect, because the field is private and there is no
  accessor. The reasons are a closed set: connection deadline, drain expired,
  forced stop, peer disconnected. They should be an enum.
- `Driver::remaining` reports drain expiry and forced stop as
  `ErrorKind::Interrupted` (`listener.rs:426,431`). `adapter::cancelled`
  then remaps that to `ConnectionAborted` because `std` retries `Interrupted`
  forever (`adapter.rs:110`). One in-band `ErrorKind` is serving as a control
  signal, and the remap is the evidence. A typed `Stop { Drain, Forced,
  ConnectionDeadline }` error, converted to `io::Error` only at the public
  `Read`/`Write` edge, removes the trap.
- `HeadErrors::response` (`blocking.rs:769`) and `Response::from_error` decide
  the status from `HttpError` correctly, but the outcome reaches listener
  consumers only as `ListenerEvent::Failure { error: io::Error }`. A typed
  `Phase` plus a typed cause (`Timeout`, `Malformed(HttpError)`, `Transport`,
  `Cancelled`) would let an operator tell a slowloris from a malformed head
  without parsing prose.

### 1.11 Clock pairs as `fn() -> Instant` and `fn() -> SystemTime`
Every config carries `clock` and `wall_time` separately (`blocking.rs:149-151`,
`web/drive.rs:15-17`). `ContextInfo::clock: Option<fn() -> Instant>` is
re-stamped by every driver (`web/drive.rs:152,655`, `runtime.rs:211`). The
blocking `Driver` also carries `clock_override: Option<&dyn Fn() -> Instant>`,
and nothing in scope passes `Some`. Replace them with one `Clocks`
value (monotonic plus wall) owned by the connection. That retires
`clock_override` and the per-driver re-stamping.

---

## 2. Decisions made in more than one place

### 2.1 What to do when a reply has an unknown length and the client is HTTP/1.0. The sites already disagree.
- `straumr-http-core/src/server.rs:1243`: the engine frames `Chunked` on
  HTTP/1.0 as close-delimited and forces `connection: close`.
- `web/drive.rs:549`: `answer()` replaces any chunked reply to an HTTP/1.0
  request with `505`, before the engine sees it.
- `web/compress.rs:249`: `compress_with` refuses to compress unless the
  request is HTTP/1.1. It does this because compression always switches to
  chunked, which would then get the 505.
- `stub.rs:116-118`: the stub uses the engine directly, and its doc says
  `None` gives "chunked HTTP/1.1 (close-delimited on HTTP/1.0)".
So the stub and the web layer give an HTTP/1.0 client different answers to
the same reply: close-delimited versus 505. `compress` carries a workaround for
the web layer's choice. **Owner:** the engine. It already implements the
close-delimited rule. Delete the 505 override, or, if 505 is the policy, make
it an engine option so that every driver gets it. Then `compress` can drop its
version check.

### 2.2 How a head error and a head timeout are presented
- `blocking.rs:769` `HeadErrors::response`: `Detailed` versus `Empty`, chosen
  by config. A timeout gives 408 or silence.
- `web/drive.rs:714-733`: on timeout during `Progress::Head`, the web driver
  always sends `408 + close`, run through `app.decorate` (CORS headers).
- `web/drive.rs:736`: a parse error always uses `HeadErrors::Detailed`, so the
  web layer has no `Empty` mode.
- `stub.rs:560-566`: `Response::from_error`, i.e. `Detailed`, without the
  `head_errors` setting the stub's `Config` carries.
- The "feed EOF and poll once before answering a partial head" dance appears
  at `blocking.rs:589-592` and `web/drive.rs:715-716`.
**Owner:** one `HeadFailure` policy object, preferably in http-core next to
`Response::from_error`, that both drivers call. `head_errors` becomes a field
of the shared connection config (2.10).

### 2.3 Unknown `Expect` → 417
- `blocking.rs:692`: 417 unless `route_unknown_expectations`.
- `web.rs:723` `App::dispatch`: always 417, with no opt-out.
- `stub.rs:471`: always 417, sent with `conn.respond` and without the Date
  header the other replies get.
Three sites answer the same question, and only one is configurable.
**Owner:** the engine. `ServerConn` could emit the 417 as a policy outcome
(`ServerEvent::Refuse(status)`), or expose `head.expectation() -> Expectation
{ None, Continue, Unknown }` and a single `refusal()` helper.

### 2.4 Upload failure → status → reader error (see 1.1)
- `web/drive.rs:338`: parse error → `e.status().unwrap_or(400)`. Timeout → `408`
  (`:396`).
- `web/blocking.rs:744`: parse error → `e.status().unwrap_or(400)`. Timeout →
  `408` (`:806`).
- `blocking.rs:470,483`: the same classification, into `BodyError::Malformed`
  or `Timeout`.
- Readers: `web.rs:211` (413 → InvalidData), `web/blocking.rs:730-734`
  (408 → TimedOut, else InvalidData), `web.rs:697` (status → response).
There are two upload pumps (`drive::Upload::run` and `web::blocking::Upload`)
with parallel state machines: both poll the engine, feed the `Meter`, send the
interim 100, and classify timeouts. **Owner:** one sans-IO `UploadPump` that
yields `NeedRead(deadline) | NeedWrite(bytes) | Data | End | Failed(UploadFailure)`.
`BodyError` and `UploadFailure` should become one type.

### 2.5 Is this a request whose body is too large to collect?
- `blocking.rs:613`: `Length(n) if n > collection_limit` → `TooLarge`, and the
  streaming check at `:474`.
- `stub.rs:483,496`: the same two checks, copied, giving `BodyTooLarge`.
- `web.rs:731`: `content_length > limit || known > limit` → 413, then the
  streaming check in `Body::poll_read` (`web.rs:225`).
These are three sites, each pairing a declared-length precheck with a
streaming check. **Owner:** a `BodyBudget` type (1.5) with
`admit(framing) -> Result<(), TooLarge>` and `take(n)`.

### 2.6 HEAD served by a GET route, and the `Allow` header
- `router.rs:160-165`: only when `fallback` (App) is set. The public
  `Router::resolve` does not do it, so a user of the bare router gets 405 for
  HEAD on a GET route.
- `files.rs:104-105`: its own `405 Allow: GET, HEAD`.
- `web/drive.rs:762`, `stub.rs:176`, the engine's `head_only`: each decides
  "HEAD means no body" again.
**Owner:** `MethodSet` in http-core (`allows(method)`, including the
HEAD-implies-GET rule, and the `Allow` rendering), used by the router and by
`files`.

### 2.7 Which content coding wins. The sites already disagree on ties.
- `files.rs:179-185` (`embedded`): `max_by_key(score)`, where the last
  variant in caller order wins a tie.
- `files.rs:368-388` (disk): iterates gzip, br, zstd and skips when `q < best`,
  so a later coding wins a tie, and identity loses a tie to any sibling.
- `compress.rs:284-294`: compresses unless the best of gzip and zstd is below
  identity. Between the two, `zstd >= gzip` picks zstd.
- The 406 response is built twice (`files.rs:176`, `compress.rs:289`).
- `coding.rs` reimplements list and parameter parsing, although
  `RequestHead::header_list` exists in http-core (`head.rs:1768`).
**Owner:** `ContentCoding::negotiate(head, offered: &[ContentCoding]) ->
Result<ContentCoding, NotAcceptable>` in one place (1.3), with one documented
tie-break order.

### 2.8 Header list parsing done by hand
The `vary` contains `accept-encoding` check (`compress.rs:275`), `cache-control:
no-transform` (`compress.rs:266`), the `content-type` media type
(`compress.rs:259`), entity-tag lists (`files.rs:56-80`, with its own quote
toggling), `Accept-Encoding` (`coding.rs`), `access-control-request-headers`
(`headers.rs:107`, plain `split(',')`) and `cookies` versus `cookie` (below).
Each answers "what are the elements of this list field" in its own way, while
`ListElements` and `grammar::list_elements` exist in http-core and handle quoting
in one place. `headers.rs:471` `is_tchar` duplicates `grammar::is_token`,
which the same file imports at line 8, and `trim_ows` duplicates
`grammar::trim_ows`. **Owner:** http-core's `ListElements`. Add
`Response::header_list` if it is missing for outgoing responses.

### 2.9 Cookie pair grammar. The sites already disagree.
`headers::cookies` (`headers.rs:51`) splits each pair with
`trim_ascii().split_once('=')`. It accepts a space before `=`, keeps it in
the key, does not validate values and yields duplicates. `headers::cookie`
(`:58`) requires `i == key.len()` (no space before `=`), validates the value
and fails closed on duplicates. They are two public parsers of the same field,
and the same header gives different answers through them. **Owner:** one
`CookiePairs` iterator yielding validated `(name, value)`. `cookie()`
becomes "unique by name" over it.

### 2.10 Connection-level defaults and config fields, chosen per driver
Two `Config` structs repeat `clock`, `wall_time`, `limits`, `head_timeouts`,
`connection_timeout`, `write_timeout`, `linger_timeout` and `linger_bytes`
(`blocking.rs:147`, `web/drive.rs:13`), with different defaults:
- head budget: 10 s versus 30 s; idle: `None` versus 60 s
- body limit: `Limits::new()` versus `u64::MAX`
- keep-alive: `ConnectionPolicy::Close` versus `keep_alive: true`
- read slice: `head_read_slice` 100 ms (`NonZeroU64`) versus `read_slice` 100 ms
  (`Duration`)
- `Admission::max_pending`: 0 in `blocking::Config` (`blocking.rs:201`) versus 16
  in `web::blocking::Server` and `runtime::Server`
- `TcpOptions`: none for both blocking servers, but keepalive plus a 90 s user
  timeout for `runtime::Server` (`runtime.rs:297`)
`adapter::transport()` (`adapter.rs:19`) copies six fields from the web config
into a blocking config and takes `..Config::default()` for the rest. So the web
layer's transport silently runs with the blocking defaults for
`head_read_slice` and `admission`. `Link::plain` patches in `drain_timeout`
and `Link::secure` patches in `handshake_timeout` (`adapter.rs:127-144`).
It is kept in step only by hand. **Owner:** one `TransportConfig` (clocks,
write and linger budgets, connection deadline, read slice, TCP options) and one
`ExchangeConfig` (limits, head timeouts, head-error policy, expectations,
keep-alive), shared by both layers. Each server should hold one of each, with
no conversion function.

### 2.11 Lingering close and the TLS close_notify
- `blocking.rs:535` `Driver::close`: the half-close budget is
  `min(remaining, write, linger, MAX_OS)`. It discards when
  `unread || discarded`, and a linger error is reported as `Failure(Linger)`.
- `runtime.rs:134` tokio `Socket::close`: the budget is `write`, or
  `min(write, linger)`. It discards only when `unread` (there is no `discarded`
  probe state), and a linger error is reported through `ServerFailed`.
- `blocking/secure.rs:81-90`: after `drive` returns `Ok`, it separately sends
  close_notify with `min(remaining, write)`.
- `web/drive.rs:664,672,731,757`: the web driver calls `w.close(false)` on
  stop and idle expiry *so that TLS gets close_notify* (comment at `:664`). The
  plain blocking driver instead returns without closing, and `secure.rs` covers
  that case.
There are four sites deciding when and how a connection says goodbye, and
when the residue is discarded. The zero-linger budget already differs: the
blocking driver clamps to 1 ns where tokio uses the full write timeout.
**Owner:** a `Closing` policy computed once (`budget(remaining, cfg)`,
`should_discard(unread, discarded)`) over a transport trait that has
`finish_writing` plus `discard(limit, deadline)`. Both the blocking and the
tokio wire call it.

### 2.12 Admission: queue or reject, and when a waiter expires
- `listener.rs:714-721` and `runtime.rs:505-511` contain the same predicate,
  `max_connections != 0 && pending.len() < max_pending &&
  !admission_timeout.is_zero()`, written twice.
- The expiry check `now - start >= admission_timeout` is at
  `listener.rs:669` and twice in `runtime.rs` (`:460`, `:487`).
- Idle eviction under pressure: `listener.rs:197` `evict(wanted)` evicts the
  *oldest idle* connections, one per waiter. Tokio's `Pressure`
  (`runtime.rs:56`) wakes *one arbitrary* idle reader per `notify_one`, and
  only while `full`. The two policies differ.
**Owner:** a sans-IO `AdmissionQueue` (push, `next_deadline`, `expire(now)`,
`admit(slots_free)`, `evict_wanted`) used by both accept loops. The two loops
then differ only in how they wait.

### 2.13 Disconnect probe: what counts as the peer having gone
- `blocking/context.rs:134` (plain): `PROBE_READS` nonblocking reads. 0 means
  gone, and data is discarded.
- `tls/stream.rs:169` (TLS): the same loop through the TLS record layer, with
  `UnexpectedEof` also meaning gone.
They share constants but reach the decision separately. **Owner:** one
`probe(read_now: impl FnMut(&mut [u8]) -> io::Result<Option<usize>>)` that
takes the transport's try-read. `Endpoint::try_read` and `tls::Stream::try_read`
already have that shape.

### 2.14 How a worker thread's idle lifetime is set
`web::blocking::Server::worker_idle_timeout` (configurable, used by the
`Poller` spare threads) and `sync.rs:66 LINGER = 10 s` (a process-global pool,
fixed) are two thread pools that each decide how long an idle thread lives.
`Workers::default()` also fixes the sync call limit at 256 (`sync.rs:27`),
with no tie to `Admission::max_connections`. **Owner:** one pool, owned by the
server, with one setting.

### 2.15 The "invalid response → 500" fallback
`blocking.rs:508-523`, `web/drive.rs:552-582` (three sub-cases) and
`stub.rs:180-191` each run `respond_head_dated` and, on error, clear the output
and retry with `crate::invalid_response()`. That is the same recovery in three
places. **Owner:** a `ServerConn::respond_head_or_fallback` in the engine, or
a crate-level `head_out(conn, response, date) -> (Plan, Response)`. Its
diagnostics have also drifted: the blocking driver reports `Failure(Response)`,
the web driver `ServerFailed{Response, kind}`, and the stub
`ServerStubFailed{Other}`.

---

## 3. Structure

### 3.1 Split the blocking driver into transport and exchange. This is the big one.
`blocking::Driver` does two jobs. One is a deadline-bounded transport:
`attempt`, `receive`, `output`, `close`, `remaining` and `left`, plus slot,
drain and phase bookkeeping. The other is an HTTP/1.1 exchange loop: `drive`,
`admitted`, `collect`, `send` and `head_error`. The web layer needs only the
first job. It reaches into the private methods through `adapter.rs`, building a
`Driver` with a synthetic `Config` (2.10), and `Link` patches
`driver.config.admission.handshake_timeout` in place (`adapter.rs:144`).
**Move:**
- `transport/` holds a `Conn` (a `Transport` enum of Plain or Tls, a
  `Deadlines` with connection total, drain and forced stop, a `Slot` handle and
  `Clocks`) with `read(deadline)`, `try_read`, `write_all(deadline)` and
  `close(policy)`. `adapter::Link`, `adapter::Socket`, `secure::Session`
  and the transport half of `Driver` all collapse into it.
- `exchange/` holds a single sans-IO exchange state machine over `ServerConn`
  that yields `Read{deadline} / Write{bytes, deadline} / Call(head) /
  CollectBody / Close{unread}`. `blocking::Driver::drive`, `web::drive::drive`
  and `stub::collect_call` become thin interpreters of it. This is the move
  `ed029df` made for the TLS 1.2 record layer: one engine, typestate, many
  drivers. Every decision in 2.1-2.5, 2.11 and 2.15 then has one home.
- `blocking::Server`'s simple callback API (`Decision`, `Context`) becomes one
  application of the exchange engine with a "collect then call" body mode, next
  to the web `App`'s "stream to handler" mode. The current shape, where the web
  layer is built on the simple server's private driver, is upside down.

### 3.2 `Deadline` is owned by the wrong module
`blocking::Deadline` is used by `web::drive`, `web::runtime`, `tls`, `stub` and
`listener` (all through `crate::blocking::Deadline`). The tokio driver
importing from `blocking` is an edge that points the wrong way. Move it, with
`socket_attempt` and `MAX_OS_TIMEOUT`, into a `time` module. `clock.rs` currently
mixes five jobs: OS timeout caps, default budgets, the thread-local Date cache,
accept backoff, and the Windows wake socket pair. Split it into `time.rs`
(Deadline, caps, socket_attempt), `defaults` living next to the shared configs
(2.10), `AcceptBackoff` with the `AdmissionQueue` (2.12), and `wake_pair` with
the listener's platform code.

### 3.3 The listener, the Unix and TLS plumbing, and `Entry::tls`
`listener::Entry` records `tls: bool` only so that `wake()` can choose
`Shutdown::Read` over `Both` (`listener.rs:69`). `Bound { source, tls: bool }`
and `web::blocking::Place { source, tls: Option<Acceptor> }` carry the same
fact twice, and `serve_with_context` writes `#[cfg(not(feature="tls"))] tls:
false` in two places. Make the listener source carry
`Security { Plain, Tls(Acceptor) }` once. The registry entry can then ask the
transport how to wake it.

### 3.4 `web.rs` does several unrelated jobs
In 775 lines it holds: the `Body` reader and the route-limit meter, the
`Incoming` packet channel reader, `Reply` construction (eight constructors
across four delivery mechanisms), `Upgrade`, the `Source` conversion to async,
`App` with CORS, dispatch, 415 and 417, `permissive_origin`, and
`decode_component`. Split it into `body.rs` (Body, Incoming, BlockingBody from
`sync.rs`), `reply.rs` (Reply, Source, Upgrade, with the sum type from 1.7),
`app.rs` (App, Next, dispatch), and `cors.rs` (`preflight` from `headers.rs`
plus `permissive_origin`; the CORS policy is currently split across two files).
`headers.rs` is itself five things: auth credentials, cookies, CORS, SSE event
encoding and forwarded-IP walking. `client_ip` with its RFC 7239 parser is a
real module. It belongs in its own `forwarded.rs`, or in http-core's
`forward.rs`, which already exists and holds `is_hop_by_hop`.

### 3.5 `files.rs` mixes conditional-request semantics with filesystem safety
`Meta::plan` implements RFC 9110 preconditions, ranges and validators.
`disk::*` implements safe path traversal (openat with NOFOLLOW, device names).
The precondition and range logic does not depend on files: proxies and any
handler with an ETag need it. Move `plan` into a `conditional.rs` with typed
`EntityTag { weak, opaque }` (today a `String` with `starts_with("W/")`
checks in three places) and `ByteRange`, and keep `files` as one consumer.

### 3.6 Two thread pools and one executor
`web/sync.rs` keeps a process-global `static IDLE` pool. `web/park.rs` keeps
a per-server spare-thread pool. `web/blocking.rs::Exec` is a hand-rolled
executor that parks connections on the poller. That makes three concurrency
mechanisms with separate limits and lifetimes (2.14). The global static means
two `App`s in one process share idle threads but not limits. Fold them into a
single per-server `Threads` service that the poller hands work to and that
synchronous handlers borrow from.

### 3.7 Two admission loops
`listener::Listen::accept_loop` (with poll and a wake socket) and
`runtime::Server::run` (with tokio select) implement the same state machine
(2.12) in two styles. With a sans-IO `AdmissionQueue` they become two short
loops. Today `runtime` also cannot serve several listeners under one admission
budget, as `web::blocking::Server` can. It has the `listener: usize` field
instead, and the doc says to build one server per listener. A shared queue
would make multi-listener tokio serving a small addition.

### 3.8 The stub is a fourth driver
`stub.rs` reimplements head reading, the 417, the 100-continue, the collection
limit, the error response and the fallback with its own blocking reads, and it
ignores most of `Config`: `head_errors`, `route_unknown_expectations`,
`connection_timeout` and lingering close. Once 3.1 exists, the stub should be
an `App` or exchange-engine handler (match, script, then fault injection at
the transport layer). That way the fixture the other crates test against
behaves like the real server. As it stands, a client test that passes against
the stub can fail against `web::Server` because of 2.1.

### 3.9 Re-exports in `lib.rs`
`lib.rs:42-49` re-exports about 40 http-core items, including grammar
internals such as `ChunkedDecoder`, `ChunkStep`, `RawHead` and
`parse_request_head`. Pre-1.0 this is cheap, but it makes the server crate a
second public face of http-core, and the `Send + Sync` assertion block in
`lib.rs:61` tests http-core types from the wrong crate. Re-export only what a
server user names, and move those assertions into http-core.

### 3.10 Test layout
The integration tests are named after drivers (`blocking.rs`, `web.rs`,
`runtime.rs`, `stub.rs`, `tls.rs`). I did not read them. The decisions in §2
are per-exchange and should hold for every driver, so the layout that follows
the design is one conformance table: a wire input, then the expected bytes or
outcome, run against `blocking::Server`, `web::blocking::Server`,
`runtime::Server`, `web::serve_connection`, `App::exchange` and `Stub`. 2.1,
2.2, 2.3 and 2.11 are exactly the kinds of drift such a table catches and
per-driver files do not.

---

## 4. Other things noticed

- **Bug-shaped: `Router::resolve` and HEAD.** The public router never maps HEAD
  to a GET route (`fallback` is false), while `App` does. A bare-router user
  gets 405 for HEAD with `Allow: GET`, which advertises a method set that
  RFC 9110 says implies HEAD.
- **`x-gzip`** is not recognised in `Accept-Encoding` (1.3).
- **`web::Config::idle_buffer_bytes = 0`** by default. Combined with
  `shrink_idle_above(0)`, every keep-alive wait longer than 1 s frees the
  buffers, which is probably intended. Note that `Memory`'s `idle_read`
  never calls `shrink`, so `App::exchange` cannot test that path.
- **`blocking.rs:474`** `self.config.collection_limit - body.len()` is safe only
  because the check before each extend keeps `body.len() <= limit`. The stub
  copies the same subtraction (`stub.rs:496`). The `BodyBudget` from 2.5
  removes the reliance on that ordering.
- **`Driver::clock_override`** is never `Some` inside the scope. It is a
  dead axis (1.11).
- **`web/drive.rs:600`** `Sink` and `Nothing` re-derive "producer wrote another
  length than declared" separately from the engine's `length_reached` and
  `BodyLengthMismatch`. That is a fourth length check next to `Encoded::push`
  (`compress.rs:104`) and `expect_eof`. The engine should own "bytes left in
  the declared body" and expose it.
- **`runtime.rs:252-260`** `request_timeout` answers 503 on expiry, while
  upload timeouts answer 408. Those are different meanings and fine, but there
  is no typed outcome a logging layer can use to distinguish them except the
  status code.
- **TLS ALPN policy** (`tls.rs:329`) refuses any configured ALPN other than
  `http/1.1`. That is correct for this server, but it is a policy the TLS
  config cannot express itself. If h2 server support ever lands, this check and
  the hard 505 and HTTP/1.1 assumptions move together, so keep them next to each
  other.
- **`App::call` reply override** (`web.rs:697-705`) replaces a handler reply
  with the latched failure status when `status < 400 || source.is_some() ||
  error.is_some()`. A handler that already returned a 4xx or 5xx buffered
  response keeps it, but gets `close()`. This is subtle and undocumented in
  types. With 1.1 it becomes `match (failure, reply.body)`.
