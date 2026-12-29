# Design reading: `http-client`

Scope: `crates/straumr-http` without `session`, `transport`, `socket` and `tls`. I followed
questions into those four, and into `straumr-http-core`, `straumr-proxy`, `straumr-ws`,
`straumr-diagnostics`, `straumr-time` and `straumr-family-tests`.

Everything here comes from reading code. Nothing was built or run. Behaviour described as a
bug was traced through the source and has no reproduction yet. Paths without a crate are
under `crates/straumr-http/src`.

## Summary, in the order I would act

1. **Bug (2.1).** A cross-origin redirect silently strips `If-Match` and the other
   preconditions, then still repeats a bodyless `DELETE`, `PUT` or `POST`. A conditional
   delete becomes an unconditional one.
2. **Split the error type and the crate (3.1, 1.1).** Connectors return the client's own
   `Error`. That is why evidence has to be scrubbed, provenance tracked and half the type put
   behind `cfg`. A dialling crate with its own `ConnectError` removes the problem.
3. **Put reasons in `ErrorKind` (1.2).** Most reasons can only be reached by downcasting
   `source()`.
4. **One sans-IO scheduler for the pool (3.2, 2.2).** Admission is spread over five modules,
   three waiting lists and seven lock classes. "Has this caller stopped being polled?" is
   answered by four separate mechanisms.
5. **Stop sending body errors through `io::Error` (1.3).** One visible result: our own refusal
   to start a reader thread is reported as the application's reader failing.
6. **Make the response say what became of its content coding (1.4).** Today an undecoded body
   is told only by a header that was left in place.
7. **Use `straumr_time::Timeout` (1.5).** It exists. The configuration uses `Duration::MAX`.

---

## 1. Axes that should be types

### 1.1 A connector's error is the client's error

`transport::Connector::connect`, `Router::route`, `ForwardRequest::authorize` and
`ForwardExchange::{before_write, response}` all return `crate::Error`. That type can carry
a `CallRecord` (origin, dispatch, `unprocessed`, stream, lost attempts) of *some* request. A
foreign connector can therefore hand in evidence about another request. The code defends
against this by hand at every seam:

- `Error::connector_failure` clears `call` and `provenance`, called from `transport::held_to`.
- `Error::of` replaces the record, with a special case that keeps `Phase::Dial`.
- `Error::of_dial` overwrites it, and `Error::connected` clears the connect stage.
- `Provenance::{Ordinary, ResponseRead}` exists only to tell our reader's error from someone
  else's `Error` inside an `io::Error`.
- `tests/driver/redirects.rs::driver_an_error_of_another_request_brings_no_evidence` and
  `error/tests.rs::a_route_failure_cannot_assign_another_requests_connection` hold it in place.

The kinds are just as wide. A connector can return `ErrorKind::Decode`, `Json`, `PoolFull` or
`TotalTimeout`. `client/timing.rs` has a branch for the last one ("A connector can return a
TotalTimeout belonging to another call"). `straumr-ws/src/dial.rs`, `From<HttpError> for
DialError`, needs `_ => Connector` to absorb kinds that no dial can produce.

**Wanted:** `ConnectError { stage, kind: ConnectKind, .. }`, with only what a dial can say:
lookup or dial failure, TLS setup, TLS with a named peer, proxy outcomes, timeout, local
failure, unusable route. Forward hooks get it or a smaller `ForwardError`. The client wraps it
once, with evidence that only the client can mint. The scrubbing then has nothing to scrub.

The timeout modifiers belong in the same change. `of_own_limit` and `of_deadline` change
nothing unless the kind is `ConnectTimeout`, and `transport.rs` calls `.of_deadline(..)` on
errors that often are not timeouts. A connector that forgets either gets `Spent = None`, which
quietly means "do not share this failure". Make the owner part of the variant:
`Timeout { stage, limit: Limit::Own | Limit::Caller(Deadline) | Limit::Share }`.

### 1.2 Kind and reason are chosen separately, and the reason is behind `dyn`

`Error::with_source(kind, source)` accepts any pair. The relation between them exists only in
doc comments such as "The source says why, an `InvalidRequest`, an `InvalidSetting` or a
`ReservedHeader` for most".

- `ErrorKind::Invalid` can have as its source `InvalidRequest`, `InvalidSetting`,
  `ReservedHeader`, `h1::UsageError` (`session/http1.rs::not_begun`), `h2::conn::SendError`
  (`session/http2.rs`) or a proxy `ConnectError` (`straumr-proxy/src/http.rs::http_error`).
  A caller cannot enumerate them.
- `Decode`, `Resume`, `Json` and `Connect` each have one main reason type (`DecodeError`,
  `ResumeError`, `InvalidJson`, `DialError`) and no accessor. `tls()`, `construction()` and
  `body_failure()` do have one, so the crate has already met the need three times.
- `straumr-proxy/src/pac/script/load.rs::dial` is an in-house consumer that writes the
  `source()?.downcast_ref::<DialError>()` itself, and decides from it whether traffic may go
  past a PAC script.

**Wanted:** `Decode(DecodeError)`, `Resume(ResumeError)`, `Json(InvalidJson)`,
`Invalid(InvalidReason)`, and a dial variant that holds or exposes the `DialError`. Then
`with_source` is for foreign causes only, and `ErrorKind::classification`, `Display` and
`diagnostic()` match on data.

`InvalidRequest` (`reason.rs`) is also too wide. Its 31 variants mix five things:

- builder mistakes (`HeaderName`, `Json`, `PartName`, ...);
- admission (`SchemePolicy`, `TraceBody`, ...);
- connector construction (`EmptySocketPath`, `RelativeSocketPath`, `SocketPathNul`,
  `SocketPathTooLong`, which `socket/connect.rs` returns, so a socket module depends upwards
  on request reasons);
- the environment (`Runtime`, `Clock`);
- a connector's fault (`Route`).

`AdmissionFailure::Request(InvalidRequest)` can thus claim `SocketPathNul`. `RequestPolicy`
produces only eleven of the variants. A caller matching on
`RedirectRefusal::Inadmissible(AdmissionFailure::Request(..))` sees all 31. Split it into
`BuildError`, `AdmissionFailure` (flat, with its own variants), `UnixPathError` and
`ContextError`.

### 1.3 The body pipeline carries typed errors through `io::Error`

`body::Reader` is `Box<dyn AsyncRead>`, so every internal stage has to encode its outcome as an
`io::Error` payload and the next has to dig it out:

| Fact | Encoded by | Recovered by |
|---|---|---|
| declared length missed | `body::Missed` | `Error::request_body`, by downcast |
| reader panicked | `body::Panicked`, in `session.rs` | `Error::body_failure`, by type test at query time |
| impossible read count | `body::ImpossibleCount` | same |
| codec, input or local failure | `decode::Failure` | `decode::classify` |
| any response failure | `io::Error::from(Error)` | `Error::from_body` |

Consequences that can be observed or are close to it:

- **Our refusal is blamed on the application.** `Body::reader` and `Body::reader_on` take a
  place from `ReaderService`. When its queue is full, `Places::take_reporting` gives a bare
  `QuotaExceeded`, and when the thread does not start, `Pipe::start` gives the OS error. Both
  become `ErrorKind::RequestBody`, and `Error::body_failure()` answers
  `RequestBodyFailure::Reader(io)`, documented as "The reader's error". The reader was never
  called. For connections the crate says `Local(LocalKind::Thread)` in the same situation. The
  default service is process-wide with 64 running and 1,024 waiting, so one busy component can
  cause this in another.
- **An operator does not see the panic.** `Panicked` and `ImpossibleCount` are not in the list
  of `shown::known`, so `Debug` and `OperatorError` print only the `io::ErrorKind`.

**Wanted:** an internal `trait BodySource { fn poll_read(..) -> Poll<Result<usize, BodyFault>> }`
with `BodyFault { Panicked, ImpossibleCount, Length(BodyMismatch), NoReaderPlace,
ReaderNotStarted(io::Error), Reader(io::Error) }` on the way up. On the way down, `Hold`,
`Bounded`, `Gzip` and `Zstd` return `Result<usize, Error>` directly. `io::Error` then appears
only at the public edge (`impl AsyncRead for Response`) and around the one codec that forces it
(`async_compression` for Brotli). `Input`, `Failure::Input`, `from_body` and most of `recover`
go away.

### 1.4 Whether a body was decoded is not in the response

`decode::coding` passes a body on undecoded when there is more than one coding, an unknown one
or an unreadable field. The caller learns this only by noticing that `Content-Encoding` is still
there. When it was decoded, `Content-Encoding` and `Content-Length` are removed, so what the
server sent is lost.

`straumr-proxy/src/pac/script/document.rs::fetch` shows the cost. It re-parses
`Content-Encoding` with its own splitter to decide whether the client undid it. That decision
belongs to `decode.rs`, and is now made twice with two parsers (`grammar::list_elements` there,
`split(',')` here).

**Wanted:** `Response::coding: BodyCoding { Identity, Decoded(ContentCoding), Untouched(why) }`,
where `why` distinguishes "decoding off", "a range", "stacked", "unknown" and "unreadable".

Next to it: `ErrorKind::Decode` covers both a broken content coding and `Response::text()`
finding no UTF-8 (`DecodeError::NotUtf8`). The latter is about text, as `decode::report` has to
note when it skips it. It deserves its own reason type.

### 1.5 `Duration::MAX` means "off"

`Config::{head_timeout, idle_timeout, total_timeout, continue_timeout}`,
`Request::{timeout, head_timeout}` and `DialOptions::{attempt_delay, keepalive}` are bare
`Duration`s with a magic value. `connect_timeout`, `ping_interval`, `ping_timeout` and
`IdlePool::timeout` are `NonZeroDuration`, whose `MAX` is magic too. Off does not mean the same
for each: `ping_interval` off sends no pings, `ping_timeout` off sends one and waits for ever,
`keepalive` off leaves the system's setting.

`straumr_time::Timeout { Off, After(Duration) }` exists, is public, and is used only inside
`straumr-time`, to decode the magic value and to divide a deadline. `straumr-ws` has a second type
of that name in `conn/timers.rs`. Take it in the configuration, plus a non-zero variant. In
`Request` the `Option` then reads "inherit, off, or after" with no convention to remember. The
rule holds for the whole family (`straumr-server` documents the same magic), so change it
everywhere at once.

### 1.6 `ClientLimits` is half typed, and the types stop at the pool

`limits.rs` has newtypes for `OriginCount`, `ConnectionCount`, `PendingDialCount`,
`ReadAheadBytes`, `StreamCount` and the windows. In the same struct `request_fields`,
`url_bytes`, `request_field_bytes`, `h1_response_head_bytes` and `h1_response_fields` are
`usize`: two counts and three sizes that can be swapped silently.
`Config::max_connections_per_host` is a bare `usize` outside `limits`, beside
`limits.connections`, which is typed.

- The newtypes have public fields and check nothing. "At least 1" is a runtime test in
  `Config::derive`. `NonZero` inside `OriginCount`, `ConnectionCount`, `StreamCount` and
  `ReadAheadBytes` removes those rows and their tests.
- `Pool::new` unwraps everything again into `max_origins`, `max_connections_per_host`,
  `max_idle` and `pending`.

### 1.7 Two `pending` counters that count in opposite directions

In `client/pool.rs`, `Pool::pending` and `Origin::pending` are both `Arc<AtomicUsize>`.
`Pool::pending` holds the *remaining* registrations for shared dials: it starts at the limit,
`Waiting::admit` takes one away, `Permit` gives it back. `Origin::pending` holds the dials *under
way*: it starts at zero, `begin_dial` adds one, `PendingDial` takes it away. `idle_room` is a
third of the same type, counting down. Passing the wrong one compiles. A `Permits` type
(`try_take() -> Option<Permit>`) for the two that count down and an `InFlight` type for the other
settle it.

### 1.8 Offsets and lengths in `resume`

`download_sized(url, offset, etag, total)`, `upload(url, offset, total, chunk)`,
`probe(url, total)` and `parse_acknowledgement(.., total)` take bare `u64`s. In `upload` the two
are adjacent. The module turns them into a checked `Span` internally and then hands back bare
numbers (`Prefix::next_offset`, `EarliestGap::start`). `CompleteLength(u64)` and a `ByteOffset`
that comes from `Prefix`, from `EarliestGap` or from an explicit constructor would also say
where an offset came from, which is the module's stated rule ("server-confirmed offsets only").

`ResumeError` holds two status types: `UploadStatus(http::StatusCode)` and
`Status(straumr_http_core::Status)`.

### 1.9 A pinned request is an ordinary request that is checked later

`resume::{download, upload, probe}` return a `Request` whose fields are all public, so nothing
stops an edit that breaks the pin. The repair is `Download::validate` and `Upload::validate`,
which re-check URL, method, body, redirect policy and three fields at send, plus
`Body::upload_pin: Option<Arc<()>>`, a field on every body used only to recognise one by
address.

A `ResumeRequest` that owns the pinned parts and offers only the safe edits (credentials,
timeouts, extra fields that are not pinned) makes the broken state impossible. The variants
`ResumedDownload` and `ResumedUpload`, both `validate`s and `upload_pin` go.

### 1.10 `Config::addresses` is a map keyed by a string with rules

The key has to be spelled exactly as `Url::host_str` gives it: lower case, `xn--`, brackets, dot.
`config.rs::is_url_host` finds out by parsing a made-up URL. A `HostKey` with a parsing
constructor puts the rule where the mistake is made. `InvalidSetting::rejected_host` and the
port check go with it if the value is a pinned address with a non-zero port.

Under `HttpsOrLoopback`, a pin for `localhost` that is not loopback can be known when the client
is built. It is found per request as `InvalidRequest::PinnedAddress`.

### 1.11 A URL that HTTP can send is checked four times and never recorded

"Is this path and query a valid request target?" is asked in `policy.rs::well_formed` by
`RequestPolicy::check`, again by `RedirectPolicy::next`, again in `session/http2.rs` (where
failure is an invariant) and once more by the HTTP/1 request writer. `OriginHost`, "the validated
endpoint", owns a parsed authority but not a parsed target, so it can hold `/%zz`.

Let `OriginHost::from_url` parse the `OriginForm` and keep it. `session::request_path`,
`well_formed` and the HTTP/2 invariant disappear, and connectors get the guarantee too.

### 1.12 Smaller ones

- `InvalidSetting { id, pin: Option, limit: Option }` is a sum type written as a product.
- `decode::ResponsePlan::select(exact: Option<u64>, automatic: bool, ..)` can be asked for both.
  Pass the plan.
- `RequestPolicy::admit(request, cfg, left_origin: bool)`: an enum `Hop::{First, SameOrigin,
  LeftOrigin}` says it at the call.
- `Dispatch::join` is written out as a match, though the type derives `Ord` "in the order of
  progress" and `join` is `max`.
- `pool::Asked` carries its origin and home, and `Pool::checkout` compares them with its other
  arguments and reports an invariant if they differ. Take origin and home from it instead.
- `Slot::granted()` followed by `Slot::grant() -> Result<Granted>` is a check and an invariant.
  A wait that resolves to `Granted` needs neither.
- `Pool` has four places that look an origin up again and report `Error::invariant()` if it is
  gone. A handle to the origin held by the ticket or the spot would not need the lookup.

---

## 2. Decisions made in more than one place

### 2.1 May this request be repeated at another place? (contains the bug)

Three sites decide whether sending a request again is safe:

- `policy.rs::repeats`, for a lost connection: idempotent method, or known unprocessed.
- `RedirectPolicy::next`: the redirect kind and whether a body can be replayed.
- `policy.rs::can_forward_cross_origin`: which fields go along.

Nobody asks whether the request still *means* the same. On a 307 or 308 to another origin,
`RedirectPolicy::next` refuses only if there is a body that is not empty
(`RedirectRefusal::CrossOriginBody`). A bodyless `DELETE`, `PUT` or `POST` is followed.
`headers.retain(can_forward_cross_origin)` then leaves `Accept`, `Accept-Language`,
`Accept-Encoding` and `User-Agent`, and drops `If-Match`, `If-Unmodified-Since` and
`If-None-Match` with the rest.

So `DELETE /doc` with `If-Match: "v1"`, answered `307` to another host, goes out as an
unconditional `DELETE`. The caller sees a success and nothing in `Response` tells. The same holds
for an idempotency key on an empty `POST`. It needs `Redirect::Follow`, which is not the default.
I found no test that names a precondition in this crate.

For a `GET`, `Range` is dropped in the same way. The caller asked for a part and gets a 200 with
the whole. That is legal and visible in the status, but it is a surprise on the common path from
an API to a storage host.

**Wanted:** one owner, `client/repeat.rs`, that answers "may this be sent again, there, in this
form" for both causes. If stripping would remove a precondition from a method that is not safe,
refuse with a new `RedirectRefusal::CrossOriginPrecondition`. Decide explicitly whether unsafe
methods without a body should cross origins at all.

`repeats` also lists the idempotent methods itself, where `straumr-http-core/src/client.rs` uses
`http::Method::is_idempotent` for pipelining. The two agree with the `http` versions I looked at
(1.5 and 1.6 include `QUERY`). The comment "New methods recognized by http require a replay
policy decision" suggests that the copy is deliberate. If so, a test over all known methods should
compare the two, so that the decision is actually asked for.

### 2.2 Has this caller stopped being polled?

A parked future must not hold others up. Four mechanisms decide when a caller counts as absent:

| Site | State | Who acts |
|---|---|---|
| `gate.rs`, `Hold::Open(end)` | a turn not taken | the gate's `Attendant` |
| `dial.rs`, `State::{ready, end, absent}` | a dial not driven | the `Attendant` through `Dial::help` |
| `session/waiting.rs`, `Offer::end`, `Seat::absent` | an offer not taken | the connection's pump, through `Capacity::lapse` |
| `pool.rs::admit`, `patience` and `over` | the leader waiting for a hidden place | the caller itself |

All use `OFFER_TIME`. The comment on that constant (`socket/tuning.rs`) says they have to stay
equal so that "each layer give[s] a stalled caller the same chance". That is one decision held in
step by one constant and four state machines. See 3.2 for the owner.

### 2.3 Was the connection already in the pool?

- `call.rs` answers with `ReservationSource::{Inventory, Dial}` and allows a replay for the first.
- `Evidence::reused` and `H1Engine::reused` answer with the request's ordinal on the connection.

They disagree for a shared dial. The caller that checks the connection in gets
`ReservationSource::Dial` and no replay. A waiter that finds a place on that same new connection
a moment later gets `Inventory`, so it may replay, though `connection_reused()` can say
`Some(false)`.

It is sharper for a dial that its caller left. `Checkout::Dialed` hands over a connection that may
have sat unattended for up to `HANDOVER_TIME`, one second, which is exactly the kind that can be
stale. Whoever takes it over is recorded as `Dial` and gets no replay, although it did not dial.
Decide replay from a property of the connection (idle or unattended since when) and record it with
the reservation.

### 2.4 Which failures mean that the connection went away under the request?

- `policy.rs::repeats`: `ConnectionClosed`, `Transport`, `Truncated`, `GoAway`, `PingTimeout`.
- `Display for Error`, for adding the peer's `GOAWAY`: `ConnectionClosed`, `Transport`,
  `Truncated`, `OriginTls`, `ProxyTls`, `PingTimeout`.
- `Session::refusal`: anything becomes `ConnectionClosed` if the request had not begun.
- `straumr-proxy` `document.rs::judge`: `Truncated`, `Transport`, `ConnectionClosed`.
- The rustdoc of `Replay::StaleConnection`, in prose.

They differ on TLS. A pooled connection that the server ends with an alert is `OriginTls` for a
request that has begun, and is not replayed. For one still queued on the same connection it is
`ConnectionClosed`, and is. The unit test in `policy.rs` lists `OriginTls` among the kinds that
are not repeated, so this may be meant, but the difference then hangs on a race. The pump knows
the fact. Record "the connection ended" in `session::Loss` and stop inferring it from kinds.

### 2.5 Did it run out of time, and whose fault is it?

*Time:* `ErrorKind::classification().timeout`, behind `Error::is_timeout`, counts the client's own
limits. `straumr-proxy/src/pac/script/load.rs::ran_out` counts `TotalTimeout`, `ConnectTimeout`,
`DialError::Silent` and `DialError::Expired`. Both can be right for their purpose, but the second
exists because the first cannot say "the system gave up waiting".

*Fault:* `HttpFailure::level` in the diagnostics treats local, socket, worker and TLS setup
failures as this host's, but not a cancelled task. `Says::Here` in `load.rs` takes `TlsSetup` and
all of `Local(_)`, a cancelled task included, and that choice decides whether a PAC failure is
cached. `straumr-ws` counts only `Local(Socket)` among its connect failures and puts the other
local ones under `Connector`.

**Wanted:** one method beside the kinds, `ErrorKind::party() -> Party { Request, Host, Peer, Proxy,
Time }`, or two if time is orthogonal, with the three consumers built on it.

### 2.6 Names mirrored into the diagnostics and compared by a source parser

`LimitKind` and `HttpLimit`, `ConnectStage` and `HttpDialStage` are pairs with identical variants
and hand-written maps between them. `straumr-family-tests/tests/diagnostic_names.rs` reads both
source files as text, splits at `pub enum`, and compares. That is two copies held in step by a test.

The test does not cover the other mirrors: `DecodeError` and `HttpDecodeRejection`,
`ContentCoding`, `DecoderKind` and `HttpCoding`, `Protocol`, `HttpProtocol` and
`HttpRetiredProtocol`.

`straumr-http` already depends on `straumr-diagnostics`. Define `ConnectStage` and `LimitKind`
once, there, and re-export them from the client. The rustdoc naming each setting moves along. The
coding wants one enum that `straumr-diagnostics` can take without depending on the grammar crate.
If that edge is unwanted, generate both from one macro.

### 2.7 Every default is written four times

The code, the rustdoc of each field and a table in the documentation state each default.
`client/defaults.rs` and `client/defaults/inventory.rs` parse the Rust source and the document and
compare them. The inventory is a fourth list, and it names every field again. Constants outside
the inventory have no such check: `LimitKind::DecoderWindow` says "exceeds 16 MiB" where the owner
is `ZSTD_WINDOW_LOG`, and the existing test for that constant compares it with the readme only.
`LimitKind::ResponseLine` says "8 KiB each", which is a constant of the core. The defaults of
`ReaderService` (64 and 1,024) are literals in `body.rs` and documented nowhere.

The `limits!` macro already has the field, the unit, the identifier and the default in one place.
Let it emit `#[doc = ...]` for the default as well, and put the rest of `Config` through the same
table. Then the rustdoc cannot drift and the inventory is generated. The one test that is left
renders the document's table.

### 2.8 Smaller ones

- *Which excess is reported, the range or a limit?* `ResponsePlan::open` lifts the wire limit when
  `exact <= wire`, and `BodyBudget::accept` prefers the range when `exact <= ceiling`. The same
  precedence twice, for two limits. Give the budget all three.
- *What does a followed redirect imply for dispatch?* `History::redirect` starts from `MaybeSent`,
  and `Evidence::redirect` joins `MaybeSent` again.
- *Which errors quote nobody?* Answered by the list in `shown::known`, by `with_plain_source` at
  each construction, and by the generated reasons. `Panicked`, `ImpossibleCount` and
  `transport::InvalidOrigin` are safe and not listed. A trait implemented beside each type would
  make the omission visible there.
- *How are HTTP/2 streams limited?* `Config::derive` puts `h2_streams` into the core's
  configuration, and `H2Engine::new` applies the raw setting once more with
  `client_stream_limit`. The compiled settings should be complete.
- *Byte ranges.* `resume.rs` parses and writes `Content-Range` and `Range`,
  `straumr-server/src/web/{conditional,files}.rs` does the opposite halves, each with its own span
  type and number parser. Client and server each decide what a range means. A `ContentRange` and a
  `ByteRange` in `straumr-http-core` would own it, next to `EntityTag`, which both sides share.

Checked and healthy: whether a field carries a credential has one owner in
`straumr-http-core/src/fields.rs`, asked by the request builder, the response map, the TRACE rule
and the HPACK encoder. A credential put straight into the public `Request::headers` is therefore
still never indexed. Loopback names have one owner too, used by admission, name lookup and the proxy.

---

## 3. Structure

### 3.1 There are two crates in here

The features `connector` and `high-level-client` cut `straumr-http` in two. `lib.rs` needs a dozen
compound `cfg` groups and a macro to say so. `error.rs`, `reason.rs`, `shown.rs`, `locks.rs` and
`socket/tuning.rs` are each split down the middle by `cfg(feature = "high-level-client")`.
`Error` itself has a different set of fields per feature.

Users follow the same line. `straumr-ws` and `straumr-proxy` depend on `straumr-http` for
dialling, TLS policy, `Connector` and `DialError`, and need no client for that. The exception is
the fetch of a PAC script, which uses the whole client and is why `BlockingClient::for_pac_script`
is a hidden public function.

**Proposal:** a crate `straumr-dial`, holding `socket`, `tls`, `transport`, `offload`, `clock` and
the connection half of the errors (1.1). `straumr-http` sits on top with `client`, `session`,
`body`, `decode`, `request`, `resume` and its own `Error`. `straumr-ws` drops its dependency on an
HTTP client, and `straumr-proxy` takes `straumr-http` only for its HTTP connector and PAC.
Dispatch evidence (`Dispatch`, needed by `ForwardExchange`) goes with the forward-proxy contract,
which is about HTTP exchanges. That part of `transport/stream.rs` can live in either crate. I would
put it in `straumr-dial`, so that connectors need only one.

This is the largest move here, and it pays the most: the scrubbing in 1.1, the split types and the
upward edge from `socket/connect.rs` to `InvalidRequest` all come from it.

### 3.2 The pool's scheduler is spread over five modules and two directories

One question, "who gets which place, and who may dial", lives in:

- `client/pool.rs`: topology, eviction, host limit;
- `client/gate.rs`: whose turn it is to dial;
- `client/dial.rs`: the dial and its stand-in driver;
- `session/waiting.rs`: offers of free places;
- `session/slots.rs`: the client-wide connection count and its queue;

with `session/order.rs` (the pool's sequence numbers) and the `Site`, `excess_end` and idle permits
in `session/pipe.rs` reaching back into it. A caller can stand in three lists at once: the gate's
`queue`, the table of `Waiting` and the slot `queue`. Seven of the lock classes in `locks.rs`
(`Pool`, `Gate`, `Slots`, `Capacity`, `Waiting`, `Stage`, `Dial`) exist for this, with a ranked order
between them. `Pooled`, `Driven` and `Room` are traits with one real implementation each, made to
stop the compiler's `Send` search from walking the circle of owners.

Each piece is careful. The cost is in the joints: re-looks after every unlock, wakes that "promise
nothing", four stall detectors (2.2), and comments that explain races between modules. The crate's
rule is sans-IO cores with thin drivers. The protocol engines follow it and the scheduler does not.

**Proposal:** a `Scheduler` without I/O, wakers or futures. Inputs: a caller arrives, is polled or
goes; a dial starts, is ready, ends or fails; a connection's free places change; it retires; time
passes. Outputs: wake this caller, grant this place, start this dial, evict that connection, look
again at this time. One lock per client around it. The driver keeps wakers and futures by id and
carries out the outputs after unlocking. One field per caller says whether it is absent.

What it buys: one waiting list and one order, one stall rule, model tests that run the scheduler
through any interleaving with no runtime, and no trait objects just for `Send`.

What it costs: the pump of each connection would report changes of free places to a client-wide
lock, where today it mostly takes its own. That matters for HTTP/2 with many short streams, so
measure it first. Keeping the per-connection count as an atomic and reporting only when somebody
waits should be enough. The existing tests under `client/pool/tests` and `client/dial/tests.rs` are
a good specification to carry over.

If the rewrite waits, at least move `slots.rs`, `waiting.rs` and `order.rs` to `client/pool/`. They
are the pool's, and `session` only needs to report to them.

### 3.3 `session` and `client` depend on each other

`session.rs` imports `crate::client::Settings`. `client` imports a dozen names from `session`.
`Settings` derefs to the application's whole `Config`, so a connection's pump can read redirects,
pins and the connector. Compilation is also incomplete: the pump takes the compiled `h1` and `h2`,
and the raw timeouts, `h1_read_ahead`, `h2_streams` and `idle_pool`.

Give `session` its own `SessionConfig` with exactly what a connection uses, built by
`Config::derive`. The edge then points one way, and "nothing can change it" holds for all of it.

Nearly every module starts with `use super::*` and the crate root globs `http::header::*`, so none
of these edges shows in the imports. Explicit imports would have made this one obvious.

### 3.4 Files with several jobs

- `body.rs` has the public body, the prepared body, the length check, a pipe to a reader thread with
  its admission service, and multipart forms. Suggested: `body/{content,length,blocking,multipart}.rs`.
  The reader pipe is a second "run foreign blocking code on a thread and bring back result or panic"
  beside `offload::run`. It streams and the other does not, but what happens to a panic, to
  cancellation and to a refused thread should be decided once.
- `client/policy.rs` has admission, content negotiation, replay and redirects. Content negotiation is
  split further: `Plan` offers a coding, `Sent::decode` judges the status, `ResponsePlan::select`
  picks, `Download::length` refuses a coding. Move `Plan` to `decode/negotiation.rs`, with one object
  from offer to opened body.
- `client/config.rs` has the policy enums, the settings and the compilation into protocol limits.
- `limits.rs` has public units, public settings, defaults and private buffer sizes. The pool's tuning
  (`OFFER_TIME`, `HANDOVER_TIME`, `KNOWN_PATHS`, `KNOWN_PATH_BYTES`) and the pump's (`FAREWELL_*`,
  `PUMP_STEPS_PER_POLL`, `SHUTDOWN_STEPS`) are in `socket/tuning.rs`, behind the `cfg` of the client
  they belong to, while the pool's `EXCESS_TIME` is in `limits.rs`. Put each beside its user.
- `resume.rs` is generic for downloads. `parse_acknowledgement` is Google Drive's protocol and
  `next_expected` reads Microsoft Graph's `nextExpectedRanges` out of a `serde_json::Value`. Provider
  formats do not belong in the HTTP client. Keep the generic span and move those to an example or a
  crate of their own.
- `error/client.rs` also holds `InvariantSite` and `RequestBodyFailure`. With 1.1 and 1.3 the file
  shrinks to evidence.

### 3.5 Two parallel request interfaces

`Request` has fallible steps and `RequestBuilder` repeats ten of them without failing, then offers
`edit` for whatever was not repeated (`expect_continue`, `head_timeout`, `replay`, `redirects`,
`decoded_limit`, `never_index_target`). Every new request setting has to be decided three times:
field, step, builder. Also `Request::headers` is both a public field and a method.

Since compatibility is free, make the builder the one way to build, with every setting, and `Request`
the finished value with accessors. That is also what 1.9 needs.

### 3.6 Tests

- The unit tests of the pool and the dial are `cfg(feature = "tokio")`. The blocking driver has no
  attendant and other timing, and its scheduling is only covered end to end. A scheduler without a
  runtime (3.2) removes the difference.
- `tests/driver.rs` is a harness and a bag. `driver_policy` alone checks `Retry-After`, Graph offsets,
  resume validators, multipart names, a refused dial and reserved headers. The two resolver tests there
  belong with the socket tests. `tests/driver/redirects.rs` holds two tests about forward proxies and
  one about foreign evidence.
- The HTTP/2 `frame` helper is written out in `tests/{driver,protocols,replay,retired}.rs`. The copies
  are harmless. They do show that a scripted HTTP/2 peer is missing from the test crates, where there is
  one for HTTP/1.
- Several unit tests sit as bare `#[test]` functions between production items (`client.rs`,
  `client/history.rs`, `client/timing.rs`, `body/budget.rs`, `request.rs`, `error/client.rs`).
- Every file that sets a diagnostics observer needs its own binary, because the observer is
  process-wide. `straumr_diagnostics::gather` is per thread. If a client could be given an observer,
  those binaries would fold into `driver`, and applications with two clients would gain as well.

---

## 4. Other findings

**Uploads from memory are copied once too often.** `Body::bytes` takes `Into<Vec<u8>>` and stores an
`Arc<[u8]>`. The conversion from `Vec<u8>` allocates and copies the whole body, so a large upload
exists twice for a moment. `bytes::Bytes` is already a dependency and a public re-export of this
crate. `Source::Bytes(Bytes)` takes a `Vec` without copying, clones cheaply for replay, and lets
`Body::bytes` accept a `Bytes` as it is.

**A followed redirect usually costs an HTTP/1.1 connection if its body is still coming.** `follow`
drops the reader. If the exchange is not over by then, `Hold::drop` cancels it and the engine's
`RESET` retires the connection. The next hop to the same origin dials again, with a TLS handshake.
Reading on for a small, bounded amount when the declared length is short would keep it. Redirects
whose body came with the head are not affected.

**Plain bodies yield for no reason.** `decode::Bounded` returns `Pending` after every sixteen polls
and wakes itself. That exists so that a decoder cannot spin without output, yet `ResponsePlan::open`
puts it around every body except an exact range. `Reading::poll` then also polls the total timeout's
alarm, which can arm a timer. Count bytes for all bodies and yield only below a decoder.

**`HttpsOrLoopback` ignores the configured connector for loopback.** `Client::acquire` uses `Tcp`
for `Route::Localhost` and `Route::Loopback`. The policy's rustdoc says "direct loopback HTTP", and
`driver_loopback_is_direct_and_cannot_be_overridden_off_host` holds it. But with the `Unix`
connector, whose usual URL is `http://localhost/...`, choosing the stricter policy sends the request
to TCP port 80 instead of the socket. Either `Config::validate` should refuse the pair, or a
connector should be able to say that it is local by itself.

**A queue that is full looks like a full disk.** `PoolFull` and every `Limit` become
`io::ErrorKind::QuotaExceeded`, as `Places` does. An application that copies a response to a file and
looks at the kind alone cannot tell the two apart. The payload can, so this is a remark about the
choice of kind.

**`Driver::clock` panics and `try_clock` does not.** The panicking one is the one that
`Client::send_within` recommends. `Client` itself uses the fallible path.

---

## 5. Suggested order of work

1. Fix 2.1 with a test for `If-Match` on `DELETE` across origins.
2. Name a refused reader place and a thread that did not start (1.3, first part). List the two missing
   errors in `shown::known`.
3. Local changes that need no plan: `Body` on `Bytes`, yielding only below decoders, `Response::coding`,
   `NonZero` in the limits, the two `pending` types, `Timeout` in the configuration.
4. `SessionConfig`, and moving `slots`, `waiting` and `order` to the pool. Both prepare the next two.
5. `straumr-dial` with `ConnectError`, and then reasons inside `ErrorKind`.
6. The scheduler, after measuring the lock question.
