# Structural hunt: straumr-ws

Scope: `crates/straumr-ws/src/` (about 12.9k lines), plus how it uses
`straumr-http-core`, `straumr-http` (dial) and `straumr-server` (upgrade).
I read the code only and ran nothing. Line numbers are as of this reading.

The crate's frame codec and receive engine are in good shape. The weak
parts are the **lifecycle**, which is answered four times (engine, blocking
driver, tokio driver, dial), the **handshake grammar**, which is a second
copy of what http-core already owns, and the **client opening**, which has
three hand-written loops and two different answers to "what does a non-101
mean".

---

## 1. Axes that should be types

### 1.1 Connection lifecycle as five loose bools (conn.rs)
`Reader.received_close`, `Reader.eof`, `Writer.sent_close`, `Writer.failed`
and `Writer.timed_out` together encode one lifecycle. `Connection::state()`
(conn.rs:1061) works out `Open/Closing/Closed` from three of them. Then
`can_send` (1103), `check_can_send` (806), `feed_all` (1208), `poll_inner`
(1441), `on_time` (1924), `check_progress` (1987), `next_deadline` (2025) and
`should_close_transport` (2103) each test their own subset again.
Nothing stops `failed && !sent_close && received_close` from meaning
different things at different sites. `check_can_send` even reports "a Close
frame was already sent" when the real cause was `failed`.
**Type:** one `Phase` enum owned by the connection, for example
`Open | Closing { since } | Closed { by: ClosedBy, transport: TransportEnd }`,
where `ClosedBy = PeerClose | Failed(WsError) | Wiped`. `state()`, `can_send`
and `should_close_transport` then become matches on it. This is the
`ed029df` move (typestate engine state) applied to ws.

### 1.2 Millisecond sentinels (`UNSET = u64::MAX`, `UNSET - 1`)
keepalive.rs:250, `Clock` (all ten fields), `ms()` (305), and
`Ending.timeout/at` (ending.rs:21-24). `take_close_timeout` (conn.rs:2008)
has to turn `UNSET - 1` ("Duration::MAX") back into `UNSET` ("off"). That is
two sentinel meanings carried in one `u64`. `on_time` clamps `now` to
`UNSET - 1` so that a real time can never look like "unset".
**Type:** `Option<Millis>` for instants, and an
`enum Timeout { Off, After(Millis) }` for settings. The comment says plain
`u64` keeps `Connection` small, but `Option<NonZeroU64>`-style niches cost
nothing, and the 512-byte size test (lib.rs:155) would still pass.

### 1.3 Role and mask source are two fields that must agree
`Writer.role` and `Writer.masks: Option<MaskGen>` are separate fields.
`frame_size` (conn.rs:477) decides "do we mask" from `masks.is_some()`,
`raw_frame` (681) from `(masks, role)`, `send_prepared` (635) from `role`,
and `check_can_send` (807) from both. A server with `masks = Some(..)` would
mask its output, which is a protocol error the peer must reject.
`release_buffers` (2138) does `masks.take()` and then puts it back. During
that window the client reads as maskless.
**Type:** `enum Endpoint { Server, Client(Masks) }`, with
`Masks = Ready(MaskGen) | Unavailable`. Masking is then a property of the
endpoint and cannot be set on its own.

### 1.4 `WsError::InvalidArgument(&'static str)` / `InvalidState(&'static str)`
These are refusals that reach the caller only as prose (error.rs:82-86). The
drivers have to branch on them anyway. `Error::refused` (error.rs:438) turns
*any* `InvalidState` into `Error::Closed` when `state != Open`, so a
fragment-in-progress refusal during `Closing` is reported as "closed".
Callers who want to retry once a fragment finishes cannot tell that case
apart from a close.
**Type:** `enum Refusal { ControlTooLong, CloseCodeNotSendable,
ReasonWithoutCode, ReasonTooLong, CloseAlreadySent, FragmentInProgress {
kind }, OtherKindInProgress, ClientCannotSendPrepared, HeaderBufferShort }`.
`Error::refused` then becomes an exhaustive match.

### 1.5 `HandshakeError` is four error types in one
It mixes server-side request refusals (NotGet ... UnexpectedBody), client-side
response failures (NotSwitching, AcceptMismatch, UnexpectedExtension),
caller configuration errors (InvalidRequest is used for bad
`OriginPolicy::allow` entries, bad `with_hosts` entries *and* bad
`write_request` arguments; InvalidExtraHeader; InvalidStatus), URL errors
(InvalidScheme, InvalidUrl, ParserDisagreement), dial preconditions
(ProxyCredentialToServer) and reader misuse (BufferShrank).
`status()` gives 400 for every client-side or config variant, and that
status means nothing for them (error.rs:314). A server that matches on
`status()` can be handed a client error and answer 400 with no complaint.
**Type:** `RequestRefusal` (each variant carries its status, with no
default arm), `ResponseRejected`, `ConfigError` and `UrlError`. Only
`RequestRefusal` gets `status()` and `write_response()`.

### 1.6 HTTP status as bare `u16`
`HandshakeError::NotSwitching(u16)`, `Refusal::status() -> u16`,
`write_refusal(status: u16, ..)` (policy.rs:647, which checks 400..=599 at
run time), `verify(status: u16, ..)`, and `head::status_line -> u16`.
**Type:** a `RefusalStatus` newtype (400..=599, built by checked
construction) for `write_refusal`, and http-core's status type for the rest.

### 1.7 `secure: bool` / `Option<bool>` / `certificate: bool`
`WsUrl.secure` (url.rs:35), `AcceptPolicy.secure: Option<bool>`
(policy.rs:277) and `DialError::Tls { certificate: bool }` (dial.rs:453).
The `Option<bool>` is a tri-state ("TLS", "plain", "unknown, maybe behind a
proxy") whose meaning lives in docs only.
**Type:** `enum Transport { Plain, Tls }` and, for the policy,
`enum Endpoint { Known(Transport), BehindProxy }`. A `Scheme { Ws, Wss }`
would own the default port (see 2.3).

### 1.8 Validated-later strings in configuration
- `OriginPolicy::AllowList { origins: Vec<String> }` is a **pub enum
  variant**, so it can be built unvalidated. The unit test does exactly that
  (policy.rs:906). Every `permits()` parses every entry again
  (policy.rs:240).
- `AcceptPolicy.hosts: Vec<String>` is parsed again on every `check`
  (policy.rs:482).
- `ClientHandshake.protocols: Vec<String>`, `.origin: Option<String>` and
  `.headers: Vec<(String, Vec<u8>)>` are checked only at `write_request`. The
  builder accepts garbage, and the error turns up later as
  `InvalidRequest`/`InvalidProtocol`/`InvalidExtraHeader`.
  **Types:** an owned `WebOrigin` (scheme, host, effective port),
  `Authority` (host plus optional port), `Token`/`Subprotocol` and
  `ExtraHeader`, each checked once at construction. `with_protocols`,
  `with_origin` and `with_header` then return `Result` or take the
  validated type.

### 1.9 `ServerHandshake` as a string with an index array
`buf: String` plus `ends: [usize; 4]`, and `part(i)` with magic indices
0..3 (handshake.rs:179-187, 479). Protocols are joined with `,` and split
again. It is a loosely keyed record. A typed record (`target: Range`,
`host: Range`, `origin: Option<Range>`, `protocols: SmallVec<Range>`) over
one buffer keeps the single allocation and removes the index arithmetic.
`host` should also be stored as the parsed `HostPort`, because policy
parses it again (policy.rs:111, 473).

### 1.10 `Decision` is not a proof
`AcceptPolicy::check` returns `Decision { protocol: Option<&str> }`. Then
`response_fields(protocol)` and `write_response(protocol)` each check again
that the protocol was offered (handshake.rs:653, 693). Any `Option<&str>`
will do, and `ResponseFields` will happily be built without a policy check
at all. That is exactly what the straumr-server docs do (see 2.9).
**Type:** let `Decision` (or an `Accepted<'h>` token) be the only way to get
`ResponseFields` / `write_response`, with a non-public constructor.

### 1.11 Message shapes
`Message::Close(Option<(CloseCode, String)>)` is a bare tuple next to the
borrowed `CloseFrame`. `Message::Ping(Vec<u8>)`/`Pong` do not limit the
payload to 125, so `send(&Message::Ping(vec![0;200]))` is a run-time
refusal. Use an owned `CloseFrame` and a `ControlPayload` (at most 125
bytes, checked at construction).

### 1.12 Two entropy callback types
`keys::MaskEntropy` returns `Result<(), WsError>`. `dial::Entropy` returns
`Result<(), HandshakeError>` and is adapted at dial.rs:236. Make one
`Entropy` type in keys.rs and use it for nonce and masks alike. keys.rs's
module doc already claims to own the nonce, but handshake.rs calls
`fill_entropy` directly.

### 1.13 `Refusal` is raw bytes parsed again on every access
`Refusal { status, head: Vec<u8> }` runs `split()` again on each `headers()`
or `header()` call and in `Debug` (head.rs:222-249), and silently returns
nothing if that fails. Parse it once into `(status, Vec<(Range, Range)>)`.

---

## 2. Decisions made in more than one place

### 2.1 When does the connection end, and who closes the transport? (four owners)
- **Engine:** `Connection::on_time` closed branch (conn.rs:1924-1940),
  the `sent_close` branch (1947-1956), and `next_deadline` (2025-2053),
  which recomputes the same rules independently. `should_close_transport`
  (2103) answers "server closes first".
- **Blocking driver:** `Ending` plus `watch()` (blocking.rs:514), `late`,
  `exhausted`, `searched`, `timed_out()`, and the deadline starts in
  `flush()` (966) and on read errors (718).
- **Tokio driver:** its own `Phase { Open, Closing, Ending, Ended }`
  (tokio.rs:322), with deadline starts in `end`/`over`/`closing`/`poll_write`,
  a role check in `poll_end` (774, "server shuts down") and linger logic
  (879).
- Both drivers call `take_close_timeout()`, which turns the engine's close
  timer **off**. So the engine's close-timeout code in `on_time` and
  `next_deadline` is live only for sans-IO users. Two implementations of
  "close timeout" exist, and each is exercised in a different mode.

Disagreement today: the tokio server shuts the stream down in `poll_end`
once output drains. `should_close_transport` agrees for servers. For
clients, though, tokio ends the outcome before EOF and lingers later, while
`should_close_transport` requires `eof || failed`. The tokio core never
calls `should_close_transport`, so these can drift with nothing to catch
it.
**Owner:** a sans-IO `Ending`/`Closer` state machine inside the core (an
extension of `Phase` from 1.1) that owns the deadline, the post-deadline
search allowance, the "who shuts down" rule and the "what to report last"
rule. It takes `now` and read/write outcomes and emits
`Action { Write, Read(max), Shutdown, Deliver(outcome), Done }`. Both
drivers then become I/O pumps for it, and the engine's own close timer
merges into the same machine instead of being switched off.

### 2.2 Encoded size of a frame or message (four sites)
`FrameHeader::encoded_len` and `encode_to_slice` (frame.rs:320, 381),
`Writer::frame_size` and `message_size` (conn.rs:476-500), `Writer::raw_frame`
(678-717; it writes the header itself, "the hot path"), and the tokio
`Item::size` (tokio.rs:933), an upper bound built on `MAX_HEADER_LEN` per
frame. Fragmentation by `send_frame` is decided in `Writer::write_fragments`
(531) and again in `PreparedMessage::encode` (prepared.rs:107).
They agree today. `raw_frame` repeats the length-encoding thresholds of
`encode_to_slice`.
**Owner:** frame.rs: a `const fn header_len(len, masked)` plus one
`encode_header_into(&mut [u8;14], ..)` that `raw_frame` calls, and a
`Fragments` iterator that the writer, `PreparedMessage` and `Item::size`
all use.

### 2.3 Default port of a scheme (four sites)
`url.rs:102` (ws 80 / wss 443), `policy::web_scheme_port` (http/https),
`AcceptPolicy::host_allowed` (policy.rs:479, `secure → 443/80`), and
`dial::http_url` (which relies on WHATWG `port_or_known_default`).
**Owner:** a `Scheme` enum in http-core (`Http, Https, Ws, Wss`) with
`default_port()` and `is_secure()`. ws's `Transport` (1.7) maps onto it.

### 2.4 What is a valid request target? (three sites)
`handshake::is_target` (handshake.rs:144: starts with `/`, visible, no
`#`), http-core `is_target_chars` (which also checks `%XX`), and
`WsUrl::read` (url.rs:93-99: its own `%XX` check). They already disagree:
`ServerHandshake::from_request("GET", "/a%zz", ..)` and
`write_request(.., "/a%zz")` are accepted, while `WsUrl::parse` and the
http-core server refuse them.
**Owner:** http-core grammar. ws calls `is_target_chars` plus an
origin-form check.

### 2.5 What are the elements of a `#rule` list? (two sites)
`ws::grammar::list` splits on every comma (grammar.rs:19). http-core
`list_elements` respects quoted strings (grammar.rs:185). The server's own
upgrade detection uses http-core's, so the two can classify the same
`Connection`/`Upgrade` value differently. ws fails closed: a quoted member
spoils the list. So there is no wrong accept today, but there are two
answers.
**Owner:** http-core `list_elements` everywhere. ws keeps only the
"member must be a token" check.

### 2.6 Which fields may a caller add? (three sites, already disagreeing)
`handshake::reserved` (handshake.rs:205) reserves host, upgrade,
connection, content-length, transfer-encoding, origin and sec-websocket-*.
http-core `fields::is_h1_managed_field` / `HOP_BY_HOP` also has keep-alive,
proxy-connection, te and trailer. dial.rs:227 refuses `proxy-authorization`,
but only on the dial path. So `blocking::connect_with` with
`.with_header("Proxy-Authorization", ..)` sends the proxy credential to the
origin server, and `.with_header("TE", ..)` or `("Keep-Alive", ..)` go out
on a request whose framing the handshake owns. Two concrete disagreements.
**Owner:** one `is_handshake_managed(name)` in ws, built on
`fields::is_h1_managed_field`, plus `proxy-authorization`, origin and
sec-websocket-*, and called from `check_extra`. Delete the dial-only check.

### 2.7 Does the request declare a body? (two sites, disagreeing)
ws `from_request` treats a lone byte string `"0"` as the only
Content-Length that means no body (handshake.rs:353). http-core's framing
(`BodyFraming`, `parse_decimal`) is what the server actually used to decide
where the frames start. `Content-Length: 00` is length 0 to the server and
`UnexpectedBody` to ws. Fail-closed, but it is the very smuggling
seam the comment worries about, decided twice.
**Owner:** when called behind an HTTP layer, take the layer's
`BodyFraming` as input (`from_request(method, target, framing, headers)`).
Standalone, call the http-core framing function. Do not interpret
Content-Length in ws.

### 2.8 Start-line and field parsing (two owners)
`head::request_line` and `head::status_line` (head.rs:119, 133) parse
start lines that http-core's `UpgradeHeadScan` has already scanned. Its doc
says "the caller checks the start line". `head::fields()` reparses each
line with `parse_field_line` and **silently drops** lines that fail
(`filter_map`, head.rs:37). It relies on the scanner having validated
them. If the two validators ever diverge, a malformed second `Host` or
`Sec-WebSocket-Key` line would be dropped rather than counted, and the
duplicate checks in `from_request` would pass. That would be a fail-open
seam kept closed only by both sides staying in step.
**Owner:** `UpgradeHeadScan` should return typed `RequestLine`/`StatusLine`
and field spans (it already has `FieldSpan`). Then ws never parses again,
and a field that fails is an error, never a skip.

### 2.9 What makes up the 101, and who checks policy (three sites)
`ServerHandshake::write_response` (handshake.rs:697),
`ServerHandshake::response_fields` (731) and http-core
`Response::switching_protocols` (message.rs:248) each write
`upgrade`/`connection`. Using `response_fields` together with
`switching_protocols`, which is the natural combination behind
straumr-server, emits both fields twice. The straumr-server docs
(web.rs:511-523, 548-558) build the 101 by hand with only
`sec-websocket-accept`, skip `AcceptPolicy::check` entirely (so no Origin
check and no CSWSH defense in the documented recipe), and answer every
refusal with 400 instead of `err.status()` (426 for a bad version, with the
required `sec-websocket-version` header missing).
**Owner:** ws should own an `Upgrade` value built only from `Decision`
(1.10) that straumr-server consumes (`Response::from(upgrade)` or a
`websocket_upgrade(policy)` helper in the server's web layer), so the
server never assembles the fields itself.

### 2.10 What does a non-101 response mean on the client? (two answers)
`HeadReader::client` → `verify` → `HandshakeError::NotSwitching(status)`
throws away the headers (Location, WWW-Authenticate, Retry-After).
`HeadReader::upgrade` (pub(crate), handshake.rs:1432) returns
`Error::Refused(Refusal)` with the headers kept. The public sans-IO API gets
the poorer answer, and the drivers get the richer one.
**Owner:** one client opening machine (see 3.3) that returns
`Opened | Refused(Refusal) | Rejected(ResponseRejected)`. Drop
`NotSwitching`.

### 2.11 Subprotocol selection (two sites)
`ServerHandshake::select_protocol` (handshake.rs:563) and
`AcceptPolicy::check` (policy.rs:578) each loop over "server preference
first". They agree today.
**Owner:** `check` calls `select_protocol`, or `select_protocol` is
removed.

### 2.12 The Origin's scheme under `with_secure` (two readings)
`check` (policy.rs:567-577) compares the raw Origin string with
`"https://"` by prefix. `permits` has already parsed the same Origin into
`Origin { scheme }`. The answer is decided once by parse and once by
prefix, and it is applied only to `SameOrigin`, not to `AllowList`, which
pins scheme through its entries.
**Owner:** `OriginPolicy::permits(origin, host, transport)`, using the
parsed scheme.

### 2.13 Two URL parsers kept in step by a run-time agreement check
`WsUrl::read` (own parser) and `straumr_http::Url::parse` (WHATWG).
`dial::http_url` (dial.rs:341) runs both and refuses the request when host
or port differ (`ParserDisagreement`), and a unit test covers a few
vectors. This is the "two copies plus an agreement test" pattern.
**Owner:** one parser. Either `straumr_http::Url` learns `ws`/`wss`, and
`WsUrl` becomes a thin view (scheme, authority, origin-form target with the
raw bytes kept), or `WsUrl` produces the connector `Target` directly
without a second parse.

### 2.14 Message timeout / progress clocks (two sites)
`progress_overdue` (conn.rs:2570) *mutates* the clocks and decides "due".
`next_deadline` (2055-2072) re-derives the same "since" logic without
mutating it (`started == UNSET || !same → now`). They agree only because
someone kept the two closures in step.
**Owner:** one `ProgressTimer { started: Option<Millis>, seq }` with
`observe(active, seq, now)` and `due(limit) -> Option<Millis>`, used by
both.

### 2.15 The opening I/O loop, three to five times
Server: `blocking::accept_handshake` (blocking.rs:224) and
`tokio::accept_with` (tokio.rs:1036), each with the same "best-effort
refusal write plus report" policy. Client: `blocking::connect_handshake`
(392), `tokio::connect_with` (1097) and `dial::upgrade` (dial.rs:357). There
are three `read_some` variants (blocking, tokio, dial's inline one). The
decisions they share are the chunk size, EOF meaning `UnexpectedEof`, what
to do on refusal, and how leftover bytes are handed over. `dial::upgrade`
also squeezes `Error::Protocol/Closed` into
`DialError::Io(io::Error::other(..))`, which turns a typed outcome into
prose.

---

## 3. Structure

### 3.1 Split `conn.rs` (2762 lines) along its real seams
It holds the receive state machine, the output queue with automatic-frame
accounting, the buffer-memory discipline (`wipe_vec`/`move_to`/`room`/`grow`),
UTF-8 streaming validation, the keepalive clock application, `Sender`, the
owned-poll adapter and the stats. Suggested modules:
- `conn/recv.rs`: `Reader` and `poll_inner`, with streaming UTF-8 as its
  own `Utf8Stream { carry, len }` type (now three loose fields threaded
  through `push_text`).
- `conn/send.rs`: `Writer`, the output budget and automatic headroom (the
  `AUTOMATIC`/`CONTROL_HEADROOM`/`pong_at`/`data_end` bookkeeping is a
  self-contained queue type: `OutputQueue`).
- `conn/memory.rs`: `wipe_vec`, `move_to`, `free_vec`, `room`, `grow`.
  This is a secret-hygiene buffer discipline that wants a `WipedVec`
  newtype whose `Drop` and grow paths enforce it. Today every call site
  has to remember (the `budget:` comments are the evidence).
- `conn/lifecycle.rs`: the `Phase` from 1.1 and the closing machine from 2.1.
- `conn/timers.rs`: today's `keepalive::Clock`, which is state cut off from
  the behaviour that acts on it. `Clock` lives in keepalive.rs while
  `on_time`/`next_deadline`/`progress_overdue` live in conn.rs and reach
  into it field by field.

### 3.2 One driver core, two thin pumps
blocking.rs (1050) and tokio.rs (1650) each reimplement the end-game
(Ending, late search, deliver-close-after-echo, report the first write
failure, "unreported" errors). Blocking does it with seven bools
(`write_failed`, `unreported`, `held`, `unflushed`, `overdue`, `unticked`,
`dead`) and tokio with `Phase` plus four fields. The comments in both
spell out the same rules word for word ("A failure was told already...",
"Past the deadline the search has its own bound..."). Move these rules
into a sans-IO `DriverCore` (or into the engine's lifecycle, 2.1) with an
action/outcome interface. The tokio waker and budget machinery (`drive`,
`Turn`, `Wakers`) and the blocking `TcpOpening` are then the only
driver-specific code left. This is the largest maintainability win in the
crate: today every lifecycle fix has to be made twice and tested twice
(`blocking_driver.rs` vs `async_driver.rs`, `closing.rs`).

### 3.3 A sans-IO client opening, symmetric with `Acceptor`
The server has a public sans-IO `Acceptor` (bytes in, `Accepted` out). The
client has `ClientHandshake` + `HeadReader::client` publicly and a private
`HeadReader::upgrade` for the drivers (2.10). Add a `Connector`-style
machine: `ClientOpening::new(handshake, authority, target) -> request
bytes`; `.feed(bytes) -> Pending | Opened { connection, leftover,
protocol } | Refused(Refusal) | Rejected(..)`. It also returns the
`Connection` built with the right entropy (today dial builds it in a third
way, dial.rs:234). blocking, tokio and dial then each become about 20 lines
of I/O around it.

### 3.4 handshake.rs (1750) mixes four jobs
It holds accept-key computation, server request validation, client request
writing and response verification, and the resumable `HeadReader`.
`policy.rs` then extends `ServerHandshake` with `accept()` (policy.rs:589),
so the server type's behaviour is spread over two files. Split by side:
`server/{request.rs, policy.rs, acceptor.rs}` and
`client/{request.rs, verify.rs, opening.rs}`, with `accept_key` in
`keys.rs` (which already claims the nonce).

### 3.5 grammar.rs and head.rs belong in http-core
`Host`, `HostPort`, `Origin` (RFC 3986/6454 parsing with the
numeric-host canonicalisation rule) are not WebSocket concepts. straumr-http
(URL host checks), straumr-proxy (NO_PROXY matching, CONNECT authorities)
and straumr-server (Host routing) all need the same "is this a name or an
address" answer, and the "refuse `127.1` to remove the RFC 3986/WHATWG
disagreement" rule is exactly the kind of decision that should have one
owner. Likewise `head.rs` start-line parsing (2.8) and `send()` (an async
write-all, head.rs:146, which has nothing to do with heads and lives there
only because of feature gating). Move grammar.rs and head.rs into
http-core, typed, and let ws keep only WebSocket-specific checks.

### 3.6 Four message enums
`Event<'a>` (borrowed), `Message` (owned), `Received` (data-in-buffer or
control), and `Polled` (crate-private, includes `Data`), plus the private
`Kind` mirroring `MessageKind`. `blocking::read` and `tokio::poll_recv`
both carry an unreachable arm that invents `Message::Text(String::new())`
for `Received::Data` (blocking.rs:571, tokio.rs:614), because the type does
not say that `receive(None)` cannot return `Data`. Make `poll_owned` two
functions (`poll_message() -> Option<Message>` and
`poll_into(&mut Vec) -> Option<Received>`) so that the impossible arm
disappears, and delete `Kind` in favour of `MessageKind`.

### 3.7 Dependency edges
- ws re-exports all of `straumr_http` (lib.rs:126) under `dial`. That makes
  straumr-http's whole surface part of ws's public API, so a breaking
  change in http becomes a breaking change in ws. Re-export only
  `TlsPolicy`, `Connector` and `Direct`.
- ws pulls `sha1` and `base64-022` from outside, while straumr-tls has its
  own SHA-1 for legacy signatures. `tests/shared_primitives.rs`
  ("compatibility vectors carried forward from the original handshake
  helpers") is testing a third-party crate. Either own the 28-byte accept
  computation via a tiny shared `straumr-primitives` crate, or drop the
  test.
- `Limits::send_frame()` defaults to `max_frame` (limits.rs:224), which
  ties "what this end sends" to "what this end accepts": two different
  peers' axes. Make the default independent.

### 3.8 Test layout mirrors history, not design
`tests/fixes_0_10.rs` ("bugs fixed in 0.10.0"), `regressions.rs` and
`budget_audit.rs` group tests by when they were written. Those tests belong
next to the rule they protect (frame budget, reassembly memory, message
timeout). Once the driver core (3.2) exists, `blocking_driver.rs` and
`async_driver.rs` should shrink to I/O-pump tests, and lifecycle tests
should run once against the sans-IO core.

---

## 4. Bugs, smells and surprises found along the way

1. **Proxy credentials leak through the non-dial path** (2.6):
   `blocking::connect_with` / `tokio::connect_with` with a
   `Proxy-Authorization` extra header send it to the origin server. Only
   `Dialer::prepare` refuses it.
2. **The documented straumr-server recipe has no Origin check** (2.9):
   copy-pasting web.rs:511 gives a CSWSH-exposed endpoint and wrong refusal
   statuses (no 426 + `sec-websocket-version`).
3. **The silent field skip in `head::fields()`** (2.8) is fail-open by
   construction if the scanner and `parse_field_line` ever diverge. Change
   it to a hard error.
4. **Tokio `poll_recv_into` past the deadline** (tokio.rs:649): with `into`
   given, `poll_owned` has already moved a data message into the caller's
   buffer (`detach_message` clears and swaps), and then the `late` arm
   drops it with `continue`. The caller's buffer is overwritten with an
   unreported message, which contradicts "Cancelled, it has taken nothing".
   Blocking has the same shape (blocking.rs:619).
5. **`Error::refused`** reports a fragment-in-progress refusal as
   `Error::Closed` whenever the state is `Closing` (1.4).
6. **`check_can_send`** gives "a Close frame was already sent" for a
   connection that failed without sending one (conn.rs:811).
7. **`accept_tcp_until` / `connect_tcp_until`** leave the socket's timeouts
   overwritten on the error path (blocking.rs:178, 366). That is harmless
   for the stream dropped with the error, but surprising for a caller who
   reuses it.
8. **The tokio driver has no injectable clock** (`Instant::now()`,
   tokio.rs:385), while blocking has `from_upgraded_with_clock` and dial
   threads a `Clock` through. Timers in tokio are testable only with
   tokio's paused time.
9. **`ClientHandshake::new()`** draws a nonce from the OS even when it is
   used with a `Dialer` that has its own entropy, which replaces it at once
   (dial.rs:219). This wastes a syscall. Under a sandbox that filters the
   call it also builds an `unusable` handshake that `with_fresh_nonce` then
   quietly marks usable again. That is correct, but the flag is doing
   double duty.
10. **`OriginPolicy` is `#[non_exhaustive]` but its variants are public**
    with public fields, so outside code can match on them and build
    `AllowList` unvalidated. Make it opaque.
