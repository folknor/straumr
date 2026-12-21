# Structural hunt: straumr-http-core

Scope: `crates/straumr-http-core/src/`, followed out into its consumers in
`straumr-http`, `straumr-server`, `straumr-ws` and `straumr-proxy`. This
report comes from reading code only. Nothing was built or run.

## Summary

The core has a sound centre: one scanner, one `scan_fields` and
`transfer_framing`, one chunked decoder, one field-classification module
(`fields.rs`). Commit `be5b631` already gave it the shape. The damage is at the
edges, in three places:

1. **The core's answers come back as primitives.** These are the status
   (`u16`), the "may the caller set this field" verdict, the keep-alive
   verdict, the tunnel verdict and the error origin. Because they are
   primitives, every consumer computes them again. Most of the
   duplicated decisions below follow from this.
2. **Two consumers carry a second HTTP/1.1 engine.** `straumr-ws` has its own
   start-line parser, its own target check, list splitter and status-line
   writer. `straumr-proxy` has its own CONNECT request writer and 407
   body-skipping loop, and its own keep-alive rule. Both sit on top of
   pieces of the core (`UpgradeHeadScan`, `parse_response_head`,
   `ChunkedDecoder`) and not on `ClientConn`/`ServerConn`.
3. **Both connection engines are flat bags of booleans.** `ServerConn` has
   `ReqState x RespState`, six bools and `requests_served`. `ClientConn` has
   about 15 per-request fields spread across the struct, plus a `Queued` ring
   that keeps only 2 of them. This is the shape `ed029df` removed from the
   TLS 1.2 engine.

---

## 1. Axes that should be types

### 1.1 Status code as a bare `u16` (largest axis)

`Response::new(u16)`, `Response::clear(u16)`, `ResponseHeadRef.status`,
`ResponseHead::status() -> u16`, `is_tunnel(Method, u16)`,
`status_allows_body(u16, Method)`, `is_redirect(u16)`,
`has_complete_representation(u16)`, `status_class(u16) -> Option<_>`,
`reason_phrase(u16)` and `HttpError::status() -> Option<u16>` all take or
return a bare `u16`.

- Validity is checked late and in several places: when written
  (`server.rs:1190`), when parsed (`response.rs:113`), and never in the
  ws status-line reader (`ws/src/head.rs:133` returns 0..=999). The test at
  `ws/head.rs:327` asserts that `HTTP/1.1 999` parses.
- `status_class` returns `Option` only because the input may be out of range.
- `straumr-http` converts the same value to `http::StatusCode` at
  `session.rs:236` and `:598`, with `map_err(|_| Error::Protocol)`. That is a
  third range check.
- The class predicates are written out as `(100..200).contains(&status)` at
  `response.rs:127`, `:369`, `client.rs:1127`, `server.rs:1190` and `:1210`,
  `proxy/handshake.rs:361`, `ws/handshake.rs:1424` and
  `h2/conn/mod.rs:1775`.

**Shape:** add `Status(NonZeroU16)` in core, constructed only for 100..=599.
It needs `class()`, `is_informational()`, `allows_body(Method)`,
`hands_off(Method)` (today's `is_tunnel`), `is_redirect()`, `reason()` and the
`status::*` constants as `Status` values. Two narrower types follow from it:

- `FinalStatus`: what `Response` takes. It excludes 1xx except 101. That makes
  the `server.rs:1190` check a constructor rule.
- `InterimStatus` (102..=199): what `send_interim` takes.

`Response::new` then cannot hold a bad status, and the "first error sticks"
builder path is no longer needed for it. Unless `straumr-http` keeps
`http::StatusCode` as its public type, it should take `Status` from core. If it
does keep it, the conversion is one `From` impl in one place.

### 1.2 The field-name role: "who owns this field"

At least five independent lists decide which field names a caller may not set
(see section 2.3). In every case the name is a `&str`, the verdict is a
`bool`, and the refusal reason (framing, hop-by-hop, the handshake owns it,
routing) is lost.

**Shape:** add a `FieldRole` enum in `fields.rs`, computed once per name:
`Framing`, `HopByHop`, `Routing` (host), `Expectation`, `ProxyCredential`,
`Credential`, `TrailerForbidden`, `EndToEnd`. Each outgoing builder then
states a policy over roles (`Response` refuses `Framing | HopByHop`, `Request`
refuses `Framing | HopByHop - {TE}`, and so on), so the list of names lives in
one table. `ReservedHeader` should carry the role, so a caller can tell
"framing is mine" from "this is hop-by-hop".

### 1.3 Error origin: peer error versus usage error

`HttpError` is one flat enum. The two predicates `is_peer_error` and
`is_usage_error` (`error.rs:279-327`) are hand-kept lists, and they overlap
(`InvalidTarget`, `InvalidHost`, `BareCr` and others are in both). The doc
comment says "the call that returned the error tells which it was". The type
does not tell. A test (`error.rs:500`) checks that every variant is in at
least one list. That is a pairwise-agreement test of the kind this hunt is
looking for.

**Shape:** use two types. `poll()` returns `PeerError` (each variant knows its
`Status`, with no `Option`). Builders, `respond` and `send_*` return
`UsageError`. `InvalidTarget` from `Request::new` and `InvalidTarget` from a
request line become different values. The overlap then cannot exist, and the
`unwrap_or(400)` sites in section 2.6 go away.

### 1.4 `InvalidState(&'static str)`: prose where a caller wants to branch

There are about 15 call sites in `server.rs` and `client.rs`. Examples:
"a request is already outstanding (raise Limits::with_pipeline_depth...)",
"expect_continue needs a streamed body", "an upgrade request is hop-by-hop".
A driver that wants to retry on a new connection, or a test, has to compare
strings. `Response::from_error` even special-cases the variant so its text does
not leak (`message.rs:214`).

**Shape:** an `InvalidState` enum (`NoRequest`, `AlreadyResponding`,
`ConnectionGone`, `PipelineFull`, `NotPipelinable`, `ExpectNeedsStream`,
`UpgradeNotForwardable`, ...). It is also the natural home for the reasons
`can_send()` folds into one `bool` (section 2.7).

### 1.5 `InvalidLimit.limit: &'static str`

Callers cannot match on which limit failed. The proxy maps every one to
`Error::Invalid("proxy head limit")` (`proxy/handshake.rs:338-346`). Use a
`LimitKind` enum.

### 1.6 Limits that serve two meanings

- `max_start_line` also bounds the chunk-size line (`limits.rs:302`).
- `max_header_bytes` also bounds the total of chunk extensions
  (`error.rs:146`) and the total of interim heads (`client.rs:1136`).

A caller tightening header bytes for header-flood reasons changes the
chunk-extension budget without knowing it. Give each budget its own named
field (defaults may still derive from the others, as `trailer_bytes: None`
already does).

The proxy's `head()` shows the confusion from the outside: it passes a byte
count as the header-field count (`try_with_max_headers(self.limits.head.min(65_536))`).

### 1.7 Connection persistence and hand-off as bools

`keep_alive: bool` is in `RequestInfo`, `ResponseInfo`, `ServerConn`,
`ClientConn` and `Queued.close`. On top of it sit `allow_keep_alive`,
`body_refused`, `response_failed`, `upgrade_asked` and `asked.connect`. What
the domain has is a `Persistence` with variants `KeepAlive`,
`CloseAfter(Reason)` and `HandOff(Tunnel | Upgrade(proto))`. Once that is
computed in one place (section 2.2), a client, server or proxy reads one value
and does not recompute it.

### 1.8 Upgrade offers as `Vec<u8>` joined with commas

`ClientConn.upgrade_offer` is rebuilt as a comma-joined byte string
(`client.rs:660-666`) and parsed back by `switches_to_offered`. Make it a small
`UpgradeOffer` list of validated protocol tokens, owned by the per-request
record (section 3.2).

### 1.9 Method as a string at consumer edges

- `ws::ServerHandshake::from_request(method: &str, ...)` compares
  `method != "GET"`.
- `Request` stores both `method: Cow<str>` and `method_kind: Method`, which is
  two representations kept in step.
- `straumr-http` uses `http::Method` and core uses `Method`.

`Method` should carry an `Extension(Token)` arm, so it is the only
representation and the string is derived from it.

### 1.10 Host and authority as `&str`

`RequestHead::host() -> Option<&str>` returns validated-but-unparsed text.
`ws/grammar.rs` then re-parses it into `HostPort { Host::{Name,V4,V6}, port }`
on top of `is_host_value`. The proxy builds an authority with
`format!("{}:{}", host, port)` (`proxy/handshake.rs:498`). Core should own an
`Authority<'a>` (host kind and port), returned by `RequestHead::authority()`
and accepted by `Request::connect(authority)`. The ws numeric-host rule
(refuse `127.1`) is an origin-policy rule and can stay in ws, but it should
work on core's parsed host.

---

## 2. Decisions made in more than one place

### 2.1 "Can this response carry a body?" (bodiless statuses)

Sites:

- `status.rs:217` `status_allows_body(status, method)`. This one is public.
- `response.rs:126-127` uses its own expression:
  `asked.head || 1xx || 204 || 304 || tunnel`.
- `server.rs:1210` `bodiless = 1xx || 204 || 304`, plus `is_tunnel` and
  `method == Head` at `:1236`.
- `h2/conn/mod.rs:1782` and `:1929` `is_head || 204 || 304`.
- `straumr-http/src/session.rs:242` re-decides 204-with-framing.

Do they disagree already? **Yes, at the edge.** Core's client parse accepts a
204 that carries `Content-Length` and frames it as no body (correct per RFC
9112 6.3). `session.rs:241-245` then refuses any 204 with `Content-Length`,
even `Content-Length: 0`, and any response with both TE and CL, which the core
already refused. Over h1 the same 204 is accepted by the engine and rejected
one layer up, so the policy is the session's and not the core's. The core's
`status_allows_body` has a test of its own, but nothing ties
`response.rs`/`server.rs` to it.

Owner: `Status::allows_body(method)` in core. `interpret_response`,
`start_response` and h2 all call it. Whether 204+CL is refused belongs in
`scan_fields`/`interpret_response` as a stated rule (an option on
`ClientLeniency` if wanted). The session should not hold it.

### 2.2 "Does the connection persist after this message?" (keep-alive)

Sites:

- `head.rs:1042-1045` (request).
- `response.rs:141-145` (response, plus `framing != UntilClose`).
- `server.rs:1231-1235` (combines it with `allow_keep_alive`, `body_read` and
  `failed`).
- `client.rs:1181` `reusable()`.
- `proxy/handshake.rs:701-714` `framing()` re-derives it from raw `connection`
  and `proxy-connection` fields, using its own comma split and `trim_ows`.

Do they disagree already? **Yes.** The proxy honours `Proxy-Connection: close`
and `Proxy-Connection: keep-alive` for HTTP/1.0. The core does not look at
`Proxy-Connection` at all. So `straumr-http`'s forward-proxy path
(`session.rs:590`, through `ClientConn::is_reusable`) can reuse a connection
the proxy marked `Proxy-Connection: close`, while `straumr-proxy`'s CONNECT
path would not. The proxy's splitter is also not quote-aware, unlike core
`list_elements`.

Owner: `scan_fields` should record the proxy-connection tokens in
`FieldFacts`. One `persistence(version, facts, framing)` function should
produce the `Persistence` value from 1.7. Request and response share it, and
`ResponseHead::persistence()` exposes it so the proxy reads it.

### 2.3 "May the caller set this outgoing field?" (reserved fields)

Sites:

- `message.rs:285` `Response::header` refuses `is_h1_managed_field`.
- `request.rs:277` `Request::header` refuses managed minus `te`, and handles
  `host` on its own.
- `request.rs:242` `forward_from` has its own list: `content-length`, `host`,
  `proxy-authorization`.
- `straumr-http/src/client.rs:444-448` refuses managed plus `host`, `expect`
  and `proxy-authorization`, so `te` too.
- `ws/handshake.rs:205-219` has its own list: `host`, `upgrade`, `connection`,
  `content-length`, `transfer-encoding`, `origin`, `sec-websocket-*`.
- `proxy/handshake.rs:319-334` writes caller headers with no check at all.

Do they disagree already? **Yes.**

- `te` is allowed on a core `Request` but refused by the `straumr-http`
  client. A raw core `Request` with `te: trailers` is sent without `TE` in
  `Connection`, which RFC 9110 section 7.6.1 requires of a sender.
- The ws extra-header check allows `keep-alive`, `te`, `trailer` and
  `proxy-connection` on a handshake request, while every other builder refuses
  them.
- `ws::check_extra` re-implements `message::check_field` (token name,
  `is_field_value`, no surrounding whitespace). It agrees only because both
  call the same grammar functions in the same order.

Owner: `FieldRole` (1.2) plus one exported `check_outgoing_field(name, value,
policy)` in core. ws, the proxy and `straumr-http` each pass a policy and do
not keep a list. The proxy should not write fields by hand at all
(section 3.4).

### 2.4 "Is this response a hand-off (tunnel or upgrade)?"

Sites:

- `server.rs:265` `is_tunnel`.
- `response.rs:122` `asked.connect && 2xx`.
- `client.rs:1107-1123`, which recomputes the same expression a second time
  for state, after `interpret_response` already computed it for framing.
- `status.rs:222` (the CONNECT clause of `status_allows_body`).
- `proxy/handshake.rs:358-372` (`200..=299` means open).

They agree today. Owner: `Status::hands_off(method)`. `ResponseInfo` should
store the answer (as `Persistence::HandOff`) so the client state machine reads
it and does not recompute it.

### 2.5 "Is this start line valid?" (request line, status line, target, version)

Sites:

- Core `interpret_request` and `check_target` (`head.rs:925-1060`), and
  `interpret_response` (`response.rs:102-120`).
- `ws/head.rs:119` `request_line` and `:133` `status_line`, with
  `is_visible` as the target rule.

Do they disagree already? **Yes.**

- ws accepts only exactly `HTTP/1.1`. Core reads `HTTP/1.2` through `1.9` as
  1.1.
- ws accepts any 3-digit code. Core requires 100..=599.
- ws requires the space after the status code. Core tolerates `HTTP/1.1 200`
  with no space.
- ws refuses targets starting with `//` and accepts any visible ASCII. Core
  applies RFC 3986 character rules and percent checks.

So a WebSocket request that a `straumr-server` front accepts can be refused
by `ServerHandshake::from_head`, or accepted with a different idea of the
target. The module doc says "with [an HTTP layer], use the (name, value) entry
points", which admits the split.

Owner: core. `UpgradeHeadScan` already exists for ws. Finish the job: ws
should call `parse_request_head` / `parse_response_head` (which already take
caller slots and a `Limits`) and then apply its stricter rules (GET, HTTP/1.1
only) on top of the parsed values, so it does not parse a second time.
`ws/head.rs` then shrinks to the field-iteration glue.

### 2.6 "What status answers a refused request?"

Sites: `HttpError::status()` returns `Option<u16>`, and four callers each
supply the fallback 400:

- `message.rs:217` `Response::from_error`
- `server/blocking.rs:779`
- `server/web/blocking.rs:744`
- `server/web/drive.rs:338`

ws has a second refusal writer (`ws/policy.rs:824`) with a different policy
for unknown codes. It writes "Client Error" or "Server Error" where core
writes an empty phrase (`status.rs:225`), so the two disagree on the reason
phrase for an unregistered code.

Owner: `PeerError::status() -> Status` with no `Option` (1.3), plus a single
`refusal_head(status)` writer in core that ws uses.

### 2.7 "May this request be pipelined?"

Sites:

- `ClientConn::can_send` (`client.rs:804-820`), for the request in flight.
- `send_pipelined` (`client.rs:699-709`), for the new request, with its own
  conditions.
- `next_queued` (`client.rs:729-733`), which hard-codes `idempotent = true`,
  `upgrade_asked = false` and `connect: false` on the assumption that the
  second check already ran.

They agree today because CONNECT is not idempotent and the two lists happen
to cover the same cases. Owner: one `fn pipelinable(&RequestPlan) -> Result<(),
NotPipelinable>` on a per-request record (section 3.2). The queue stores those
records, so `next_queued` copies one record and no longer resets fields by
hand.

### 2.8 "Is this a redirect?"

Sites:

- `status.rs:189` `is_redirect`, which covers 301, 302, 303, 307 and 308.
- `straumr-http/src/client.rs:523`, which uses `http::StatusCode::is_redirection()`
  (all of 3xx) for the "multiple Location" refusal.
- `client.rs:538-539`, the method-rewrite rule (303 not HEAD; 301 and 302 for
  POST), which lives only in the client.

Do they disagree already? **Yes.** A 300 or 304 with two `Location` fields is
refused as `Error::Redirect`, even though the core says it is not a redirect
and no redirect would be followed. Owner: `Status::redirect() ->
Option<Redirect { rewrites_method_for(method) }>` in core, or leave all of it
in `straumr-http`. Either way, use one predicate.

### 2.9 "Which `#list` elements does this value hold?"

Sites:

- Core `list_elements`, which is quote-aware (`scan.rs:281`).
- `ws/grammar.rs:19` `list`, which splits on every comma.
- `proxy/handshake.rs:704` splits on every comma.
- `server/web/compress.rs:268` and `:277` split on every comma for
  `cache-control` and `vary`.
- The proxy's `challenge` has its own quote tracker (`handshake.rs:670-697`).

The comma splitters are harmless for token-only lists. `compress.rs` exists
because the outgoing `Response` has no `header_list` (section 3.3). Owner:
core `list_elements` on both incoming and outgoing field stores.

### 2.10 Hop-by-hop membership kept twice and held together by a test

`forward.rs` has `is_hop_by_hop` (a linear scan of the `Connection` options)
and `HopByHop::contains` (sorted binary search). Their agreement is pinned by
`test_hop_by_hop_set_agrees_with_is_hop_by_hop`. That is exactly the
"two copies plus an agreement test" pattern. Owner: keep `HopByHop` only. The
public `is_hop_by_hop(name, options)` can build the set once, or take a
`&HopByHop`. The same applies to `fast_field` versus `parse_field` in
`head.rs:1844`. That duplication is deliberate for speed, so the
agreement test is a reasonable price there. It is still two parsers of the
field-line grammar, so it should be fuzzed differentially, not only
property-tested.

### 2.11 Leniency on empty transfer codings

`interpret_request` calls `scan_fields(..., 0, false)` (no empty TE elements).
`interpret_response` calls `scan_fields(..., 16, tunnel)` (up to 16). The
budget is a magic number passed positionally. It may be a deliberate
asymmetry, but nothing names it. Put it in `ClientLeniency`, or in a
`FieldScanPolicy` that requests and responses each build explicitly.

---

## 3. Structure

### 3.1 Move the engines to typestate, as `ed029df` did for TLS 1.2

`ServerConn` holds `ReqState`, `RespState`, `keep_alive`,
`allow_keep_alive`, `continue_sent`, `body_seen`, `resp_chunked`,
`report_trailers` and `preface_undecided`. `start_response`
(`server.rs:1167-1293`) is a 120-line function that re-derives the legal
combinations each time: Failed means a GET or HEAD is synthesised from the
request line, tunnel forces close off, `head_only` forces `Encoder::Discard`,
and so on.

Suggested split, by phase:

- `Exchange { info, persistence, continue: ContinueState, body: BodyRead }`
  for the request side.
- `ResponsePhase::{Idle, Streaming { encoder, chunked }, Sent}`.
- `Failed { request_line_is_head }` as its own variant, so the synthesised
  method is not computed from `self.info` that might be `EMPTY`.

`respond` then becomes `match (exchange, response_phase)`, with no flag
checks.

### 3.2 `ClientConn` needs a per-request record

`asked`, `upgrade_asked`, `upgrade_offer`, `keep_alive`, `idempotent`,
`req_chunked`, `waiting_continue`, `body_refused`, `interim_bytes` and
`interim_count` all describe *the request being answered*. `Queued` keeps only
`asked` and `close`, and `next_queued` fills in the rest with constants. Make
a `RequestPlan` (method, asked, offer, close, expect, body mode) produced by
`write_request`, and a ring of `RequestPlan`s. `send_request` and
`send_pipelined` then share all their code except one guard. This also makes
it straightforward to add CONNECT to the pipeline exclusion explicitly, where
today it relies on CONNECT being non-idempotent.

### 3.3 Outgoing and incoming fields are two unrelated stores

Incoming fields are `head + [Field spans]`, read through `Headers`,
`header_list`, `header_all` and `HeaderValues`. Outgoing fields are a
serialized `Vec<u8>` of `name: value\r\n`, re-parsed by
`redact::serialized_fields` for `header_value`, `header_fields` and
`without_header` (which re-serializes everything). Consequences:

- `compress.rs` has to hand-roll list parsing.
- `without_header` is O(n) with a rebuild.
- `redact.rs` owns the outgoing field parser, which is the wrong module.

**Shape:** one `FieldBlock` type (serialized bytes plus a span index) used by
`Response`, `Request` and `OwnedRequestHead`. It gives the same read API
(`get`, `all`, `list`) in both directions, and the redacting `Debug` comes
with it. `redact.rs` then keeps only formatting.

### 3.4 The proxy should drive `ClientConn`

`straumr-proxy/src/handshake.rs` re-implements a client exchange:

- a hand-formatted CONNECT request, with caller headers written without
  validation;
- `parse_response_head` with `slots` sized by counting `\n`;
- interim skipping, its own keep-alive rule, and 407 body skipping with
  `ChunkedDecoder` and `State::Body(n)`;
- every `HttpError` flattened into `Error::Protocol("malformed proxy
  response")`.

`ClientConn` already supports CONNECT hand-off (`asked.connect` leads to
`Upgraded`, with leftover bytes in `remaining_input`), interim budgets, body
draining and `is_reusable`. Rebuild the HTTP leg of the proxy handshake as
`ClientConn` plus `Request::connect(authority)`, and keep only the auth
exchange and SOCKS in the proxy. That removes decisions 2.2, 2.3 and 2.4 from
the proxy entirely and gives it typed errors (`HttpError` as a source in
place of `&'static str`).

### 3.5 ws should stop carrying an HTTP head parser

See 2.5. `ws/head.rs` and parts of `ws/handshake.rs` (`from_request`'s manual
field loop, which counts `Host`, detects a body from raw CL/TE, and so on)
repeat work that core's `interpret_request` does, with slightly different
rules. Core already rejects duplicate `Host` and computes `framing`. Use
`RequestHead`/`ResponseHead` as the input type for the handshake, and keep the
`(name, value)` iterator entry point as a thin adapter that builds them.

The body check in `from_request` (`ws/handshake.rs:351-356`) is a second
framing decision: `content-length` other than `0` is treated as a body, and
`00` is treated as a body too. With a parsed head it becomes
`head.framing() != BodyFraming::None`.

### 3.6 Two vocabularies across the family

`straumr-http` uses `http::{Method, StatusCode, HeaderMap, HeaderName}` and
the core uses its own `Method`, `u16` and `(&str, &[u8])`. The session layer
converts at every response (`session.rs:236`, `:598`, `:605`), and
`fields::is_credential` is applied to `http::HeaderName` strings
(`request.rs:251`, `:293`). Pre-1.0, choose one: either core grows a
`Status`/`Method`/`FieldName` vocabulary that `straumr-http` re-exports, or
core types implement `From` into and out of `http` in one module. The current
state, where each crate converts ad hoc, is how 2.1 and 2.8 came to disagree.

### 3.7 Module seams inside core

- `class.rs`, `grammar.rs` and `scan.rs` are three layers over one grammar.
  `grammar.rs` is the public re-export of `scan.rs` functions with the same
  names (`is_token`, `trim_ows`, `is_host_value`, `parse_decimal`, ...).
  `scan.rs` is 1,131 lines that mix grammar predicates with `push_hex` and
  `push_decimal` (writers) and `find_byte` (SIMD-ish search). A split by role
  would be clearer: `grammar` (predicates, public), `wire::write` (number and
  field writers), `memchr`.
- `message.rs` owns `Response` and also the outgoing-field validation used by
  `Request` (`push_field`, `check_field`, `check_trailers`,
  `check_upgrade_protocol`). That validation is the "outgoing policy" of 2.3
  and belongs next to `fields.rs`.
- `forward.rs` implements methods on `RequestHead`, a type defined in
  `head.rs`. That is fine, but `Request::forward_from` (in `request.rs`) keeps
  its own drop list next to it. Put the whole proxy-forwarding policy
  (hop-by-hop, plus "rebuilt by the proxy": CL, host, proxy-auth) in
  `forward.rs` as one `ForwardPolicy`.
- `head.rs` (2,096 lines) holds the scanner, field parsing, `Version`,
  `BodyFraming`, `TargetForm`, `FieldFacts`, target validation,
  `interpret_request`, the `Headers` iterators and `RequestHead`.
  `response.rs` holds `interpret_response`. The two interpreters should sit
  together in one module (`interpret.rs`) sharing `scan_fields`,
  `transfer_framing`, `persistence` and the bodiless rule. That makes 2.1, 2.2
  and 2.4 single functions with two callers.
- `request.rs` and `response.rs` are behind the `client` feature, but
  `response.rs` is the response *parser* and `message.rs` is the response
  *builder*. The names are swapped relative to their contents. Rename to
  `out/request.rs`, `out/response.rs`, `parse/request.rs` and
  `parse/response.rs`, or similar.
- `DEFAULT_TCP_KEEPALIVE` lives in a sans-IO crate's `lib.rs`. It is a driver
  concern.

### 3.8 Tests

- `lib.rs` asserts `Send + Sync` per type. That is fine.
- Agreement tests (`forward.rs:146`, `error.rs:500`, `head.rs:1844`,
  `status.rs:244`) mark places where two copies exist. The `status.rs` one is
  justified (a compile-time table against the slow path). The other two go
  away once the design changes in 1.3 and 2.10 are made.
- There is no cross-engine test that core `ServerConn`, `ws::ServerHandshake::from_head`
  and the proxy's response reader agree on the same corpus of heads. The
  `straumr-family-tests` crate is the place for a differential head corpus run
  through every parser in the family. Today that would show the 2.5
  disagreements.

---

## 4. Other flags

- **`straumr-http` session over-refusal**: 204 with `Content-Length: 0` is
  refused (`session.rs:242`). See 2.1.
- **Redirect check over-refusal**: a 3xx that is not a redirect, with two
  `Location` fields, is refused (`client.rs:523`). See 2.8.
- **`te` on a core `Request`** is allowed, but `Connection: te` is never
  written. That is non-conformant for a sender (RFC 9110 section 7.6.1). See
  2.3.
- **Proxy caller headers** are written unvalidated into the CONNECT request
  (`proxy/handshake.rs:330`). `http::HeaderValue` blocks CR/LF, so this is not
  an injection, but framing and hop-by-hop names (`content-length`,
  `transfer-encoding`) are accepted on a CONNECT.
- **The proxy sizes `slots` by counting `\n`** over the whole buffer on every
  head (`proxy/handshake.rs:348`). That allocates per head. The core API
  could provide a slot-count helper, or own the slots.
- **`Limits::try_with_max_head_bytes`** allows up to `2 * HARD_CAP` (32 MiB),
  while `HARD_CAP` is documented as "keeps every buffer offset inside u32".
  It is consistent but surprising. Say which cap the buffer relies on.
- **`ws/head.rs` accepts status 000-099 and 600-999** (a test asserts 999).
  The handshake turns them into `Refused { status }`. It is harmless only
  because 101 is the only accepted value.
- **`Response::from_error`** prints `HttpError`'s `Display` text into the
  body. It is static today. Moving to a typed `PeerError` makes the "never
  includes refused bytes" promise structural, not a convention.
