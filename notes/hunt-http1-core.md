# Design reading: `http1-core`

Scope: `crates/straumr-http-core` without `src/h2/`, its `tests/`, and `crates/straumr-test-http1`.
Followed outward into `src/h2/conn/{fields,outgoing,response}.rs`, `straumr-http`, `straumr-server`,
`straumr-ws`, `straumr-proxy` and `devtools/fuzz` where a question led there. All of this is from reading.
Nothing was built or run. "No production caller" means: `git grep` over `crates/*/src` and `devtools`
found none outside tests, doc examples and the crate itself. The crates are published, so outside users
are possible.

I found no wrong accept in the HTTP/1.1 parser. The receive side is in good shape: one scanner, one
interpreter, one body decoder. The weaknesses are on the send side, in what a head *is*, and in how the
crate is laid out.

## What I would do first

1. **One writer for outgoing requests and one for outgoing responses**, over borrowed fields and any
   `Output` (2.1, 2.2). Today there are three ways to send a request and six to send a response. Two of
   the request paths are kept equal by a test.
2. **Make "upgrade" data and not field lines** (1.1). It removes a family of special cases.
3. **Split the message from its HTTP/1.1 spelling** (3.1), so that an HTTP/2 request is no longer written
   out as HTTP/1.1 text and read back, and does not claim to be HTTP/1.1.
4. **Delete `check_layout`, `InvalidHead` and the span patching in `set_path`** (2.6). About 200 lines, a
   second reader of the field grammar, and a trap for whoever adds a span to `RequestInfo`.
5. **Separate "which rule was broken" from "who broke it"** in the errors (1.2).
6. **Put HTTP/1.1 in a module `h1` beside `h2`**, with the shared semantics above both (3.2).

---

## 1. Axes that should be types

### 1.1 The protocol of an upgrade is stored as two serialized header lines

`Response::switching_protocols`, `Response::upgrade_required` and `Request::upgrade` check a protocol, then
push `connection: upgrade` and `upgrade: X` into `FieldLines` as text. Everything that later needs to know
"does this message switch or advertise, and what" reads it back out of the text:

- `Response::upgrade_protocol()` is `header_value("upgrade")`.
- `Response::header` subtracts 2 from the field index in an error if that lookup finds something.
- `Response::without_header` has a special case for the names `connection` and `upgrade`, which removes both.
- `FieldLines` has `push_upgrade`, `upgrade_with_limit` and `remove_upgrade`, with rollback, only for this.
- `Request::upgrade` adds 2 to `generated` for the same index arithmetic.
- `UpgradeOffer::from_request` (`client/prepare.rs`) re-splits the `upgrade` lines it has just been given and
  parses each again in `switches_to_offered`.
- `h2::conn::ResponseHead::make` filters out `connection` and `upgrade` by name, since HTTP/2 has neither.
- `ResponseHeadRef` does hold it as data (`upgrade: Option<&str>`), so the two sources of a head already
  disagree about what it is.

The matching rule "101 and 426 need a protocol, no other status may have one" is written out in
`Response::validate` (`matches!(.., 101 | 426)`), `Selection::check` in `server/plan.rs` (numeric patterns),
and `HeadSource::check for ResponseHeadRef` (`self.status == 426`). `Response::new(FinalStatus::SWITCHING_PROTOCOLS)`
compiles and can never be sent on either protocol. `FinalStatus` itself is defined as `101 | 200..=599`, so
"final" includes a status that is not one.

Suggested shape: `FinalStatus` is `200..=599`. A response is `Final { status, .. }`, `Switch { protocol: Protocol }`
or `UpgradeRequired { protocols: ProtocolList }`, or a `Response` with one field `upgrade: Upgrade` of those kinds.
`Protocol` already exists as `grammar::Protocol`, but is `pub(crate)`, borrowed, and thrown away after the check.
The HTTP/1.1 writer alone emits the two lines, and HTTP/2 ignores the field. `Selection`, the three status
matches, the pair functions of `FieldLines`, the filter in h2 and the index arithmetic all go.

### 1.2 `PeerError` says two things: which rule, and that a peer broke it

`PeerError` is documented as "a failure parsing peer input". It is also what purely local operations return:

- `OwnedRequestHead::build` and `OwnedResponseHead::build` return `PeerError` for a head that this process made.
  `OwnedRequestHead::set_headers`, on the same type, returns `UsageError::InvalidRequest(PeerError)` for the same
  situation. Callers of `build` have to do the wrapping (`straumr-server/src/web/build.rs`).
- `TryFrom<http::StatusCode> for Status` fails with `PeerError::InvalidStatus`.
- `check_target` returns `PeerError`; `Request::new`, `send_connect` and `validate` each map it to something else.
- `check_field_parts` returns `PeerError` and `check_field` maps it back to `UsageError` variant by variant.
- The reverse exists too: `Protocol::parse` returns `UsageError`, and `switches_to_offered` uses it on the
  peer's bytes and discards the error.

`PeerError::status()` answers 400 for `InvalidStatus`, `UnexpectedUpgrade` and `UnexpectedData`, which only a client
can meet, so the status means nothing there. `straumr-ws` wraps the type as `RequestRefusal::HttpHead(PeerError)`
also for `from_request`, where the head came from another layer.

Suggested shape: a neutral `HeadRule` / `FramingRule` / `ChunkRule` (what is wrong), and attribution outside it:
`Refused::ByPeer(rule)` from the engines, `UsageError::Built(rule)` from builders. `status()` belongs to the
request-reading side only.

### 1.3 The position of a bad field is a wrapper that may silently not apply

`UsageError::at(section, index)` turns nine of the variants into `UsageError::Field(FieldFailure)` and returns every
other one unchanged, without a sign. `FieldFailure::cause` is `&'static UsageError`, so its type allows
`Field(Field(..))` or `Field(MissingHost)`. A caller who wants to branch on "invalid header name" must match both
`UsageError::InvalidHeaderName` and `Field(f) if *f.cause == InvalidHeaderName`.

Both forms do reach callers: the builders, `write_head`, `send_connect` and the trailer calls attach a position;
`OwnedRequestHead::set_headers`, `wire::upgrade_field` and `fields::validate_trailer` do not, although `set_headers`
knows the index. The position is lost there.

Make the nine a `FieldRule` enum. `validate_field -> Result<(), FieldRule>`, and `UsageError::Field { section, index, rule }`
is the only way for one to get into `UsageError`. The compiler then finds the sites that forget the position.

### 1.4 A limit is erased into `PeerError` and then recovered with `unreachable!()`

`Limits::over_*()` return `PeerError`. `ByteBudget::new` and `SectionBudget::new` (`parse/scanner.rs`) need the number
and the kind, so they do `let PeerError::OverLimit(over) = error else { unreachable!() }`, twice, and
`usize::try_from(over.max()).expect(..)`. The `over_*` functions should return `OverLimit`, with
`From<OverLimit> for PeerError`. `ByteBudget` then holds an `OverLimit` and cannot be made from anything else.

Next to it: `BodyLimit` is the only limit with a type. Every other setter and getter of `Limits` is a bare `usize`,
bytes and counts alike (`try_with_max_headers(count)` beside `try_with_max_header_bytes(bytes)`).

### 1.5 A scanned head travels as three loose arguments

`interpret_request(head: &[u8], start_line: usize, fields: &[Field], limits)` and `interpret_response` take the bytes,
the length of the first line and the spans separately. They come from `ServerConn::poll_head`, `ClientConn::poll_head`,
`ParsedRequest::interpret`, `ParsedResponse::interpret`, `OwnedRequestHead::indexed`, `UpgradeHeadScan`, and h2's
`map`, which computes `start - 2` by hand. `parts::build` returns `(IndexedHead, usize)`, `parts::scan` returns
`(Vec<Field>, usize)`. Nothing says that the three belong together, while `Span::text` panics
(`expect("validated ASCII text")`) if they do not.

A `ScannedHead<'a> { bytes, start_line, fields }` that only the scanner (and h2's projection) can make would state it.
`IndexedHead` is the owned form and should hold `start_line` as well. `HeadFacts` in `raw.rs`, a struct around one
field `info`, would go.

### 1.6 An empty body has two spellings in `BodyFraming`

`BodyFraming::None` and `BodyFraming::Length(0)` mean the same. The interpreter always gives `None`, but the type does
not say so: `Decoder::start` handles both, the reference driver panics on the second ("no length is zero"), and
`RequestHead::content_length` exists partly to tell the two apart. Use `Length(NonZeroU64)`.

`BodyFraming::ends_at_head` starts a `Decoder` to answer whether there is a body. Its only production caller is
`H1Engine::poll` in `straumr-http`, which then has to remember `bare` and poll once more in `response_end` for the
`ResponseEnd` it skipped. If `ClientEvent::Response` carried `end: bool`, as HTTP/2 events do, the function, the flag
and the extra poll would all go.

### 1.7 `Encoder` is both a header value and a running counter

`push_framing(out, encoder)` prints `content-length` from `BodyLength::remaining()`. That is the declared length only
because it is always called before the first `write`. The type permits the wrong order. The header should be written
from the declaration (`Announced`), and the counter made from it afterwards.

Around it are seven types for the body of a message: `OutBody` with an inner `Framing`, `OutgoingBody`, `Announced`,
`Encoder`, `Delivery`, `BodyPlan`, and `BodyFraming` for the receiving side (h2 adds `ResponseFraming`). `OutBody` and
`OutgoingBody` differ only in whether the bytes are there. Three would do: what the application declares, what the head
announces, and the counter of an open stream.

### 1.8 Whether a field is sensitive cannot be said on HTTP/1.1

`HeaderField` has `sensitive: bool`, `http::HeaderValue` has `is_sensitive`, and h2 passes both on to
`trace_credential(name, field.sensitive)`. `Request::header(name, value)` has no place for it, so
`Request::check_field` calls `trace_credential(name, false)`. The same request with a sensitive `x-ref` is refused as a
`TRACE` by the h2 engine and sent by the h1 engine. In the family `straumr-http/src/client/policy.rs` asks first, with
the mark, so nothing leaks there. Direct users of the core get two answers.

### 1.9 Smaller ones

- `is_h2_preface(..) -> Option<bool>`: three answers in a bool. An enum `Matches / Differs / Undecided`.
- `RetryAfter::{DelaySeconds(u64), UnixSeconds(u64)}`, `HttpDate::parse_unix_seconds(&str, now: impl Into<Option<u64>>) -> Option<u64>`,
  `from_unix_seconds(u64)`, `DateCache::update(u64)`: a moment is a bare `u64`, as is a duration beside it. The parser
  may return a moment that the formatter cannot show, which is only documented, and `web/files.rs` filters against
  `MAX_SECONDS` by hand. `DelaySeconds` should be a `Duration`, and the moment a `UnixSeconds` in `straumr_base::calendar`.
- `set_report_trailers(bool)`, `set_report_informational(bool)`, `HeadScanner::advance(.., store: bool)`,
  `start_budget(.., whole: bool)`, `SectionBudget::new(.., trailer: bool)`. The last two are the existing `HeadKind`.
- `Span` has public fields and is shared by every head. A span of one head used on another gives other bytes or an
  empty slice.
- `ResponseContext` has `From<Method>`, which quietly means "no proxy". For an absolute-form request that ignores
  `Proxy-Connection: close`, as its documentation has to explain. An explicit constructor would make the caller say it.
- `ResponseHead::reason()` returns `""` for an absent reason and for one that is not UTF-8.

---

## 2. Decisions made in more than one place

### 2.1 "What does a valid outgoing request look like?"

`ClientConn` has three ways to send one:

| Path | Host, duplicate host | `Expect` | Lengths | Output |
|---|---|---|---|---|
| `send_request` with `Request` | `Request::add_field` | `add_field`, enum `Continue` | `FieldLines::push` | `&mut Vec<u8>` |
| `send_request_with_proxy_authorization` | as above, then `check_proxy_authorization` | as above | a second `field_layout` by hand | `&mut Vec<u8>` |
| `send_connect` | its own loop over `check_request_field` | its own `expects \|= ..` | its own `field_layout` sum | `impl Output` |

`client/tests.rs::a_connect_without_a_request_is_the_same_connect` compares the first and the third over 15 cases and
6 states. That is the test of two copies that this review was asked to look for. The two production users are
`H1Engine::begin_prepared` (paths 1 and 2) and the proxy's `Connect::request` (path 3).

Paths 2 and 3 exist because `Request` owns a copy of its fields and `send_request` takes a `Vec`, so a login would be
copied into memory that nobody wipes. The cause is the signature. A borrowed request head
`RequestHeadRef { method, target, fields: &[HeaderField], generated: &[HeaderField], body, .. }`, written to any `Output`,
with check, measure, reserve, write as four steps, covers all three:

- `H1Engine` would no longer copy a `HeaderMap` into `FieldLines` and then into the output. Its comment says that this
  was judged not worth "a second, borrowed input to the core's writer that can undo a partly written head". With the
  check before the write there is nothing to undo, and `send_connect` already works that way.
- `H1Engine::Output` already wipes on growth. It could be passed as it is, and not as `&mut self.out.bytes`, which goes
  around that wiping and relies on `write_request` reserving at the right moment.

The server has exactly this for responses (`ResponseHeadRef`, the trait `HeadSource`), and nobody in the family uses it
there. The client needs it twice and does not have it.

### 2.2 Six ways to send a response head

`respond`, `respond_with_date`, `respond_into`, `respond_head_only`, `write_head`, `prepare_response(..).commit(..)`, and the
internal `respond_dated` / `start_response` under them. The server drivers use only `prepare_response` and `commit`
(`straumr-server/src/exchange.rs`, `web/drive.rs`). `respond` is used in tests and examples. The other four have no
production caller, and with `write_head` goes `ResponseHeadRef`, the trait `HeadSource`, the generic `plan_response` and
`commit_response`, and `prop_writer.rs` and `head_only.rs`, which prove that the variants agree.

Keep `prepare(&head)?.commit(date, out: &mut impl Output)` and a convenience `respond`. `commit` takes a `Vec<u8>` today
while `write_head` takes an `Output`; `send_continue` and `send_informational` take a `Vec` too, `send_body` an `Output`.

### 2.3 "May this request have a body, and what is said of it?"

Responses have one owner, `OutgoingBody::announce`, and h1 and h2 both use it. Requests have none:

- `RequestSetup::prepare` (`client/prepare.rs`): body to encoder, `content-length: 0` for POST/PUT/PATCH, CONNECT and
  TRACE.
- `Section::request` (`h2/conn/outgoing.rs`): CONNECT and TRACE again, from the `content-length` field and `end_stream`.
- `H2Engine::begin_prepared` (`straumr-http/src/session/http2.rs`): `announce_empty(..).then_some(0)`, written by the
  driver, since the h2 engine does not do it. A direct user of `h2::conn::ClientConn` gets no `content-length` on an
  empty POST.
- `RequestBuilder::body` (`straumr-server/src/web/build.rs`): `!body.is_empty() || announce_empty(..)`.

**They already disagree.** CONNECT declared with length zero (`Request::content_length(0)`) is `BodyNotAllowed` in h1,
where any encoder but `Discard` is refused, and accepted by h2, which tests `n > 0`. TRACE with a body of unknown length is
refused at the head by h1; h2 sends the head and stops the first data byte.

Owner: `OutgoingBody::announce_request(kind) -> Result<Announced, UsageError>` in `message.rs`, beside `announce`. h2 should
get a request head made from the same outgoing request type, as `h2::conn::ResponseHead` is made from `Response`.

### 2.4 "Does this request expect a 100, and does that mean anything?"

Recognising it (`name == expect` and any element `is_continue`) is spelled out in `parse/interpret.rs::scan_fields`,
`Request::add_field`, `Request::forward_from`, `ClientConn::send_connect`, `h2/conn/outgoing.rs`, and
`straumr-ws/src/server/request.rs`. A lint in `brokkr.toml` guards the spelling of the constant, not the decision.

"An expectation without content is void" is decided in `interpret_request` (`framing != None`, ignore),
`RequestSetup::prepare` (`ContinueNeedsBody`, refuse), `Section::request` in h2 (`SendError::Body`, refuse), `forward_from`
(drop) and `UploadPlan::new` in `straumr-http` (no plan, so no expectation).

The state after that has four machines: the public `ContinueState` in `client.rs`, a private `ContinueState` in `server.rs`
with other variants, the `Continue` enum of the builder, and `UploadPump::expect: bool` in the server. The pump keeps its
own answer to "is a 100 still due" beside the engine's, and if they differ the connection dies with `Failed::internal`.
The engine should answer: `ServerConn::continue_due()`.

Owner: a module `expect` with `Expectation::of(fields)`, `Expectation::meaningful(body)` and the two state machines. The
client's `ContinueState` is used by `straumr-http` for HTTP/2 as well, so `client.rs` of HTTP/1.1 is the wrong home for it.

### 2.5 "How does a section of field lines spend its budgets?"

`SectionBudget` owns the numbers but not the walk. The order (line against the tighter allowance, then the section with
two bytes left for the empty line, then the count, then add) is written three times: `LineScan::advance`, the closure
`record` in h2's `map` together with `tail.left < 2` at the end, and h2's `check_trailer_limits`. `over_budget` in h2 repeats
the start line part. They agree today, and `trailers_over_a_limit_of_http1_are_refused_for_the_first_of_them` checks some
of it.

Give `SectionBudget` the cursor: `admit(line_len) -> Result<(), OverLimit>` and `end() -> Result<(), OverLimit>`.
`LineScan` keeps only `allowance()`, which it needs before the line has ended.

### 2.6 "Do these spans describe these bytes?"

- The scanner and interpreter make them.
- `OwnedRequestHead::set_headers` edits bytes and reads them again with both. Good.
- `OwnedRequestHead::set_path` edits bytes and then shifts every offset by hand: `origin.end`, `target.end`,
  `start_line`, `head_end`, each field, and `host`. Whoever adds a span to `RequestInfo` must know to add it here. The
  compiler will not say so.
- `validate` behind `check_layout` checks it with a third reading of the request line, the field lines, the host rules and
  the end of the head: 100 lines, plus the 19 variants of `InvalidHead`. Its only callers outside the crate's tests are in
  `devtools/fuzz/src/heads.rs`. `UsageError::InvalidHead`, the public variant for it, is constructed only by tests.

Let `set_path` splice and re-read like `set_headers`. If the cost matters, a `RequestInfo` that keeps the target relative
to itself needs no shifting there. Then delete `check_layout`, `validate`, `InvalidHead`, `UsageError::InvalidHead` and the
`import` half of `raw/tests.rs`. The fuzz target already compares the edited head with a fresh parse of the expected text
(`assert_eq!(Ok(&head), read_request(..))`), which is the stronger check.

### 2.7 "What kind of response is this status?"

`response_kind(method, status) -> ResponseKind` is the intended owner, and beside it are:

- `Status::disposition() -> Disposition`, which ignores the method and so cannot see a tunnel.
- `Status::hands_off`, `FinalStatus::handoff_candidate` (which asks `response_kind(Kind::Connect, ..)` as a trick),
  `FinalStatus::switches_protocols`, `ServerConn::would_hand_off`, `Persistence::hand_off`, `Status::is_informational`
  (includes 101), `InterimStatus` (does not, nor 100).

`interpret_response` computes the `ResponseKind`, uses it and drops it. `ClientConn::poll_head` then works it out again from
`info.persistence` (is it a handoff?) and `info.status.disposition()` (is it interim?). Two classifications of one status
decide one branch.

Give `ResponseKind` the variants `Continue` and `Interim`, keep it in `ResponseInfo`, and delete `Disposition`. `straumr-ws`
would match on the same type. `Informational`, `Interim` and the event `Informational` should become one word.

### 2.8 "Which class does this field name belong to?"

`fields.rs` is the home, but the answer is spread over a partial enum and several lists: `Role::of` (8 names), `HOP_BY_HOP`,
`TRAILER_FORBIDDEN`, `is_h1_managed_field` (hop-by-hop plus `content-length`), `is_h2_connection_specific` (hop-by-hop
except two names, filtered by string comparison), `ReservedHeader::for_name` (which mixes `Role` with the list and a
special case), `HopByHop::forward_request_field` (three `ReservedHeader` variants), and `eq_ignore_ascii_case` of `host`,
`expect`, `date`, `connection` and `upgrade` in place in `fields.rs`, `out/request.rs`, `out/response.rs`, `client.rs` and
`raw.rs`. Adding a hop-by-hop field to `HOP_BY_HOP` silently makes it forbidden in HTTP/2, because the exceptions are what
is listed there.

One `const` table, a row per name, columns for hop-by-hop, HTTP/2-forbidden, trailer-forbidden, reserved reason and role,
would make each decision visible at the name. `credential_bytes` is a substring policy and stays apart.

The list also exists as `reference::TRAILER_FORBIDDEN` in `straumr-test-http1`, and a unit test asserts that both are the
same set. So the reference cannot disagree with the crate about it: it is a copy and no second opinion. `MAX_FIELDS` and
`MAX_BODY` there are the same.

### 2.9 "Is this an upgrade, and to what?"

- Request, received: `scan_fields` + `interpret_request` (`upgrade_token && upgrade_offer && Http11`).
- 101, received: `UpgradeOffer::switches_to_offered` lists `Connection` and `Upgrade` again itself.
- WebSocket request: `Listed` in `straumr-ws/src/grammar.rs`, then also `request.is_upgrade()`.
- WebSocket response: `ClientHandshake::verify_http`, again by itself.

**They disagree** on malformed lists. For `Connection: a b, upgrade` the core says that it is an upgrade and ws refuses it. On
versions, the core reads `HTTP/1.2` as 1.1 by policy (`parse_version`), and ws refuses it with `wire_minor() != 1`, while
RFC 6455 asks for "at least 1.1". `RawHead::wire_minor` exists only for that check, so the policy is owned twice.

`scan_fields` already computes `upgrade_token` for responses too, and drops it. Keep it in `ResponseInfo`.

### 2.10 "What is a list element of `Connection`?" (surprising)

`list_elements` respects quoted strings, for every field. `Connection` holds only tokens, so a quote there is malformed.
The effect: `Connection: "a, close` has one element, and `close` is not seen. The reference parser has the same rule and
`prop_reference.rs` asserts it (two requests on that connection). For `HopByHop::new` it means that
`Connection: "x, X-Secret` names one odd field, and `X-Secret` is forwarded. A neighbour that splits at every comma closes
the connection, or strips the field.

The choice errs towards the permissive side in both cases. For `Connection` I would split at every comma, or treat a
member that is no token as `close`. `straumr-ws` already fails closed. This is a question of its own ("list grammar per
field") that nobody owns.

### 2.11 "Is there a request to answer?"

`response_version`, `send_continue` and `send_informational` each match on the phase and answer differently for one state:

| State | `respond` | `send_informational` | `send_continue` |
|---|---|---|---|
| no head yet | `NoRequest` | `InterimNeedsRequest` | `ContinueNeedsBody` |
| closed or upgraded | `ConnectionGone` | `InterimNeedsRequest` | `ContinueNeedsBody` |

`ContinueNeedsBody` is also what the client reports for a wrong `Expect` in a request. A machine caller cannot tell "the
connection is gone" from "too early" for interim responses. One private `fn exchange(&mut self) -> Result<&mut Exchange, InvalidState>`
should decide.

### 2.12 "Must the connection close because the body was not read?"

`ServerConn::response_persistence` decides `CloseReason::UnreadBody`. `Exchange::before_reply` in the server decides the
same from its own upload state and calls `set_keep_alive(false)`, so the reason becomes `Disabled`. The server has cause to
ask separately (the parser runs ahead of the application), but it has no way to tell the engine why. An engine call that
takes a `CloseReason` would keep it.

### 2.13 "What may a field value hold?"

`check_field_parts` (h1) and `check_value` (h2) each combine `field_text_run` with a comparison of `trim_ows` lengths, and
`validate` in `raw.rs` does it a third time. `test_a_value_holds_the_same_bytes_everywhere` holds the h2 one to the rule. Both
should call one function that returns `FieldRule` (1.3) and map it.

### 2.14 "What happens when the caller's buffer got shorter?"

`UpgradeHeadScan::follow` starts over. `HeadReader` in `straumr-ws`, wrapped directly around it, keeps its own `last_len` and
fails with `BufferShrank`. Two contracts for one buffer, and the inner one is unreachable through the outer.

`UpgradeHeadScan` also refuses a bare CR earlier than `LineScan` does, which its documentation admits changes the error by
arrival. `sections.rs` needs `early_bare_cr` and a branch per case to model that. Either `LineScan` should do it for
everybody, or nobody should.

---

## 3. Structure

### 3.1 A request head is HTTP/1.1 text, also when it is not

`RequestHead` is a view over HTTP/1.1 bytes, spans and a `RequestInfo`. An HTTP/2 request is therefore *written out* as
HTTP/1.1 (`map` in `h2/conn/fields.rs`), with an invented `transfer-encoding: chunked` when no length is known, and then
`interpret_request` searches it for spaces and parses it. Consequences:

- `version()` says `Http11`, `persistence()` says `KeepAlive`, and an extended CONNECT says `GET`. h2 returns the real
  method, scheme and protocol beside the head.
- `end_to_end_headers()` and `headers()` show a field the client never sent.
- The h1 budgets have to be replayed (2.5), and `Limits::field_list_size` in `h2/bounds.rs` is 60 lines that work out how
  large an HTTP/2 list may be so that the limits of a text that is not on the wire are what binds.
- h2 imports `parse::scanner::{start_budget, SectionBudget}`, `headers::IndexedHead`, `body::Encoder` and
  `wire::write_request_line`: the shared layer is the HTTP/1.1 implementation.

The seam should be the message. A `RequestHead` of method, target (`Origin / Absolute / Authority / Asterisk` as an enum
that holds its parts), authority, fields and content length, all of which both protocols have, and around it an
`h1::ReceivedHead` with version, persistence, upgrade offer and raw spans, and an `h2` one with scheme, `:protocol` and
marks. Fields can stay as bytes plus `FieldSpan`; that storage is good and does not depend on `": "`. The rules that
`map` wants from the interpreter (host grammar, target grammar, one `content-length`) are plain functions already.

This is a large rewrite that touches the server, ws and both engines. I think it is right. Every further HTTP/2 feature
otherwise pays the detour, and an HTTP/3 engine would pay it a third time.

### 3.2 The crate root is "shared" and "HTTP/1.1" in one bag

`h2` is a module; HTTP/1.1 is everything else, flat. So `client.rs`, `server.rs`, `buffer.rs`, `chunked.rs`, `raw.rs` and
`parse/` are siblings of `status.rs`, `method.rs`, `date.rs`, `scheme.rs` and `grammar/`. `straumr_http_core::ServerConn` is the
HTTP/1.1 one and `h2::conn::ServerConn` the other; `ResponseHead` is a received head at the root and an outgoing one in h2;
`Limits` is mostly HTTP/1.1, with a `Setting` enum and bounds for h2 inside (`limits.rs` imports `h2::bounds`,
`h2/bounds.rs` implements a method on `Limits`, `http_types.rs` imports `h2::hpack::HeaderList`).

Proposed layout:

- `message/`: method, status, target and authority, fields and their table, body declarations, expectation, protocol,
  date, entity tag.
- `h1/`: scan, interpret, chunked, buffer, wire, client, server, limits.
- `h2/`: as now, with its own settings.
- `error`: per layer (1.2).

### 3.3 Files that do several jobs

- **`raw.rs`**: `RawHead`; owned request *and* response heads; editing heads; layout validation; and `ParsedRequest` with
  `parse_request_head`. The response counterparts of the last two are in `parse/response.rs`. `parse/request.rs` holds only
  the view. Split into `head/view`, `head/owned`, `head/edit`, `head/stateless`, the same for both directions.
- **`write.rs`**: the trait `Output`, `BodyPlan`, `ResponseHeadRef`, two methods of `ServerConn`, and tests about body tokens.
- **`impl ServerConn`** is spread over `server.rs`, `server/plan.rs` and `write.rs`. 2.2 shrinks it to one file.
- **`body.rs`**: token identities, decoder, chunk line parser, length counter, encoder. Receiving and sending share nothing.
- **`forward.rs`**: the request half has an owner of the whole decision, `Request::forward_from`. The response half has only
  `end_to_end_headers`, which yields `content-length`, which `Response::header` then refuses as reserved. The obvious loop
  fails, and each proxy author has to find out. There should be a `Response::forward_from`.
- **`tuning.rs`** is the file of private numbers, and also defines the public type `RefusalDrain`. That is a policy of drivers
  (a timeout and a byte count after a refusal). Its users are `straumr-server` and `straumr-ws`. A sans-IO core that "does no
  I/O" should not own a linger timeout.
- `MethodSet`, `fallback_method` and `write_allow` are used by the router of `straumr-server` alone. They are routing and
  belong there.

### 3.4 `wire::upgrade_*` are an unguarded side door

`upgrade_get`, `upgrade_field`, `upgrade_tokens` and `status::write_status_line`, `write_refusal_head` are public for
`straumr-ws` alone, which builds its opening request, its 101 and its refusals line by line. `upgrade_field` accepts
`content-length`. The rules that `ClientConn` and `ServerConn` own (one host, no reserved name, the head ends once) are
rebuilt in ws with `reserved`, `check_extra` and a counting `Output`. With the borrowed heads of 2.1 and 2.2, ws could
write through the same writer and these functions would go.

### 3.5 Public surface without a user in the family

Worth a decision each, since every one costs tests and constrains changes:

- Pipelining in `ClientConn`: `Admission::Pipeline`, the queue, `pipeline_depth`, `can_send`, `outstanding`, and parts of
  `settled` and `progress`. `straumr-http` keeps depth 1. This is the largest source of states in the client engine.
- `ClientLeniency` and the obs-fold rewrite (`client/scan.rs`), with its own fuzz target and property tests.
- `ChunkedDecoder` and `remaining_chunk_data`.
- Reported trailers in either engine: `straumr-http` drops trailers in both protocols.
- `with_buffer`, `into_buffer`, `HeadStorage`, `ServerConn::requests_served`, `response_body_length`, `length_reached`,
  `ClientConn::progress`, `ClientConn::shrink_idle`, `send_informational`.

If they stay as offers to others, fine. Pipelining and leniency I would remove.

### 3.6 Operations that drivers have to fake

- `HeadErrors::response` in `straumr-server/src/exchange.rs` answers a head that timed out. The engine refuses to answer a
  head that has not failed, so the driver calls `feed_eof()` and drops the result of `poll()` to *make* it fail. The engine
  needs `ServerConn::give_up_on_head()`.
- `handoff_read_bound` and `reusable_after_drain` on `ClientConn` exist for the proxy handshake. The first knows how a head
  ends (`4 - suffix`), beside the scanner. That is the scanner's knowledge.
- `would_hand_off` has to be asked before `prepare_response`, by three drivers. `PreparedResponse` knows the answer: with
  `prepared.hands_off()` nobody could forget the order.

### 3.7 `client` as a feature

`cfg(feature = "client")` appears about 40 times in 16 files of the scope, on enum variants, match arms and single functions
(`Message::Response`, `Encoder::Discard`, `Selection::Receive`, five of the `over_*`). It forces shapes, such as
`Message::response()` returning an `Option`. Only `straumr-server` builds without it. After 3.2 the feature could sit on one
`mod h1::client` line, or go.

### 3.8 The test crate and the tests

- **The cycle.** `straumr-test-http1` depends on `straumr-http-core`, which has it as a dev-dependency. Unit tests of the core
  therefore see two copies of the crate, and can use the reference only where it returns primitives (`chunk_size`,
  `TRAILER_FORBIDDEN`). `reference.rs` says that it must be independent, but returns the crate's `PeerError`. Split it: a
  crate with the reference and its own error type and *no* dependency, usable from unit tests, and the drivers.
- **Two of everything in the drivers.** `run_server` with `Ev` and `observe_server` with `Seen` both drive a `ServerConn` and
  answer each request. One driver and a conversion would do. `first_offered` filters with `is_protocol` what
  `upgrade_protocols()` has already filtered.
- **Copies.** `Op`, `op` and `mutate` in `tests/prop_reference.rs` are those of `tests/support/differential.rs`.
- **Layout by technique, not subject.** `adversarial`, `smuggling`, `conformance`, `rfc_cases` and `prop_*` say how a test was
  written. `Expect: 100-continue` is tested in `interim.rs`, `adversarial/early_responses.rs`, `connection_control.rs`,
  `conformance.rs` and `forwarding.rs`; upgrades in `tests/upgrade.rs` (which is about `UpgradeHeadScan`),
  `adversarial/upgrade.rs`, `client/tests.rs`, `write.rs` and `connection_control.rs`. Names such as
  `test_reserved_names_0_4_are_refused_in_any_case` record a release. `alloc.rs` and `redaction.rs` test h2 as well. Directories
  by subject (head, body, expect, upgrade, persistence, forwarding), with the technique in the file name, would show gaps.

---

## 4. Other things noticed

- **Silent fallbacks where an invariant would be broken.** `Buffer::unread`, `from`, `range` return `&[]` for a bad range and
  `consume` clamps; `ParsedRequest` uses `input.get(..len).unwrap_or(input)`; `ResponseScanner::advance` uses
  `msg.get(..visible).unwrap_or(msg)`, which on an error would show the scanner *more* than the fold rewriter allows. All
  are unreachable today. In a parser whose worst bug is a wrong accept, they should panic or return an error. `Span::text`
  does.
- **Only the server tells the buffer that a body is coming.** `Buffer`'s module comment says that a parser waiting for body
  bytes calls `await_body`, to get a window worth a read. `ServerConn::poll_body` does. `ClientConn::poll_body` calls
  `need_input`, which is `await_input`, so a driver of `ClientConn::read_buf` stays at the smallest buffer for a large
  download. `straumr-http` uses `feed`, which grows the buffer, so the family does not notice. `Decoder::receive` is shared
  by both and is the place to say it.
- **Client buffers of idle connections.** `straumr-http` never calls `shrink_idle` on `ClientConn`. A pooled HTTP/1.1
  connection keeps whatever its input buffer grew to, up to `buffer_capacity()`. The server shrinks its own. A lead, not
  measured.
- **`#[non_exhaustive]` on enums that callers must handle in full.** `ServerEvent`, `ClientEvent`, `BodyFraming`, `Parsed`,
  `ChunkStep`, `OutgoingBody`. Callers end in `_ =>` that is an internal error at run time, or a silent choice:
  `forward_from` sends no body for an unknown framing, and `sections.rs` reads an unknown `Parsed` as incomplete. `BodyPlan`
  is exhaustive, with a comment saying why. The same reason holds for these.
- **Names used twice.** `Progress` (public phase, and a private struct in `body.rs`), `Selection` (`grammar.rs`,
  `server/plan.rs`), `ContinueState` (public in `client.rs`, private in `server.rs`), `State`, `ResponsePhase` (client and
  server), `Framing`.
- **Redundant checks.** `is_authority` in `interpret.rs` tests for an empty host before a port, which `authority_parts` refuses
  already. `Exchange::finish` tests `is_upgraded()` after `!is_keep_alive()`, which includes it.
- **Trailers without `TE`.** `end_body_with_trailers` writes them whether or not the request said `TE: trailers`, and the
  engine does not expose the question. Allowed, but a driver cannot see that it is making the choice.

## 5. What is good and should survive a rewrite

- One `field_line` reader and one `chunk_size` reader, with the fast paths checked against the general ones.
- `interpret_*` shared by connections, stateless parsers, built heads and the upgrade scanner. That is why I found no
  drift on the receiving side.
- `BodyToken`: identities that are never reused, across connections and resets.
- `prepare_response` / `commit`: everything that can fail before anything is written.
- `RefusalStatus` and `InterimStatus`, checked when made. 1.1 and 2.7 extend that idea.
- The buffer's accounting, with its costs tested by counters.
- `Hidden` and `Name`: `Debug` shows no values by construction and not by a list of secret names.
