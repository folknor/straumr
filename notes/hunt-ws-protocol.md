# Design reading: `ws-protocol`

Scope: `crates/straumr-ws/src` without the drivers and dialling, its unit and integration tests, and
`crates/straumr-test-ws`. I followed questions into `driver/`, `tokio.rs`, `tokio/split.rs`,
`straumr-http-core` and `straumr-diagnostics`. Everything here comes from reading. Nothing was built or run,
so what is called a defect is a deduction from the code, and says so where a test would settle it.

Paths are relative to `crates/straumr-ws/src` unless they start with `crates/`.

## The short version

The wire layer is in good shape. The protocol *decisions* mostly have one owner (`masks`, `Fragments`,
`CheckedHeader`, `WsError::engine_failure`). The weak parts are around it:

1. **The engine has two APIs, and the public one is the weaker one.** The drivers steer `Connection` through
   more than twenty `pub(crate)` methods, because the public calls do not take the time. The largest payoff in
   this scope is one engine API with `now` as an argument, used by the drivers as well (S1, S2).
2. **`WsError` is three types in one**, told apart at run time by `close_code().is_none()`. That answer is
   already wrong for some values (A1).
3. **The HTTP status of a refused opening is decided twice and already differs** from straumr-http-core: 400
   here where http-core says 505 or 501 (D1).
4. **The 101 and the refusal are each rendered by two routines**, held together by a test (D2).
5. **Three generations of opening API** exist side by side for each role, with different rules for what happens
   after the end (S4).

Probable defects, all small, are collected under "Defects and surprises".

---

## 1. Axes that should be types

### A1. `WsError` mixes a refused call, a failed connection and a failed value

`error/engine.rs`. The documentation says: `close_code()` is `Some` for a connection that failed, `None` for a
call that was refused. That contract is a run-time property of a flat enum, and it does not hold:

| Value | What happened | `close_code()` |
|---|---|---|
| `AllocationFailed` from `Event::to_message`, `ControlPayload::new`, `OwnedCloseFrame::new`/`try_from` | A copy failed. No connection was touched, there may be none | `Some(1011)`: "the connection failed" |
| `AllocationFailed` from `WipedVec::append_head` | An opening buffer, or a caller over the limit | `Some(1011)` |
| `Refused(CallRefusal::AllocationFailed)` from `PreparedMessage::bounded` and sends (`unsent`) | The same event, spelled differently | `None` |
| `RandomUnavailable` from an opening | There is no connection to be refused by | `None`, so `Error` prints "the WebSocket refused the call" |
| `OutputFull` | A refused call | `None`, but not a `CallRefusal`, though everything else that is refused is |

`Error`'s `Display` (`error.rs`) and the public documentation both branch on this. Inside the engine,
`Writer::on_error` accepts any `WsError` and silently does *not* fail the connection when the value happens to
be a refusal. `unsent()` exists only to translate one variant into the other, and
`CloseTimeout`/`WriteTimeout` are patched into `close_code()` beside the function that is called "the exhaustive
disposition" (`engine_failure`).

Proposal, a clean break:

- `Failure` (or `ConnectionFailure`): protocol violations, budgets, timeouts, EOF, reply mask, buffer growth.
  Always has a `CloseCode` status, and is what `poll` and `on_time` return. `Writer::fail` takes only this.
- `SendRefusal`: what a send can say: closed, failed, fragment in progress, output full, no memory, no mask.
- `FrameError` for the raw codec in `frame.rs` (today `CallRefusal` carries `HeaderBufferShort`, `ReservedBits`,
  `InvalidLength`, `FragmentedControl`, which no connection call can return).
- `ControlTooLong`, close-frame construction and copies get their own small errors.
- `advance_output` is the one call that can do both. Return the count error separately (`straumr_base::BadCount`,
  which `commit` already uses; `advance_output` invents `CallRefusal::OutputCount` for the same fact), and let a
  failure to append the owed Pong surface from the next `poll`, as an input allocation failure already does.

`Error::refused` in `error/driver.rs`, a hand-written list of every `CallRefusal`, then becomes a two-arm match.

### A2. `CloseCode` can hold codes that may never be sent

`CloseCode::new(u16)` is total, and `is_sendable()` is asked again in `CloseFrame::new`, in `close_status` (`conn/recv.rs`) and
in `EngineFailure::reply`. `CloseCode::ABNORMAL` is used as an in-band "no Close" marker there. Split it: a
`CloseCode` that can be on the wire (constructor returns `Option`; `CloseFrame`, `Connection::close` and the parser take only
this) and a `CloseStatus { Received(CloseCode), NoStatus, Abnormal }` for reporting. `EngineFailure` then says "send this" or "send nothing"
directly. `Connection::close(code, &str)` should take a `CloseFrame`. The role rule for 1010
(`CloseFrame::initiate`) stays in the writer.

### A3. Instants and spans share a type, twice

- `Millis` is "a point on the caller's monotonic clock", but `Millis::ceiling` also converts delays, and
  `Timeout::After` stores one.
- The drivers pass a *second* spelling of an instant: `Duration` since an `Epoch`. In `tick(elapsed)`,
  `record_input(elapsed)`, `start_ending(now)`, `output_stalled(begun)`, `write_end(now)`, `check_progress(elapsed)`
  a timeout can be passed for the time without an error.
- `Millis` has a public field, so any `u64` becomes a time anywhere.

Because the two spellings have different resolution, each call site picks a rounding, and they do not agree. See D6.

Proposal: one opaque instant with nanosecond resolution (`Instant` itself, or a `Tick`-like newtype in
`straumr-time` for callers without one), and `Duration` only ever for spans. `Epoch`, `Point`, `Timeout`'s byte array
and `Millis::{from_duration, ceiling}` go.

### A4. The connection number is a type everywhere except in this crate

`straumr_diagnostics::ConnectionId` is non-zero and opaque. In this scope it is erased and re-minted:

- `Connection::id() -> u64`, `ServerHandshake::connection() -> u64`, `Writer::connection() -> u64`
- `Report::send(u64)`, where `0` means "none", then `ConnectionId::inherited` to get it back
- `AcceptPolicy::upgrade(head, Option<NonZeroU64>)`, called with `NonZeroU64::new(req.info().id)`

`Report::event` contains a release-mode `assert!` that only `EntropyUnavailable` may be sent with `0`. A diagnostic can
thus panic a connection if a site ever gets it wrong. Make `send` take `ConnectionId`, and give the entropy report without
a connection its own function. Carry `ConnectionId` through the public API and straumr-server's `RequestInfo` too.

### A5. Host and target travel as two bare strings although `Destination` exists

`Destination` (`url.rs`) is exactly the validated pair. But `ClientHandshake::write_request(host, path)`,
`ClientOpening::with_entropy(template, authority, target, source)`, `ClientRequest::request_size(host, path)` and `emit_request`
take two `&str` that can be swapped, as do the drivers' `connect*`. `ClientOpening::prepare` even unpacks a `Destination` into strings, which are then validated
again by `opening_host` and by `upgrade_get`. Take `Destination` everywhere, store `Authority<'_>` and
`PathAndQuery<'_>` in it (http-core has both), and drop the re-validation and its impossible error paths.

### A6. Smaller ones

- **`fin: bool`** in `send_text_fragment(text, true)`, `FrameHeader::new(opcode, fin, len)`, `Fragments`, `Streaming`,
  `CheckedHeader`. On the public send path a message guard is better: `conn.start_text()? -> Fragmented<Text>` with `push` and `finish`. That also
  makes `OtherKindInProgress` unrepresentable.
- **`first: Option<MessageKind>`** in `Fragments::new`, where `None` means "a continuation".
- **`FrameHeader`** has all fields public, with `rsv: u8` of which three bits are legal, so every encode is
  fallible. A `Rsv` type and constructors `control(Control, len)` / `data(...)` make `encode` infallible and remove four `CallRefusal`s.
- **The masking key** is `[u8; 4]` in `frame.rs`, `recv.rs` and `send.rs`, and an alias `Mask` in `keys.rs`. As `MaskKey` it could hide itself: `FrameHeader`
  derives `Debug` and prints the key, while `AcceptKey`, a public value, is redacted.
- **Head budgets** are three plain `usize` siblings: `max_request_head` and `max_response_head` in `ClientRequest`, `max_request` in
  `HeadReader`, checked by `HeadBudget::head` and then unwrapped. A `HeadLimit` would keep the proof. The two client setters even return different
  error types (`ConfigError` and `InvalidLimit`).
- **`MessageBytes`, `FragmentBytes`, `QueueBytes`** in `limits.rs` are private wrappers that are unwrapped at the getter, so `room`, `make_room`,
  `pong_fits` and the Tokio admission compare raw `u64`/`usize`. Either let them out or remove them. Mixed `u64`/`usize`
  between sibling limits also forces `try_from(..).unwrap_or(MAX)` at each use.
- **`Tail::pong_at`** is an offset plus one in a `NonZeroUsize`, next to the plain offsets `out_pos` and `data_end`, all rebased by hand. See S3.

### A7. Causes that a caller only gets as prose

- `RequestRefusal::MalformedHead` is an HTTP version, a target form *or* an extension offer. `MissingKey` is missing or repeated, `UnsupportedVersion` is
  missing, repeated or other, `InvalidProtocol` is malformed, repeated or too many (the reason is computed as a `ConfigError` with an index and thrown
  away in `ServerHandshake::numbered`). Also, a *local configuration* error type is the grammar result for *peer* input there.
- `ResponseRejected`: whose fault it was (this end's limit or memory, or the peer) is decided in `error.rs::unverified` and comes out as a
  `&'static str` only. Make it a method that returns an enum, and derive the sentence from it.
- `ConfigError::InvalidExtraHeader` and `ReservedHeader` do not say which header or why. http-core knows both (`UsageError`,
  `ReservedHeader`, `FieldFailure`).
- `ConfigError::InvalidHost` also means "the Host allowlist is empty" (`Authorities::parse`), although the sibling case has `EmptyProtocols`.
- `Upgrade::recover` turns a wrong type into `io::ErrorKind::InvalidInput`. No I/O takes place. Return `WrongUpgradeState`.

---

## 2. Decisions made in more than one place

### D1. Which HTTP status answers a bad opening? Already disagrees

- `PeerError::status` and `OverLimit::status` in `crates/straumr-http-core` own this for HTTP.
- `RequestRefusal::status` (`error/opening.rs`) with `request_error`, `too_large` and `exceeds_budget` (`head.rs`) answer it again.

| Request | http-core | straumr-ws |
|---|---|---|
| `HTTP/2.0` version, HTTP/2 preface | 505 | 400 (`HttpHead(_)`) |
| `Transfer-Encoding: gzip, chunked` | 501 | 400 (`UnexpectedBody`) |
| start line over its limit | 414 | 431 (`HeadTooLarge`) |

So the same bytes get a different answer from `straumr_ws::accept` and from straumr-server in front of `AcceptPolicy::upgrade`.
Owner: http-core. `HttpHead(e) => e.status()` and `HeadTooLarge(l) => l.status()`. Where WebSocket deliberately differs, let that be an explicit
arm with its reason. Better still, drop `HeadTooLarge` and the reclassification of framing errors into `UnexpectedBody`: keep `HttpHead(PeerError)` and
offer predicates.

A related split: `AllocationFailed` is 503 through `status()`/`response()`, while `ServerOpening::reply` and `driver/opening.rs::accept` send nothing and
return an `OutOfMemory` I/O error.

### D2. What does the 101, and the refusal, look like? Two renderers each, held in step by a test

- 101: `Decision::write_fields` (raw) and `Decision::response` (`upgrade.rs`, as a `Response`).
- Refusal: `write_refusal` (`server/acceptor.rs`) with `fields::refusal_fields`, and `RequestRefusal::response` (`upgrade.rs`).

`raw_and_http_responses_agree` compares them for a handful of values. That is the pattern of two copies with a test between them. It takes `retry-after`,
which only one side has, and any future field, on faith. `ResponseFields { next: 2 }` in `end_to_end` relies on the number of entries in `fields::SWITCH`.

Owner: build one `Response` and let http-core serialize it, with an entry point that does not need a `ServerConn`. Both raw writers then disappear, and with them
`fields::Size`, `SWITCH` ordering tricks and several `expect`s. Also, "advertise WebSocket" follows from `status == 426` (`fields::required`), not from the
cause, so any caller of `write_refusal(426)` gets it. That should be a property of the refusal.

### D3. How much output fits? Four formulas and a fifth in the Tokio driver

All in terms of `pending`, `automatic`, `max_output`, `AUTOMATIC`, `CONTROL_HEADROOM`:

1. `Encoding::check_data_room`: `pending - automatic + extra <= max_output`
2. `Encoding::queue_ping`: `pending + size <= max_output` and `automatic + size <= AUTOMATIC`
3. `Encoding::pong_fits`: `pending + size <= max_output + AUTOMATIC` and `automatic + size <= AUTOMATIC`
4. `Encoding::make_room`: capacity up to `max_output + CONTROL_HEADROOM + out_pos`; a Close is checked nowhere, by assumption
5. `tokio.rs::Item::size`, `tokio.rs::poll_admit` and `Shared::check_reservation` in `tokio/split.rs`: a re-computation of every frame's encoded size and
   of the budget rule outside the engine, against a copy of `Limits`

They already disagree with the documentation: `Limits::with_max_output` says that keepalive Pings may use the headroom, and `AUTOMATIC` reserves
`KEEPALIVE_FRAME` bytes for one, but formula 2 refuses a Ping as soon as the total passes `max_output`.

Owner: the output queue, with one `admit(Class, size) -> Result<Reservation, Full>` where `Class` is `Caller`, `Pong`, `Ping` or `Close`. The bytes can only be
written through the `Reservation`. For the split sender, give the engine a pure `Limits::admits(&Message, Role)` that `admit` itself uses.

### D4. Is the output given up, and is the closing over? Engine and driver each keep a state

- Engine: `Phase::Closed { transport: Draining | TimedOut | Broken }`, `should_close_transport`, `transport_end(Drain)`.
- Driver: `Output::abandoned: Option<Abandoned>`, `Transport::{expired, read_done, shut, gone, finished}`, `can_shut_down`, `handshake_done`.

`TimedOut` vs `expired` vs `Abandoned::Deadline`, `Broken` vs `Abandoned::{Write, Stalled, Transport}` and `InputEnd::Eof` vs `read_done` are each one fact stored
twice, moved in step by `watch`, `abandon`, `give_up`, `hold` and `abort`. `should_close_transport` derives a `Drain` from the phase, the driver derives another
from `abandoned`, and both feed the same `transport_end`. The reason for the split is that the engine cannot represent "written but not flushed" (`output.dirty`) or a
half-dead transport. Since `output_blocked` and `output_flushed` are already engine calls, the engine should own the whole output lifecycle:
`Queued -> Accepted (dirty) -> Flushed | Abandoned(why)`, plus the state of the input. The driver would keep only its I/O attempts and the errors it holds for delivery.

### D5. When does the closing deadline start? At every site that might have ended something

`Clock::start_ending` is called, directly or through `Connection::start_ending`, from `tick` (three times), `check_progress`, `start_driver`, and in the driver from `enqueue_at`, `hold`,
`give_up`, `abandon` and `watch`. `next_close` projects it for those who forgot. The transition `Open -> Closing | Closed` itself, in `Phase::sent_close` and `Phase::close`, cannot start it,
because it does not know the time. It is idempotent, which is what keeps this correct. With `now` as an argument (S1), the timer is a field of the phase and starts in the transition, once.

### D6. How is a time rounded? Already disagrees

The stated rule is on `Clock::start_ending`: round a start up and an observation down, so that a fraction cannot shorten a wait.

- Followed by: `start_ending`, `output_stalled`, `Clock::write_end`, and the driver's `unanswered`.
- Not followed by: `record_input` (start of the idle timeout and of the Ping interval), `before_read` and `check_progress` (start of the message timeout), and `set_keepalive`
  through `tokio/split.rs` and `blocking.rs`, all of which use `Millis::from_duration`, that is, floor.

Input at 1.9 ms with an idle timeout of 10 ms is judged idle at 11.0 ms, after 9.1 ms. Harmless in size, but it is a rule applied by memory. A3 removes the question.

### D7. Is a unit "in progress" for its timer? Three readings of `Activity`

`Clock::observe_progress` and `Clock::progress_date` count a message only when it is `Waiting`. `Connection::start_progress` starts the message timer for anything but `Idle`, so also for `Buffered`, but the frame timer only for
`Waiting`. The next `observe_progress` clears the difference, so I see no effect today. Put the reading into `Activity` or, better, see S2.

### D8. What is a valid authority for an opening? Already disagrees

"Not an empty port" is asked in `grammar::opening_host`, `Authorities::parse`, `Authorities::allows` and `Origin::parse`; `WsUrl::read` normalizes it away. "A usable web host"
(`Host::is_web_host`) is asked only by `WsUrl::read` (and by `crates/straumr-http`'s endpoint). So:

- `WsUrl::parse("ws://a../")` is refused, but `Destination::new("a..", "/")` and `AcceptPolicy::with_hosts(&["a.."])` accept it.
- A received `Host: a:` is a syntax error by this crate's own reading (`ConfigError::InvalidHost` on the client), but reaches the policy as a "validated opening request" and becomes
  `PolicyRefusal::Host`, 403 "not one of this server's names", even with no allowlist. The first line of `Authorities::allows` is a syntax check that lives in a policy.

Owner: an `OpeningAuthority` type in http-core's `grammar/authority.rs`. `ServerHandshake`, `Destination`, `Authorities` and `WsUrl` hold it. `Authorities::allows` then only
compares, `ServerHandshake::authority` needs no re-parse with `expect`, and an empty port is `InvalidHost`, 400.

Next to it, `http_core::grammar::Origin::parse` trims whitespace, and each strict caller compensates: `OriginPolicy::allow` with `str::trim` (Unicode whitespace, not OWS), `ClientRequest::with_origin` with `is_visible`,
`ServerHandshake::numbered` with `is_visible`. `OriginPolicy::permits`, which is public, does not, and trims the Host in addition. Make the parser strict, and let whoever reads from a wire trim.

### D9. Is this an upgrade request? Asked by http-core and again here

http-core's `scan_fields` sets `upgrade_token` and `upgrade_offer`, and `RequestHead::is_upgrade` combines them. `ServerHandshake::numbered` re-reads `Upgrade`, `Connection` and `Expect` with
`Listed` under a stricter rule (one malformed member spoils all), and then asks `is_upgrade()` too, answering `MalformedHead`. As far as I can tell that last branch cannot be reached: a list that passed `Listed` always
satisfies the lenient one. The strictness is a deliberate choice, but it is about HTTP lists, not WebSocket.

`Expect: 100-continue` without a body is a real difference: http-core reports `expects_continue() == false`, as meaningless, and this crate refuses with 400 `UnexpectedBody`. The facts exist in http-core but are not
exposed. Expose them there (`connection_options` well-formed, expectation present) and make this function one list of rules over accessors. The field loop with a dozen locals would go.

The version rule differs as well: http-core reads `HTTP/1.2` to `HTTP/1.9` as 1.1, as its own documentation says, while `numbered` and `verify_http` go to `raw().wire_minor()` to refuse them. RFC 6455 section 4.2.1 asks for
"HTTP/1.1 or higher", so for requests http-core's reading seems the right one.

### D10. Is a frame header legal? Decoder and encoder each have the rules

`FrameHeader::decode` and `FrameHeader::encode_to_slice` list the same rules (final control frames, 125 bytes, 2^63 - 1) with two sets of errors. The documentation promises that they are the same. With A6 the encoder cannot
be given an illegal header, and only the decoder decides. The 125 is applied in `ControlRef::new`, `decode`, `encode_to_slice` and, less two, in `CloseFrame::new` and an `assert!` in `queue_close`.

### D11. Is this Close payload valid? Two parsers

`check_close_prefix` and `parse_close` in `conn/recv.rs` each decide on a one-byte payload and on UTF-8, sharing only `close_status`. The early path also repeats the counting (`frames_in`, `closes_in`, `frame_generation`) that the whole-frame path and
`Controls::receive` do. They agree now. One incremental `ClosePayload::push(bytes, declared, complete)` over the same UTF-8 stream that text uses would serve both. More generally, "a frame was received" is recorded at three places in
`poll_inner`, each time as a pair of statements that must not be separated.

### D12. What does an empty configured list mean? Three answers

`with_hosts(&[])` is an error, `with_required_protocols(&[])` is another error, and `OriginPolicy::allow(&[])` succeeds and refuses every browser, while still letting through requests without an `Origin`. The last one is the most
security-relevant and the quietest.

### D13. Which subprotocol lists are valid, and which was chosen?

Uniqueness and syntax are checked in `Offers::insert`, again in `Subprotocol::list` with a `HashSet`, and once more by http-core's `upgrade_tokens`, whose failure would come out as `InvalidExtraHeader`. `Subprotocol::offer` checks the count before
`Offers::insert` does.

The result of the negotiation has six shapes: `Selection { span, token }`, `Negotiated { selected: Option<Span> }`, `Decision::protocol() -> Option<&str>`, `Upgrade::selected_protocol()`, which *parses it back out of the rendered response*,
`SelectedProtocol(String)` on the client, and `OpeningResponse::Opened { protocol: Option<&str> }`. One owned, redacting `Subprotocol` type should be the offer entry, the server's preference and the selection for both roles.

### D14. How long is a header line?

`with_origin` and `with_header` in `client/request.rs` add `name.len() + 4 + value.len()` by hand. http-core owns that as `wire::field_line_len` (`pub(crate)`). `with_protocols` in the same file shows the better way: set the value, then call `minimum_size()`.

---

## 3. Structure

### S1. Give the engine the time, and let the drivers use the public API

`feed`, `poll`, `close` and the sends do not take `now`; only `on_time` does. Everything else in `conn/timers.rs` reconstructs what the engine was not told:

- `Reader::arrived`, "input arrived that the clock has not noted yet"
- `Generation`, a toggled bit so that the clock can tell a new unit from the old one between two samples, and `Reader::observe_progress`, which resets it
- `Lookahead`, an `AtomicU8` in a sans-IO state machine, so that `next_deadline(&self)` can cache a scan of the buffered frame boundaries
- `ProgressTimer` with a matching `seq`, `next_close` as a projection, `Plan` with "close is projected but only the armed clock may end"
- `start_ending` at ten call sites (D5)

And the drivers, which do know the time at every step, get in by a second door: `tick`, `record_input`, `before_read`, `check_progress`, `start_ending`, `ending_expired`, `close_deadline`, `start_driver`, `last_sample`, `output_stalled`,
`write_overdue`, `write_end`, `output_deadline`, `give_up`, `expire_transport`, `transport_end`, `transport_broken`, `closed_by_peer`, `close_timeout`, `withdraw_pong`, `release_buffers`, `holds_input`, `poll_message`, `poll_into`, `poll_close_search`.

This is not only untidy. The comment on `check_progress` says that `on_time` would be *wrong* after an event, since an application that was slow between two buffered events is not an idle peer. A user of the public sans-IO API has
only `on_time`. So the published engine cannot do what its own drivers do, and most of the engine's tested behaviour is tested through a door that users do not have.

Direction: `feed(now, bytes)`, `poll(now)`, `close(now, ..)`, `output_advanced(now, n)`, and one `next_deadline()`. The reader records when a unit started in the unit itself (`Streaming { since, .. }`, partial header `since`), so progress needs no
generations. The close timer is part of `Phase`. "What waits in the buffer is not the peer's delay" becomes a rule in the engine instead of a protocol between it and the driver. I would do this as a rewrite of `conn/timers.rs`, `conn/lifecycle.rs` and the `Reader`
bookkeeping together with `driver/`, not step by step. The size test (`Connection` at most 512 bytes) is what motivates `Point([u8; 8])` and the `u8` generations. With this state gone there should be more room, not less.

### S2. Then make the boundary real: split out a `straumr-ws-core`

`straumr-http-core` / `straumr-http` already show the shape. Core: `frame`, `close`, `message`, `prepared`, `limits`, `conn/`, opening for both roles, policy, URL. It needs no `socket` feature of straumr-time, no features of its own, and no `IoFailure`,
`Interruption`, `DriverAborted`, `Epoch`, `locks` or `tuning::{TURN, SEARCH_*, STACK_READ}`. The gain is that S1 stays true: a `pub(crate)` shortcut from the driver into the engine no longer compiles. Two smaller gains: straumr-server and others that only need
`AcceptPolicy::upgrade` do not get the drivers, and the deferral of reports in `reports.rs`, which exists because an engine can run inside a Tokio turn, moves out of the engine. If the engine returned its reports instead of
sending them (a small queue, or a field of the outcome), the thread-local in `reports.rs` would not be needed at all.

If a crate is too much, a `mod engine` that exports nothing `pub(crate)` beyond its public API gives most of it.

### S3. The two halves of `Connection` do not follow its real parts

- `Session` (phase, limits, endpoint, id, *and the reader's `allocation_failed`*) sits inside `Writer`. So the reader's functions take `&mut Writer` to learn the limits, to fail, and to note that *input* could not grow. `Connection::limits()` is
  `self.writer.session.limits`. Make it `Connection { input, output, session }`, and let `Sender` borrow `output` and `session`.
- `Encoding<'a>` exists only to put `OutputQueue` and `Session` back together for each call. With the above it goes.
- `OutputQueue` holds one byte buffer and three offsets whose meaning ("everything behind `data_end` is automatic", "the Pong is last and untouched") is spread over `Tail`, `Encoding` and comments. Name the parts: the caller's bytes, then a bounded automatic
  tail with `written: Option<..>`, `ping`, `pong: Option<Reply>`. Keep the Pong as a *payload and mask* until it is about to be lent in `output()`. Then replacing it is an assignment, withdrawing it is `None`, `DeferredPong` and `pong_at` become the same field, and there is
  no compaction arithmetic for it.
- `poll_inner` is a 270-line function over `Delivery`, `Parsed`, `Lent`, `Streaming` and `Reassembly`, followed by four translations into `Event`, `Message`, `Received` and `Polled<T>`, with three `unreachable!` for combinations that the types permit. Let the
  parser return one internal `Received { Data(Handle), Control(..), .. }`, where the handle can `borrow`, `take` or `swap_into`. The public counterpart is `Event::Text(TextMessage<'_>)` with `into_vec(&mut Vec<u8>)`. The borrow checker then enforces what `InputWindow::lent` does by hand,
  revoked at six sites, and `detach_message` with its "returns `None` if input was fed since" goes away. A failed copy need not end the connection either.
- `Message`, `Received`, `Event`, `Polled` repeat the same five cases. `Received` is `Message` with `MessageKind` in place of the data. One generic enum covers it.

### S4. Three generations of opening API per role

| | one call | whole buffer, resumable | new bytes only |
|---|---|---|---|
| server | `accept`, `ServerHandshake::from_head` | `HeadReader`, `Acceptor` | `ServerOpening` |
| client | `ClientHandshake::verify_head` | `ResponseReader` | `ClientOpening` |

The middle column causes `HeadReadError::BufferShrank`, `Progress`, `UpgradeHeadScan::follow`, `reset`, and the long warnings about quadratic work. The rules after the end differ: `ServerOpening` repeats its error, `ClientOpening` forgets it and says `Error::Closed`,
success is `HeadReadError::Accepted` on one side and `Error::Closed` on the other. `ClientOpening::feed` returns the *driver's* `Error`, with its I/O variants, from a sans-IO type. `ServerOpening::reply` has an `unreachable!` for the two variants that it cannot get.

Keep one resumable form per role, fed with new bytes and symmetric in its outcomes, plus the parsed-head functions (`from_http`, `verify_http`) for HTTP layers. Delete `HeadReader`, `ResponseReader`, `Acceptor`, `HeadReadError`, `Progress`. `accept(bytes)` can stay as a
thin wrapper for tests and examples, if anybody wants it.

### S5. Files and types in the wrong place

- `straumr-diagnostics` owns the domain types `Role` (`WsRole`) and `PolicyRefusal` (`WsRefusal`), and this crate re-exports them as its public API. The telemetry vocabulary should follow the protocol, not define it. Own both here and convert at the report.
- `url.rs`: `Endpoint` ("what the server knows about its public endpoint") is server policy. It also has the same name as the private `conn::Endpoint`, which means the role with its masks. `Scheme { Ws, Wss }` is a third copy of a two-valued axis next to http-core's
  `Transport`, `Scheme` and `WebScheme`.
- `error/opening.rs` has the server's refusals, the client's rejections, configuration, URLs and a reader's misuse. Each belongs with what returns it. `refusal.rs` is the *client's* view of a refused opening, `upgrade.rs` is the *server's* HTTP adapter, and `fields.rs`, `head.rs`,
  `grammar.rs` are all openings. Put them under one `opening/` with `client/`, `server/` and shared parts.
- `keys.rs` joins masks for frames with the nonce and accept value of openings. `memory.rs` has `append_head`. `keepalive.rs` has `Epoch`, which only drivers use. `limits.rs` has `HeadBudget`.
- `Limits::send_ahead` ("Tokio send-ahead") and `Limits::close_search` are settings of the drivers in the engine's budgets, though the engine never reads them.
- Meanwhile the write timeout is outside `Keepalive`, so `ConnectionSettings` has to join limits, keepalive and write timeout, and `with_limits`/`with_keepalive`/`with_write_timeout` are written three times (`Connection`, `ClientRequest`, `AcceptPolicy`). Make the settings public as one value:
  `Connection::server(options)`, `AcceptPolicy::with_connection(options)`. `Connection` then needs no builders that also have to define what they mean on a live connection.
- `prepared.rs`: four constructors come from "default limits or not" times two kinds, two more from "fallible or not". `PreparedMessage::new(Data, FrameSize) -> Result` would do.

### S6. The budget rule is enforced by reading source text

`tests/budget_audit.rs` searches the source for a list of growth calls (`".push("`, `"preference)?.into()"`, ...) and requires a `// budget: name` comment for each. It proves that a comment exists, not that a budget holds, as its own header says. It also shapes the code:
`Refusal::new` and `grammar.rs` carry a comment on nearly every line. `memory.rs` is most of the way to doing this with types: `WipedVec::extend_from_slice` cannot grow, `replacement` is the only fallible allocation. Finish that: a `Bounded` buffer that is created with its limit and can grow
only through one method, private constructors, and `clippy.toml` `disallowed-methods` for `Vec::push` and friends in the engine. The text scanner can then be deleted. `try_reserve` for peer-driven sizes is then a property of one function.

### S7. Tests

- `conn/tests/*` and `tests/suite/*` cover the same subjects, divided by whether a test needs private access: closing in `conn/tests/ending.rs` and `suite/closing.rs`, timers in `timing.rs` and `keepalive.rs`, storage in `storage.rs`, `reassembly.rs` and `backpressure.rs`. Most private access is to the driver's
  door (S1), so S1 lets most of it move to one place.
- `suite/backpressure.rs` also holds the tests of `poll_split`, `detach_message`, `PreparedMessage`, `Stats`, `wipe`, `release_memory` and `retain`. `suite/attacks.rs` groups by motive and repeats rules tested elsewhere (origins, unmasked frames, timeouts, UTF-8).
- `opening_responses.rs` mixes the sans-IO `ClientOpening` with socket deadlines, TLS peers and the dialler. `refusals.rs` tests only drivers.
- Test frames are built by `masked` in `conn/tests.rs`, with the crate's own encoder, and by `raw`/`client_frame`/`server_frame` in `tests/common/mod.rs`, independently of it. The independent one is the better oracle, but unit tests cannot reach it.
- `straumr-test-ws` is one function of about fifteen lines. With a core crate, move `tests/common` (builders, `Ev`, `drive`, `split`) into it and it becomes useful to the fuzzers too. Without that, it hardly earns a crate.
- `tuning.rs::settings_guide` checks numbers in a document outside the crate from a unit test in `src`. It belongs to the workspace tests.

---

## Defects and surprises

In the order in which I would look at them. None was reproduced.

1. **Wrong status for unsupported HTTP versions and codings** on the raw server path (D1).
2. **`close_code()` claims a failed connection** for a failed copy of an event or a control payload (A1). An application that follows the documentation would close a healthy connection.
3. **The documented headroom for keepalive Pings is not given** (D3). Either `queue_ping` or the documentation of `Limits::with_max_output` is wrong. With a full queue the peer gets no Ping, which is probably intended.
4. **`OriginPolicy::allow(&[])`** is accepted silently (D12).
5. **Idle, Ping and message timers can fire up to a millisecond early** (D6).
6. **`Report::event` asserts in release builds** (A4).
7. **`Destination::new` accepts hosts that `WsUrl` refuses** (D8).
8. **`FrameHeader`'s `Debug` prints the masking key** (A6). It protects against a peer's prediction and is no encryption, but the crate is careful about this everywhere else.
9. **A violation in the first byte is not always reported at once.** `FrameHeader::decode` refuses a reserved opcode from two bytes, but `CheckedHeader` can judge the reserved bits and the masking direction only once the whole header is there, up to 14 bytes. The message timeout bounds it.
   `Connection`'s documentation promises immediacy only for UTF-8, so this is a matter of consistency.
10. **Refusals of openings with an HTTP version of 1.2 to 1.9** seem stricter than RFC 6455 for requests (D9).
11. `AcceptPolicy` accepts any `Host` by default, and `Endpoint::BehindProxy` is the default, so same-origin compares no scheme unless asked. Both are documented. For a server that accepts a raw TCP or TLS stream itself, the driver knows the transport and could set it.

## Looked at and found sound

- The masking direction has one owner (`frame::masks`), used by the checker, the encoder and the size computation.
- `Fragments` gives both the admission size and the pieces, and is shared by live and prepared sends.
- `Decision` is a real proof type: no 101 can be written for a request that no policy has seen.
- A send that fails half way rolls back completely, including the replaceable Pong (`write_fragments`).
- The limits are checked twice in `poll_inner`, at the header and again at the start of a poll. That is a deliberate re-check after `with_limits`, not a second decision.
- `Challenge` cannot be cloned, and a template cannot emit a request.
- The incremental UTF-8 validation keeps its proof in `WipedText`, and delivery does not validate again.

## Order of work

1. D1, D12, D3 and defect 6: small, independent, observable.
2. A1 and A2: a mechanical but wide change of the error and close types. Do it before S1, so that the new engine API is born with them.
3. D2 with D8 and D9: one response renderer and one authority type, mostly in http-core.
4. S4: delete the middle generation of the openings.
5. S1 with S3, D4 to D7 and A3: the rewrite of the engine's time, output and phase together with the shared driver.
6. S2 and S6 to keep it that way, then S5 and S7, which are mostly moves once the boundary exists.
