# Design reading: `http2-core`

Scope: `crates/straumr-http-core/src/h2/` with its tests. Followed outward into the client session
(`crates/straumr-http/src/session/http2.rs`, `session.rs`, `client/config.rs`, `client/policy.rs`), the
server driver (`crates/straumr-server/src/web/h2.rs`), and the shared modules of `straumr-http-core`.

Everything here comes from reading. Nothing was built, run or tested. Where I say "bug", the path is one
I traced in the code but did not reproduce. All paths without a crate are under
`crates/straumr-http-core/src/`. `conn/` means `h2/conn/`.

## The short version

The protocol behaviour is careful, and I found no wrong accept in it. The design problem is
that one 3,300-line file and one struct of about 35 fields hold everything. Facts that already have a
name there (a position in the output, the reason for a refusal, whether a stream is a client's, whether
the method is known) are flattened to `u64`, `u32`, `bool` or a wire code on the way out. The drivers
then rebuild them.

In order of what I would do first:

1. Fix the two concrete defects in B1 and B2: a legal client configuration that ends in an "invariant"
   error, and a head refused with `OutputFull` that nobody is ever told to retry.
2. Give output positions a public type and let the engine answer "has this left?" and "has this been
   read?" (A1, D1). Three layers count the same bytes today.
3. One owner for what a refused stream means: event, wire code, charge, operator report (A2, A3, D2, D3).
   The answers already disagree.
4. Split `Connection` into parts that own their state: flow control, retired streams, settings, output,
   shutdown, and per-role state (S1 to S3). This is a rewrite of `conn/mod.rs`, and I think it is the
   right move.
5. Stop using HTTP/1.1 text as the canonical form of a request (S4). This is the largest change and the one
   with the deepest payoff: it deletes a good part of `fields.rs`, `bounds.rs` and `request_meta.rs`.

---

## Bugs and near-bugs

### B1. A legal client configuration ends in "invariant" for HTTP/2

- `ClientLimits::request_field_bytes` is a plain `usize`. `client/config.rs`, `derive`, destructures it as
  `request_field_bytes: _`, so no upper bound is checked. The same goes for `request_fields`. `url_bytes`
  has only a minimum.
- `Connection::write_section` (`conn/mod.rs`) has a fixed limit, `tuning::OUTPUT` (256 KiB), on the
  decoded size of a section, and returns `SendError::SectionTooLarge { limit }`.
- `H2Engine::begin_prepared` (`session/http2.rs`) maps `Busy`, `GoingAway`, `Closed` and `Field(_)`. The
  rest falls to `_ => return Error::invariant_from(e)`.

So a client configured with, say, `request_field_bytes = 1 << 20` that sends 300 KiB of headers to an
HTTP/2 origin is told that straumr broke an invariant of its own. The defaults (64 KiB of fields and 64 KiB
of URL) stay below the limit, so this only happens after configuration. Either the setting is
validated against the core's limit, or `SectionTooLarge` maps to the request field limit. Better: the
limit becomes a real setting of the engine (see D4), and both layers read it.

The server has the same shape with a different wrong label. In `web/h2.rs`, `Conn::send` turns any
`SendError` into `Failed::internal`, so an application that makes a response head over 256 KiB is
reported as an internal fault of the server. `FailureCause::Application` is documented as covering "a
reply that cannot be sent".

### B2. `SendError::OutputFull` has no wake-up

`write_section` refuses a head or trailers with `OutputFull` once 256 KiB are queued, and says "drain
output before attempting another". `Event::Writable` is only ever produced for a stream whose
`wants_write` is set, and only `send_data` sets that. A driver whose head was refused gets no event.

It gets worse with `Config::try_max_output`. `DATA` is bounded by `config.max_output`, but sections are
bounded by the constant. With `max_output` above 256 KiB, one large body can keep the output above the
section limit, and every other stream's head is refused for as long as that lasts.

Neither production driver reaches this: the client stops at 16 KiB, the server at 64 KiB. It is reachable
for anybody else who drives the published crate. Set `wants_write` (or an equivalent) in
`write_section`, and derive both bounds from one setting.

### B3. The peer's `GOAWAY` debug data is dropped

`conn/mod.rs`, `Frame::GoAway { code, last_stream, .. }`: the debug bytes are discarded, and
`PeerGoAway` has only `code` and `last_stream`. This side does send debug text (`close_with`,
`RESETS_SPENT`), so it knows how useful it is. An operator whose connections are closed by a peer
with `ENHANCE_YOUR_CALM` and `too_many_pings` sees the code alone. Keep a bounded copy (`tuning::MAX_DEBUG`
is there), shown as untrusted peer text or by length only in `Debug`, and behind an accessor.

### B4. Nobody enforces a SETTINGS acknowledgment

`Connection::settings_acked` says a driver that wants `SETTINGS_TIMEOUT` can use it. The only callers are
tests and a fuzz target. Neither the client session nor the server driver reads it. RFC 9113 makes the
timeout optional, so this is not a violation, but the API reads as if somebody did it. Decide: enforce
it in the drivers, or say in the engine that nobody does.

### B5. A `SETTINGS` ACK is accepted before the `SETTINGS` has left

`Probes::confirm` takes an ACK for a `PING` only when the probe has been handed to the transport
(`*end <= consumed`). The `SETTINGS` ACK path checks only `settings_unacked == 0`. A peer that acknowledges
blind is refused credit for a ping and believed for settings. The effect is small (the decoder's table
maximum changes early, which only the lying peer notices), but it is the same question, "can the peer
have read this yet?", answered two ways a few lines apart.

### B6. The first flight is charged before the client can know the cap

`request_block` refuses streams over `max_concurrent_streams` and charges each to the reset budget
(`refuse` calls `pay_for_reset`). Until a client has read this side's `SETTINGS` it may assume no
limit. With the defaults (cap 100, burst 200), a client that opens more than 300 requests in its first
flight has the connection cut off with `ResetsSpent`, having broken no rule. The engine knows when this is
the case: `settings_unacked` is still above zero. Such refusals could be free, or bounded by an account of
their own.

### B7. Smaller ones

- **A 204 with `content-length` is taken, a 1xx with one is malformed.** `check_response` in
  `conn/fields.rs` refuses only the informational case. RFC 9110 section 8.6 forbids both alike.
  HTTP/1.1 tolerates both, and says why in `parse/interpret.rs`. If HTTP/2 is to be strict, 204 belongs in.
- **`Identity::Excluded` is tested before "even stream".** During a drain, `HEADERS` on an even stream above
  the cut-off is swallowed as a control frame, while the same frame is a connection error at any other
  time. Harmless, but the order is accidental.
- **The scheme is dropped by the server.** `web/h2.rs` calls `ReceivedRequest::into_projection`, which
  throws away `RequestForm`, and with it `:scheme`. Nothing compares `:scheme` with the transport, and the
  application cannot see it: `http` over TLS is served silently. See S4.
- **A doc comment sits on the wrong item.** "An event that owns all it reports, so it can wait" is
  attached to `enum ResetOutcome` and belongs to `enum Queued` below it (`conn/mod.rs`).
- **The adaptive ping's ACK proves nothing.** It shows that the peer has read everything ahead of it, but
  only `Probes::confirm` raises `acknowledged`, and the `BDP_PING` path does not go through it. A server
  can then send an extra ping to learn what it had been told.
- **`finish_trailers` has a dead parameter.** `received: u64` is `0` at both production call sites. Only a
  test passes something else.

---

## 1. Axes that should be types

### A1. Output positions are `u64` and `usize` as soon as they leave the engine

Inside, `OutputEnd` is a proper type. `Connection::output_end()` and `acknowledged()` return raw `u64`. From
there:

- The server keeps `written: u64` and `owed: u64` (`web/h2.rs`), a comparison of positions with nothing to
  say that they are positions of the same output.
- The client keeps three counters of the same queue as distances: `WriteSpan { ahead, end }`,
  `Exchange::tail` (`session.rs`), and `H2Engine::probe_bytes` (`session/http2.rs`), all `usize`, all
  decremented by hand on each write.

Make it a public `OutputPosition` with no arithmetic but comparison, minted only by the engine. D1 has the
other half: the engine should answer the questions these numbers are kept for.

### A2. `Event::Reset { cause, unprocessed: bool }`

The engine has the right type internally. `ResetOutcome` is `Refused`, `Excluded { .. }` or `Other(cause)`,
and only the first two can mean "unprocessed". `Queued::into_event` flattens it into a cause and a free
`bool`. So `Local(..)` with `unprocessed: true` can be written, and the docs need "always false on a
server". The client then rebuilds the enum as `ExchangeEvent::Unprocessed` or `ExchangeEvent::Reset`.
Publish the enum. This bit decides whether a request may be sent again, so it is the one bool here where a
wrong value costs most.

### A3. A wire code used to decide what happened

`reset_for_peer` in `conn/mod.rs` does this:

```rust
let rejection_only = if let StreamError::Fields(reason) = error && R::CLIENT {
    self.events.push_back(Queued::Rejected { stream, reason });
    code == ErrorCode::CANCEL
}
```

Whether an `Event::Reset` follows is read back from the number that goes to the peer. Change the code
for too many interim responses and the event stream of the public API changes with it. See D2.

### A4. `ConnErrorKind` and `ConnectionBudget` say the same thing twice

`ConnErrorKind` has `ContinuationFlood`, `HeaderBlockTooLarge` and `ControlFlood` as bare variants and
`OutputBacklog { queued, limit }` with its numbers. `ConnError` adds `budget: Option<ConnectionBudget>`
with a variant for each. `ConnError::with_config` rebuilds the budget from the kind, the
configuration, and whatever field block is still in `assembly.active` when `fail` runs.
`is_abuse()` is `budget.is_some()`.

Make it `ConnErrorKind::Budget(ConnectionBudget)`, built where the budget is crossed, where the limit and
the stream are at hand. The `Option`, the reconstruction and the parallel list all go, and `Display` can
print the limit for every one of them instead of only for the backlog.

### A5. Stream identifiers: the newtype is defeated

- `ClientId(u32)` exists, but implements `Borrow<u32>`, so every lookup is
  `self.streams.get(&stream.value())` with a raw number, and any `u32` does.
- `Ordered<T, K>` (`conn/ordered.rs`) is keyed by `u32`. `Late::id` is `u32`. `pending_priority` is a
  `BTreeMap<u32, _>`. `State::Draining { last: Option<u32> }` is a raw number that has to be turned
  back with `StreamId::new(last).expect("valid stream ID")` at two places, and `remember_late` has a third.
- `StreamId::ZERO` stands for "the connection". `frame/mod.rs` has the right types privately
  (`Destination`, `NonzeroStream`) and does not use them in `Frame`: `Frame::Data { stream: ZERO }` can be
  built, is refused by `encode`, and `write_frame` then panics on it.

Proposal: `StreamId` is nonzero. `WindowUpdate` carries `FlowTarget::{Connection, Stream(StreamId)}`.
`ClientStreamId` is the only key of all five maps, and drops the `Borrow<u32>`. The wire form of a last
stream is its own type, since `0` is meaningful in `GOAWAY`: `LastStream::{None, UpTo(StreamId)}`.

The server driver repeats the pattern: `BTreeMap<u32, Box<Stream>>`, and `Queue { first: u32, last: u32 }`
in which zero means none.

### A6. Window arithmetic is bare `i64` and `u32`

`recv_window`, `send_window`, `unreleased` and `excluded_window` on the connection, `recv_window`,
`send_window` and `unreleased` on each stream, `Late::window`, and `Windows` with two more. The rules are
spelled out at each use:

- "Would this overflow 2^31 - 1?" in the connection `WINDOW_UPDATE` arm, in its stream arm, and in the
  `SETTINGS` arm.
- "How much is available?" as `> 0`, `.max(0)` or `usize::try_from(..).unwrap_or(0)` in `take_writable`,
  `can_write_data`, `send_data`, `stream_send_window` and `connection_send_window`.
- The length of one `DATA` frame goes `u32` to `i64` to `u32` twice within the arm, with
  `unwrap_or(0)` on the way back.

Two types cover it. `SendWindow`: `credit(n) -> Result<_, Overflow>`, `shift(delta)`, `debit(n)`,
`available() -> usize`. `ReceiveWindow`: `receive(n) -> Result<_, Overrun>`, `release(n) -> Option<Increment>`,
`grow(n)`. The connection and each stream hold one of each. `credit_is_due` becomes private to the second,
and `Increment` (private in `frame/mod.rs` today) becomes what it returns, so a zero or oversized increment
cannot reach `encode`.

### A7. A setting is checked, then forgotten

`Config` validates its table sizes, stores `u32`, and `Connection` turns them back with
`TableSize::new(..).expect("valid HPACK table size")` at three production sites. The type exists. Store it.
Windows and frame sizes deserve the same (`WindowSize`, `FrameSize`).

On the peer's side, `Settings::iter` yields `(SettingId, u32)`. The `SETTINGS` arm compares `value == 1`
and `value == 0`, and `apply_checked` does `value == 1` again. An iterator of a typed parameter
(`InitialWindowSize(WindowSize)`, `EnablePush(bool)`, `Unknown(..)`) checks once at the frame.

### A8. Which method is being answered

What may be sent depends on the method, and four encodings of it meet on the server:

- `Stream::method: Kind`, which is `Kind::Other` when the method is unknown.
- `ServerStream::unknown_method()`, derived from `refusal.head.method().is_none()`.
- `ResponseHead::kind: Option<ResponseKind>`, where `None` means unknown method.
- `Option<&Method>` that the driver threads through `Conn::refuse` and `refusal_head` to choose between
  `ResponseHead::new` and `ResponseHead::without_content`.

The driver also supplies the method from the projected head, which says `GET` for an extended `CONNECT`.
`ResponseHead::send` therefore re-checks against the stream and returns `SendError::Status` if the caller
got it wrong. That is a value somebody can mint without saying where it came from.

`Event::Request` could hand out an opaque `ReplyTo`, holding the stream and `Known(Kind)` or `Unknown`, for
accepted and oversized requests alike. `ResponseHead::new(&reply_to, response, date)` can still run on any
thread, the mismatch cannot be written, and `without_content` becomes a case of `new`.

### A9. Request target and method can contradict each other

`RequestParts { method, target }` accepts `CONNECT` with an origin target, or `GET` with
`RequestTarget::connect`. `Section::request` finds out and answers `SendError::Field(Malformed::Path)`,
which is not what is wrong. Make it an enum: `RequestParts::Connect { authority, .. }` and
`RequestParts::Origin { method, scheme, authority, path, .. }`, the second with a method type that is not
`CONNECT`. Received requests already have exactly this shape in `RequestForm`.

### A10. Bool pairs and tuples at the API edge

- `SendProgress { accepted: usize, ended: bool, wait_writable: bool }`: `ended` implies everything was
  taken, and `wait_writable` is "not everything was taken". Of eight combinations three exist:
  `Partial(usize)`, `Taken`, `Ended`. Both production drivers discard both flags (`.map(|p| p.accepted)`)
  and recompute them from lengths.
- `end_stream: bool` in `send_headers` and `send_request`. `DataOffer::{More, End}` is the better pattern,
  and is used for `send_data` only.
- `Probe` is an enum where the call happens, but `awaiting_ping()` is a bool the client pairs with its own
  `ping_end: Option<Deadline>` and `probe_bytes`.
- `finish_trailers(.., request: Option<&Limits>, ..)`: the presence of the limits doubles as "this is a
  request" and selects the field rule. That is a role hidden in an option.
- `Probes::confirm` returns `bool`, after which the caller compares the payload with `SHUTDOWN_PING` again
  to learn which probe it was. Return the kind.

### A11. Errors that name a rule but not the place

`SendError::Field(Malformed)` says "a field value has a byte or whitespace that is not allowed" for a
request with forty fields, and not which one. The HTTP/1.1 side of the same crate has
`UsageError::Field(FieldFailure { section, index, cause })` for precisely this. `Section::check` iterates in
order, so the index is there.

Other lumps:

- `SendError::Body` covers a body on `CONNECT` or `TRACE`, a body on a response that has none, a
  100-continue expectation without content, and a length mismatch.
- `SendError::Status` covers an invalid status, a 1xx that ends the stream, a 2xx to `CONNECT` through
  `ResponseHead`, a status below 400 for an oversized request, and a head planned for another method.
- `SendError::OutOfOrder` covers "already sent", "still due" and "tunnels have no trailers".

The client's `_ => invariant_from(e)` (B1) is what a caller does with an enum like that.

### A12. A checked section is lent as an unchecked list

`hpack::CompleteSection` is "a section for which no fields were discarded". It is used internally and then
dropped: `Event::Response`, `Event::Informational`, `Event::Trailers` and `ReceivedRequest::fields` lend
`&HeaderList`. `HeaderList::iter` and `get` answer an oversized list with "no fields" instead of failing,
which is a trap for whoever holds the wider type. Lend `CompleteSection`. Better still, a checked section
that separates the pseudo-fields from the regular ones, so that consumers need no
`!f.name.starts_with(b":")` (`ReceivedRequest::forward` does this by hand).

---

## 2. Decisions made in more than one place

### D1. How far has the output got, and what has left?

Sites:

1. `OutputQueue { consumed, required, units, unread_answers }` in `conn/buffers.rs`. For a client,
   `discard_unstarted` decides which queued requests are taken back when the connection fails.
2. `WriteSpan` and `Session::unsent` in the client's `session.rs`, which decide "not sent" on their own,
   from a head's byte range within the queue, and record it as `Dispatch::NotSent`. That is what allows a
   request to be made again.
3. `H2Engine::probe_bytes` and `ping_end`, which work out when the `PING` has been handed over. The engine
   holds this exactly, as `Probes::normal`'s `OutputEnd`.
4. `Conn::written`, `owed` and `confirmed` in the server's `web/h2.rs`, a second copy of `consumed`.

Do they disagree today? I found no case. But the engine and the session each decide whether a request can
be repeated safely, and nothing connects the two. If `discard_unstarted` changed what counts as a unit,
the session would go on reporting by its own reading.

Owner: the engine. `fail` should say which streams it withdrew. `consume_output` can report
"probe handed over". A per-stream `sent(stream) -> Unsent | Partly | Whole` replaces `WriteSpan` for
HTTP/2.

### D2. What becomes of a refused field section?

The question: which code goes to the peer, which events the caller sees, and whether it is charged.

| Case | Code | Events |
|---|---|---|
| Client, malformed head or trailers | `PROTOCOL_ERROR` | `Rejected`, then `Reset` |
| Client, too many interim heads (`Interim`) | `CANCEL` | `Rejected` alone |
| Client, interim heads too large together (`InterimListSize`) | `PROTOCOL_ERROR` | `Rejected`, then `Reset` |
| Client, head over the list size | `PROTOCOL_ERROR` | `Rejected`, then `Reset` |
| Server, malformed request | `PROTOCOL_ERROR` | `Rejected` alone |
| Server, bad trailers | `PROTOCOL_ERROR` | `Reset` alone |
| Server, oversized request head | none, answered | `Request(Err(..))` |

They already disagree. Two limits on the same thing, the interim responses to one request, get different
codes and different event sequences, depending on whether the count or the bytes ran out first. And a peer
that exceeds a local, advisory limit is told `PROTOCOL_ERROR`, although `OverLimit` itself is documented as
"the peer need not have broken any rule".

The sites are `StreamError::code` (`conn/error.rs`), `reset_for_peer` and its `rejection_only`
(`conn/mod.rs`), `refuse` and `request_block` (`conn/server.rs`), and the docs of `Event::Rejected`,
which have to describe the exception.

Owner: `Rejection`. It says its code and whether it is a violation or a limit. There is one event for the
end of a stream, with `Local(StreamError::Fields(rejection))` as its cause. `Event::Rejected` goes.
A request that never became a stream is the one distinct case, and needs one variant of its own.

### D3. Is there room for one more request, and what is a refusal?

Sites:

- The engine, `request_block`: `streams.len() + closing.len() >= max_concurrent_streams`.
- The server driver, `Conn::admit`: `places() >= max_streams`, which counts synchronous work that
  outlives its stream.

Counting different things is legitimate. The consequences differ without need:

| | Engine refuses | Driver refuses |
|---|---|---|
| Wire | `REFUSED_STREAM` | `REFUSED_STREAM` |
| Reset budget | charged | free (`Connection::reset` never charges) |
| Operator | `Http2Error::Request(TooManyStreams)`, a failure in `Phase::Head` | `turned_away(Refusal::Streams)` |

One client doing one thing is a protocol failure to the operator in one case and an admission refusal in
the other. Owner: the engine, given a "reserved places" number by the driver. Then there is one check, one
charge and one report. If two checks stay, `TooManyStreams` should at least reach the operator as
`Refusal::Streams`.

The client has a small twin: `cfg.limits.h2_streams` is passed to the engine twice, as
`try_max_concurrent_streams` (`client/config.rs`) and as `client_stream_limit` (`session/http2.rs`). On a
client the first only sizes budgets and the second is the admission limit. See S5.

### D4. How full may the output be?

- `Config::max_output`, through `data_room`, for `DATA`.
- `tuning::OUTPUT`, in `write_section`, for the size of one section and for starting one. This is also the
  default of `max_output`, so the two look alike until somebody sets it.
- `tuning::web::OUTPUT` (64 KiB) and `ENGINE_OUTPUT` (twice that) in the server, checked in `fill`.
- `limits::OUTPUT_HIGH_WATER` (16 KiB) in the client, checked in `poll_upload`, `begin_next` and `written`.

The drivers do not use the engine's answer. The server ignores `Event::Writable`, and the client turns it
into `Step::Control`. A driver wanting a lower mark is fine, but it should set it: one setting in the
engine with a high-water mark, used for data and sections, and `Writable` as the single signal. B1 and B2
are both this decision drifting apart.

### D5. Can this stream send now?

- `send_data` (both windows and the room).
- `next_writable` with `take_writable` and `can_write_data`.
- The `WINDOW_UPDATE` arm, with `room && s.take_writable()`.
- The server driver's `Stream::is_ready` (both windows, not the engine's room), and `settle`, which
  recomputes "shut" and "starved" from the two windows.

They agree except for the room, which the driver covers with its own mark. Owner: the engine, as
`send_state(stream) -> Ready(n) | StreamShut | ConnectionShut | OutputFull`. `settle` needs the reason to
decide whose timer runs, which is why it rebuilt the logic.

### D6. What does a frame mean on a stream that is not open?

`Connection::identity` classifies a stream into six cases, and that is the right idea. Each frame then
interprets the class by itself: `late_data`, `late_section`, `late_reset`, `stream_error`, the
`RST_STREAM` arm, the `WINDOW_UPDATE` arm, `response_block`, `request_block` and `update_priority`.
`Violation::IdleStream { kind, stream }` is constructed at five of them. `late_data` also looks up
`recent_resets` itself, between two uses of the identity.

The answers form a table (frame kind by identity) of error, control charge, or free within a bound. Write it
as one function with one exhaustive match, `fn stray(kind, identity, end, len) -> Result<Paid, Fail>`. That
turns the class of bug the tests hunt case by case
(`late_frames_on_a_forgotten_stream_do_not_end_the_connection`, `a_frame_on_an_even_stream_is_on_an_idle_one`)
into a missing arm.

### D7. May this response have a body, and what does its head say?

- `OutgoingBody::announce` (`message.rs`), for HTTP/1.1 and for `h2::conn::ResponseHead::make`.
- `Section::response` (`conn/outgoing.rs`), with `allows_framing_fields`, `must_be_empty` and
  `ResponseFraming`.
- `response_kind(method, status)` is evaluated three times for one HTTP/2 response: in
  `ResponseHead::make`, in `ResponseHead::send`, and in `Section::response`.

`test_it_agrees_with_http_1` in `conn/response.rs` holds `ResponseHead` in step with HTTP/1.1 over
methods, statuses and body kinds, which is the "copies held by a test" case. That test does not cover raw
`send_headers`, which goes by other rules: a 304 may declare a non-zero `content-length` there, and through
a `Response` it may not.

Owner: one `ResponsePlan`, computed once from the method, status and declared body, consumed by both
versions' writers. `Section` then takes a plan and cannot disagree with it.

### D8. The same rules about requests, per version and per layer

- **Does a request without a body say `content-length: 0`?** In HTTP/1.1 the engine decides
  (`client/prepare.rs`, `RequestSetup::prepare`). In HTTP/2 the driver does (`announce_empty` in
  `session/http2.rs`), and the engine does not know the rule. Anybody else who drives the HTTP/2 client
  sends `POST` without a length.
- **May `CONNECT` or `TRACE` have content, and may `Expect: 100-continue` go without?**
  `RequestSetup::prepare` for HTTP/1.1, `Section::request` for HTTP/2, and `RequestPolicy::check` for
  `TRACE` before both. Same answers, with different errors: `BodyNotAllowed` and `ContinueNeedsBody` against
  one `SendError::Body`.
- **Which fields may TRACE carry?** One owner for the name rule (`fields::trace_credential`). Three
  callers, which is a deliberate re-check and fine.

Owner: a version-neutral outgoing request plan in `straumr-http-core`, with a writer for each version. See
S4.

### D9. Is the body over its limit?

HTTP/1.1 checks the declared length and the running total in the engine. For HTTP/2, `with_config` sets
`with_max_body(BodyLimit(u64::MAX))`, and the server driver does both itself: `request` compares the
declared length, `Stream::take` keeps `received: u64`. The engine already counts the bytes it still
expects, in `Half::Content(Option<u64>)`. A cap per stream belongs there. The docs of `request_limits` ("the
size of a body is for the caller to judge") explain a gap rather than a reason.

### D10. Did the peer contradict its own word that it did nothing?

`Role::untouched` with `peer_outcome` in the engine (no response head, not even an interim one), and
`Record::unprocessed` in the client's `pipe/progress.rs` (`observation != Head && (refused || NotSent)`),
fed by the `seen` callback. The rule for `REFUSED_STREAM` is the same in both, kept apart. They agree
today. The `NotSent` half is the session's own (D1). The other half should be taken from the engine's
event as it stands, without a second observation of heads.

### D11. Do the windows grow?

The server keeps `Http2::adaptive_window: bool` beside an engine `Config` that has `growth: WindowGrowth`,
and turns it into two things that must agree: `WindowGrowth::FIXED`, and whether it calls `poll` or
`poll_at`. If either is forgotten the feature is off without a sign. Inside the engine, "a sample is out" is
in both `Bdp::sent_at` and `Probes::adaptive`, and the current window is in both `Bdp::window` and
`Windows`. The growth ceiling is enforced by `grow_window` while `Bdp::grow` clamps to
`tuning::WIDEST_WINDOW`.

Owner: `WindowGrowth` alone decides. `poll_at` with `FIXED` is already harmless, so drop the driver's bool
and always pass the time. `Bdp` should own its ping's position and its ceiling.

### D12. How many interim responses?

`Limits::max_interim` and `Config::max_interim`. `Config::new()` copies the default of `Limits::new()`, and
`Config::request_limits(limits)` does not carry the value over, so `limits.with_max_interim(3)` has no
effect on HTTP/2 and nothing says so. `straumr-http` sets both by hand in `derive`.

### D13. A client's frame boundary

Every whole frame a client writes must be followed by `OutputQueue::boundary()`, or a later
`consume_output` panics ("each client write has a boundary"). `write_frame` does that, `grow_window` does it
separately because it calls `frame::settings_frame` on `out.bytes`, and `send_preface` writes to `out.bytes`
and relies on `out.preface()`. There should be one way to append, inside `OutputQueue`, with `bytes`
private.

### D14. What is an unknown method answered with?

HTTP/1.1: `answer_method` falls back to `GET`, so the refusal has a body. HTTP/2: `without_content`, a head
alone, with the reasoning written out. Both are safe (HTTP/1.1 closes afterwards), but this is one question
with two answers, and only one of them is argued. A8 gives it one place.

### D15. Extended CONNECT is identified twice

`Form::of` classifies the request in `map`, and `Mapped` carries `scheme`, `method` and `protocol`.
`Step::Request` then keeps only `(head, Option<Scheme>)`, and `ReceivedRequest::new` decides the form again
from the scheme and a search for `:protocol` in the list. `ServerConn::protocol(stream)` is a third copy,
kept with the stream. `Section::request` uses `Form::of(method, false) == Form::Connect` one line below
`Kind::from(&request.method)`. Carry the form from `map` to the event.

---

## 3. Structure

### S1. `conn/mod.rs` is eight files

It holds, in this order: the module list with two types between its parts (`Identity`, `ClientId`),
`Config` with some 25 setters and getters, four large configuration tests, the release rule and its test,
probes, budgets, `Receiving`, the send API's types and errors, stream state, late streams, receive credit,
half-stream state, the sealed role trait, `Connection`, the frame handler, flow control and sending.
`conn/server.rs`, `client.rs` and `buffers.rs` begin with `use super::*` and reach into its private fields.

Seams that the state already follows:

| Module | Owns | From today |
|---|---|---|
| `config.rs` | `Config`, budgets, growth | `Config` and its tests |
| `flow.rs` | `SendWindow`, `ReceiveWindow`, parked credit, growth | `recv_window`, `send_window`, `unreleased`, `windows`, `ReceiveCredit`, `credit_is_due`, `bdp` |
| `retired.rs` | What is known of streams that are over | `recent_resets`, `reset_order`, `late_cap`, `forgotten`, `closing`, `excluded_window`, `Late`, `late_*`, `remember*`, `hold_slot`, `identity` |
| `settings.rs` | What was announced, what is in force, what the peer said | `config` in part, `settings_unacked`, `peer`, `send_preface`, the `SETTINGS` arm |
| `output.rs` | Bytes, positions, boundaries, unread answers, probes | `OutputQueue`, `Probes`, `write_frame`, `answer`, `count_answer` |
| `shutdown.rs` | `State`, `cut_off`, `peer_goaway`, `is_done` | the same |
| `exchange.rs` | One stream's two halves | `Stream`, `Half`, `answer`, `end_*` |
| `receive.rs`, `send.rs` | Frame handling and the send API | the rest |

`retired.rs` is the one I would extract first. Five fields and nine functions work together to answer "what
may still arrive for a stream that is gone, and who pays for it", and they touch nothing else but the
ledger.

### S2. The role is a type parameter used as a runtime flag

`Connection<R: Role>` branches on `R::CLIENT` or `!R::CLIENT` at more than twenty places, and the sealed
trait has six hooks on top. The struct carries both roles' state:

- Only a server uses `closing`, `excluded_window`, `pending_priority` and `last_peer_stream`.
- Only a client uses `next_stream`, `forgotten`, and `OutputQueue`'s `required` and `units`.

The docs mark these fields "Server:" and "client's". Move them to `R::ConnState`, and turn the
branches that are policy into methods: what completes an exchange, who pays for a peer's reset, whether a
slot is held, whether output can be withdrawn, what `last_stream` is. A role-specific call in shared
code then fails to compile rather than doing nothing. If that leaves the shared part thin, two connection
types over one shared `Core` would be simpler than one generic type.

### S3. `Half` allows states that cannot be

One enum serves both directions of both roles. `AwaitingHead` only makes sense for the half that carries
the response, `PendingConnect` only for the half that carries the request. `opening_stream` first builds a
stream whose request half is `AwaitingHead` on a server and lets the caller overwrite it. `answered()` has to
test both halves because it does not know which one is the response. `answer()` loops over both and skips.

A stream is an exchange: a request half (`Content(left)`, `Ended`) and a response phase (`Due`, `Content`,
`Ended`), or a tunnel with two open sides once `CONNECT` was granted. Name the halves `request` and
`response`, and let the role say which is incoming. `answered()` becomes a look at one field, and
`remaining`, `check` and `commit` lose their cases for impossible states.

### S4. HTTP/1.1 text as the canonical request

A request that arrives in HTTP/2 is decoded into a `HeaderList`, checked, written out as an HTTP/1.1 head
into a new `Vec`, indexed, and run through the HTTP/1.1 interpreter. That buys one strictness and one type,
which are worth having. The price:

- **Two full copies** of every request head, one of them in the wrong syntax.
- **The projection says things that were never sent.** The application sees `transfer-encoding: chunked`,
  one joined `cookie`, a moved `host`, version HTTP/1.1, and `GET` for an extended `CONNECT`. The scheme and
  the never-indexed marks are lost, which is why `ReceivedRequest` lends the original list as well and
  documents what differs.
- **Limits are measured in HTTP/1.1 lines.** `Limits::field_list_size` in `h2/bounds.rs` exists to invert
  the rendering: how large must a list be allowed to be so that the line limits are the ones that bind? It
  needs three documented exceptions.
  `check_trailer_limits` measures trailers as lines that nobody writes.
- **Oversized requests need a second parser.** `h2/request_meta.rs`, `over_budget` and the `Summary` hooks
  in the HPACK decoder exist so that a head that was not stored can still be measured as the HTTP/1.1 line
  it would have been, to choose between 414 and 431.

The alternative is a version-neutral request head in `straumr-http-core`: method, target form, scheme,
authority, version, body framing (`None`, `Length`, `Unmeasured`), and an indexed field section with a
sensitivity mark per field. The HTTP/1.1 parser and the HTTP/2 mapper both build it. The shared checks
(`check_target`, host rules, content length, expectations) take values, not a buffer with a start line in
it. Most of them do already. `RequestInfo` in `parse/interpret.rs` is nearly this type: what ties it to
HTTP/1.1 is that everything is a span into one head.

Limits would then be stated once in neutral terms (target length, field count, field size, section size),
and each version adds its own wire budgets. The outgoing side gains the same way: D7 and D8 are both the
absence of a neutral message plan.

This is a big change across the crate, the server's request type and the fuzz model that compares the two
renderings. I think it is right. The equality of strictness it must keep can be tested directly, by giving
both versions the same request and comparing the neutral head.

### S5. One `Config` for two roles

`connect_protocol`, `request_limits` and most of what `max_concurrent_streams` says are a server's.
`client_stream_limit` and `max_interim` are a client's. `max_concurrent_streams` means "admission" on a
server and "size of three budgets" on a client, documented as such. Every setter's docs carry
"Server:", "On a client" or "A client ignores it". Split into `ServerConfig` and `ClientConfig` around a
shared `Transport` part (windows, frame size, tables, budgets, output). The three derived budgets could
then take an explicit "expected concurrency" instead of borrowing the admission limit.

The server's `Http2` re-exports eleven of these setters, each with its own `match`. If the engine's
configuration were split by role, `Http2` could expose the server part itself and drop the wrappers, with
the few forced values (`auto_release`, `connect_protocol`, `max_output`) applied last.

### S6. HPACK depends upward on request semantics

`hpack/decoder.rs` takes a `Summary` from `h2/request_meta.rs`, which knows `:method`, `:path`,
`:authority` and `:protocol`, and which implements methods on `HeaderList`. `HeaderList` stores one. So the
codec knows what a request is, and the module above it reaches into the codec's type. RFC 7541 knows no
pseudo-fields.

Decode into a sink: `trait FieldSink { fn room(&self, name: Option<&[u8]>) -> usize; fn field(..); fn lost(..); }`.
`HeaderList` is the plain one. The request collector in the connection layer is another, and owns its own
summary. If S4 is done, the summary mostly disappears and this gets easier.

### S7. Other edges and ownership

- **`limits.rs` depends on `h2::bounds`, and `h2::bounds` implements methods on `Limits`.** The generic
  module's ranges come from the version-specific one, and `Setting` and `LimitKind` list both versions'
  settings in one enum. Let each engine own its settings and ranges, with a shared `InvalidLimit<S>` and
  `OverLimit`.
- **`HeaderField::size` is implemented in `h2/hpack/mod.rs`** for a type of `message.rs`, and the client's
  admission (`client/policy.rs`) uses it to measure requests for HTTP/1.1 as well. It is a general measure
  by now.
- **`conn/priority.rs` contains a general parser for Structured Field dictionaries** (RFC 8941) with a
  priority type on top. The parser belongs beside `grammar`. RFC 9651 added dates (`@`) and display
  strings (`%`): a dictionary with either in an unrelated member is refused whole here, and the priority
  falls back to the default.
- **Names collide.** `ServerConn`, `ClientConn` and `ResponseHead` exist in the crate root and in
  `h2::conn` with different meanings. `h2::conn::ResponseHead` is an outgoing, prepared response, while the
  root's is a received one. `PreparedResponse` would be the matching name.
- **`client` is a feature for HTTP/1.1 and not for HTTP/2.** `h2::conn::ClientConn` is always built. One
  test of it, `settings_partial_feed`, is nevertheless behind `feature = "client"`, which it does not
  need.
- **`ping`, `awaiting_ping`, `acknowledged` and the drivers' deadlines** form one keepalive and goodbye
  protocol, split so that each driver keeps half its state. The engine must stay without a clock, but it
  can own the state machine and be told the time, as with `poll_at`.
- **Ending an early response.** RFC 9113 section 8.1 lets a server finish and then reset with `NO_ERROR` if
  the request is still coming. The server driver does that by hand after `ResponsePlan::Ended`
  (`Conn::send`), and so must every driver. An engine call that ends the exchange would put the rule in one
  place.

### S8. Three enums for one event

`Step`, `Queued` and `Event` list overlapping cases, and `next_event` has some 60 lines translating the
first into the third. `Writable` can come from `next_writable` directly or as a `Step`. The split exists
because a step cannot borrow the input while the connection is being changed. A single queue of owned
events, holding positions for data and a marker for "the list just decoded", with one `lend(&self)` at the
end, needs one internal enum. It would also remove the ordering rule ("the event of the step itself comes
before any that it queued") and the `push_front` in `pay_for_reset`.

### S9. `Paid` proves less than it says

`conn/budget.rs` promises that no branch can forget to decide what a frame costs. The type does force every
arm to produce a `Paid`. But `Paid::by(Bound)` can be called anywhere with any reason, throws the reason
away, and `frame_step` discards the result (`let (step, _paid) = handled`). So it is a reminder, not a
proof, and the reason is lost to tests and diagnostics. With D6's table the decision is one match and most
`Paid` values disappear. If it stays, keep the `Bound` in it so that a test can assert why a frame was free.

The other budgets are outside the ledger: unread answers in `OutputQueue`, block bytes and
continuations in `Assembler`, late sections and windows in `Late`, the excluded window in `Connection`,
pending priorities in a map's length. One place that lists every defence with its account would make the
question "what can a peer make us do for free?" answerable by reading one file.

### S10. Tests

- **Every connection test is inside the crate and uses private fields.** There is no HTTP/2 test under
  `crates/straumr-http-core/tests/`, where HTTP/1.1 has conformance, adversarial, property and differential
  suites. The published API of the engine is exercised from outside only by the drivers and the fuzzers.
- **There is no independent reference.** HTTP/1.1 has `straumr-test-http1` with a reference parser.
  HTTP/2's test peers use the crate's own `frame::encode`, `Encoder` and `Decoder`, so an error made
  symmetrically in both directions is invisible, except where the RFC 7541 vectors reach. Huffman has
  property tests, and the connection has none. A small model (stream states, windows, slots, credits)
  driven by random frame sequences is the obvious missing test, and D6's table would be its specification.
- **The peer is written several times:** `Client` and `Reader` in `conn/server/tests.rs`, the `C`/`S`
  mirror enums in `conn/client/tests.rs`, `devtools/fuzz/src/server/h2.rs`,
  `devtools/bench/src/server/load/h2.rs` and `devtools/bench/src/http_client/peer.rs`. A
  `straumr-test-http2` crate beside `straumr-test-http1` is the natural owner.
- **Files follow the role and not the subject.** Flow control, windows, late frames, probes and shutdown are
  shared code, tested mostly in `server/tests.rs` (some 2,500 lines). Forwarding from a server to a client
  is under `client/tests/`. After S1, tests should sit with `flow`, `retired` and `shutdown`, for both roles
  where the behaviour is shared.
- **`devtools/fuzz/src/http2.rs` repeats the private `BDP_PING` payload** as a literal in a word list and a
  seed. If the constant changes, the "grown" mark is no longer reached from that seed.
- **The configuration test in `conn/mod.rs` reads a file of the repository's `docs/`** through five `..`.
  It works in the workspace only, and belongs in `straumr-family-tests`, where other settings are already
  compared with the docs.

---

## Internal API that is there and not used

- `SettingValues` is documented as "one side's settings: what it told the other side", and is used for the
  peer only. This side's announced values are spread over `Config`, `Windows` and the decoder. A
  `local: { announced, acknowledged }` pair of them would state in one place which values bind when sent
  (windows, frame size, list size) and which when acknowledged (the HPACK table).
- The peer's `max_header_list_size` is parsed, stored and never read. A request or response larger than the
  peer has said it takes is sent anyway. It is advisory, but a caller could be told before the round trip.
- The peer's `enable_push` is stored and never read.
- `CompleteSection::visible_size` has no caller.
- `ConnError::is_abuse` has only test callers. The client matches on `budget()`, and the server reports the
  error whole.
- `Event::Writable` is ignored by both production drivers (D4, D5).
- `Config::auto_release` is used only by tests and benches. The server turns it off explicitly.
- Tunnels and forwarding (`connect_protocol`, `RequestForm::ExtendedConnect`, `Protocol`,
  `ServerConn::protocol`, `RequestTarget::connect`, `ReceivedRequest::forward`, `RequestMarks::received`,
  `StatusField`'s mark) have no production caller in the workspace. The server's `const ENGINE` turns
  extended CONNECT off, and the client refuses `CONNECT` at admission. This is published API, so that alone
  is no fault, but a client cannot send an extended `CONNECT` at all (`forward` refuses it), so half the
  feature is missing: the peer's `SETTINGS_ENABLE_CONNECT_PROTOCOL` is checked for being withdrawn, and
  otherwise unused.

## Performance, noticed in passing

- **One `DATA` frame looks its stream up in the `BTreeMap` up to five times**: `get_mut`, `stream_released`,
  `release`, `end_peer` and `close_if_done`. With flow control as a value on the stream (A6), one borrow is
  enough. Sending has the same shape (`send_data`, `mark_stream_output`, `end_local`, `close_if_done`).
- **`Table::find` compares against every dynamic entry for every field encoded.** With 4 KiB tables that is
  at most a hundred or so comparisons. `encoder_table_size` can be set up to 256 MiB if the peer agrees, and
  the cost grows with it. A name index, or a much lower ceiling for the encoder, would do.
- **`Encoder::encode`, the public one, collects all fields into a `Vec`** to check string lengths before it
  changes the table. `begin` is the path the connection uses, and has no such cost.

## What I checked and would leave alone

- HPACK decoding: bounds, table size updates across acknowledgments, the shared-name table and its
  compaction, and accounting of fields that are not stored.
- The frame layer: one table of frame types and their targets, with decoder and encoder going through the
  same checks.
- `Section`: checking everything before the HPACK table can change is the right design, and it is enforced
  by the type.
- Slots held until the peer can know they are free (`closing`), and unread answers counted by position.
- The rule that the final `GOAWAY` never takes a stream back, in `fail` and `cut_off`.
- Redaction: every `Debug` in scope that I read shows names and lengths, and not values.
- `field_text_run`, `add_content_length`, `response_kind`, `is_trailer_forbidden` and `credential_bytes`:
  each has one owner and several callers, as it should be.

I read the test files' outlines and helpers and not every test body, so a claim that something is untested
means that I found no test by name or by search.
