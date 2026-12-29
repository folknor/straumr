# Design reading: `ws-drivers`

Scope: `crates/straumr-ws/src/{driver/, blocking.rs, blocking/, tokio.rs, tokio/, dial.rs, dial/}`, their tests, `examples/`, `tools/`. I followed questions into `straumr-time`, `straumr-tls/src/stream`, `straumr-server`, `straumr-http` and `devtools/fuzz-ws`.

Read only. Nothing was built, run or measured. Anything called a bug below is derived from the code and has not been reproduced. No project markdown and no git history was read, apart from the project instructions that were handed to me.

## Verdict

The established connection has a good core idea: `Driver` decides, returns a `Request`, a pump does one I/O operation, and the result is fed back. It is not carried through:

1. **It covers only half the life of a connection.** The opening uses a second architecture (`OpeningIo`, async functions that a blocking adapter must finish in one poll). That has its own loss search, deadline, interruption budget, count check and refusal teardown. The two already disagree (B1, B2, D1, D2).
2. **The driver/pump protocol is untyped where it matters.** Half of it is `Request` and `ReadFeedback`. The other half is thirteen loosely related fields of `Attempts`, written by both sides, and `io::Error` kinds that are re-read at every layer.
3. **The state of the transport is kept twice**, in the engine (`Phase::Closed { transport }`) and in `Driver` (`Transport`, `Output`), and synchronised by hand.
4. **`dial/blocking.rs` is a general transport adapter living in the WebSocket crate**, the third independent copy of the "wait, last look, bar, suspend" rules.

I recommend a rewrite of the driver layer, not a series of patches. The target is in S1. Items are ordered by value within each section.

---

## Suspected bugs

### B1. A deferral during a blocking opening is taken for a dead stream

`straumr_time::deferred()` ("all attempts were interrupted, resume later") has kind `Other`. The pump of an open connection knows it: `heard` and `resume_output` in `blocking.rs` test `is_deferred`. The opening does not:

- `By::call` (`blocking/handshake.rs`) passes it through unchanged.
- `receive` (`driver/opening.rs`) turns it into `Cut::Failed`.
- In `drive_client`, a deferred *write* fails the `is_timeout` guard and so counts as a **lost** output. The client then spends up to `LAST_ANSWER_TIME` looking for the server's explanation.

`TimedSocket` produces a deferral after 64 interruptions of the final look, which is made *after* the deadline (`socket.rs`, `complete`). So under a signal storm an expired `accept_until` or `connect_until` can return an `Error::Io` of kind `Other`, for which `is_timeout()` is false and `interruption()` is `None`. The documentation promises a timeout. `accept_by` and `by` do not correct this, because both return the error before they reach `in_time()`.

### B2. Interrupted blocking output is retried without limit

`Operations::interruptions` in `blocking.rs` counts reads only. For a write or flush, `Driver::write_error` treats `Interrupted` as `no_room` and returns, and `pump_to_the_end` asks again at once. With no write timeout and no close deadline running, a stream that always says `Interrupted` holds the thread at full CPU. `send` and `receive` in `driver/opening.rs` do the same when `allowance()` is `None`, which is the blocking case, until the deadline, or for ever with `Deadline::NEVER` in `connect_over`.

`both_ways` has a variant. It computes `moved` as "not `WouldBlock`", so an interrupted write counts as progress and yields `Next::Again`. That resets both safeguards of `exchange` (`interruptions = 0`, `vain.moved()`). `Next::Interrupted` exists for exactly this case.

`TimedSocket` and `TlsStream` retry interruptions themselves, so this needs a caller's own stream. The same input is bounded for reads, for Tokio and for the dialled stream. See D2.

### B3. Two wakers lack the isolation that their neighbours have

`straumr_time::foreign`/`apart` exist so that a waker which runs an executor inline cannot write "put off" or "output lost" into the poll around it. `dial/tokio.rs` (`Slot::wake_by_ref`) does this and has a test, `a_dial_wake_keeps_other_io_and_panics_out_of_the_read`. `tokio/split.rs` does it at all six of its wake sites, and `straumr-tls` in `Task::notify`. These do not:

- `Wakers::fire` in `tokio/wakers.rs`, which is what the *transport* calls through `Wake for Wakers`
- `Wakes::wake_by_ref` in `dial/blocking.rs`

`straumr_base::wakers::wake_all` contains panics but does not isolate that context. If stream A, inside a watched read, wakes a WebSocket on stream B, and B's executor polls inline, a loss said by B can be booked on A. `Bell` in `straumr-http/src/client/dial.rs` also calls bare `wake_all`. I did not trace that one.

Isolation should be a property of `CallerWaker::wake`, not of each call site. `straumr-base` is below `straumr-time`, so either the ambient context moves down or the waker type moves up.

### B4. An impossible byte count is reported three ways

`straumr_base::Transfer::check` returns a typed `BadCount` that converts to `InvalidInput` with the payload.

| Site | Result |
|---|---|
| `Driver::wrote`, `take_in`, the discard read | `InvalidInput` with `BadCount` |
| `receive` and `send` in `driver/opening.rs` | bare `InvalidData`, `BadCount` thrown away |
| `checked_count` in `dial.rs` (guard and both dialled streams) | bare `InvalidData`, `BadCount` thrown away |

Delete `checked_count` and the two `map_err`s and use `Transfer::count`. Also check once: a dialled stream is checked at the adapter and again by the driver, with different answers. If `InvalidData` is the better kind, change it in `BadCount`.

### B5. The opening repeats an early timeout without a pause

A bound can elapse on the stream's clock before it has on the driver's. The pump handles that with `too_early`, `Operations::early` and `paced`. `By::call` loops on the same condition (`Cut::BoundElapsed`) with no pause, so a stream whose clock runs ahead makes it spin until the system clock catches up. Low severity with real clocks. See D6.

### B6. Smaller ones

- `Dialer::with_direct_tls` goes through `with_connector`, so `Debug` prints `custom_connector: true` for a direct route. The bool is derived state. Make the route an enum: `Direct(TlsPolicy)` or `Custom(Arc<dyn Connector>)`.
- `DialError::Io` puts `{operation:?}` into its `Display` text ("broke during upgrade Read"), while `Error` has proper wording for each operation.
- `blocking::WebSocket::flush` always flushes the stream (`Call::ExplicitFlush`). `flush` of the Tokio driver uses an ordinary drain and does not touch the stream if the driver thinks it is clean. Same name, different contract.
- After a refusal, `NotConnected` from ending the output is swallowed by the blocking adapter (`Sealed::shut_output`) and reported as `WsCleanup::Shutdown` by the Tokio adapter if the stream passes it on. See D3.

---

## Question 1: axes that should be types

### T1. `ReadFeedback::Failed` has three meanings, and everyone re-derives them

It means a fatal error, an `Interrupted` attempt, or "hand control back" (recalled or deferred). What one read meant is decided in:

- `ReadFeedback::of`, which has to special-case `is_recalled` *into* `Failed`
- `read_interrupted`, `heard` and `unless_due`
- `take_in`, three separate matches
- `exchange`, which turns the typed `Exchanged::Deferred` back into `Failed(deferred())`
- `both_ways`
- `Driver::read`

`unless_due` even manufactures a deferral error so that `heard` can recognise it two lines later.

Proposal: classify once, where the stream is called, into

```
enum ReadOutcome { Bytes(n), Eof, Silent(StreamTimeout), Due, NotHeard, LossNews, HandBack(HandBack), Failed(io::Error) }
enum HandBack { Recalled(io::Error), Deferred(io::Error) }
```

Nothing after that looks at `ErrorKind`.

### T2. `Attempts` is a protocol disguised as a bag of flags

It has thirteen fields: `wait, call, latest, last_output, shutdown, stuck, wrote, read, begun, cut, receiving, flushed` plus `bounded` inside `wait`. The pumps write `begun`, `cut`, `shutdown`, `stuck` and `latest` directly, and the driver reads them back. A pump that forgets one compiles. Consequences:

- `Request::Wait` means "wait for a wake or this time" to Tokio and "exchange stuck output for input" to the blocking pump, which ignores the time. The error it needs travels separately in `stuck` or `latest`, hence `unreachable!("an exchange follows a write that timed out")`.
- `pump` needs `unreachable!("only `shutdown` ends the stream")`.
- `bound(.., Way::Read)` is used for `Request::Shutdown`, and the `WritePolicy` is then overwritten. `Way` here means "which timers apply", not a direction.
- `driver/tests.rs` writes `send.latest = LatestWrite::Pending` by hand, so it tests a third imitation of a pump.

Proposal: requests carry all that is needed, and completions carry all that is owed:

- `Request::{Write, Flush, Read{plan}, Exchange{no_room}, EndOutput, Sleep{until}}`, each with its `Limit`
- `Completion::Output { op, begun, result: OutputOutcome }`, with `OutputOutcome::{Accepted(n), Flushed, NoRoom(NoRoomBy), Interrupted, HandBack, Failed(e)}` and `NoRoomBy::{Timer, Stream(e), Pending}`

`cut`, `begun`, `latest`, `stuck` and `last_output` then stop being shared state.

### T3. "Blocking or polled" is a runtime flag, and in the opening it is guessed

`turn.is_blocking()` is tested eleven times in the supposedly neutral core (`output.rs`, `receive.rs`, `teardown.rs`), so the "shared" driver is two algorithms interleaved. `finish` and `end` are the same teardown written twice for the two modes. In the opening the mode is inferred: `io.cutoff().is_none() && is_timeout(&e)` means "this is a blocking stream". `OpeningIo` has six defaulted methods (`allowance`, `cutoff`, `expired`, `lost`, `bounded`, `in_time`) that together encode one of two modes, and nothing forbids a mixture.

Make it a type parameter with associated types. `straumr-tls/src/stream/drive.rs` already does this for the same problem: `trait Port { type Halt; const BLOCKS: bool; .. }`, with `Stop::{Later(H), Failed(e)}`. The WebSocket driver does not use the lesson of the crate below it.

### T4. Points in time travel as `Duration`

In `driver/`, `now: Duration` is a *point* (elapsed since an epoch). It passes through the same signatures as real lengths: `cap(time: Duration)`, `paced(at: Duration, now: Duration, ..)`, `output_stalled(begun: Duration)`. Beside it are `Millis`, `Instant` (`Core::wanted`, `Timer::at`), `Deadline` and `Cutoff`, with hand conversions (`Duration::from_millis(ms.as_u64())` in both pumps). The rounding rule (starts round up, observations round down) is chosen again at each call: `Millis::ceiling(now) + LAST_ANSWER_TIME` in `unanswered`, `Millis::from_duration(now)` in `answer_due`.

Introduce `Reading` for elapsed time on the connection's clock, made only by `Epoch`, with `.as_start()` and `.as_observation()`. Let `Epoch` be the only thing that turns a `Millis` into a `Deadline`.

### T5. Off is `None`, `Duration::MAX`, or a private enum

`straumr_time::Timeout::{Off, After}` exists. `TimedSocket` and `dial::blocking::Stream` store `Option<Duration>`. The server's taken-over `Stream` takes a raw `Duration` with `MAX` as off. `Dialer::with_timeout`, `with_tcp_keepalive` and `with_attempt_delay` use the sentinel. `conn/timers.rs` defines its own `Timeout`. The three blocking streams are alternatives for the same `WebSocket<S>`, yet `set_read_timeout` has two signatures. Use `straumr_time::Timeout` throughout.

### T6. Host and path are two swappable `&str`

`connect`, `connect_with`, `connect_until` and `connect_over` in both drivers take `host: &str, path: &str`. `Destination` validates exactly that pair, `WsUrl::destination()` makes one, and all these functions build it as their first step. Take `Destination<'_>`. That also stops a `WsUrl` from being taken apart by hand, as the first example in `lib.rs` does.

It still leaves a gap: a `wss` URL can be opened over a plain stream. `Destination` drops the scheme. Keeping an optional required `Transport` in it would let the functions refuse that.

### T7. Whether a stream keeps time is an opt-in that is easy to forget

`WebSocket::bounded: Option<fn(&S) -> bool>` is set by `accept*`, `connect*` and `dial`, and by the caller for an upgraded stream through `with_bounded_reads()`. Leave that call out on an upgraded server stream, which *is* `BoundedIo`, and the driver silently does not wait for the peer's reason after a failed write. The type knew.

Require `S: BoundedIo` on `blocking::WebSocket<S>` and provide a wrapper `Untimed<S>(S)` whose `bounded()` is false. This removes `with_bounded_reads`, the function pointer, `Mode::probe`, `Mode::BestEffort` and `connect_over`, and makes the weaker guarantee visible where the stream is built.

### T8. Failures that a caller can only half branch on

- **`Interruption` says how to resume, not why.** A stream timeout, a server's recall and a deferral all give `RetryRead`. `is_timeout()` is true for the first two and false for the third. A session that must say goodbye on a recall has to know `straumr_time::is_recalled` and pass it the inner error. Add `Interruption { resume, cause: StreamTimeout | Recalled | Deferred }`.
- **The driver uses the public prose-level test internally.** `e.is_timeout()` decides "retryable" in `deliver`, `handshake`, `finish` and `end`, although `turn.interrupted` had just built a typed `resume`. Use the typed value.
- **`WsError::OutputFull` means three things:** a message that can never fit, a queue that is full now, and, in `Shared::check_reservation`, "a previous `start_send` is still parked". Only the first is final. Split into `TooLarge { size, limit }` and `Busy`.
- **A missing Tokio runtime** is `DialError::Connector(InvalidRequest::Runtime)` in `dial`, an `Error::Io` with operation `Other` in `accept` and `connect`, and a panic in `from_upgraded`. One typed variant, please.
- **`DialFailure.connection`** is a `ConnectionId`, but `Connection::id()` returns `u64`, and `Report::send(connection: u64)` documents zero as "none". `Id` is the same type. Use `Id` and `Option<Id>` and delete `ConnectionId::inherited` from this path.

### T9. Small ones

- `TokioIo(&mut S, Cutoff, usize)`: a bare tuple whose last field is a poll budget.
- `Turn::watch_read` returns `(Poll<..>, bool, Option<io::Error>)`. The bool re-encodes `Asked::PutOff` one line after matching on it.
- `Wakers::finish(side, own: bool, other: bool)`.
- `both_ways` turns `OutputOp` into `flush: bool` and then back into an `IoOperation`.
- `handshake_done: bool` crosses four layers. See D3.

---

## Question 2: decisions made in more than one place

### D1. "The output is lost. How long, and for what, do we still listen?"

- `Driver::unanswered`, `answer_due`, `unheard`, `next_timer` for an open connection
- `drive_client`, `receive(Listen)`, `cap(LAST_ANSWER_TIME)`, `within` for an opening
- `straumr-http/src/session.rs`, `last_wait` and `recovery.search_end`

Only the constant is shared. They differ:

| | Clock starts | Reads that say nothing, after the end | Restarts |
|---|---|---|---|
| Open WebSocket | at the first look | 64 more (`SEARCH_RETRIES`) | never |
| Opening | at the failure | none, the race ends it | never |
| HTTP session | at the failure | not examined | when an answer that has begun goes on |

Some of that is deliberate, but it is recorded only in comments. The related question "does this read error explain the lost write" is `peer_explained` in the opening and `explanation` in the driver, and "read error or loss, which wins" is applied at `take_in`, `receive` and `ask_past_loss`.

Owner: a `LastWords` state machine in `straumr-time` beside `loss.rs`, with an explicit policy (start, restart, retries).

### D2. "How many interrupted or put-off attempts before control goes back?"

| Site | Limit |
|---|---|
| Blocking reads, `unless_due` | `tuning::TURN` |
| Blocking writes, flushes, end of output | none (B2) |
| Blocking opening | none until the deadline (B2) |
| Tokio, `Turn::spend` | `TURN`, all operations |
| Polled opening, `permit` | `TURN` |
| Dialled blocking stream, `attempt` | `TURN` |
| Same stream, `wait` | none until the deadline |
| `TimedSocket`, `at_once`, `exchange` | `straumr_time::tuning::ATTEMPTS` |

Both constants are 64 and nothing ties them. Owner: a `Budget` in `straumr-time` that yields `deferred()` for a blocking caller and `come_again` for a polled one.

### D3. "What does it mean if ending the output says `NotConnected`?"

| Site | Answer |
|---|---|
| `Sealed for TimedSocket`, `shut_output` | success |
| `OutputEnd::poll` in `driver/teardown.rs` | unsure, flush to find out |
| `poll_end` in `straumr-tls/src/stream/asynchronous.rs` | `Ending::Unsure`, flush to find out |
| `WriteEnd` in `straumr-server/src/goodbye.rs` | `Disconnected`, the caller judges |
| `goodbye` in `straumr-http/src/session/shutdown.rs` | `Failed` |
| Tokio refusal in `driver/opening.rs` | reported failure |

`OutputEnd` and TLS's `Ending` are the same state machine written twice. `OutputEnd` also needs `handshake_done`, a WebSocket fact, so that fact is pushed down through `Sealed::say_goodbye`, TLS and the dialled stream. Two paths then lose it: `shutdown_with` drops the argument, and `Stream::shutdown` passes `false`. So the same dialled stream can end differently through `shutdown()` and through `shutdown_with(|s| s.shutdown())`.

Owner: `straumr-time`, as `enum OutputEnded { Sent, AlreadyGone, Unconfirmed }`, plus the one state machine that produces it. The stream reports, and `Driver::departed` alone judges.

### D4. "Has the peer simply left?"

`Driver::departed` accepts `BrokenPipe`, `ConnectionReset`, `NotConnected`, and `ConnectionAborted` only with an OS code. It is careful because `over()` produces `ConnectionAborted` for our own timeouts. `is_gone` in `straumr-server/src/failure.rs` accepts every `ConnectionAborted` and relies on a separate `CutShort` test. The fuzzer's `losses.rs` has a third list without `ConnectionAborted`. An upgraded connection crosses from one rule to the other.

Owner: a `Departure` classifier in `straumr-time`, next to `over` and `ended_by`, since only that crate knows which `ConnectionAborted` it made itself.

### D5. "How long may a blocking call wait, and what do we do at the end?"

Three complete implementations:

- `complete` in `straumr-time/src/socket.rs`
- `Taken::{read, write, complete}` in `straumr-server/src/blocking/taken.rs`
- `wait` and `attempt` in `dial/blocking.rs`

Each decides: one more look after the end; no write past the bar; no wait while suspended; when to register `no_input`; when to say `news_of_loss`; `nothing_by` or a bare timeout. `Opportunity` is shared, the sequence is not. They already differ:

- A read timeout of the stream itself is `WouldBlock` from `TimedSocket` and `TimedOut` from the other two.
- `TimedSocket` and `Taken` pace a stream that lies about readiness with `Vain`. The dialled stream has nothing.
- `Wakes`, `Woken` and `room_awaited` exist only in the dialled one.

Owner: `straumr-time`, as one loop over a small `Steps` trait (attempt, wait, now, pause, look). A private trait of that name and nearly that shape is already in `socket.rs`.

### D6. "The bound is over by the stream's clock and not by mine"

Answered by `too_early`, `early` and `paced` in the pump, ignored in `By::call` (B5), and treated as a generic readiness lie by `Vain`. `Operation` holds the `Bound`, which holds the `Cutoff` with the driver's clock. It can see this itself, pace, and go on. Then `Operations::timer`, `Operations::early`, `paced`, its unit test and the loop in `By::call` all disappear.

### D7. "May the transport be ended, and is it still wanted?"

Engine: `Phase::Closed { by, transport: TransportEnd }`, `transport_end(Drain)`, `should_close_transport`, `expire_transport`, `closed_by_peer`, `transport_broken`. Driver: `Transport { read_done, gone, shut, expired, finished, cut_short }`, `Output { abandoned, dirty, close_out }`, `lingers`, `can_shut_down`, `wait_for_peer`, `handshake_done`.

They are kept in step by paired calls: `read_done = true` with `feed_eof()`, `give_up(Transport)` with `give_up_shutdown()`, `expired = true` with `expire_transport(dirty)`. The public answer already differs from the private one: `should_close_transport()` is true for abandoned output, while `can_shut_down()` also needs `!dirty`. A sans-IO user only gets a warning in the documentation.

The cause is small. The engine does not know what is unflushed, though it is told: `advance_output` and `output_flushed` are both public. If the engine tracked `unflushed` itself:

- `Output::dirty`, `Drain` as an argument, and the `start_driver() -> bool` guess (`bytes_out != 0`) go away
- `should_close_transport` can return a typed `TransportAction::{Keep, Flush, EndOutput, Drop}` that is right for everybody

The rest of `Transport` then becomes one enum in one place instead of five bools.

### D8. "Is there room for this message?"

`Item::size` in `tokio.rs` recomputes the encoded size (fragments, masks, control headers, two bytes of close code). `poll_admit` compares it with `send_ahead`, and `check_reservation` in `split.rs` with `max_output`. The engine decides again in `check_data_room`. They count differently: `poll_admit` uses `buffered_output()`, which includes automatic Pongs and Pings, and the engine subtracts those on purpose. For `send_ahead` that only means that pending automatic frames make a sender wait earlier.

The blocking `queue_*` functions ignore `send_ahead` altogether, so that limit is a Tokio setting inside the shared `Limits`.

Owner: the engine, as `Connection::admit(&Outgoing, Budget) -> Admission::{Now, AfterDrain, Never(limit)}`, with `Item` moved there as `Outgoing`.

### D9. "The opening ran out of time"

Decided in `permit`, `within`, `drive_client` (`whole.expired()`), `By::call`, `By::expired`, `accept_by`, `by`, `accept_until`, `connect_until` and `Dialer::establish`. The error is built in `too_late`, in `before`, in `From<AnswerError>` and as `DialError::UpgradeTimeout`. `accept_by` also repeats the body of `by`. Sans-IO openings with one deadline (S1) need one check in one pump.

### D10. "A callback panicked. How is the connection retired?"

`WebSocket::set_keepalive`, `Shared::clock_failed`, `Checkout::drop` and the end of `Access::poll` each do: abort the core, record the cause, publish, collect wakers, unlock, wake, drop the timer, in four slightly different orders. The first is the one that wakes without `foreign` (B3). The whole and split paths also differ afterwards: `Shared::set_keepalive` returns early on a panicked connection, and `WebSocket::set_keepalive` goes on into the engine.

`Checkout` is the right owner. Make it the only way to touch a `Core`, also for the whole socket, with `retire(cause) -> Afterwards`, where `Afterwards` holds the wakers and values to drop once unlocked.

### D11. "Is this host acceptable?"

`WsUrl::parse` accepts hosts that `OriginHost::from_parts` refuses, such as `xn--a`. `UrlError::Connector` exists only to report the disagreement, and `connector_rejection_is_specific_to_dial` pins it. The two also see different paths: the connector, and so a PAC script, gets `/y` where the wire says `/x/%2e%2e/y` (`connector_receives_normalized_http_components`). For a tunnel the connector needs scheme, host and port. Give `Target` an endpoint made of those, and the second parser and the error variant go.

### D12. "Did the connector respect `RouteRequirement::Tunnel`?"

Only `Dialer::establish` checks, by matching `TransportRoute::Origin(Protocol::Http1)`. `Target::connect` is where the caller's requirement and the connector's answer meet, and it does not compare them. Check there, and return a type without a forwarding variant when a tunnel was asked for.

### D13. Constants copied into the fuzz oracles

`devtools/fuzz-ws/src/losses.rs`, `openings.rs` and `pump.rs` define `ANSWER = 1_000`, `SECOND = 1_000`, `TURN = 64 + 1` and `TURNS = 3 * 64 + 1`. The comments name `straumr_time::LAST_ANSWER_TIME`, which is public and could be used. An oracle may be independent on purpose, but then a changed constant looks like a driver bug.

---

## Question 3: structure

### S1. The rewrite: one driver from the first byte to the last

`ClientOpening` and `ServerOpening` are sans-IO already, and `Driver` is a request/completion machine already. Join them:

```
Session = Opening(ClientOpening | ServerOpening) -> Open(Connection) -> Ending -> Over
        | Refusing(response, RefusalDrain) -> Over
```

It asks for `Write`, `Flush`, `Read`, `Exchange`, `EndOutput`, `Sleep` or `Done`, each with its limit. There are two executors, one blocking and one polled, and each is the only place in its driver that touches a stream.

What goes away: `OpeningIo`, `RefusingIo`, `By`, `Mode` with its `cfg(test)` variant, `TokioIo`, `permit`, `within`, `complete`, `Listen`, `Cut`, the second read loop, and the second refusal drain. `DialIo` shrinks to its real job, the single polite close on drop, and even that needs only "is anything unflushed", which the session knows. B1, B2, B4, B5, D1, D2, D6 and D9 disappear rather than being fixed one at a time. Everything is testable with a scripted sequence of completions, and cancellation safety follows, since a poll holds no state.

Within the open phase, replace the `is_blocking()` branches with a mode type (T3), so that `finish` and `end` become one teardown whose order comes from the engine (D7).

The alternative is to follow TLS and write the rules once against a `Port`. I prefer requests here, because the Tokio halves must give the core back between operations. The two crates should still share vocabulary: `Stop`, the outcome enums and the output-end machine.

### S2. `dial/blocking.rs` belongs below this crate

`Stream` turns an async `Duplex` into a `BoundedIo` that blocks. Apart from `OutputEnd` and `Connected`, nothing in `Wakes`, `Woken`, `wait`, `attempt`, `until`, `output`, `Read` or `Write` knows about WebSockets. Any blocking protocol over a connector would need it. Move it to `straumr-time` as `Blocking<D>`, built on the shared loop from D5. `Relay` in `dial/tokio.rs` is generic too and belongs beside `CallerWaker`.

### S3. `Punctual` points the dependency the wrong way

`Punctual` and its sealed trait live in `straumr-ws` and are implemented there for `straumr_tls::TlsStream`. That is most of the reason for the feature `tls`. The other uses are `Error::tls` and the list in `known`. The server's upgraded stream cannot implement it at all, so its users must find `shutdown_with(Stream::close)` and `with_bounded_reads()` by reading.

The trait answers transport questions: end the output of each layer, end the socket's, discard below TLS. Put it in `straumr-time` as `EndOutput: BoundedIo`, reporting `OutputEnded` (D3), and let `TimedSocket`, `TlsStream`, the server's `Stream` and `Blocking<D>` implement it. If it stays closed to outsiders, use a hidden token rather than a private module.

`shutdown()` then works on upgraded server streams, and a wrong pairing can no longer be written.

### S4. The dialler depends on an HTTP client to open a socket

`dial` pulls in `straumr-http` for `Connector`, `Target`, `Duplex`, `DialOptions`, `TlsPolicy`, resolver, socket race and reactor. The feature `connector` keeps the heavy parts out, which shows where the seam is: it is a crate boundary expressed as a feature. Costs visible here:

- `DialError` publicly carries `straumr_http::Error`, and the mapping from `ErrorKind` ends in `_ => Connector`, so a new kind is silently misfiled.
- `UrlError::Connector`, `Protocol::Http1` and `TransportRoute` appear in a crate that wants a byte stream.
- `known()` in `error.rs` has four `cfg` variants to visit each family once.

Extract `straumr-dial` (`socket/`, `transport.rs`, `transport/`, `tls.rs`, the dialling half of `error.rs`). `straumr-http`, `straumr-ws` and `straumr-proxy` depend on it. `straumr-ws` then no longer depends on the HTTP client at all. The other readers' scopes must agree, but from this side the case is clear.

### S5. The blocking opening cannot be given a clock

`accept_until` and `connect_until` take a `Deadline` on the system clock, where the Tokio forms take a `Cutoff`, and the comment on `By` says why nobody can give another. But `TransportWaits::until` already projects any `Cutoff` onto the stream's clock, and `blocking::dial` relies on that. As it stands, a WebSocket opened by `blocking::connect*` or `accept*` always keeps time by the system clock, and the only way to test the code is the `cfg(test)` variant `Mode::Scripted`. Take `&Cutoff` in both drivers. The connection inherits its clock, as in the Tokio driver.

### S6. Files that do several jobs

| File | Holds | Suggested split |
|---|---|---|
| `blocking.rs` | 150 lines of guide, sealed trait, pacing, pump, exchange, public type, tests | `blocking/{socket, pump}.rs`; trait and pacing leave (S3, D6) |
| `tokio.rs` | guide, `Side`, `Turn`, `Timer`, `Core`, pump, `Item`, public types, two macros, a long test | `tokio/{core, turn, timer, handles}.rs`; `Item` to the engine (D8) |
| `tokio/split.rs` | the split, but also `Access::poll`, the execution loop of the *unsplit* socket | `tokio/checkout.rs` for the loop, `split.rs` for halves and `Admission` |
| `dial.rs` | configuration, preparation, attempt, two error types, a shared test stream in the middle | `dial/{config, attempt, error}.rs` |
| `driver/opening.rs` | client opening, server opening, refusal teardown, transfer loops, a test | dissolved by S1 |

`WebSocket` with `Access::Whole` and the halves with `Access::Split` also store the same things twice: `Core::refusal` and `Parked::admission`, `Core::panicked` and `Parked::panicked`. If the whole socket always sat in the shared cell, uncontended, `Access`, the two `set_keepalive` paths and `Core::refusal` would merge. Its price is one uncontended lock per poll, which should be measured before deciding.

### S7. The two public drivers have drifted apart

| | Blocking | Tokio |
|---|---|---|
| Send argument | `&Message` | `impl Into<Message>` |
| Queue without flushing | `queue_message`, `queue_prepared`, `queue_*_fragment` | `feed` only |
| Prepared message | queue only | `send_prepared` |
| Fragments | yes | no |
| `release_memory`, `get_mut` | yes | no |
| `stats`, `state`, `limits` | through `connection()` | through `connection()`, and by copy on the halves |

Nothing suggests that these differences were chosen. With an `Outgoing` type (D8) both drivers offer `feed(impl Into<Outgoing>)`, `send` and `flush`, and the list lives in one place.

### S8. Tests follow the history of the files

- **About forty hand-written scripted streams** in this crate's tests: `Script`, `Deadline`, `Late`, `Slow`, `SlowRead`, `Unflushed`, `Eager`, `Broken` (five of them), `Lost`, `Observed` (two), `Says`, `Fails` and more. Many differ in one line. `devtools/fuzz-ws/src/line.rs` already has what they approximate: one scripted line with sync and async traits, virtual time, faults, and a numbered record of calls. Move `Line` and `Virtual` into a test-support crate and use them in both.
- **Contract tests are written once per driver.** `last_answers.rs` covers the blocking one, `async_driver/closing.rs` the other, and `opening_responses.rs`, `failed_writes.rs` and `refusals.rs` each contain both in different styles. The divergences above sit in the gaps. `suite/transcript.rs` and `close_after_disconnect_checks_the_buffered_stream` show the better form: one scenario, both adapters, same expectation. Make that the default, as a table of scenarios.
- **Names mislead.** `suite/backpressure.rs` tests only the engine's output budget, while driver backpressure is in `blocking_driver/backpressure.rs` and `dial/backpressure.rs`. `suite/async_driver.rs` loads `../async_driver/*.rs` through `#[path]`, so one module is spread over two directories.
- **Unit tests sit in the middle of production files**: `blocking.rs` (two), `dial.rs` (three plus the `Says` stream), `driver/opening.rs`, `tokio/handshake.rs`. `Says` is a `cfg(test)` type at module level in `dial.rs` because two sibling modules use it.
- `tools/autobahn.rs` is a peer for an external test suite declared as an example of a published crate. It belongs in `devtools/`.

---

## What I looked at and would keep

- `Checkout`: the core is moved out of the lock while foreign code runs, and put back by one function. The locking discipline around it is sound as far as I can tell by reading, and `async_model.rs` tests it in the right way.
- The rule that an outcome is held in `Delivery::Last` until its Close is out, and that a sender can never consume a receiver's outcome.
- `Operation` and `TransportWaits` as the seam between driver timers and blocking transports. The design is right. It is merely used three times instead of once.
- `ReadPlan::Search`: a byte *and* call budget for the late search.
- The refusal teardown (half-close, then bounded drain) sharing `RefusalDrain` with the HTTP server.
- One connection number from the dial into the WebSocket.

## Suggested order

1. B1 to B4: small, local, and they show where the shared owners are missing.
2. The engine tracks unflushed output and returns a `TransportAction` (D7). Independent of the rest, and it simplifies `driver/` at once.
3. Into `straumr-time`: `OutputEnded`, the departure classifier, one wait loop, the retry budget, pacing inside `Operation` (D2 to D6).
4. `EndOutput` and `Blocking<D>` move down (S2, S3). `BoundedIo` becomes the bound of the blocking driver (T7).
5. Typed requests and completions (T1, T2, T3), then the opening joins the driver (S1).
6. `straumr-dial` (S4), together with the owners of `straumr-http` and `straumr-proxy`.

The shared scripted line and the two-adapter scenario table (S8) should come before step 5, since they are what would catch a mistake there.
