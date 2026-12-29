# server-core: a design reading

Scope: `crates/straumr-server/src` without `web.rs` and `web/`, its unit tests, `examples/`, and the
integration tests that exercise it. Read from code only. Nothing was built or run, so every claim
about behaviour, the races included, comes from reading. I followed questions into `web/`,
`straumr-time`, `straumr-diagnostics`, `straumr-http`, `straumr-http-core` and `straumr-tls` where
they led there. Paths without a crate are below `crates/straumr-server/src/`.

## Summary

The strongest part of this code is `admission/`. `Hall`, `Door`, `Places` and `Term` own who has a
place, who loses it, how a stop goes and in what order it is told, for every driver. `goodbye::close`
does the same for closing. Both work the way the rest should: one owner of the decision, and drivers
that only supply means.

What stands out elsewhere, by payoff:

| # | Finding | Kind |
|---|---|---|
| S1 | The core depends on `web`, about as much as `web` on it. `failure.rs`, `exchange.rs`, `events.rs` and `blocking/transport.rs` are largely web code behind `cfg`. | structure |
| T1 | Internal control flow travels as `io::Error` with marker payloads that are found again by downcast. Most of `time.rs` and a good part of `failure.rs` exist to undo that. | types |
| T2 | Who a connection is: a `u64` and a `usize`, restated in about ten structs, although `straumr_diagnostics::ConnectionId` exists. | types |
| S2 | "A connection without a server" is modelled in two unrelated ways, and `Conn` carries fields that mean something in one mode only. | structure |
| D1 | "How is a streak told in order" has four answers. Two of them can tell the recovery before the failure. | bug by reading |
| D2 | "Has a server that never got to serve stopped?" is answered differently by each start path. Token holders can wait for ever. | bug by reading |
| D3 | "Is this system failure permanent?" has three policies for a failed poll. The accept policy pauses a listener for an error of one peer. | decision |
| T3 | `Duration::MAX` as "off" in every setting, while `straumr_time::Timeout` already exists. | types |
| T4 | Settings that a driver ignores or refuses at run time, since all share `Admission` and `Config`. | types |

---

## 1. Bugs and surprises

### 1.1 The recovery of a handler wait can be told before its failure (D1)

`EventSink::sampling` and `EventSink::handler_recovered` (`events.rs`) keep the streak in
`Counts::sampling`, an `AtomicBool`, and emit after the swap:

- Handler thread A: `sampling.swap(true)` returns false. It has not emitted yet.
- Handler thread B, whose wait went well, drops its `Borrowed` bell: `sampling.swap(false)` returns
  true, and it emits `HandlerRecovered`.
- A emits `HandlerSampling`.

The last word is then "sampling", for good if nothing else fails, while the state says recovered.
Every blocked handler of a server shares this flag, so two threads there are the normal case.

`Failing` (same file) says in its doc comment that "the end is never told before the beginning"
because only the maker of the attempts has it. `Threads::start` has several makers and does it
properly: the streak is behind `RefusingLock`, and `WeakSink::defer` sends to the local channel under
that lock and runs the diagnostics afterwards. `sampling` uses neither. The unit test in
`blocking/rest.rs` is single-threaded and cannot show it.

`web/park.rs` has the same shape for `PollRegistrationFailed`: the streak changes under the table
lock, both the failure and the `Recovered` are emitted after `drop(table)`, and `park` runs on many
threads.

Fix with the owner in 3.1.

### 1.2 A server that never starts leaves its stop unmarked on some paths (D2)

`Listen::ready_with` (`blocking/listener.rs`) calls `self.events.stop.shutdown()` when preparing the
listeners or opening the bell fails, so whoever holds a token hears that there is no server. These
paths return an error, or simply end, without it:

- `web::blocking::Server::serve`: `Poller::start(..)?` comes after `.ready()?` has succeeded. The
  `Ready` is dropped, and neither `Ready` nor `Listen` has a `Drop`.
- `web::blocking::Server::serve`: `self.validate()?` at the top.
- `blocking::Server::serve`: `validate_for(Mode::SimpleListener)?`.
- Any `Server` that is dropped without being served.

`StopSource` sits in the `Hall`, which a `ShutdownHandle` keeps alive. So a thread or task that waits
on `handle.token().stopped()` waits for ever as long as somebody holds a handle. If all handles are
gone the end is `Abandoned`, and `Stopped` stays pending then as well.

The question "a server that will not serve has stopped" should have one owner: a guard made with the
`Events` or `Hall`, which marks the stop when dropped before a `Term` takes over. `Term` already does
the equivalent for everything after `Listening`.

### 1.3 One peer's accept error pauses the listener

`retryable_accept` (`admission/door.rs`) has two classes: broken listener, and everything else. Its
comment says that unknown errors "can concern a single peer (including firewall refusals) or transient
resource pressure", and both then get the same treatment: `listener.retry.fail(now, accept_retry)`,
25 ms by default, and an `AcceptRetry` event. Resource pressure deserves that. A connection that was
aborted before it was accepted does not: the next one in the backlog is fine, and a remote side that
can provoke such errors can slow the listener down. `straumr_time::tcp::exhausted` already
classifies shortages, and `straumr-http` and `straumr-proxy` use it. The server does not.

Make it a type, `enum AcceptFailure { Listener, Host, Peer }`, from one function, and pause for `Host`
only. An unrecognised error should stay with `Host`, which keeps the protection against spinning.
Count or tell `Peer` without a pause.

### 1.4 A listener failure throws the drain report away

`Ready::serve` and `web::runtime::Server::run` both end in `result.map(|()| report)`. If the last
listener failed, the caller gets the `ListenerError` and loses the `DrainReport`, survivors included,
though the drain did take place. The channel has `Drained`, but it is best effort. The stub hit the
same problem and has its own answer, `stub::Finished { listener, verification }`. Serving should
return one outcome that holds both: how the listening ended and how the drain ended.

### 1.5 Two clock samples decide what a malformed body is

`Exchange::poll` says "What is malformed is that however late it is found", and there is a test for
heads. `Driver::collect` (`blocking.rs`) does the opposite for bodies: after `pump.poll(conn, now)` it
samples the clock again, and if the total has passed it returns `Timeout(Total)` before it looks at
the `Err` of the step. The upload loops in `web/drive.rs` and `web/blocking.rs` keep the parse error.
The window is small, between two samples, but the same bytes give 408 on one driver and 400 on the
others. Matching on `step` first and testing the time only for `Data` and `End` fixes it.

### 1.6 Stale or misleading text next to the code

- `tuning.rs` says of `DEFAULT_WORKER_IDLE_TIMEOUT` that "The callback server has it without a
  setting". `blocking::Config::worker_idle_timeout` is that setting. The doc of `blocking::Server`
  still says a thread "ends after ten idle seconds", and the test `settings_callback_docs` pins that
  sentence, so the test now protects the stale claim.
- `examples/blocking_server.rs` does not use `blocking::Server` or `web::blocking::Server`. It is an
  accept loop that serves one connection at a time, ends the process on the first accept or
  `Socket::new` error through `?`, and leaves the connection id at zero. As the example of that name it teaches
  the wrong thing. `examples/tls_server.rs` is what a reader would expect of it.
- `DrainReason` in `straumr-diagnostics/src/server.rs` is documented as "How admission ended".

---

## 2. Axes that should be types

### 2.1 Control flow as `io::Error` (T1)

Inside the crate, these are ordinary outcomes of a wait or a transfer, but they travel as payloads of
an `io::Error` and are recovered by downcast:

| Outcome | Marker | Recovered by |
|---|---|---|
| A budget of the driver ran out | `time::Expired` | `time::is_expired`, `exchange::phase_timeout` |
| The TLS wire ran out of time | `tls::stream::WireTimeout` | `wire_timeout`, `handshake_error` |
| The server ended the wait | `failure::CutShort` | `failure::cut_short`, `Failed::cut_short` |
| The connection is over | `Cancelled` | `time::cancelled`, `Failed::callback`, `FailureCause::wire` |
| Shared with another holder | `failure::Kept` | `unshared` |
| Ended for good by a timeout | `Over` in `straumr-time` | `straumr_time::ended_by` |

The cost is visible:

- `time.rs` opens with a table that explains when to use which marker.
- `time::of_stream` exists only because an application's stream could hand the driver's own marker
  back to it. A marker in a public error type can be forged, so it has to be laundered on entry.
- `Conn::attempt`, `Conn::blame`, `Conn::late`, `Conn::settle` and `failure::stands` rebuild from an
  error what the caller knew at the point where it returned.
- Correctness depends on how deep each function looks. `time::cancelled` looks through `Kept` and one
  TLS stream. `Failed::callback` looks at the direct payload only. `web/runtime.rs::hooked` adds the
  TLS look in front of `callback`. Those are three answers to "is this our own cancellation".
- `exchange::phase_timeout` is a second name for `time::is_expired`, and both are called directly.
- `Failed::departure` restates the `ErrorKind` of `Cancelled::InputEnded` and `Cancelled::PeerReset`
  that `impl From<Cancelled> for io::Error` already chooses.

Recommendation, a rewrite of the internal I/O seam: let the internal operations return

```rust
enum Halt {
    Again,                 // WouldBlock, Interrupted
    Budget(Budget),        // which budget: head, idle, body, write, linger, handshake
    CalledBack,            // CutShort
    Over(Cancelled),
    Lost(io::Error),       // what the system, TLS or the application's stream said
}
```

and convert at two boundaries only: where an application's `Stream` or a socket returns an error (it
can only become `Again` or `Lost`), and where an error is handed to the application
(`for_application`). `of_stream`, `settle`'s laundering, `WireTimeout`, `phase_timeout`, `late` and
most of `blame` go away. `Exchange::after_read` becomes a `match`. "May this be answered with a 408" is
then a variant and no property of an error value.

The hard part is TLS, since `straumr_tls::TlsStream<Wire>` wants `Read` and `Write`. `Wire` can keep
the typed reason in a field beside the stream (`last: Option<Halt>`), which `Channel` takes after each
call. That removes the round trip through the error there too.

### 2.2 Who a connection is (T2)

`straumr_diagnostics::ConnectionId` is a non-zero newtype with the right semantics: "Zero means the
caller has none". The server unwraps it in `events::next_connection_id() -> u64` and wraps it again
with `ConnectionId::inherited(id)` in `ListenerEvent::diagnostic`, `EventSink::accepted`,
`EventSink::evicted`, `Whose::connection` and `App::request_timeout`. `straumr-ws` wants a
`NonZeroU64`, so `examples/async_server.rs` writes `NonZeroU64::new(req.info().id)`. That makes three
spellings of one number, with zero as an undocumented hazard in the first.

The listener number is a bare `usize` beside it, and the pair is passed as a tuple:
`Hall::enter((id, listener): (u64, usize), ..)`, `Seat::alone(whose: (u64, usize), ..)`,
`Held::alone((u64, usize), ..)`. On a 64-bit target only the order keeps them apart. `admission/door.rs`
already has a newtype, `Position`, for the index of a listener, because index and number were easy to
confuse. The number needs one for the same reason.

The same coordinates are restated in `Victim`, `Origin` plus `Arrival::id`, `Fresh`, `Whose`,
`ConnectionInfo`, `web::ContextInfo`, `web::park::Key`, `ServerConnection`, and field by field in eight
variants of `ListenerEvent`. `id` in the poller is a third integer next to the `token` of a watch.

Introduce `ListenerNumber(usize)`, use `ConnectionId` throughout, and one
`ConnectionRef { id: Option<ConnectionId>, listener: ListenerNumber, peer: Peer }`. The events carry a
`ConnectionRef` and, where it applies, a stream id. `stream: Option<u32>` should be the engine's
stream id type.

### 2.3 `Duration::MAX` is off (T3)

`TransportConfig`, `Admission`, `HeadTimeouts`, `TcpOptions`, `blocking::Config` and the public
`Stream` trait all say "off" with `Duration::MAX`. `straumr_time::Timeout { Off, After(Duration) }`
exists, with `decode`, `encode` and `starting`, and outside of its own crate I found no user of it.
The server stays with the encoding.

Consequences in this scope:

- `HeadTimeouts::idle: Option<Duration>` has three states in two encodings. `None` means "use the head
  budget", `Some(MAX)` means "off". That should be `IdleBudget::{ WithHead, Own(Timeout) }`.
- `MAX_WAIT` serves as a second sentinel. `Conn::read_unless` tests `self.look != MAX_WAIT` to ask
  "does this clock not keep the system's time", and `Channel::read_within` tests `wait < MAX_WAIT` to
  ask "does the driver want this read back early". Both are facts that a caller had and flattened.
  `clock::look` should return `enum Looks { Never, Every(Duration) }`.
- "A budget of zero expires at once" and "a pause of zero spins" are both `Duration`. Pauses got
  `NonZeroDuration`, except `Admission::accept_retry`. That one is a plain `Duration` between two
  `NonZeroDuration` siblings (`listener_poll_retry`, `worker_retry`), which is why
  `InvalidSetting::NoAcceptRetry`, `Admission::validate`, `accept_pause` and an `expect("validated
  admission")` in `Door::new` exist. Change the field and all four go away.

### 2.4 Two durations and hidden methods in `blocking::Stream`

`read_within(&mut self, buf, wait: Duration, left: Duration)` takes two durations of different
meaning in a row. A swap compiles, and shows only as a TLS record cut short. The trait also has the
`#[doc(hidden)]` methods `end_at` and `steps`. They matter: `end_at` keeps a TLS stream on the
driver's clock, and `steps` says whether a write may be cut into slices. A wrapper that an
application puts around `Socket` or `tls::Stream` cannot know that it has to forward them, and
silently loses both.

Pass one value, `Bounds { wait: Timeout, end: Deadline, clock: &Arc<dyn Clock> }`, to every
operation, and make "a cut write breaks me" a visible, documented associated constant or method.

### 2.5 Booleans that carry a decision

- `Slot::transition(reading_head: bool)` picks between `Seat::begin_head` and `Seat::claim`, which
  have good names. `Conn::reads_head(bool)` and the web wire's `head(bool)` repeat it. Use the two verbs, or
  `Stage`.
- `Endpoint::wake(force: bool)`, `Security::wake(force)` and `Entry::wake(force)` flatten
  `admission::Why { Stop, Evict, Cut }` one step after it was made. They return `bool` for "both sides
  are shut now", which `Entry::shut` accumulates. An `enum Shut { Read, Both, Nothing }` would say it.
- `Seat::reading(..) -> (bool, bool)`. Callers take `.0` or `.1`.
- `Entry::polite: bool` is "who says goodbye when the place is wanted".
- `ListenerEvent::Stopping { forced: bool }`, and `News { stopping, forced }` behind it.
- `ContentError::Json { malformed: bool, .. }` and `Path { malformed: bool }`: "malformed" and "not
  what was expected" are two variants.
- `ExchangeConfig::route_unknown_expectations: bool` is a policy with two names, refuse or route.

### 2.6 States that cannot occur but can be written

- `DrainReport { reason, survivors }`: `Clean` with survivors is constructible, and one test asserts
  the pair by hand. `enum Drained { Clean, Expired { survivors }, Forced { survivors } }`.
- `Endpoint::Tcp(Arc<TcpStream>, Security)`: see 4.5. `tls::stream::Stream::call` builds a TLS
  connection's endpoint with `Security::Plain` and the comment "It is only waited for".
- `Slot::tcp() -> Option<..>`: `Transport::open` answers `ErrorKind::Unsupported` for TLS over a Unix
  socket. The listener types already rule that out, and the slot forgets it.
- `BodyError::MultipartLimit { part: usize }` and `ContentError::Multipart { part: usize }` are
  "one-based, or zero before the first delimiter". `JsonPosition::column` has a zero of its own.
- `stub::Reply` has `response`, `chunks`, `cut_off` and `hand_off` side by side, so a buffered body and
  chunks, or a tunnel with a cut-off, can be combined. `BodyPlan` decides later which is ignored.

### 2.7 Failures that reach a caller as prose, or as an `io::Error` that did no I/O

- `tls::Identity::{from_pem, from_der, self_signed}`, `tls::Acceptor::{new, private, with_config,
  set_identity}` and `ReplaceError::Invalid(io::Error)` are pure functions of their input, and return
  `io::Error`. The caller has to try `IdentityError::of`, `InvalidSetting::of`, and a downcast to
  `straumr_tls::tls::ConfigError` or `GenerationError`, which has no `of`. One `AcceptorError` enum
  with these as variants gives a branch.
- `InvalidSetting::{Http2Off, Http2Unsupported}` are not settings. They are the outcome of one
  handshake met by a driver that does not speak what was agreed. `Info::new` can return
  `InvalidSetting::UnknownProtocol` for what a peer negotiated. See 3.5.
- `WakeError::operation() -> &'static str` ("open eventfd", "bind TCP wake sockets on ..") is an enum
  written as text. `ListenerOperation` shows how the crate does this elsewhere.
- `stub::Stub::from_listener` refuses an address that is not loopback with a bare
  `ErrorKind::InvalidInput`, without a payload. Every other refused setting has `InvalidSetting`.
- `stub::Unmatched::method: &'static str` with "extension" for anything else.
- `ListenerEvent::Failure { phase: Head, cause: Timeout }` is what an idle keep-alive connection gives
  when its idle time is over, on HTTP/1.1 (`Exchange::decide`) and on HTTP/2 (`head_timeout` in
  `web/h2.rs`). The conformance table expects it, so it is deliberate. But with
  `ExchangeConfig::streaming()` this is the ordinary end of every quiet client, and an operator cannot
  tell it from a peer that stalls in the middle of a head, which is an attack signature. `Exchange`
  knows which one it is (`self.idle`), and `HeadErrors::response` works it out again from
  `conn.progress()`. Split `HeadFailure::Timeout` into `Idle` and `Late`, and carry that to the event,
  or do not report the first as a failure at all.

---

## 3. Decisions made in more than one place

### 3.1 How is a streak told: once, and in order? (D1)

| Site | State | Serialised? |
|---|---|---|
| `Door::accepted`, `Starter::accept` | `Failing`, one owner | yes, by ownership |
| `Threads::start` | `Failing` in `RefusingLock`, `WeakSink::defer` | yes |
| `EventSink::{sampling, handler_recovered}` | `AtomicBool` in `Counts` | no, see 1.1 |
| `web/park.rs` registration | `Failing` in the table, emitted after unlock | no |

They also disagree in vocabulary: four streaks end in `Recovered { from: Streak }`, and the handler
streak has a `HandlerRecovered` of its own without `since_first_failure`.

Owner: a `Streak` cell in `events.rs` that has the state, the lock and the deferred report, with
`failed(event)` and `succeeded()`. Single-owner users pay an uncontended lock on a path that is rare.
`HandlerSampling` becomes `Streak::HandlerWait`, and `HandlerRecovered` goes.

### 3.2 Is a failure of the system's wait permanent? (D3)

- `retryable_wait` (`blocking/listener.rs`): only `OutOfMemory` and `WouldBlock` are retried. Anything
  else is `PollWaitFatal`, and the server ends.
- `Beside::rest` (`blocking/rest.rs`): any error but `EINTR` breaks this way of waiting, and the
  handler falls back to sampling.
- `web/park.rs::watch`: every error is retried for ever, with the comment that even a permanent
  failure must leave the worker serving deadlines.

The consequences may rightly differ. The classification should not: the same errno from the same call
ends a server in one place and is a retry in another. `straumr_time::sockets` has `poll_failure`,
private, with a fourth opinion on `WouldBlock`. Owner: a `PollFailure::{Interrupted, Shortage,
Permanent}` in `straumr_time::sockets`, next to `wait`, sharing `tcp::exhausted`. The accept loop
could then also survive the permanent case by sampling its non-blocking listeners, as the handler
wait does for its client, instead of ending the server.

### 3.3 Which ends of a connection are nobody's failure?

- `Failed::handshake_interrupted`, asked by `Slot::failure` for the handshake phase only.
- `ServerPhase::waits`, in `straumr-diagnostics`, asked by `Running::drop` and `Unfinished::failure`
  in `web/runtime.rs` and by `Ending::drop` in `web/blocking.rs`.
- `Ended::Cut` in the Tokio connection task, for a stop or an eviction during the accept hook, and
  again after it by `stop.stopping() || place.evicted()`.
- `Starter::start`: a failed setup is silent if `slot.closing() == Place::Shut`.
- `failure::goodbye`, `Purpose::ExcusedCleanup` and `Closes::is_stopping` in `goodbye::close`.
- `excused` and `parting` in `web/h2.rs`.

I found no contradiction, but each driver assembles the rule from different parts, and the
conformance table is what holds them together. Note where one of the parts lives: `ServerPhase::waits`
is server policy ("abandons no application work") on a vocabulary type of the diagnostics crate.
Owner: one function in `failure.rs`, `verdict(phase, failed, called_back) -> Told | Excused`, that all
owners of a connection's end call.

### 3.4 When does the time for a head begin, and which budget is it?

`Exchange::{poll, finish}` answers for HTTP/1.1 with `idle`, `since` and `deadline`.
`head_deadline` in `web/h2.rs` answers for HTTP/2 with a `match` over `(self.idle,
timeouts.idle)` and `self.served`. They agree today: idle budget only after a served request, else the
head budget from the start of the wait, a new head budget once a head has begun. The rule is subtle,
and a change to `HeadTimeouts` has to be made twice. A small `HeadClock` with `served(now)`,
`begun(now)` and `end()` in `exchange` can serve both, since neither side needs more than instants.

### 3.5 Which protocol does this connection speak?

- `Protocols::web(cfg.http2)` decides what the handshake offers, called in `Socket::open`
  (`blocking/transport.rs`) and in `web/runtime.rs`.
- `drive` in `web/drive.rs` decides again: `cfg.http2.filter(|_| w.multiplexes())` against
  `tls.alpn == Some(Http2)`, and answers a mismatch with `InvalidSetting::Http2Off` or
  `Http2Unsupported`. Its comment says that no listener here can get there.
- `Acceptor::accept_http2` offers HTTP/2 without knowing the driver, and relies on the caller to put
  the `Info` into `ContextInfo::tls`. If that is forgotten the stream passes for cleartext.
- `tls::Protocol` here and `transport::Protocol` in `straumr-http` are two enums with two copies of the
  ALPN mapping and of "nothing selected means HTTP/1.1". An unknown selection is
  `InvalidSetting::UnknownProtocol`, `InvalidInput`, here, and `TransportFailure::UnexpectedAlpn`,
  `InvalidData`, there. The peer or the configuration is to blame depending on the crate.

Owner: one `HttpProtocol` in `straumr-http-core` with `alpn()` and `from_alpn()`, used by both sides.
And let the offer be a value that comes back from the handshake: `Acceptor` takes the driver's
capability and returns a stream typed with what was agreed, so `drive` receives `Http1`, `Http2` or
`Cleartext` and has nothing to check.

### 3.6 May this response hand the connection over?

`Driver::send` (refuses every one), `stub::Reply::reply` (`self.hand_off ==
conn.would_hand_off(..)`), and `answer` in `web/drive.rs` (`tunnel`, `unread`, `takes`). Each
combines `ServerConn::would_hand_off` with its own means and makes `HandoffRefused` itself. The
callback driver and the stub could go through one `Exchange::handoff(conn, status, offered)`, with the
web driver's extra condition on unread input made explicit there. That a tunnel must not begin behind
unread input holds for every driver.

### 3.7 Is the stub satisfied?

`Counts::verified` tests `incomplete == 0 && unmatched == 0 && remaining.iter().all(0)`.
`Finished::check` tests `incomplete != 0 || unmatched != 0 || outstanding_rules != 0` on a
`Verification`. They agree now. The first answers `Stub::verified()`, the second decides whether the
drop panics, so a new condition in one of them would let a test pass that says it is not verified.
Put `Verification::is_satisfied()` there and use it for both.

The stub also builds a `DeliveryFailure` in two ways: `DeliveryFailure::report`, which sends the
diagnostic, and a literal in `PendingReply::send`, which does not because `Stub::start_on` reports the
returned error later. Separate `of(phase, &Failed)` from `report`.

### 3.8 What does an upload that fails mean, and who counts its time?

"Is the upload's total over" is asked in `UploadPump::poll`, `UploadPump::need`, `Driver::collect`
(see 1.5) and `UploadState::{open, delivered}` through `is_late`. The first two are one answer checked
twice. The third contradicts them in a corner. The fourth is a separate clock and deadline pair in
`UploadState::total`, given the same values by the caller.

There are three HTTP/1.1 upload loops over the same `UploadPump`: `Driver::collect`, `Upload::run` in
`web/drive.rs`, and `Upload::{read, arrived, wait}` in `web/blocking.rs`. `ReadOrigin` and
`ReadFailure` were a good step, since all three now classify a failed read in one place. The order of
"time, then parse, then deliver" is still each loop's own.

### 3.9 Smaller ones

- "A failed operation that can be made again": `matches!(kind, WouldBlock | Interrupted)` is written
  out in `Conn::blame`, `Conn::note`, `Wire::await_signer`, and in `straumr-ws` in `blocking.rs` and
  `driver/teardown.rs`. `straumr_time::lasting` is its complement. Export `is_transient` beside it.
- Rounding a duration up to milliseconds with a minimum of one: `TcpOptions::effective_user_timeout`
  and `Keepalive::new`, with the same expression. See 4.6.
- `method_name` in `stub.rs` lists the registered methods by hand. `straumr-http-core/src/method.rs`
  owns that list, in a macro that says it also determines `Allow`. Offer `Method`'s registered name
  from there. A new method would otherwise show as "extension" only in the stub.
- `NO_CAPACITY` is the named owner of 503, and `Reply::late` in `web/reply.rs` writes
  `SERVICE_UNAVAILABLE` directly. That may be a different fact, a request out of time, but then it
  deserves its own name.
- `BodyFormat { Json, Form, Multipart }` and `Format { Json, Form, Multipart, Query, Path }` in
  `failure.rs` are two enums for "what it was read as", the first a subset of the second.

---

## 4. Structure

### 4.1 The core depends on `web` (S1)

Lines with a `feature = "web"` gate in modules that are meant to be below the web layer:

| Module | Gates |
|---|---|
| `failure.rs` | 56 |
| `events.rs` | 27 |
| `blocking/listener.rs` | 21 |
| `blocking/transport.rs` | 19 |
| `exchange.rs` | 18, one of them on all of `UploadState` |
| `threads.rs`, `locks.rs` | 17 each |
| `exchange/upload.rs`, `tls/stream.rs` | 10 each |

They are more than conditional compilation. The core names web types: `crate::web::outbox::Outbox` in
`blocking/transport.rs` and `tls/stream.rs`, `web::quiet::Patience`, `web::OnDisconnect`,
`web::ahead::Ahead` and `web::Config` in `blocking/transport.rs`, `web::Refusal` in `events.rs`,
`web::Http2` in `exchange.rs`, and about fifteen error types in the `ours!` table of `failure.rs`. So
neither layer can be read, tested or changed alone, and a build without `web` is a different program
from the one that is mostly tested.

What to move:

1. **`blocking::transport::Socket<S>`** and its `impl Socket<Transport>`, about 170 lines, is the web
   drivers' wire. It is gated on `web` as a whole. It shares its name with the public
   `blocking::Socket`, and `web/drive.rs` and `web/blocking.rs` import the private one. Move it to
   `web/` and call it `Link`, which is what `web/blocking.rs` calls its variables.
2. **`exchange::UploadState`** with `Writing`, `Reading`, `UploadFailure`, `Waiting` and `UploadFlow`,
   and its unit tests, is some 700 of the 1170 lines of `exchange.rs`, and all of it is `web` only.
   It is also several things in one: the flow of an upload, the loss of the exchange, the workers of
   the *reply*, and whether a refusal was told. `Whose::exchange` carries it under yet another name.
   Move it to `web/exchange/` and split it: `UploadFlow`, `Loss` with its readers, and a `once` for the
   refusal.
3. **Queued output.** The outbox of a parked session is known in three places: `Transport::Queued`,
   `tls::stream::Wire::outbox`, and the `outbox` field of `web::blocking::Stream`. `Wire` branches on it
   in `read`, `write`, `flush` and `shut`, and `Channel::try_read` once more. The seam is "where do
   output bytes go". Give the core a small trait, `Outlet { push, check, finish, now }`, with the bare
   socket as one implementation and the outbox as the web's. `Transport` then loses a variant and
   `Wire` its branches.
4. **Body error vocabulary.** `BodyError`, `ContentError`, `FieldError`, `BodyFormat`, `Format`,
   `DeclarationError`, `JsonPosition`, `MultipartLimit` and `MultipartProblem` are compiled and
   exported without `web`, where the callback server can produce `Timeout`, `TooLarge`, `Peer` and `Io`
   alone. A callback user has to handle multipart limits. Give the core `CollectError` with what
   collection can say, and let `web::BodyError` wrap it.
5. **`ours!`** in `failure.rs`. A central list is right for `Debug` that must quote nobody, but the
   core should hold its own list and take the web's as a second one, the way `known` already composes
   `straumr_http_core::known` and `straumr_tls::known`.

In the end state `web` is a crate, `straumr-server` the core below it with admission, transports,
callback server and TLS, and the stub a user of that core. I would go that far: the features `json`, `form`,
`multipart`, `extract`, `files` and `compression` all belong to the upper half already, and a crate
edge is the only thing that keeps the direction. Until then a source check that core modules do not
name `crate::web` would stop it from growing.

### 4.2 A connection with a server and one without (S2)

`Conn` in `blocking/transport.rs` serves both, and says so in its field comments: `stop` is "what
stops a connection without a slot", `head` is "whether such a connection reads a head", and `phase`
and `whose` are copies of what the `Slot` has. `heeds_stop`, `stopping`, `late`, `read` and
`Closing::leave_place` each ask `slot()` first. The Tokio driver solves the same problem the other way: `Seat::alone` makes a
whole `Hall` for one connection without a server, so everything above is uniform.

That is one concept with two implementations, and the callback driver is left with a third state:
`blocking::serve_connection` has no way to be stopped at all. `ConnectionInfo` has no `stop`, whereas
`web::ContextInfo` does, and `TransportConfig::read_slice` documents "a stop of your own on a
connection that you drive yourself".

Make it a type that owns the place, the stop, the phase and the identity:

```rust
enum Tenure { Seated(Arc<Slot>), Own { stop: StopToken, stage: Cell<Stage>, phase: Cell<Phase>, whose: Whose } }
```

with `begin_head`, `claim`, `idle`, `resume`, `called_back`, `close` and `phase` on it. `Conn` is then
clocks, budgets and I/O. `Life` is already half of this. Or follow Tokio and give every standalone
connection a hall of its own. Either is better than both. `ConnectionInfo` gets its `stop` in passing.

`PhaseLock` can become an atomic. It guards one `Copy` enum that is only ever set and read whole.

### 4.3 `lib.rs` is the configuration module

`lib.rs` holds `TransportConfig`, `ExchangeConfig`, `Admission`, `HeadTimeouts`, `TcpOptions`,
`UserTimeout`, `Peer`, `DrainReport`, the application of socket options, the arithmetic of the TCP user
timeout, four unit tests and `invalid_response`. Move the settings to `config.rs` beside
`setting.rs`, `Peer` to the identity of 2.2, `DrainReport` to `admission/hall.rs`, which makes it,
and `invalid_response` to `exchange.rs`.

### 4.4 Settings that do not apply (T4)

`Admission` is "shared by the blocking and Tokio listeners", but the Tokio loop reads neither
`listener_poll_retry` nor `worker_retry`. `web::blocking::Server` has `poll_retry` as a field of its
own beside it, and `worker_idle_timeout` is in `blocking::Config` for one server and on the server
struct for the other two. A setting that is accepted and ignored is worse than one that is missing.
Split `Admission` into what admission is (`max_connections`, `max_pending`, the times, `head_grace`,
`drain_timeout`) and `HostRetries`, which each server exposes as far as it has the thing that is retried.

`blocking::Config::cancel_on_disconnect` is valid for one of three entry points, and only without
keep-alive. Hence `Mode { ContextListener, SimpleListener, Standalone }`, `Config::validate_for`,
`simple()`, and two `InvalidSetting` variants. `Server::bind` accepts such a configuration, and
`Server::serve` refuses it after the port is bound. Make it an argument of the entry point that can use it:
`serve_with_context(Monitoring::…, handler)`, or a `ContextServer` that has the field and no
keep-alive. All of `Mode` goes.

### 4.5 `Endpoint` should not know about TLS

`Endpoint::Tcp(Arc<TcpStream>, Security)` clones the whole `Acceptor` handle into every endpoint, and
every endpoint into the registry, the slot, the transport, the poller and `Taken`. It is used for one
decision, which side to shut when a reader is woken (`Security::wake`), and once for the handshake.
Everywhere else `Security::Plain` is a filler, in production code once and in about ten tests. The
accept loop should give `Accepted { endpoint, security }`, and the registry `Entry` should hold a
`WakeBy::{ Both, ReadSide, Steps }` computed when the slot is made. `Endpoint` is then a socket.

`endpoint.rs` as a file does four jobs: the sockets, how a listener accepts (`Source`), how a thread
is woken (`Bell`, `WakeError`, the Winsock pair), and what to shut (`interrupt`, `Security`). `Bell` is
used by the accept loop, the handler wait and the web poller. It belongs in a module of its own, or in
`straumr-time` next to `Timer`, whose waker it is.

### 4.6 Types owned by the wrong crate

- **TCP user timeout.** `UserTimeout` and `effective_user_timeout` sit in this crate's `lib.rs`, while
  `Keepalive`, the sibling with the same rounding, capping and "MAX inherits", is in
  `straumr_time::tcp`, and `OptionName::UserTimeout` is there as well. Move it, with one function for
  the rounding.
- **Loading an identity.** `tls::Identity` wraps `straumr_tls::tls::Identity` and adds PEM reading, PEM
  writing and self-signing. `IdentityField` is `IdentityProblem` over again with `PrivateKey` added.
  Nothing in it is about servers, and a client with a certificate needs the same `from_pem`: the unit test
  `the_chain_of_a_client_is_kept_once` builds the *client's* identity with the server's type. Move
  them into `straumr-tls`, with `IdentityProblem` extended, and drop the wrapper.
- **`ServerPhase::waits`**, see 3.3, from `straumr-diagnostics` to here.
- **`admission::Position`, `ListenerNumbers`** are right where they are.

### 4.7 Events are written three times

Each `ListenerEvent` variant exists as the variant, as an arm of a hand-written `Debug` of about 150
lines, and as an arm of `diagnostic()` into `straumr_diagnostics::Event`. `Debug` is by hand only
because an `io::Error` must not be shown as it is. A field type `Quiet(io::Error)`, whose `Debug` is
`shown`, makes it a derive, and makes it impossible to add a variant that leaks. With `ConnectionRef`
from 2.2 the mapping to diagnostics is mostly field moves. The structured facts could then be one
type: a `ListenerEvent` that *contains* a diagnostics event and adds what only the local channel may
have, the peer's address and the error.

### 4.8 The blocking driver and the web driver interpret `Exchange` twice

`Driver::drive_with` and `http1` in `web/drive.rs` are both a loop over `Exchange::poll` with the same
arms in the same order: read with `capacity`, note `idle_since`, take the place back, feed, `resumed`,
`after_read`, `decide`, `before_reply`, `finish`. Every rule about what is judged first is a
comment in both. `Closing` in `blocking/transport.rs` shows that a blocking stream can run an async
state machine whose calls are never pending. The same trick would let the callback server and the
stub be a `Wire` with a collecting handler over the web driver's loop, once that loop has moved below
`web` as `exchange::drive`. What is left of `blocking.rs` is `Decision`, `Context`, collection and
`Final`. This is the largest rewrite proposed here, and it removes 1.5, 3.6 and most of 3.8 by
construction. If that is too much at once, a sans-IO `Exchange::next(..) -> Need` that also covers idle
and resume gives most of it.

### 4.9 Hooks and locks between the blocking server and the poller

`Blocking` has `on_stop` and `on_evict`, each a lock around an `Option<Arc<dyn Fn>>`, set by
`web::blocking::Server::serve` after the `Hall` exists, because `Events` is made in `Server::new` and
the poller later. The `Hall` itself has the same late binding: `OnceLock` clock, `configure` that may
run once, `Stop::BeforeStart`, defaults for `drain` and `grace` until then, and `expect("configured
before admission")`. All of it exists so that a handle can be given out before serving. A handle that
holds a `StopSource` and a `OnceLock<Arc<Hall>>` lets the hall be built complete, with its driver, hooks,
clock and budgets, at the moment of serving. `Stop::BeforeStart` then is "the source was marked before
there was a hall", and the drop guard of 1.2 has a natural home.

### 4.10 Names that collide

These cost a reader more than they look, and the code already works around them:

- `Driver`: the trait in `admission/hall.rs` and the struct in `blocking.rs`. `listener.rs` imports the
  trait as `Reaches`.
- `Place`: in `admission.rs`, `goodbye.rs`, `stop.rs` and `web/concurrency.rs`, with four meanings.
- `Security`: `straumr_diagnostics::ServerSecurity as Security` and `blocking::endpoint::Security`.
- `Connections`: the public counters in `events.rs` and the registry view in `listener.rs`.
- `Counts`: in `events.rs` and `stub.rs`. `Upload`: in `web/drive.rs` and `web/blocking.rs`.
- `Socket`: public in `endpoint.rs`, private in `transport.rs`, and a trait in `straumr-time`.
- `Reason`: `hall::Reason`, and `AdmissionRejection as Reason` in `door.rs`.

### 4.11 Tests

- `tests/conformance.rs` is the most valuable test of the crate: one table over eight drivers. It is
  also what holds together the duplicated decisions of chapter 3. Each of those that gets one owner
  makes a group of rows a check of that owner.
- The directories mirror how binaries were merged rather than the design. `tests/suite/failures.rs`
  pulls its parts from `tests/failures/` and `suite/threads.rs` from `tests/threads/` by `#[path]`,
  while `suite/stub.rs` nests in `suite/stub/`. `tests/tls.rs` is a binary with three `#[path]`
  modules. Move the parts below their parents and every `#[path]` but those to `support/` can go.
- `tests/suite/threads.rs` has little to do with `threads.rs`, whose tests are in `src/threads/tests.rs`.
  It is the suite of `web::blocking::Server`: handlers, listeners, drain, producers, compression.
- `suite/making_room.rs` and `tests/tls.rs` do run the callback server beside the two web servers, but
  the files are gated on `web`, `tls` and `tokio` together. In a build without `web`, which 4.1 calls a
  different program, neither eviction nor TLS of the callback server has an integration test.
- `src/blocking/tests.rs`, `tests/suite/blocking.rs`, `suite/failures.rs`, `tests/conformance.rs` and
  `tests/tls.rs` each define scripted `blocking::Stream`s with the same four methods. One scripted
  stream in a support module would do, and would follow a change of the trait (2.4) once.

---

## 5. What I would keep

- `Hall`, `Places` and `Term`: one lock, one order of telling, and `ExpiryPending` for the one case
  where the finder cannot tell the others. The proof-like comments on `Places::evict` match the tests.
- `Door` as the only place that admits, with `fresh` held across foreign code so that a panic cannot
  lose a peer.
- `Closes` with `goodbye::close`. It is the model for 4.8.
- `Failed` without a `From<io::Error>`, so every site has to say whose failure it was.
- `Exchange::decide`, which puts "parse error first, then claim, then time" in one tested function.
- `ReplySender`/`ReplyReceiver` and `stop.rs`: small, no foreign code under a lock, and tested for it.
- `Acceptor`'s compare-and-publish on `Arc` identity, which makes an old snapshot detectable.

## 6. A possible order

1. The behaviour fixes: 1.1, 1.2, 1.3, 1.4, 1.5. Each is local.
2. Cheap types: `NonZeroDuration` for `accept_retry`, `ConnectionId` and `ListenerNumber`,
   `HeadFailure::{Idle, Late}`, `DrainReport`, a `Debug`-safe error field in the events.
3. Moves without a change in behaviour: `Socket<S>` and `UploadState` to `web/`, settings out of
   `lib.rs`, `UserTimeout` and `Identity` to their crates, `Security` out of `Endpoint`.
4. `Tenure` (4.2) and the typed `Halt` (2.1). Do these before the next step, since both shrink what has to
   be unified.
5. One exchange loop below both drivers (4.8), and then the crate edge between core and web (4.1).
