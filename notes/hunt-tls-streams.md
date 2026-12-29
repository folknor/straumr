# Design reading: `tls-streams`

Scope: `crates/straumr-tls`: `src/stream.rs`, `src/stream/`, `src/connector.rs`, `src/connector/`,
`src/locks.rs`, `examples/`, and the driver, openssl, probe, diagnostics, alloc and ureq tests. I
followed questions into `src/tls/connection/mod.rs`, `src/tls/limits.rs`, `src/tls/error.rs`,
`straumr-time`, `straumr-server`, `straumr-http`, `straumr-proxy` and `straumr-ws`.

Everything here comes from reading. Nothing was built or run, so failure scenarios are derived from
the code and not reproduced. I read the driver sources in full. Of the tests I read the shared
fixtures and several modules in full, and the rest by test name and signature.

## Overall

The core idea is good and should be kept: the ordering rules exist once (`stream/drive.rs`), behind
the `Port` trait, for the blocking and both asynchronous drivers. The first failure of a direction is
latched once (`Latch`), and `Failure` separates TLS, transport and panic. I found no wrong accept and
no path that turns truncation into a clean end.

What is wrong sits at the edges of that core:

1. The blocking verifier runs inside `Connection::feed`, so the async driver ships the whole session to
   another thread for every piece of handshake input. Most of `crew.rs` exists because of this.
2. Two process limits have the same number (1024) and count different things. The documented typed
   refusal can be pre-empted by an untyped one. This looks like a real defect.
3. Typed outcomes exist inside (`Stop`, `Failure`) and are flattened to `io::Error`. Server, proxy,
   HTTP and ureq code each rebuild them, and already disagree in at least one case.
4. The ureq connector is an HTTP-client adapter inside the TLS crate.

| # | Finding | Kind | Weight |
|---|---|---|---|
| 1 | Worker cap equals verifier cap, and signer waits share it | defect, decision | high |
| 2 | Verification should be a step of the engine, like signing | structure | high |
| 3 | Loss of a worker is reported as a transport failure | defect, type | high |
| 4 | "Whose failure is it" is decided in many places from `io::Error` | type, decision | high |
| 5 | "May be resumed" and "wants room" are decoded from error kinds | type, decision | high |
| 6 | Asynchronous streams cannot request a key update | gap | medium |
| 7 | Direction state is spread over five fields | type | medium |
| 8 | Handoff copies fields by hand, and its two forms disagree | decision | medium |
| 9 | What a timeout means for a stream that is over | decision | medium |
| 10 | "End before the answer" has a default that production code reverses | decision | medium |
| 11 | What `NotConnected` means on shutdown | decision | medium |
| 12 | Waiting for a signer and a peer is written per driver | decision | medium |
| 13 | Poll budgets | type, decision | medium |
| 14 | ureq connector: crate, routing, roles, stages | structure, type | medium |
| 15 | Module layout, driver limits, feature gates | structure | medium |
| 16 | Tests | structure | medium |
| 17 | Smaller observations | mixed | low |

---

## 1. Two caps of 1024 that count different things

`tls/limits.rs`, module `scheduling`, has `VERIFIER_THREADS = 1024` and `CREW_THREADS = 1024`.

- `Checks` in `stream/crew.rs` counts certificate checks and refuses with `VerifierLimit::AtOnce`,
  a diagnostic event and a counter in `VerifierStats`.
- `Crew` in `stream/crew/workers.rs` counts live threads: verifier jobs, waits for a signer's
  descriptor (`wait_ready`), jobs still inside their wake, and idle threads. It refuses with
  `io::Error::other("TLS worker capacity exhausted")`.

As soon as one signer wait holds a thread, 1024 checks no longer fit. `Reserved::under` then takes
the check's place successfully and fails in `CREW.reserve()`. The consequences:

- The error is `VerifierUnavailable` with an anonymous `io::Error` as its source. The documentation of
  `VerifierLimit` and of `new_async` promises a `VerifierLimit` as the source.
- No `TlsVerifierLimitReached` event is reported, and `VerifierStats::refused_at_once` does not move.
  An operator sees `taken` below `at_once_limit` and no refusals, while handshakes fail.
- Signer waits can starve verification of the whole process, and the reverse. A server with a slow
  descriptor-based HSM holds one thread for each waiting handshake. At 1024 of them no blocking
  verifier gets a thread. The reservation of signer waits has no share, no typed limit, no counter.
- A signer wait that finds no thread goes through `signer_lost` and becomes `Error::SignerFailed`,
  shown as "the handshake signer did not sign". The signer did nothing wrong.

There is a narrower form without any signer: `Promise::keep` frees the check's place before the wake,
but the thread returns to the idle list only after the wake (`Crew::serve`). At exactly the cap a new
check can get a place and no thread.

`limits.rs` asserts `ABANDONED_VERIFIER_THREADS < VERIFIER_THREADS`, but nothing relates
`VERIFIER_THREADS` to `CREW_THREADS`.

**Move.** One owner for admission. A `Crew` that admits by a typed purpose, `Purpose::{Check, SignerWait}`,
with a share for each, one lock, and one typed refusal:

```rust
enum WorkerRefusal { ChecksAbandoned, ChecksAtOnce, SignerWaits, Threads, Start(io::Error) }
```

The event, the statistics and the error all derive from that value. Better still, make descriptor
waits need no threads (see 2 and 12), and only one kind of work remains.

The numbers 64 and 1024 are also written in prose in `crew.rs`, in `tokio_io.rs` and elsewhere, and held
in step by tests that `include_str!` source files (`a_limit_has_the_numbers_it_says`, and
`published_limits_match_the_engines` in `tls/limits.rs`). `VerifierStats` already publishes both limits.
Refer to its fields and delete the prose copies and those assertions.

## 2. Verification should be a step, like signing (the big rewrite)

Signing is modelled properly: `Connection::drive` returns `Step::WantSigner`, the operation is an
object, and the session stays with the driver. Verification is modelled as "`feed` may block":
`CertificateVerifier::verify` is called synchronously deep in the engine
(`run_certificate_verifier` in `tls/conn/peer/evaluate.rs`), and `Connection::verifier_blocks` is a
bool fixed at construction.

Since nobody outside can tell which input leads to the verifier, `take_in_async` in
`stream/asynchronous/handshake.rs` moves the whole `Connection` to another thread for every non-empty
input until the handshake is complete. The comment on `Checks` says this openly. The results:

- One thread round trip for each read during the handshake. A peer that sends a byte at a time costs
  a handoff for each byte. The step budget limits these per poll, not in total.
- Admission is charged for input that never reaches a verifier, so an unrelated ServerHello can be
  refused with `VerifierUnavailable`.
- An abandoned handshake leaves its complete session, with its handshake secrets, on a hung thread
  for as long as the verifier hangs. The job closure owns the `Connection`.
- While a check runs the driver cannot hear the peer leave, send anything or tell the peer anything.
- The blocking driver has none of this. A blocking verifier there runs in place, past any deadline,
  while a signer has `new_awaiting` to end the wait.

**Move.** Add a verification step. The engine stops when the evidence is complete and hands out an owned
`VerificationJob` (chain, staples, name, time, judgement id). The driver runs it wherever it wants
and returns a sealed `Verdict` that only the job can create, bound to this session:

```rust
Step::WantVerifier(VerificationJob)          // Send + 'static, no traffic secrets
conn.provide_verdict(verdict)                // Verdict is minted only by VerificationJob::run
```

What must hold for safety: the engine opens no further epoch and reports no completion before the
verdict is there; a job dropped or panicked is `VerifierUnavailable`, never acceptance; a verdict of
another session is refused; `judge_server` and `judge_client` stay the only place where the built-in
checks and the callback are combined; both keep one clock reading. The type of `Verdict` carries most
of that.

With it `take_in_async`, the `Completed` struct, `Connection::verifier_blocks`, the `blocks` field,
and the "any such piece can be refused" caveat go away. The limit counts checks and nothing else.
Blocking and async drivers share one concept, "external work is outstanding", with
`signer | verifier` as its two kinds, and `new_awaiting` can bound both. The engine side belongs to the
reader of `src/tls/`; the need for it is visible only from here.

## 3. Failures of the worker are reported as the transport's

`Awaited::wait` in `stream/reactorless.rs` returns `io::Error::other("TLS worker ended without a result")`
and `"TLS worker result already taken"`. `take_in_async` passes that on with `?`, so an async
constructor returns a bare `io::Error`. `StreamFailure::of` classifies by exclusion: whatever is not
TLS, `Closed` or `Panicked` is `Transport`. So:

- `failure_cause` says `TlsCause::Transport(Other)`, and so `straumr_http::error::TlsFailure::new`
  reports a transport cause for an internal fault of this process.
- `straumr-proxy` had to work around it. `Heard` in `connector/proxy_tls.rs` wraps every socket error
  in its own marker `Wire`, and its comment gives the reason: the TLS driver has work of its own that
  can fail, "a worker thread, the engine". Its test treats an unmarked "failed to spawn a thread" error as
  `ProxyTlsFault::Handshake`. The same value is `Transport` to `StreamFailure::of`. That is an
  existing disagreement about the same error.

It is rare (the job has to be lost before it publishes), but it is exactly the case where a retry
policy must not conclude that a route is down.

Also reported as prose: `"missing signer deadline"` in `wait_for_signer`, for a state that
`Deadline::at` rules out. An API of `straumr_time::Arm` that takes an `Instant` would remove the branch.

**Move.** A typed `WorkerFailure` in the TLS error, class `Local`. With 4 the constructor cannot leak a bare
error at all.

## 4. Whose failure is it: one question, many decoders

Constructors return the transport's own error unwrapped (`never_opened`, `into_original`). Open streams
return it wrapped in `TransportError`, except for errors with an OS code (`Failure::System`), which come
bare. `unmistaken` wraps only when the error could be mistaken. So evidence of origin is sometimes there
and sometimes absent, and a reader has to know which call an error came from.

Sites that answer "TLS, transport, truncated or local":

- `StreamFailure::of`, `failure_cause`, `transport_error` (`stream/failure.rs`)
- `UreqReport::walk` (`connector/failure.rs`): `Truncated` is a connection failure, the rest by class
- `FailureCause::wire`, `stands` (`straumr-server/src/failure.rs`), `said` (`straumr-server/src/time.rs`),
  `hooked` (`straumr-server/src/web/runtime.rs`)
- `TlsFailure::new`, `Error::broken` (`straumr-http/src/error.rs`)
- `fault` (`straumr-proxy/src/connector/proxy_tls.rs`), `broken` (`connector/leg.rs`), `connector/report.rs`

`Truncated` shows the drift risk best. It is a TLS error by type, class `Truncated` in diagnostics,
`Connection` for ureq, `Transport` for the server and for both proxy sites, `TlsCause::Tls(Truncated)` for
`failure_cause`, and `ErrorKind::Truncated` for HTTP by `io::ErrorKind`. Each choice is defensible. That
`== Error::Truncated` is spelled out separately at each site is the problem.

**Move.**

- Constructors are not bound by `Read`/`Write` and can return a typed error:

  ```rust
  enum HandshakeFailure<W = Infallible> {
      Tls(tls::Error),            // includes alerts and refusals
      Ended,                      // EOF without close_notify
      Transport(io::Error),       // exactly as the transport said it
      Local(WorkerFailure),
      Wait(W),                    // the caller's own reason, from new_awaiting
  }
  ```

  `W` matters. Today an error from the `wait` callback of `new_awaiting` goes through `not_heard` and is
  latched as if the transport had said it. The server puts a `WireTimeout` payload in and takes it out
  again (`handshake_error`). It could return its own type.
- For the `Read`/`Write` surface keep `io::Error`, but give it one private payload that always records the
  origin, OS codes included, and one public decoder: `StreamFailure { Closed, EarlierPanic, Ended,
  Tls, Transport, Local }` with "unmarked, not from a stream" as its own answer. `raw_os_error` would then
  be reached through the decoder. That is a visible change and worth it.
- `straumr-proxy`'s `Wire` marker can then go, and so can its copy of the text "the connection under TLS
  failed", of which there are three.

## 5. "May go on" and "what for" are read from error kinds

Inside, `Stop::Later(halt)` and `Stop::Failed(error)` say exactly whether a call can be made again.
`settle` in `stream/blocking.rs` erases that. Outside, it is rebuilt from `WouldBlock`, `TimedOut`,
`is_deferred` and `output_owed()`, whose own documentation says it can mislead over nested TLS.

- `Channel::at_once` in `straumr-server/src/tls/stream.rs` turns `WouldBlock` back into
  `(Option<T>, bool)`, where the bool means "for want of room". The bool then becomes poll flags.
- `Channel::read_at_once` calls `read_past_output`, flushes, and reads again, and matches kinds three
  times to work out which of two facts to report.
- `Channel::finish`, `finish_at_once` and `try_read` each decide again that `WouldBlock` means later.
  `finish` knows only `WouldBlock`; `finish_at_once` also knows `is_deferred`. A deferred close
  through `finish` goes to `end_socket`, which shuts the socket. I could not show that a deferral can
  reach that `Wire`, which does its own waiting, but the two answers differ and nothing keeps them safe.
- `connector/bridge.rs`: `Wire::read` re-encodes a ureq timeout as kind `TimedOut` so that TLS takes it for
  resumable, `Wire::write` applies `lasting` so that it does not, and `reported` decodes both.

**Move.** Expose the typed outcome next to the `Read`/`Write` impls:

```rust
enum Attempt<T> { Done(T), Later { needs: Needs, said: io::Error } }  // Needs::{Input, Room, Both, Retry}
fn try_read(&mut self, buf) -> Result<Attempt<Read>, StreamError>;     // Read::{Data(NonZeroUsize), End}
```

`Read` and `Write` become the lossy projections. The server's bool and `probe`/`restless` flags shrink,
since "nothing may wait" becomes a parameter of the call. This also removes in-band meaning in
`read_plain`, which today says "0 without a call of `put` is the end".

If the driver core is rewritten anyway, go one step further. `Port` has twelve items, and several are
no-ops in one of its two implementations (`no_room`, `may_wait`, `turn`, `news_of_loss`, `last_words`), with
`P::BLOCKS` tested in `read_plain` and `exchange`. This is a sans-IO core written inside out. A pump that
emits operations (`Write(&[u8])`, `Flush`, `Read(max)`, `CloseTransport`, `Deliver`, `End`, `Fail`) and takes
typed results would make the rules a testable state machine, leave the drivers thin, and let the ureq
bridge and the server's channel drive it directly. The payoff is real, but the ordering subtleties in
`read_plain` are well tested today and must be carried over one by one. Do 4, 5 (the types) and 7 first.

## 6. No key update on asynchronous streams

`request_key_update` is in `impl<S: Read + Write> TlsStream<S>` (`stream/blocking.rs`). There is no tokio or
futures-io form, and `connection()` gives only `&Connection`. An application with a long-lived async
stream cannot rekey on its own policy without taking the stream apart. `submit` is already generic
over `Port`, so a `poll_request_key_update` on the writer's side needs only `attend`.

Similarly blocking-only: a caller-supplied wait for the signer (see 12).

## 7. State of the directions

`TlsStream` holds `input: Latch`, `output: Latch`, `goodbye`, `read_phase`, `ending` and `flush_owed`.
The product allows states that cannot occur, such as `ReadPhase::Answering` with `Goodbye::Unsaid`, or
`Ending::Closed` with an unsaid goodbye. `state.rs` derives `read_status`, `write_status`, `Status` (with
bools `received` and `sent`), `writes_open`, `lost_output` and `output_owed` from subsets of them, and
`Status::forget` decides from those when secrets go. That last one is a security decision and rests on
five fields being in step.

`Goodbye::Said` also mirrors `Connection::said_goodbye()`. `say_goodbye` sets it after
`conn.close()` returns `Ok`, and `close` returns `Ok` without queueing anything on a dead session. I found
no reachable case, because a TLS failure latches the output first. The copy is still unnecessary.

**Move.** One type for each direction:

```rust
enum Input  { Open, Ended { answer: Answer }, Failed(Failure) }
enum Output { Open, Finishing, Said, TransportClosing, TransportUnsure, Closed, Failed { why: Failure, after_goodbye: bool } }
```

Then `forget` is a match over the pair, "a goodbye that was not delivered is no loss" is a variant, and the
`Ending` state is no longer kept in `asynchronous/wake.rs`, a file about wakers.

State and behaviour are also separated by file: the struct with fourteen or so fields is in `stream.rs`,
and `drive.rs`, `state.rs`, `blocking.rs`, `asynchronous.rs`, `handshake.rs` and `wake.rs` all reach into
them through `use super::*`. There is no boundary to violate. Group the transport-independent part
(session, plaintext, wire queue, directions, quiet budget, search) into one private-field struct, with
`TlsStream<S> { io, core, waiters }`.

## 8. Handing a stream over

- `try_map_transport` builds a new stream with `start` and then copies `plain`, `offset`, `quiet`, `goodbye`,
  `read_phase`, `search` and `answer` by hand. A field added later is silently reset. With the struct of
  item 7 this is a move of `core`.
- "May this transport be handed over" is answered twice and differently. `try_map_transport` refuses once
  `ending != Open`, because the async shutdown of the transport has begun. `into_parts` checks only
  `transferable()` and hands out a transport that is half closed, or whose close is pending, without
  saying so. Tests pin the first rule (`handoff_refuses_pending_and_completed_transport_shutdown`) and
  none the second. Put the check into `transferable`, or return the state with the parts.
- If `convert` fails, the session, the unread plaintext and the transport are all gone. Return them
  in the error where the conversion gives the transport back.
- `Tunnel::leave` in `straumr-proxy/src/connector/tunnel.rs` uses `into_parts`, closes the session by hand and
  writes the alert itself, only to avoid waking a task. This is a missing operation:
  `TlsStream::into_goodbye(self) -> Option<(S, Vec<u8>)>`, which owns the rule that nothing follows a partial
  record.

## 9. What a timeout means for a stream that is over

`straumr_time::terminal_timeout` is the shared rule: `TimedOut` and `WouldBlock` become `ConnectionAborted`.
Two wrappers record it. `straumr_time::over` uses `Over`, found by `ended_by`. The TLS stream uses
`TransportError`, found by `transport_error`. The unit test `terminal_timeouts_keep_the_transport_cause`
compares the two, which holds two copies in step for the cases it tries.

Readers have to ask both, and one does not get it right for all inputs. `FailureCause::wire` looks at
`said.kind() == TimedOut || ended_by(said).is_some()`. For a TLS stream `said` is the original error under
`TransportError`. If the transport said `WouldBlock`, that is neither, and the cause is `Transport`. The
same `WouldBlock` through `over` is `Timeout`. It takes a transport that reports a final timeout as
`WouldBlock`, so it is an edge case, but it is the drift that two representations invite.

**Move.** `terminal_timeout` and the wrapper have one owner in `straumr-time`. `Failure::Below` stores the
result of `over`, or a typed `Ended::TimedOut(io::Error)`, and there is one question, `timed_out(&io::Error)`.

Next to it are other small policies on the same kinds: `lasting` (keeps `TimedOut`), `over` (does not),
`Blocking::output` (`TimedOut` is final), `Blocking::read` (`TimedOut` can be repeated). The difference
between the read and the write is deliberate and right. It deserves a named table in one place, since it is now
expressed as two `match error.kind()` arms that look like an accident.

## 10. The end before the answer

`TlsStream` waits by default until our answer to a TLS 1.2 close_notify is out before it gives the end.
`end_before_answer()` turns that off. In production code `TlsSession::open` (`straumr-http`) and the TLS
opening in `straumr-server/src/web/runtime.rs` both call it. `Acceptor::accept_async`, `accept_http2`,
`TlsSession::into_connection`, `web/drive.rs` and `transport/stream.rs` tell the reader in documentation
to do so. A forgotten call shows only with a TLS 1.2 peer that says goodbye and takes nothing more,
where a pooled or parked connection then looks alive.

The public `accept_async` returns a stream without it, and its own documentation says who needs it.

**Move.** Make the choice part of construction and impossible to forget, or reverse the default and
let whoever wants the wait ask for it. An `EndPolicy` argument also replaces the public setter plus the
internal chain `AsyncReadMode` / `BlockingReadMode` / `ReadMode` with its two `From` impls and an associated
type of `Port`.

A related decision made by callers: a session whose key is `SigningKey::External` can never be run by a
`TlsStream`. `straumr-http` and `straumr-server` each call `check_automatic_signing` beforehand, and any
other user learns it as `ManualSignatureRequired` in mid-handshake. If `TlsStream` took a
`DrivableConnection`, obtained from a configuration that passed the check, nobody could forget.

## 11. What `NotConnected` means when output is shut

The question is whether a shutdown that finds the peer already gone is a success.

| Site | Answer |
|---|---|
| `poll_end`, `straumr-tls/src/stream/asynchronous.rs` | success, after one more flush (`Ending::Unsure`) |
| `OutputEnd::poll`, `straumr-ws/src/driver/teardown.rs` | flush, then `NotConnected` if that does not finish |
| `shut_output`, `straumr-ws/src/blocking.rs` | success, no flush |
| `BlockingTunnel::close`, `straumr-proxy/src/connector/tunnel.rs` | success, also retries `Interrupted` |
| `WriteEnd::finish`, `straumr-server/src/goodbye.rs` | a separate outcome, the caller decides |
| `interrupt`, `straumr-server/src/blocking/endpoint.rs` | success |

These already differ in substance. The server considers "sent" and "peer had gone" different, since the
end of a reply without a length depends on it. Over async TLS that information does not reach it, because
`poll_end` returns `Ok`.

**Move.** The server's `WriteEnd { Sent, Disconnected }` is the right type. Put it into `straumr-time` beside
`TimedSocket::shutdown`, with the retry of `Interrupted`, and let the TLS stream report it.

## 12. Waiting for a signer beside the peer

Four sites decide how to wait: the closure in `TlsStream::new` (descriptor or sleep, never hears the peer),
`await_signer` in `stream/blocking.rs` (rules only), `Wire::await_signer` in `straumr-server/src/tls/stream.rs`
(polls socket and descriptor), and `wait_for_signer` with `await_signer_async` (a timer, or a thread
that polls in slices of `straumr_time::SAMPLE`).

- Only the server's version listens on a socket. A blocking client over a `TimedSocket` with a slow token does
  not notice that the peer left, though `new_awaiting` exists for that. `straumr-time` should offer a wait on
  "this socket or this descriptor", and `TlsStream::new` should use it where the transport can.
- The async driver spends a thread for each descriptor wait although the application has a reactor.
  `Readiness` is documented for use with `AsyncFd`, but the async constructors have no hook to pass such a
  wait in. `new_async_on` takes a clock and nothing else. Add the counterpart of `new_awaiting`. With tokio,
  register the descriptor by default and use the thread only where there is no reactor.
- `await_signer_async` reads without a `Port`, so it has its own handling of interruption, of the count and
  of failure. The comment gives the reason. With "external work is outstanding" as a state of the core
  (items 2 and 5) it would be the same path.

Types: `SignerInput` fills a `&mut Option<usize>` behind the caller's back, and the result `Awaited` is
returned separately. Returning one value, `Heard { peer: Option<Received>, signer: Option<..> }`, says it all
at once. The error of a wait is untyped there as well (item 4). `Awaited` is also the name of an internal
type in `reactorless.rs` and of a variant of `AsyncReadMode`: three meanings in one module tree, one public.

`SignerPause` belongs with `HandshakeSigner` in `tls/signer.rs`. The sans-IO documentation in `tls/` already
points up to it in the crate root.

## 13. Poll budgets

`READS`, `STEPS`, `WRITES`, `RETRIES` and `LOSS_POLLS` are all `usize = 32`, so any one could be passed for
another unnoticed. They are counted in five styles: `reads == READS`, `writes >= WRITES`, `taken == STEPS`
on an atomic, a countdown in `Again`, and `unheard <= LOSS_POLLS`. The handshake keeps `writes` in an atomic
of `Turn` and copies it into and out of `Polled` for each step.

The answer to "the budget is used up: who is woken and what is returned" is written twice in
`asynchronous.rs`, in `Polled::output` (too many interruptions) and in `Port::write` (too many writes): wake
both unless `Final`, return `Nothing` to a `Reader` and `PutOff` to others. They agree now, and a change to
one would not be noticed in the other.

**Move.** `Budget<Reads>` with `take() -> Option<()>`, one `fn exhausted(&self) -> Stop<Halt>`, and a `Turn`
that owns all budgets of a poll and is borrowed by `Polled`. The atomics are there only so that the future
is `Send`. A `Turn` that is owned by the future and passed by `&mut` would not need them.

## 14. The ureq connector

**Crate.** `connector.rs`, `connector/bridge.rs` and `connector/failure.rs` are an adapter for an HTTP client.
They pull ureq, SOCKS and proxy behaviour into the TLS crate, and depend on `ureq::unversioned`, which by its
name promises no stability. A new ureq release can so force a new release of the TLS crate for everybody.
Apart from this crate only two tests of `straumr-family-tests` use it (`family.rs`, `proxy_variables.rs`). It should be its own crate (`straumr-ureq`). Of the private API it
needs only: whether a configuration has an identity, what `ServerAuth` says for `Debug`,
`with_server_name`, and "may this stream be reused". The last is useful to every pool and is now hidden
behind `cfg(feature = "ureq")` from `RecordBuffers::input_drained` up to `TlsStream::reusable_client`. Make it
public as `is_quiescent()`.

**Whether a request needs TLS** is decided by `destination()` from the URI and by ureq's
`ConnectionDetails::needs_tls`. The comment says "keep this in step", and `ureq_destination_matches_the_transport`
checks three URLs. The resolver sees only a URI, so one use has to stay. `Connector::connect` and `Dialler`
have the details and can use ureq's answer, with an explicit error if the two differ. Now a difference in
one direction would pass a connection on without TLS.

**Role by pointer.** `NamedHosts::role` finds out whether a connection is to the proxy by comparing the address
of the resolver (`core::ptr::addr_eq`). `NamedHosts` also stores a `UreqRole`, and `resolve` uses that. So one
type has two answers about its role, and calling `role` on the origin's instance would return `Proxy`. If
ureq ever wraps or clones the resolver, every proxy failure silently becomes the origin's. If ureq offers no
place to carry the role, keep the trick in one named type, `ProxyMarker`, that has nothing but `is_marked`.

**Stage and failure.** `Marked { role, stage, failure }` allows a `ZeroBuffer` at stage `Dial`.
`From<Failure> for ureq::Error` contains a table from failure to stage, and the call sites give the stage
again. That conversion is used only by tests as far as I can find. Only `Failure::Stream` needs a stage.
Make it `Stream { during: Handshake | Read | Write | Flush, error }`, derive the others, and remove the `From`.

**Smaller.** `check_buffers` is called in `agent`, `Dialler` and `TlsConnector`; one `CheckedConfig` would do.
`Secure` wraps the stream in a `Lock` that nobody locks, only to be `Sync`; requiring `Sync` of `SignOp`, or an
`Exclusive<T>` type in `straumr-base`, says what is meant and ends the two "unranked" exceptions that
`locks.rs` has to mention. `UreqReport.depth: usize` counts marks, and callers cannot tell from it which
layer is which. A list of layers would.

## 15. Module layout

- **`crew.rs`, `crew/workers.rs`, `reactorless.rs`** are a general facility: run a blocking job on a thread,
  await it from any executor, contain panics, carry diagnostics. `straumr-http/src/offload.rs` has the same
  (`run`, `channel`, `Place`, lost-sender handling), and `straumr-proxy/src/work/aside.rs` a third form. Their
  admission policies differ for stated reasons: refuse, queue in order, or refuse with a deadline. The
  cell with one result and one waker need not differ, and "the worker was lost" is already reported three ways:
  `Other` with text, `BrokenPipe`, and `WorkerFailure::Stopped`. Move the promise and the thread handoff to
  one crate, parameterised by admission. `WorkerFailure` of the proxy is the best model for the error.
- **`Reactorless`** is a name for what the file is not. `promise.rs` would do.
- **Driver limits are in the engine.** `tls/limits.rs`, module `scheduling`, holds poll budgets, thread counts
  and idle times that only `stream/` uses. The engine has no executor and no threads. A test there even
  includes `../stream/asynchronous/tokio_io.rs`. Move them to `stream/limits.rs`. `MAX_QUIET_BYTES` and the
  compile-time relations between driver and engine bounds can be asserted from the driver's side.
- **`StreamStop { error, send: bool }`** is defined at the end of `tls/connection/mod.rs` and says what the driver
  should do with pending output. The bool should be `Pending::{Deliver, Abandon}`. `take_in_async` and both
  signer paths construct it by hand after `abort_with_alert(InternalError)`, so "local fault: tell the peer
  internal_error, then report" is written at each. One `Connection::fail_locally(error) -> StreamStop` would
  own it, and `Error::alert()` would choose the alert.
- **Feature gates.** `any(feature = "tokio", feature = "futures-io")` stands in more than fifty lines of the
  crate (12 in `stream.rs`, 7 in `drive.rs`, 13 in `tls/limits.rs`, 17 in `stream/tests.rs`). The async core
  needs neither crate, apart from the yield in `look_again`. Compile it always, or gate it by one internal
  `async` feature that both enable.
- **`stream.rs`** begins with over a hundred lines of rules about errors, retries and splitters. Much of that
  explains what the types do not say. Items 4, 5 and 10 should make a good part of it unnecessary.

## 16. Tests

- **`tests/drivers.rs` is not about drivers.** `drivers_reject_bad_name_and_dates`,
  `drivers_tell_certificate_failures_apart`, `drivers_tell_platform_failures_apart`, `drivers_tamper` and
  `drivers_excluded_configuration` use no `TlsStream` at all. They test certificate judgement, records and
  the group registry over a bare `Connection`. `drivers/http.rs` is a ureq test beside `ureq_projects.rs`. Split by
  subject, and let the ureq tests move with the connector.
- **The async handshake tests** are in `stream/tests/handshake_async.rs` but are mounted with `#[path]` below
  `sides.rs`, to inherit its `Wire` impls and wakers. `sides.rs` has over a thousand lines and covers wakers,
  budgets, closing, loss, handoff and Tokio's budget. Extract the async fixtures, then make the topics
  siblings: `wakers`, `budgets`, `closing`, `loss`, `handshake`. The blocking and async tests of one rule could then
  stand side by side, which is how the code is organised.
- **`Pipe`** in `stream/tests.rs` has some thirty fields, many of which exclude each other (`room`, `full`,
  `flushes`, `slow`, `void`, `broken`, `brittle`, `silence`, `ended`, `script`), and `script` indexes directions by
  `usize` constants. The `script` of `Cue`s is the better design and could absorb most of the others.
- **`support::identity(kind: &str)`** and the string parameters of `openssl.rs` (`suite`, `group`, `kind`, `scheme`)
  take any two in the wrong order. An enum `KeyKind` would be enough.
- **Sources of another crate** are compiled into tests by path: `straumr-crypto/src/test_util.rs` in `lib.rs`, and
  `straumr-crypto/src/fixture_drbg.rs` in `support/party.rs` and `pki.rs`. They belong in a test-support crate.
- **Not covered**, as far as I could find: that the process-wide verifier cap and the crew's cap interact as
  documented (item 1), since the unit tests of `Checks` use small limits of their own over the real crew;
  `into_parts` after an async shutdown (item 8); a constructor whose worker is lost (item 3).

## 17. Smaller observations

- **A cost for each read.** `receive` in `stream/drive.rs` zeroes a stack buffer of `DRIVER_READ_CHUNK`, some 16.6
  KiB, for every read of an open stream, and the engine copies what came into `RecordBuffers::inbuf`. A read
  of a few bytes pays the whole fill. Reading straight into spare room of the engine (`conn.read_room(max)`,
  then `commit(n)`) saves both. It also lets `Accepted` and `QuietBudget` be part of that commit. Worth a
  measurement with small records first.
- **Plaintext is freed and not wiped.** `hand_out` drops `plain` with `Vec::new()`, and `RecordBuffers::app_in`
  and `inbuf`, in which records are decrypted in place, are dropped the same way. I found no wiping in
  `conn/records.rs` or the drivers. If application data counts as secret, this is a gap: it can hold
  passwords and tokens. If it is deliberately outside the promise, the code should say so there.
- **Counts.** `Transfer::check` guards every count from a transport, which is good. Its error kind is
  `InvalidInput`, and it reaches the caller as something the transport said, by way of `Failure::terminal`. A
  transport that breaks its contract is a fault of its own kind.
- **`QuietBudget::room`** is at least 1 at the limit, to tell excess from the end. That is subtle, commented and
  tested. I note it only because a rewrite would lose it easily.
- **`Transfer::Read` for the ureq bridge:** `Wire::write` in `bridge.rs` can return 0 if ureq's output buffer is
  empty, which TLS then reports as `WriteZero`. `check_buffers` rules that out for ureq's configuration, not for
  a custom transport below, as the documentation of `agent` says. A typed failure here would be clearer.
- **`locks.rs`** is sound: three classes, and the one nesting (`Checks` under `Promised`) is what
  `Promise::keep` and `Awaited::drop` do.
- **`examples/https_get.rs`** is fine. There is no example of `TlsStream` itself, blocking or async, though it is
  the main type here.

## Checked and left alone

- The two adapters `tokio_io.rs` and `futures_impl.rs` repeat code but decide nothing.
- Blocking and async loops of the handshake look alike. They share `shake`, `told`, `unsigned` and `news`, and what
  differs is how each waits.
- Repeated `output.check()` in `drain`, `finish`, `submit` and `writable` is one latched answer confirmed again.
- `forget_if_over` is called from every transition and decides in one place.

## Order of work

1. Item 1, with a typed refusal, and item 3. They are small and fix wrong reports.
2. Items 4, 5 and 9 together: typed failures and outcomes, then delete the decoders in the crates above.
3. Items 7 and 8: the core struct and one type for each direction. Item 6 falls out of it.
4. Item 2: the verification step, with the owner of `src/tls/`. It removes most of what item 1 patches.
5. Item 14 as a crate move, with its tests. It is independent and can go at any time.
6. Items 10 to 13, 15 and 16 along the way.
