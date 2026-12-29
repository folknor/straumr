# Design reading: `http-transport`

Scope: `crates/straumr-http/src/{session.rs, session/, transport.rs, transport/, socket.rs, socket/, tls.rs, tls/}` and their tests. Followed outward into `error.rs`, `client/{pool,gate,dial,call,config,policy}.rs`, `offload.rs`, `clock.rs`, `straumr-time`, `straumr-proxy`, `straumr-ws`, `straumr-server`.

Everything here comes from reading code. Nothing was built or run. Where a consequence is inferred and not spelled out by the code, it says so. Paths without a crate are under `crates/straumr-http/src`.

## The short version

The individual pieces are careful. The weak spots are where one fact is worked out again by each party that needs it. In order of what I would act on:

1. **Two system resolvers judge the same failed lookup differently** (2.1). A temporary DNS failure is `Unreachable` for a dial and "nobody knows for now" for a PAC script. The first can mark a proxy as down, or let traffic go past a PAC script.
2. **Nobody checks that the transport for an `https` origin is protected** (1.1). A connector that returns `Transport::origin(plain_io, ..)` for `https` gets the request in clear text, under `SchemePolicy::HttpsOnly` too. The type already holds the fact that would catch it.
3. **"Load once, share the load under way" exists twice, with opposite failure rules** (2.2). `FirstTrust` in the proxy crate does what `tls/roots.rs` says must not happen.
4. **Which failure wins after a failed write is decided at seven sites in the session** (2.3), over nine loose fields that are really one state (1.2).
5. **`straumr-http` contains a second crate** (3.1): sockets, dialling, DNS, TLS policy and connectors. The proxy and WebSocket crates depend on an HTTP client crate to get them.
6. **`Engine` is two interfaces in one trait** (3.2). 12 of its 28 methods are implemented by HTTP/1 only, 7 by HTTP/2 only, and the generic session asks "am I serial?" in six places.
7. **The session should be sans-IO and is not** (3.3). The tests carry a hand-written copy of a pump step because of it.

Items 5 to 7 are rewrites, and I think they are the right move. Items 1 to 4 can be done before them.

---

## 1. Axes that should be types

### 1.1 Transport security is known, flattened, and never compared with the origin

`transport/stream.rs` has the right private type: `Security::{Hop(Hop), Origin(Option<HandshakeInfo>)}`. `Transport::into_parts` splits it into three loosely related public fields: `tls_peer: Option<TlsPeer>`, `origin_handshake: Option<HandshakeInfo>`, `plain: bool`. `session::spawn` then rebuilds a fourth, `opaque = !plain && tls_peer.is_none()`, and `Session::input_ended` tests `opaque || tls_peer.is_some()`, which is just `!plain` again.

Two consequences:

- **Unchecked contract.** `Target::connect` (`transport.rs`) is the one place every connection passes, and it only reports the handshake. Nothing in it, in `DialTicket::connected`, `session::spawn`, `H1Engine::begin_prepared` or `straumr-ws`'s `Dialer::establish` compares `target.origin.scheme()` with the security of what came back. For an `https` origin, `Hop::Plain` and `Hop::ProxyTls` are both wrong: neither authenticates the origin. The only visible trace is `Response::handshake == None`. Connectors are the application's own trusted code, so this is a missing guard and not an attack by a peer. But it is the one place where a wrapper's slip silently turns `https` into clear text.
- **Route rules are checked by whoever remembers.** `RouteRequirement::Tunnel` is honoured in `straumr-proxy/src/forward.rs` (`Mode::for_request`). `Target::connect` does not enforce it. `straumr-ws/src/dial.rs` checks the route itself after the fact. The HTTP client finds "forwarding route for an `https` origin" only in `H1Engine::begin_prepared`, once the connection is already pooled. All of them end in `InvalidRequest::Route`.

Proposal: keep `Security` whole and public, for example `Plain | ProxyTls | OriginTls(Option<HandshakeInfo>) | Opaque`. Have `Target::connect` return a transport already checked against the target: the security suits the scheme, forwarding only where the requirement and scheme allow it, and the protocol allowed by the caller (WebSocket needs HTTP/1.1). `Opaque` stays the explicit way for a connector to say "I do my own TLS". The check in `H1Engine` and the one in `straumr-ws` then go.

Of the test and fuzz connectors that I searched, I found none that gives a plain stream to an `https` origin. I did not check every one.

### 1.2 The state of the wire is nine fields

`Session` and `pump` hold: `recovery.dead: Option<Error>`, `recovery.search_end`, `recovery.held`, `broken: bool`, `silence_ruled_out: bool`, `offered: bool`, the pump-local `fault: bool`, and per exchange `last_wait` and `UploadStop::{WriterFailed, EarlyAfterFailure}`. Their legal combinations live in comments ("Unlike `dead` this stays"). They describe one progression:

- `Open`
- `OutputLost { error, search_end, held }`: reading on for a last answer
- `Over { by: OurFinding | Transport | PeerEnd }`: decides between farewell, close and skip

As an enum, "write after `dead`", "farewell on a broken transport" and "search end without a dead writer" could not be expressed. It also gives finding 2.3 its owner.

### 1.3 A deadline that cuts a lookup or dial short does not say what it interrupted

`DialError::Expired` carries nothing. What was waited on travels beside it through a callback, `DialWaitObserver`, sometimes from another thread. Each consumer rebuilds the answer:

- `transport.rs::lookup_wait` keeps an `AtomicBool`, filters late events with its own look at the clock, then builds `DialError::Local(io::Error(TimedOut, TransportFailure::LookupPending))` under `ErrorKind::ConnectTimeout`. A caller has to unwrap three layers to branch on it (the test in `socket/dns.rs` shows how).
- `straumr-proxy` has a parallel vocabulary for the same facts: `News`, `Phase`, `Coverage`, `Report`, `Term`, `WaitSink`.
- `Target::dial` passes a default observer to the connect step, so there the information is dropped.

So the direct connector can say "still waiting for a local lookup permit", and the same timeout through a proxy cannot.

Proposal: `DialError::Expired { waiting: DialWait }`, filled in by `resolve_until` and by `race` under `Window::Complete`. Keep the observer for the proxy, which needs the running commentary. `DialWait::Peer { all_tried: bool }` should become the enum that the proxy already has (`Coverage::{Partial, All}`).

### 1.4 Validated addresses are unwrapped at each boundary

`socket::Addresses` proves "nonempty, at most 256, no zero port, no duplicates". `DialContext::resolve` builds one and returns `into_vec()`. `DialContext::dial` and `start_attempts` take a `Vec` and validate again. `straumr-proxy`'s own `Addresses` wraps the public one, unwraps it, and hands a `Vec` to `start_attempts`, which validates a third time. Let `resolve` return `Addresses` and the dial functions take it. A pinned `SocketAddr` becomes an `Addresses` once, in the configuration.

### 1.5 Several `DialError` values lose where they came from

- `Local(QuotaExceeded)` without a `Step` means "the resolver gave more than 256 addresses". With `Step { LookupAdmission }` it means "the lookup queue is full". One is a property of the name, the other of this process.
- `Local(InvalidInput)` is a zero port or, in the proxy, a network misuse. That is a caller's mistake, filed with exhausted sockets.
- `Silent` is documented as "the system gave up waiting" (or a custom resolver did). `race.rs` also makes one, with an invented `TimedOut`, when *we* drop the oldest attempt to stay within eight live ones. An operator cannot tell the kernel's verdict from our own scheduling.

A typed cause inside `Local` and `Silent` (`System(Step)`, `TooManyAddresses`, `QueueFull`, `Retired`, ...) would settle all three.

### 1.6 `TlsPolicy` failures are marker structs inside `io::Error`

`PolicyBesideFactory`, `TlsDisabled`, `WrongServerName`, `UnofferedProtocol`, `straumr_tls::tls::ConfigError` and `RootsError` all leave `tls.rs` as `io::Error`, most of them with kind `InvalidInput`, and all become `ErrorKind::TlsSetup`. A caller that wants to know "TLS is switched off here" or "the roots are missing" has to downcast against an open list of types. One `TlsSetupError` enum replaces the four markers and wraps the other two.

`Source::Conflict` is an error state stored in a policy, because `with_client_policy` can be called on a factory policy. The builder methods each have to remember to do nothing for `Disabled | Conflict`. If `custom` returned a separate builder without `with_client_policy`, neither the state nor `PolicyBesideFactory` would exist.

### 1.7 Server name and ALPN offer as text and bytes

`TlsPolicy::client(&str, &[&[u8]])` and the factory type `Fn(&str, &[&[u8]])` take what `OriginHost` and `Protocol` already know as types. The name is parsed into a `ReferenceName` on every connection, although `OriginHost::from_url` could hold one. The offer goes `Protocol` to `&[u8]`, is checked for a subset, and comes back through `Protocol::negotiated`. `ReferenceName` is public in `straumr-tls`, and `AlpnList`/`AlpnOffer` exist there but are private. Taking `&ReferenceName` and a public offer type removes a parse and a class of swapped or misspelt arguments.

### 1.8 `Duration::MAX` as "off", with `straumr_time::Timeout` unused

`straumr-time` has `Timeout::{Off, After}`, public. By search, no other crate uses it. `DialOptions::{attempt_delay, keepalive}`, `Config`'s times and `NonZeroDuration::MAX` all encode "off" as a magic value, which the documentation has to repeat each time. This is the clearest case of an internal API that is ready and not taken up.

### 1.9 A diagnostics enum is the retirement state

`ConnState::{SingleUse, Draining}` holds `straumr_diagnostics::HttpRetirement`, so what may retire a connection is defined by the logging crate. `Draining(None)` means "a failure, to be told later", explained only in a comment, and `fail(reason: Option<..>, .., settle: bool)` and `drain(impl Into<Option<..>>)` carry that convention around. A local `enum Ending { Reason(Retirement), Failure }` with one mapping to diagnostics would do.

---

## 2. Decisions made in more than one place

### 2.1 What does a failed system lookup mean? (they disagree)

| Site | What it does |
|---|---|
| `socket/dns.rs::ask_system`, `short_of`, then `DialError::lookup` / `of_system` | std resolver plus an `errno` trick. Everything not recognised is `Unreachable` |
| `straumr-proxy/src/pac/script/names/system.rs` | calls `getaddrinfo` itself on Unix, same `errno` trick, and separates `Missing`, `ForNow`, `Local` by `EAI_*` code. On other systems it reads `WSAHOST_NOT_FOUND`/`WSANO_DATA` |

The comments explaining the `errno` evidence are near copies of each other. The answers differ:

- **Temporary failure** (`EAI_AGAIN`, `EAI_FAIL`): the proxy says `ForNow`, the dialler says `Unreachable`. The documentation of `DialError::Unreachable` admits this for Unix, where std drops the code. On Windows std keeps the code, and `of_system` ignores it all the same.
- **Too many addresses**: 256 for the dialler (`ANSWERS`), 64 for PAC (`DNS_ADDRESSES`).

This matters because `Unreachable` is acted on. In `straumr-proxy/src/connector/verdict.rs` it becomes `Evidence::Failed` against a proxy whose name was looked up. In `pac/script/document.rs::judge` it makes the script's server `FetchFailure::Unreachable`, which that function's comment says lets everyone who shares the cached result go past the script. So a short DNS outage can read as "there is no way to the script". That chain is from reading; I did not reproduce it.

Owner: one resolver module in the connect crate of 3.1, returning `Missing | Unknown | Local | TooMany`, used by both. `DialError` needs a variant, or a typed cause, for "nobody could say". `straumr-http` forbids unsafe code, so the `getaddrinfo` call has to sit in a crate that allows it.

### 2.2 Who retries a failed trust load, and who shares the failure? (they disagree)

- `tls/roots.rs::Configured`: whoever joins a load under way shares its outcome, failure included. The module comment gives the reason: callers must not load one after the other, or with a slow source the last one times out without hearing why.
- `straumr-proxy/src/connector.rs::FirstTrust::get`: only the caller that ran the load gets the error. Each waiter wakes with `result = Ok(())`, finds no value, clears the attempt, and one of them loads again. With N waiters and a failing source that is N loads in a row, each blocking.

`FirstTrust` is exactly the case the other comment warns about. Owner: one shared-load primitive (`offload::Shared` is most of it) with a blocking and an async wait.

### 2.3 After a failed write, which failure is told?

The question "a write had failed, and now something else ended it: which one is the reason?" is answered in `session.rs` by:

1. `Session::complete`: the dead writer wins over an unclean end
2. `Session::end`: becomes the source of `UploadCutShort`, if the upload was cut
3. `Session::judge`, per exchange: the dead writer replaces any timeout
4. `Session::judge`, idle: returned when `search_end` passes
5. `Session::ended`: the dead writer wins over whatever the end of input means
6. `pump`, after `received` fails: the dead writer wins over the protocol error
7. `pump`, after a read error: the dead writer wins, unless the read error is a peer's alert and the writer's has no TLS error

There is also `tick` returning `None`, where `dead` is taken as the result. Only site 7 knows the alert exception. I found no path today where another site needs it, but nothing says so, and nothing would notice a new one. With the state of 1.2 this is one method: `fn reason(self, found: Found) -> Error`.

### 2.4 Is an end of input on an idle connection a clean close? (they disagree)

- `H1Engine::feed` with `idle` and no bytes returns `Ok(0)`. `Session::ended` then drains with `Retirement::PeerClosed` and the connection ends as `Retired`.
- `H2Engine::feed` with no bytes always returns `Err(Truncated)`, whatever `idle` says (it ignores the argument). An idle HTTP/2 connection that a server closes without `GOAWAY` ends as `Failed { Truncated }`.

So `PeerClosed` can never be reported for HTTP/2, and an ordinary idle close looks like a cut-off message in the diagnostics. The session knows that nothing is active, so it should decide this itself and ask the engine only about a message under way.

### 2.5 Does this I/O error say that the peer has gone? (they disagree)

| Site | Kinds |
|---|---|
| `session.rs::is_reset` | `ConnectionReset`, `BrokenPipe`, only without a payload |
| `straumr-server/src/failure.rs::is_gone` | those, `ConnectionAborted`, `NotConnected` |
| `straumr-ws/src/driver/mod.rs::departed` | those, `NotConnected`, and `ConnectionAborted` only with a system code |

The WebSocket comment gives the reason for its last rule: Windows can report a reset as an abort, while an abort without a code is one of our own timeouts. The HTTP client lacks that rule, so there `connection_ended_without_input` would stay false on Windows in that case (inferred). Each site asks a slightly different follow-up question, but the base fact is one. Owner: `straumr_time::sockets`, next to `write_failed`, which already normalises a related Winsock quirk.

### 2.6 Local failure or timeout, when both hold? (they disagree)

- `race.rs` (`Window::Complete`): a local failure beats `Expired`, and the documentation of `DialContext::dial` promises it.
- `transport.rs::Target::dial`: if the error is `Local` and the deadline has passed, it is reported as `ErrorKind::ConnectTimeout` with the local error as its source.
- `transport.rs`, `Unix::connect`: `Local` stays `ErrorKind::Local(Socket)`, whatever the time.
- `straumr-proxy/src/connector/attempt.rs::undialled` and `accept`: `Local` stays local.

The same event therefore gives `ConnectTimeout` directly, and `Local(Socket)` through a proxy or a Unix socket. It decides whether `Error::is_timeout` is true. Owner: `Error::from_dial`, given the deadline.

### 2.7 How much of the request head has the transport taken?

Three trackers, each fed separately:

- `WriteSpan` with `Session::offered`: bytes ahead, first byte, last byte, giving `Dispatch`
- `H1Engine::{head_left, head: Dispatch, read_at, began_at}`: its own `NotSent/MaybeSent/Sent` for the forward proxy
- `straumr-proxy/src/forward.rs::Watched` and `logins::sending`: a flag flipped around each `poll_write`

I went through the arms of `Session::write` and they agree today: `Pending`, `Ok(0)` and an interruption count as nothing taken, a failure as "maybe". But `Session::write` does this by setting `offered` up front, clearing it in four arms, and calling `wire.write_failed()` in one, `H1Engine` infers it again, and `sending` has its own rule. A wrong answer here means a password judged by a response to a request that was not complete. The first two should be one: the session tells the engine's forward part what `WriteSpan` found. `Watched` can stay as a deliberate independent check at the stream, if it is named as that.

### 2.8 What is owed to a stream that opened but nobody took?

- `straumr-proxy/src/unclaimed.rs::Unclaimed`: one attempt at `close_notify`, contained, not while unwinding
- `straumr-ws/src/dial/guard.rs::DialIo`: one attempt at `poll_close`, only if nothing of the request is stuck, with a report
- `transport.rs::held_to`: a transport that comes too late is dropped without a word. That includes one from the proxy connector, whose `Claim` was settled just before
- `client/gate.rs` and `client/pool.rs`: a finished dial nobody takes over is discarded, also without a word

Two crates decided that a peer should hear that the end was meant. The crate that owns `Transport` did not. Owner: `Transport` itself, as a guard until `into_parts`.

### 2.9 What framing fields does an upload plan give?

`UploadPlan` holds length and expectation, then each engine turns it into fields. HTTP/1 calls `content_length`/`chunked`/`expect_continue` on the core's builder, and the core decides about an empty body with `announce_empty`. `H2Engine::begin_prepared` builds `content-length` and `expect` by hand and calls `announce_empty` itself. `Prepared` should carry the decision (`Announce::{Nothing, Length(n), Unknown}` plus expectation) so the engines only write it.

### 2.10 Smaller ones

- **May this TLS policy be used?** `TlsPolicy::config` tests `Disabled` and `Conflict` at the top and has arms for both again below that cannot be reached. `check` says a disabled policy is fine, `check_required` says it is not, and callers choose.
- **Which core limit is which client limit?** `http1.rs::peer_kind` ends in `_ => Protocol`, and `http2.rs` maps every other rejection limit to `ResponseHeaderList`. A new limit in the core is mislabelled without a compile error. The core should offer an exhaustive enum of response limits.
- **Impossible byte counts.** `straumr_base::Transfer::count` gives `InvalidInput`. `straumr-ws/src/dial.rs::checked_count` uses the same `Transfer` and gives `InvalidData`.
- **No Tokio runtime.** `Home::current`, `client/call.rs::send_until` and `straumr-ws/src/dial.rs::prepare` each turn that into `InvalidRequest::Runtime`. `Driver::try_clock` should return the typed failure.
- **Which socket setup step failed?** `straumr_time::sockets::{Stage, OptionName, SetupError}` (server) and `socket/failure.rs::Step` with `SocketOperation` (client) are two vocabularies for one thing.
- **Host and port of an origin.** `OriginHost` has them parsed. `straumr-proxy`'s `Target::from_url(request.origin.url())` derives scheme, host and default port again from the URL.

---

## 3. Structure

### 3.1 A connect crate is hiding inside the HTTP client

`straumr-ws` uses the features `blocking` and `connector`. `straumr-proxy` uses `blocking`, and `connector` for its HTTP side. What they want is `socket`, `tls::TlsPolicy`, `Connector`, `Target`, `Transport`, `OriginHost` and the connect errors. The signs are visible all over:

- `lib.rs` repeats the same `cfg(all(feature = .., any(blocking, tokio)))` over about fifteen modules, plus a macro for the re-exports.
- `tls.rs` says that it lives here only because it loads roots off the executor.
- `ErrorKind` has `Decode`, `Json`, `Resume`, `RequestBody` and the pool kinds in builds that have no client. `error.rs` is laced with `cfg(feature = "high-level-client")`, and `straumr-ws::DialError` sorts HTTP error kinds back into connect outcomes.
- `straumr-proxy` with `pac` needs the client to fetch scripts, and the client is configured with the proxy's connector. The connect layer is what both should share.
- `AsyncIoUnixStream` is here and its Tokio twin is `straumr_time::UnixStream`. Two halves of one type in two crates, one of them a crate about time.
- `offload.rs` (blocking calls with bounded places) and `straumr-proxy/src/work/aside.rs` solve the same problem twice.

**Recommendation: extract `straumr-connect`**, with sockets and both Unix streams, address racing, the one resolver (2.1), offloading, `TlsPolicy` and roots, `OriginHost`, `Connector`/`Target`/`Transport`, and a `ConnectError` with only connect kinds. `straumr-http` keeps the client, and its `Error` wraps `ConnectError`. `straumr-ws` and `straumr-proxy` stop depending on an HTTP client, except for the proxy's PAC fetch. `straumr-time::{tcp, sockets, unix}` are candidates to move there too, since the server also wants them without the word "time".

This is the largest item, and it makes 2.1, 2.2, 2.5 and 2.8 easy, because each gets an obvious home.

### 3.2 `Engine` is two interfaces

Of the 28 methods that are not test-only:

- **HTTP/1 only (12):** `serial`, `input_credit`, `committed`, `poll_ready`, `prepared`, `forget`, `head_waits`, `stop_upload`, `response_end`, `before_write`, `write_failed`, `let_go`
- **HTTP/2 only (7):** `stream`, `can_begin`, `release`, `goaway`, `tick`, `overdue`, `farewell`
- **Both (9):** `limit`, `begin_prepared`, `send`, `reset`, `feed`, `receiving`, `poll`, `output`, `consume`

`serial()` returns a constant per engine and is really a type-level fact. `Session` and `pump` branch on it in six places: `poll_next`, `begin_next`, `before_write`, `withdrawn`, `io_progress`, and the "is the wire clear" rule.

Much of the HTTP/1 half exists only for a forward proxy's login turn: `JobId`, `Ready::Only`, `Queued`, `Capacity::queued`, `Job<N>`, `tidy`, `poll_next`, `forget`. It reaches into the generic admission queue, though it can apply to one kind of connection.

Better: a serial connection and a multiplexed one as two drivers over shared parts (`Exchange`, `WriteSpan`, delivery, the wire state of 1.2), with the forward proxy as a component of the serial one. The rules "no request before a read finds nothing", "take back an unsent head" and "each request asks the proxy" would then sit in the one type they are about.

### 3.3 The session core does I/O

The protocol cores are sans-IO. The layer above them is not. `pump` interleaves reading, clock readings, verdicts, admission, uploads, writing and flushing in one 170-line closure whose order is the subject of most of its comments.

The test harness shows the cost. `session/tests.rs::Wired::step` calls `uploads`, `x.written` and `wire.consume` itself. That is a second, simpler version of `Session::written`, which also handles `departed`, `backlog` and `io_progress`. Tests through it check the copy's order and not the pump's. Production code also carries test-only entrances for this: `Engine::begin`, `Session::take`, `Prepared::for_engine`, `Reservation::start`.

Better: a session that takes `Read(result)`, `Wrote(result)`, `Flushed(result)`, `Time(now)` and answers with the next action and deadline. The pump shrinks to a loop that carries out actions, the tests drive the real steps, and the fuzzers get a target without a fake stream.

### 3.4 The pool is spread over two modules that do not name it

Connection scheduling lives in `client/{pool, gate, dial}.rs` and in `session/{waiting, slots, order, home}.rs`, plus `Site`, `idle_room`, `excess_end` and `offer` inside `session/pipe.rs::Shared`. So a connection's own state knows idle permits, waiting callers and pool sequence numbers. `session` in turn imports `client::Settings` and body types. The edges run both ways.

The seams that I see:

- `pool/`: topology, gate, dial, slots, waiting, order, and what one connection offers (`Site`)
- `connection/`: engine adapters, exchange, wire state, pump, shutdown
- between them a narrow handle: reserve, free places, leaving, retire

`Room` and `Pooled` are already most of that handle. They were introduced to end the compiler's search for `Send`, not to mark a boundary, but they fall in the right place.

### 3.5 Files that do several jobs

- **`session.rs`** (1,688 lines): upload and exchange bookkeeping, the engine trait, session state, spawning, drop order, the pump. Split into `exchange.rs`, `engine.rs`, `state.rs`, `pump.rs`.
- **`session/pipe.rs`** (1,092 lines): not a pipe. It is admission, retirement, places and leases, last words, the deferred-drop bin and the job queue. The pipe is `pipe/buffer.rs`. Rename it `admission` and move `Bin` and `LastWord` out.
- **`socket/tuning.rs`**: also holds the pool's turn times, remembered paths, pump steps, farewell limits and the number of root loads. `limits.rs` holds the client's other bounds and the function `refill`. Constants should sit with their owner.
- **`transport.rs`**: connectors, the deadline wrapper, and tests of its submodules.

### 3.6 Drop order as an unwritten interface

"The stream goes before the login turn is released" is kept by the field order of `Transport`, by the tuple in `Pump::drop`, by the order of a destructuring pattern in `straumr-ws::Dialer::establish`, and by field order in `client/dial.rs::Job` and `Dialed`. Each has a comment and none is checked. `TransportParts` gives the guarantee away as soon as somebody takes it apart. If the forwarder's turn were owned by the stream wrapper, one `Drop` would do it. With the route check of 1.1, `straumr-ws` would never hold a forwarding route at all.

### 3.7 Test layout

- `transport.rs::policy_tests` tests `OriginHost` (that is `transport/endpoint.rs`) and ALPN selection (`transport/negotiation.rs`).
- `socket/connect.rs` tests `DialError` classification and its `source()`, which belong to `socket/failure.rs`.
- `tls.rs` contains a full handshake test of issuer policy, whose rule is `straumr-tls`'s.
- `session/tests/shutdown.rs` holds the forward proxy's turn tests, about a third of the file by its test names. They have nothing to do with shutdown.
- `straumr-time` tests the Tokio Unix stream and `socket/unix.rs` tests its twin with near-identical cases. One shared suite over both would show if they drift.

---

## 4. Other things noticed

- **Stale parameter names in public documentation.** `DialContext::dial` and `DialContext::resolve` describe what "`waits`" hears. The parameter is called `observer`.
- **Two meanings of `of_dial`.** `ErrorKind::of_dial` classifies a `DialError`, `Error::of_dial` attaches a connection number. Both are used in the same flows.
- **Redundant state in `session/waiting.rs`.** `Table::offers` is keyed by `WaiterId`, and each `Offer` stores the same id again. `take` and `withdraw` scan the values where a lookup by key would do.
- **A quiet failure path in `tls/roots.rs`.** If a load finds the queue for a place full, the caller gets `QuotaExceeded` and no `HttpRootLoad` event is sent, though a thread that cannot start is reported.
- **Reactor types in the public API.** `Socket::Tokio(Compat<TcpStream>)` is a public variant, so `tokio-util` is part of the public contract. An opaque struct with `into_std` would cover the uses I saw.
- **`TransportFailure::UnexpectedAlpn` looks unreachable** through `TlsPolicy`, which already refuses a factory that offers more than was asked. It is a sound last check, but a caller will not see it.
- **`TlsPeer::PacServer`** is a value that no transport may declare, says its own comment. The `Security` type of 1.1 removes the need for the warning there.

## 5. What I looked at and would leave alone

- `Shared` under one capacity lock, with `settle` as the only transition of a place. It is the best-shaped part of the scope: one owner, one table of transitions.
- The lock ranks in `locks.rs`, and the rule that no foreign code runs under a lock.
- `known_host`/`known_addresses`: one answer for "needs no lookup", used by the dialler, the proxy and PAC.
- `with_a_port`, `settled` and `to_itself`: subtle, but in one place each.
- The repeated clock readings in `pump`. They are deliberate re-checks after foreign code ran, not duplicate decisions.
- The connection-level checks of `poll_upload` before and after the reader runs, for the same reason.

## 6. A possible order

1. The transport check in `Target::connect` (1.1) and the idle end of input (2.4). Small and independent.
2. `FirstTrust` onto the shared-load primitive (2.2).
3. The wire-state enum with one `reason` method (1.2, 2.3).
4. Extract `straumr-connect` (3.1), taking the single resolver, peer-gone rule, address type and dial outcomes with it (2.1, 2.5, 2.6, 1.3 to 1.7).
5. Split serial and multiplexed drivers over a sans-IO session (3.2, 3.3), then redraw pool and connection (3.4).
