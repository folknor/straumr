# Hygiene findings: what crosses the crates

Everything whose fix touches more than one group of crates, or lands in
`straumr-time`, `straumr-diagnostics`, `straumr-test-support` or
`straumr-family-tests`. These fixes edit code that the other hygiene documents
also name.

These are the readings of hunters, not verified, and may be wrong. Where several
reported one mechanism, each account is kept, also where they disagree. Inside
an account, "this scope" is what that hunter was given to read, and a number in
square brackets is a question of the hunt's brief.

1. An entry is removed entirely when completely resolved. No historical record
   stays here.
2. Stable IDs never change and are never reused; removal leaves a gap.
3. An entry adjudicated against, verified incorrect, or whose outcome is that no
   action is taken owes comments at the code sites it names - and, where the
   claim touches a documented contract, the relevant `reference/` or `docs/`
   page - before the entry is removed, so the finding is not hunted again.
4. Once all findings are resolved, the file gets deleted.
5. Finding IDs are never written into the code or other documents. They are
   stable only until this document is drained; the next hunt writes new ones,
   and they are never deduplicated through git history. Carry the context
   inline instead.

---

## SHR-001 - What a shared crate should own and none does

*From `foundations`; paths relative to `crates/`.*

If only one thing comes of this scope: SHR-010, SHR-013, SHR-018, SHR-019, SHR-020, SHR-025 and SHR-026 are all
"how this family treats an `io::Error`, a panic, a lock and a thread". Every crate
needs them, `straumr-time` has collected two of them by accident (`over`,
`sockets`), and the rest are copied because there is no place to put them. A small
crate for it (`straumr-base`, published because the others are, documented as
theirs alone) would give them one, let `straumr-time` be about time again, and
make most of the textlints in these entries one-liners of the form "this name only in that
crate". I would do that first, and the clock (SHR-014, SHR-015) second.

Bench: N/A

## SHR-002 - The family has two entropy providers and four ways to hand one in

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*
*The workspace has two entropy providers, and they already differ.*

`rng/` implements the operating system's generator by hand. `straumr-ws`
(`src/keys.rs`), `straumr-http` (`src/body.rs`) and `straumr-sftp`
(`src/client.rs`) use the `getrandom` crate (0.4.4 in the root `Cargo.toml`).
`straumr-ws` depends on `straumr-tls` as well and takes its SHA-1 from there, so
one WebSocket connection draws its TLS keys from one provider and its masking keys
from the other.

They have diverged. From `getrandom` 0.4.4's `src/backends.rs` against `rng/mod.rs`:

| Target | `straumr_tls::rng::OsRng` | `getrandom` |
|---|---|---|
| Apple | `getentropy` | `CCRandomGenerateBytes` |
| Android | `/dev/urandom` after `/dev/random` | `getrandom(2)`, file as fallback |
| Linux on x86, powerpc64, s390x and others | `/dev/urandom` after `/dev/random` | `getrandom(2)`, file as fallback |
| FreeBSD, DragonFly, illumos | `/dev/urandom` | `getrandom` |
| OpenBSD | `/dev/urandom` | `getentropy` |
| wasm32-unknown-unknown | import `straumr_tls.random_get` | feature `wasm_js`, or a compile error |
| WASI | no `OsRng` | supported |

So in a chroot or sandbox without `/dev` on Android, a BSD or 32-bit x86 Linux, SFTP
and WebSocket keys work and TLS fails. On `wasm32-unknown-unknown` an embedder
would have to satisfy two unrelated mechanisms.

Move: one provider. Either `straumr-tls` uses `getrandom` (which removes
`linux_getrandom.rs`, the Apple and Windows FFI, the urandom fallback and its
tests, roughly 700 lines with most of the crate's non-kernel `unsafe`), or the
other crates take `OsRng`. The first is the better one: `getrandom` is pure Rust,
already in the lockfile and in the closure of three published crates. `host_fill.rs`
has checks that `getrandom` does not claim, and can stay as an `EntropySource` or a
custom backend if the wasm target is wanted at all (finding CRY-005).

Enforceable: yes. A textlint in the style of `tls-cpu-probe-owner` on
`getrandom::|getentropy|ProcessPrng|/dev/u?random` with the one owner excluded, or a
ban of the losing crate in `deny.toml`.

*From `foundations`; paths relative to `crates/`.*
*Entropy: four shapes and two sources.*

- straumr-tls: trait `EntropySource`, `rng::OsRng` with its own system calls. The
  proxy uses it.
- straumr-ws (`keys.rs`): `Fn(&mut [u8]) -> Result<(), WsError>` over `getrandom`.
- straumr-sftp (`client.rs`): `Fn(&mut [u8]) -> Result<()>` over `getrandom`.
- straumr-http (`body.rs`, `Multipart::finish`): `getrandom` directly. Its
  injection point is a salt, not a source.

straumr-ws depends on straumr-tls unconditionally (it takes SHA-1 from it), so it
has two random sources in its closure for no reason, and one application setting
"my entropy source" has to be written as a trait for TLS, a closure for ws and
another closure for sftp. straumr-sftp is the only one with a reason to stay apart, since it does not
depend on straumr-tls.

Move: ws takes `EntropySource` and `OsRng`. Http does too. Enforceable: a
dependency rule in `scripts/check_workspace.py` (no `getrandom` outside
straumr-sftp).

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*
*Entropy: the same eight lines in three crates, and here the cause is lost.*

The default source in `Client::start`, `fill_entropy` in straumr-ws and `finish` in
straumr-http's `body.rs` are each `getrandom::fill`, an event, and an error.
straumr-http keeps the cause (`Unbuilt::Random`). This crate and straumr-ws drop it with
`|_|`, so `source()` of `Error::RandomUnavailable` is empty. Rule 7 of the error model says
that a cause survives.

`with_entropy` differs from the rest in three ways. Its function returns the crate's own
`Result`, so a caller's source has to pretend that its failure is one of this crate's, and
nothing reports `EntropyUnavailable` for it. It is a method on a live session, while the
clock, the other thing a test wants to hand in, is in `SessionOptions`. And
straumr-http and straumr-proxy take an `Arc<dyn EntropySource>` for the same purpose.

Move: `SessionOptions::entropy`, one trait for the family, and the event reported by
whoever asks, not by the default source.
Enforce: `getrandom::fill` in `disallowed_methods` outside one function of the family.

*From `ws`; paths relative to `crates/straumr-ws/`.*

- `keys::fill_entropy` calls the `getrandom` crate. The crate always depends on straumr-tls, whose `rng::OsRng` is
  public, and takes SHA-1 from it. So the two layers of one `wss` connection draw from two implementations, and on
  a target where one of them does not work half of it does.

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

- **`Multipart` reads its boundary from the `getrandom` crate**, while TLS has an entropy source that can be
  handed in through `TlsPolicy::with_entropy`. It has an injection point, `with_boundary_salt`, but one that
  a caller has to use for each form. A source in `Config` would serve both. Other crates of the family use
  `getrandom` the same way.

Bench: PARTLY - `brokkr bench key-agreement --group x25519` for the generator of straumr-tls, `brokkr bench ws-messages --transport memory --flow send --side client --size 16 --send queued --depth 64` for the masking keys of straumr-ws, `brokkr bench sftp-files --transport io --local memory --publish atomic` for the temporary names of straumr-sftp; read the wall. No client multipart form is sent by any bench, and what differs by platform needs those systems.

## SHR-005 - Events leave out whose they are and what one would need

*From `foundations`; paths relative to `crates/`.*
*What the events leave out.*

- `WsError::MessageTimeout` is reported by nobody (`Connection::tick`,
  `check_progress`), while the idle and the close timeout beside it are.
- `HttpDialFailed` has no fields. The caller of the event has an `Error` with a
  kind and a stage in hand (`Ticket::failed`). For a direct connection this is the only event of
  a failed dial that is not about TLS, so an operator sees that something could
  not be reached and not whether it was refused, unresolved, silent or local.
  `ProxyRouteFailed` has all that for a proxy.
- No client event says which connection it is about. `HttpConnectionRetired`,
  `HttpGoAway`, `HttpPingTimeout`, `HttpTlsFailed` and all `Ws*` and `Sftp*`
  events cannot be put together; only the server has an `id`. The README says
  events carry "connection IDs", without that restriction.
- `ServerAcceptRetry` drops the `listener` that `ListenerEvent::AcceptRetry` has;
  `ServerLingerLimit` and `ServerRejected` too have no listener, `ServerFailed` has one.
  `ServerPollWaitFailed` comes from two pollers and does not say which.
- `ServerRequestTimeout` has no id and no listener, and it is a 503 that the server
  gave.
- `ProxyMarkedDown`, which changes the routes for five minutes, says nothing of how
  many proxies are left or why. The rule against URLs is right; an index into
  the configured list, or the cause as in `ProxyRouteFailed`, would not break it.
- `HttpRetirement::PoolDropped` stands for three different reasons: HTTP-057.

Enforceable: that an event has an id, by construction: give the connection types a
`Reporter { id }` that `report!` requires. Not the rest.

*From `foundations`; paths relative to `crates/`.*

- `straumr-diagnostics/README.md`: "connection IDs", which only server events have.

*From `http-client`; paths relative to `crates/straumr-http/src/`.*
*An event of the client cannot be tied to anything.*

The server's events have an `id`. None of the eleven that this crate sends has one. They are
`HttpConnectionRetired`, `HttpDialFailed`, `HttpDialFailureReused`, `HttpOriginsEvicted`, `HttpGoAway`,
`HttpPingTimeout`, `HttpTlsFailed`, `HttpAlternateAddress`, `HttpRedirect`, `HttpDecodeRejected`, and
`EntropyUnavailable` for a multipart boundary.
With several connections at once, a `HttpGoAway`, a `HttpPingTimeout` and three `HttpConnectionRetired` do not
say which belongs to which. A host may not be printed, but a number may. `Slot` already has a unique `id` for
each connection of a client, and `Error` could give the same number to the caller.

Repair: `connection: u64` in every connection event and `Error::connection()`.

Enforce: a test in the diagnostics crate that lists the `Http` variants with a connection, by an exhaustive
match.

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*
*Identifiers that are at hand are left out.*

  - `Event::ServerAcceptRetry`: no `listener`, although the `ListenerEvent` it is made
    from has it.
  - `Event::ServerRejected`: no `listener` and no `total`.
  - `ListenerEvent::LingerLimit { id }`: no `peer` and no `listener`, unlike its three
    siblings, although `Whose::linger_limit` has both in `self`.
  - `ServerTaskPanicked`, `ServerStubFailed`, `ServerRequestTimeout`: no id at all.

  Fix: one `Whose`-like struct as a field of all events of a connection. Then a new variant
  cannot forget a part of it.

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*
*Events without the identifiers needed to act on them.*

- `ServerRequestTimeout` has no fields. `req.info.id` and `req.info.listener` are in
  scope in the closure of `App::request_timeout` before `next.run(req)` takes the
  request. It is also not a `ListenerEvent`, so with `with_events` a server that
  times out every request looks healthy.
- `ServerEvicted { count }`. Both emitters (`Pressure::evict` in `runtime.rs`, and
  `accept_loop` in `blocking/listener.rs`) hold the list of ids and reduce it to its
  length.
- `ServerTaskPanicked` has no fields. The two sites in `Server::run` get a `JoinError`
  from a `JoinSet`, whose task id could be mapped to a connection.
- `ServerPollWorkerSpawnFailed { kind }` means two things. In `Poller::start` it is the
  poller's own thread, and `serve()` fails. In `spawn_failed` it is a worker for one
  connection, and is retried. Same name, same level.
- `ServerAcceptRetry { kind }` and `ServerRejected { id }` drop the `listener` that the
  `ListenerEvent` beside them has (`ListenerEvent::diagnostic` in `events.rs`, which is
  another hunter's).

Enforcement: partly. A test over `Event` that requires an `id`, `listener` or an
exemption for each `Server*` variant would hold it.

*From `ws`; paths relative to `crates/straumr-ws/`.*
*No event says which connection.*

None carries an identifier, or even whether it was a server's. Two hundred lines of `WsIdleTimeout` say that it
happens and not to whom. The server's events have an `id`. `Connection` could carry an optional number, given by whoever
makes it and printed by its `Debug`, and a server could pass on the one it has. Enforced by: nothing. A lint
cannot tell which event needs one.

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*
*No event says which session.*

Server events have an `id`. No `Sftp` event has. With more than one session in a process,
"temporary file retained" and "process stop failed" cannot be assigned to anything.
`Session` already has a number of its own, `identity`, from a process-wide counter, and
nobody outside can see it.

Move: that number in each event and as an accessor on `Sftp` and in the errors that end a
session. The process ID beside it for the process events.
Enforce: by the type. A tuple `SftpSession(u64)` that each variant has to take.

Bench: N/A

## SHR-006 - No event says which TLS failure ended a connection

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*

`straumr-tls` emits events for path-building steps, skipped CRLs, entropy, key logging and the choice of
TLS 1.2. It emits none when a handshake or a stream fails. An application that uses
`TlsStream` directly, or the ureq connector, gets path rejections at `Debug` and nothing for an
alert from the peer, `NothingInCommon`, `OfferRefused`, `QuietLimit`, `PeerFlood`, `SignerFailed`,
`OwnSignatureInvalid` or `VerifierUnavailable`.

The crates above fill the gap separately, and lose what matters:

- straumr-http: `HttpTlsFailed { certificate: bool, kind: io::ErrorKind }` (`report_failure` in its `tls.rs`).
  Nearly every `tls::Error` of a stream is wrapped as `InvalidData`, so the usual event is
  `certificate: false, kind: InvalidData` for a peer alert, a signer that failed and a flood alike.
  It also does not say whether the origin or the proxy was meant (`TlsPeer` exists beside it), and the
  same event is used for a setting that could not be used before any dial (`TlsPolicy::client`).
- straumr-server: `ServerFailed { phase: Handshake, kind }`, with the same `kind`.
- straumr-proxy: `ProxyRouteFailure::OriginTls` with no detail, `ProxyTls { certificate }`.

The facade says that events may have "numeric protocol codes", so an alert code is
allowed. `OwnSignatureInvalid`, which means that a signing device is faulty or has another key, is the
one an operator most needs to hear of, and it is an ordinary `InvalidData`.

Move: a closed `TlsFailure` in straumr-diagnostics (peer alert with code, certificate, nothing in common, limit,
truncated, signer, own signature, verifier unavailable, entropy, no time, other), made by one function in
`tls/error.rs` with an exhaustive match, as `Error::alert` and `client_fault` are. All three crates carry
it instead of `certificate: bool` and `kind`. Whether the TLS crate also emits it itself or leaves that
to the driver on top has to be decided once, or failures are reported twice.

Enforced by: the exhaustive match, so that a new `Error` variant does not compile without a class. That an event
is emitted at all needs a test per driver.

Bench: N/A

## SHR-008 - The observer cannot be handed in, so each test of an event needs a process

*From `foundations`; paths relative to `crates/`.*

`OBSERVER` is a process-wide `OnceLock<fn(Event)>`. Being a `fn` and set once, a
second test in the same binary cannot install one, and the state has to be a
`static`. The tests say so: "the only observer in this binary" twice in
straumr-server, a separate `tests/diagnostics.rs` in sftp and tls, and the crate's
own `tests/log.rs`, "separate from tests that install an observer". `straumr-http`, `straumr-proxy`,
`straumr-ws` and `straumr-http-core`, which report about half of all events, do not enable `observer` for their
tests, and no test looks at one of their events. A wrong or missing `report!` there is
invisible.

The contract "must not panic, must not call back into straumr" is on the caller's
word alone. `straumr-sftp/src/process.rs` goes to some length to call it without
locks. I did not check that every site does.

Move: a thread-scoped observer for tests (`with_observer(|e| ..., || work)`),
behind the `observer` feature, and an `Arc<dyn Fn(Event)>` for the global one.

Bench: N/A

## SHR-010 - The `Debug` rule for foreign errors is written many times, and the copies disagree

*From `foundations`; paths relative to `crates/`.*
*"Nobody is quoted in Debug" is implemented seven times, and the copies differ.*

`reference/error-model.md` ("Debug") names `straumr_http::SafeDebug` as *the*
rule for an `io::Error`. The others:

| Where | Form for a foreign payload | What it recognises besides |
|---|---|---|
| `straumr-http/src/shown.rs`, `SafeDebug` | `Custom { kind, .. }` | nested `io::Error`, `transport_error`, `ended_by`, a list of types |
| `straumr-server/src/failure.rs`, `Shown` | `Error { kind, .. }` | a different list; neither `transport_error` nor `ended_by` nor a nested `io::Error` |
| `straumr-ws/src/error.rs`, `Shown` | `SafeDebug` with `dial`, else its own copy | without `dial`: nothing |
| `straumr-sftp/src/error.rs`, `IoCause` | `Custom { kind, .. }` | nothing |
| `straumr-tls/src/connector/failure.rs`, `Shown` | the kind alone | `tls::Error` |
| `straumr-tls/src/stream/failure.rs`, `TransportError` | `kind` field | nothing |
| `straumr-time/src/over.rs`, `Over` | `kind` field | nothing |

The divergence is visible to an operator:

- The server turns a dead connection into `straumr_time::over(..)`
  (`time::for_application`). `Shown` does not know that payload, so the line in the log says
  `ConnectionAborted` and not that a timeout was behind it. The HTTP client
  prints the `TimedOut` for the same error; its test
  `only_what_is_known_is_shown` pins exactly that. The same loss for a
  transport failure under TLS.
- The `Debug` of `straumr_ws::Error` changes with a Cargo feature. With `dial`
  the timeout behind an ended stream is shown, without it is not.

Move: the rule belongs in `straumr-time` beside `over`, since every crate already
depends on that (or in `straumr-diagnostics`, for the same reason). A wrapper that
prints an `io::Error` without a payload, looks through `ended_by` and nested
`io::Error`s, and asks a caller-supplied `fn(&dyn Error) -> Option<&dyn Debug>` for
the types that crate vouches for. Each crate keeps only its list.

Enforceable: partly. A textlint can forbid `finish_non_exhaustive` directly after
`.field("kind", ` outside the owner; that catches the copies above and is a
tripwire, not a proof. The real check is a family test: put a foreign payload,
an `over` and a `transport_error` through every public error type that holds an
`io::Error` and compare one expected form. `straumr-family-tests/tests/errors.rs`
(`reads_well`) has half of it already.

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*
*The `Debug` rule for foreign errors is written ten times, and the copies disagree.*

`reference/error-model.md` has one rule: an `io::Error` without a payload in full, a payload of a known type in full,
of any other the kind. It is implemented in:

- `tls/signer.rs` (`SignerFailure`), `tls/refusal.rs` (`VerifierUnavailable`), `stream/failure.rs`
  (`TransportError`), `connector/failure.rs` (`Shown`);
- `straumr_time::over` (`Over`), `straumr_http::SafeDebug` with `Known`, `straumr-ws/src/error.rs` (`Shown`,
  which has two bodies by feature), `straumr-sftp/src/error.rs` (`IoCause`), `straumr-server/src/failure.rs` (`Shown`),
  and `straumr-proxy/src/pac/script.rs` has the test for a payload once more.

They have already diverged on which types are known:

| Payload | http `SafeDebug` | server `Shown` | tls `VerifierUnavailable` | tls `SignerFailure` |
|---|---|---|---|---|
| `tls::Error` inside an `io::Error` | shown | shown | kind only | kind only |
| `tls::ConfigError` | shown | kind only | hidden | hidden |
| `TransportError` of `TlsStream` | shown | kind only | kind only | kind only |
| `straumr_time::over` | shown | only its own expiry mark | kind only | kind only |
| `CertificateError`, bare | not in the list | not in the list | shown | hidden |
| `PlatformError`, bare | not in the list | not in the list | shown | hidden |

No copy leaks. The loss is in the other direction: straumr-server wraps a `ConfigError` in `invalid`, and where such an
error is shown through its `Shown` the reason is gone, though the type quotes nothing.

Move: one marker instead of lists. A small public trait or registry in straumr-time (which all of them
depend on, and which has `Over` already) that says "`Debug` of this type quotes nobody", and one `SafeDebug` there. A downcast from
`dyn Error` needs a list of types somewhere, so the clean form is a function
`shown(error, &[known::<T>()...])` whose base list each crate extends. That takes away the copies of the rule, and
leaves only the lists. Enforced by: a textlint against `get_ref().is_none()` and `field("kind", &..kind())` outside
the owner, in the manner of `ct-barrier-owner`. That a list is complete can only be tested: the
list of public error types in `tests/errors.rs` of straumr-family-tests could be run through it.

Bench: N/A

## SHR-013 - `run_both` and `contain` are copied between two crates, with relatives in two more

*From `foundations`; paths relative to `crates/`.*

`straumr-ws/src/tokio.rs` and `straumr-tls/src/stream/asynchronous.rs` with
`stream/failure.rs` have the same two functions, body for body, for the same
reason: a waker or a drop is somebody else's code and may panic. The same rule
under other names:

- `straumr-server/src/web/sync.rs`, `contained`: forgets the first payload,
  where `contain` drops it inside a second `catch_unwind`.
- `straumr-http/src/session.rs`, `to_each`: the version for many. Forgets every
  payload but the first.
- `straumr-http/src/body.rs`, `Guarded::drop`, and `straumr-http/src/error.rs`,
  `Cause::drop`: `drop(catch_unwind(..))`.


Move: one small module (`contain`, `run_both`, `to_each`) in a shared crate.
`straumr-time` is the only one everybody has, and the subject does not fit its
name. It would justify a hidden module there, as `sockets` is, or a small
unpublished-API crate.

Enforceable: textlint on `catch_unwind` in `crates/*/src/**` outside that module
and the few places that carry a panic to somebody (`perform`, `Worker::run`,
`drive`, `unless_it_panics`), which get a marker.

Bench: N/A

## SHR-014 - The family has several clocks, and the server's cannot carry state

*From `foundations`; paths relative to `crates/`.*
*Three wall clocks, two monotonic ones.*

- `straumr_time::Clock`: `now` and `sleep_until`, an `Arc<dyn>`. Used by http,
  proxy, sftp and ws.
- `straumr-server/src/clock.rs`, `Clocks { monotonic: fn() -> Instant, wall:
  fn() -> SystemTime }`.
- `straumr-tls/src/tls/config.rs`, `Clock::unix_seconds() -> Option<u64>`, with
  its own `SystemClock`, beside the `SystemClock` of straumr-http that is
  something else.
- `straumr-proxy/src/auth/ntlm.rs`: `fn() -> SystemTime`, default
  `tuning::wall_now`.

Consequences:

- The server cannot be given a clock with state. `straumr_test_support::HandClock`,
  which exists for this, does not fit a `fn` pointer, so server tests put the
  time into a `thread_local!`/`static Cell<Instant>` again and again
  (`blocking/tests.rs`, `web/h2/tests.rs`, `web/runtime.rs`, `web/drive.rs`,
  `web/park.rs`). A thread-local clock does not move for another thread, so it can
  not be used where a worker or the poller takes part.
- `docs/timeouts-and-errors.md` has to explain that the server "plugs in" differently, and an
  application with virtual time writes two adapters.
- Three of them turn wall time into seconds since 1970 and disagree about a
  clock that is before it: `Clocks::date` says 1970, `ntlm::filetime` says 1970,
  `tls::SystemClock` says `None` and the handshake fails. Each may be right for its use.
  Nowhere is that said to be a decision.

Move: a wall-clock trait in `straumr-time` (`WallClock::unix(&self) ->
Option<Duration>`) with the system's implementation, used by tls, proxy and
server, and `Arc<dyn Clock>` for the server's monotonic time. `Clocks` stops being
`Copy`; `TransportConfig` is `Copy` today and would become `Clone`. That is the big
one here, and I would do it: it lets one `HandClock` drive the whole family.

Enforceable: `straumr-proxy/clippy.toml` already bans `Instant::now` and
`SystemTime::now`. The same two lines in the root `clippy.toml`, with an `expect`
at the owners, hold it everywhere, and then the proxy's own copy of the list has
no reason to exist (see SHR-016).

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*
*A server has two wall clocks that do not know of each other.*

`straumr_server::TransportConfig::clocks.wall` is a `fn() -> SystemTime` and supplies the `Date` header. Client certificates are checked by
`tls::Clock`, a trait with `unix_seconds() -> Option<u64>`, set on the `ServerConfig`. The two are configured in
different places and shapes, and `SystemClock` is the name of three things: `straumr_tls::tls::SystemClock` (wall), `straumr_http::SystemClock`
(monotonic) and the idea behind `Clocks::default`. `straumr_time::Clock` and `straumr_tls::tls::Clock` share a name and nothing else.
A test or a replay that sets one gets half a clock, and certificates are judged at another
time than the header shows. The page on timeouts lists the clocks of each crate and leaves out the TLS one.

Move: a `WallClock` in straumr-time, used by both, and the names kept apart. `Clocks` can hand it to an
`Acceptor` that was not given one. Enforced by: one trait, so that there is no other to pass.

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*
*`Clocks` takes `fn() -> Instant`, so a clock cannot have state.*

Every other crate of
the family takes `Arc<dyn straumr_time::Clock>`, and `straumr-test-support` has a manual
clock for that, which cannot be used here. The tests make up for it with `static` and
`thread_local!`: there are thirteen functions named `fn clock()` in this crate, all for tests,
most with state of their own. It also means that two servers in one process cannot have separate clocks, and
that the waits stay real: `ShutdownHandle::sleep`, `pause` and `wait` ask the injected
clock for the deadline and then sleep by the system's. With a clock that stands still
`wait(1 s)` never returns. That is behind part of the more than a hundred `sleep` calls in
the tests.
Fix: `Arc<dyn Clock>` in `TransportConfig`. It costs `Copy` on the configuration types.
Enforce: `disallowed_methods` for `Instant::now` in `clippy.toml` with sited `expect`s.
The type only gives the possibility, the lint holds it.

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*
*The server has a clock type of its own, and it cannot carry state.*

`straumr-time` has `Clock` (`now` and `sleep_until`), `Cutoff` and `TokioClock`, and
`straumr-test-support` has `HandClock` for it. `docs/timeouts-and-errors.md` names the
clock of every other crate as one of those. The server alone has
`Clocks { monotonic: fn() -> Instant, wall: fn() -> SystemTime }`. Two things follow:

- A `fn` pointer captures nothing, so each test that moves time declares a
  `thread_local! { static NOW }` (or a `static CLOCK`): four in `web/runtime.rs`, two in
  `web/drive.rs`, two in `web/park.rs`, five in `web/h2/tests.rs`, one in
  `blocking/tests.rs`, not counting clocks that are written out as a `fn`. None works
  once the code under test is on another thread, which is where most of this layer runs.
- It says what time it is, but nobody can be woken by it. Every actual wait is the
  system's: `tokio::time::timeout` in `within`, `sleep_until` in `Line::poll_wait`,
  `Condvar::wait_timeout` in `Rung`, `Shared::watch` and `Outbox`, `recv_timeout` in
  `Threads::work`, `park_timeout` in `Socket::pull`. The rule for mixing the two is
  written into `within`'s comment ("A timer that covered all the time left is the end,
  whatever an injected clock says by then").

The cost is visible in the tests: `threads`, `http2`, `disconnect`, `making_room`,
`concurrency`, `runtime` and `failures` wait with real sleeps of 20 ms to more than a
second, scaled by per-file constants (finding HTTP-101).

Direction: replace `Clocks::monotonic` with `Arc<dyn straumr_time::Clock>`, keep `wall`
beside it, and route the waits through it. `Config` stops being `Copy`, which is no
reason not to. This is the big rewrite of this report, and it removes findings SHR-016, HTTP-105 and
most of HTTP-101 along the way.

Enforcement: yes. After it, `Instant::now` and `SystemTime::now` can go into
`disallowed-methods` for the crate (`clippy.toml` reads only the nearest file, so the
crate would need its own copy, which the `workspace` script already compares).

Bench: PARTLY - `brokkr bench server-reply --driver blocking,tokio --handler ready --size 64 --layers 0`, server_cpu_us_per_request, is what a server clock behind an `Arc<dyn Clock>` costs each request. The server's waits that run out by a clock, and the real sleeps in the tests, are in no bench. Related: straumr#169.

## SHR-015 - The system's clock lives in the HTTP client

*From `foundations`; paths relative to `crates/`.*

`SystemClock` with real timers is `straumr-http/src/clock.rs`, over async-io, and
`Driver::clock` picks between it and `TokioClock`, which is in `straumr-time`. So
the documented default of the shared `Clock` trait can only be had by depending
on an HTTP client:

- straumr-sftp does without. Its blocking driver has two paths through every wait
  (`Pipes::wait`: `timer` is `None` for the system's clock, `Some` for a given one), and
  two for `now` and for `begin`.
- straumr-tls has a timer thread of its own (`stream/reactorless.rs`, `TIMERS`)
  for signer pauses, which takes no clock at all.
- straumr-ws has `tokio::own_clock` beside `Driver::clock` from straumr-http when `dial` is on.

Move: a `SystemClock` in `straumr-time` with one timer thread and a condition
variable. `reactorless.rs` already has that thread, including the care about
wakers that panic: it is the better home for it than async-io, needs no
dependency, and would serve straumr-tls, straumr-sftp and straumr-http alike.
Then `Pipes::wait` has one path.

Enforceable: once it is there, a textlint for `impl Clock for` in `crates/*/src/**`
outside `straumr-time` and `cfg(test)` code.

Bench: COVERED - `brokkr bench sftp-ops --clock own,tokio` (wall, timers_armed) for SFTP waits with and without timers; `brokkr bench http-callers --protocol h1 --callers 64 --idle 64 --driver blocking` (wall) for the HTTP client's timers; `brokkr bench tls-connect --signer polled --driver tokio` (signer_done_to_resume, wall) for the timer thread of straumr-tls. See straumr#169, and straumr#176 for the pauses.

## SHR-016 - Production code reads the real clock past the injected one, and one crate forbids it

*From `foundations`; paths relative to `crates/`.*
*The two `clippy.toml`.*

`straumr-proxy/clippy.toml` repeats all sixty-odd bans of the root to add two, and
`scripts/check_workspace.py` compares them. The duplicate is forced by clippy and
has its guard. But the two extra bans (`Instant::now`, `SystemTime::now`) are what
the whole family should have (SHR-014). Moved to the root, the second file goes, and the check with it.
`tuning::wall_now` there has an `allow` where `docs/lints.md` asks for
`expect`.

Production code that reads a clock past the injected one today, and would be
listed by that ban:

- `straumr-server/src/web/blocking.rs`, `Exec::pace`: `crowd.waits(Instant::now())`
  and, three lines on, `self.slot.handle().now()`. Two clocks in one decision.
  The first measures a real pause, so it can be right, and it does not say so.
- `straumr-server/src/web/sync.rs`, `Threads`: idle threads by the real clock.
  The rustdoc of `worker_idle_timeout` does not say so, while that of
  `web::Concurrency`'s timeout is in `docs/timeouts-and-errors.md`.
- `straumr-server/src/web/runtime.rs`, the sleep that is armed with
  `tokio::time::Instant::now() + left`, where `left` is by the server's clock.
- `straumr-tls/src/stream.rs` and `stream/reactorless.rs`: signer pauses.
- `straumr-sftp/src/driver/blocking.rs`, `Pipes::wait`: `cap`, documented as real.

*From `tooling`; paths relative to the repository.*
*The lint for injected clocks holds in one crate.*

`crates/straumr-proxy/clippy.toml` bans `Instant::now` and `SystemTime::now` ("use the injected clock"). It is the only reason why that
file exists, and why the root's 60 entries have to be repeated in it. Other crates inject clocks too (`Clock` in
`straumr-http`, `with_clock` functions in `straumr-server` and `straumr-ws`), and nothing keeps production code from
going round them. Whether the direct calls that exist there are right is for the hunters of those crates.

Fix: put the two bans in the root file, with an `expect` at each owner of a clock, and delete the proxy's file. With it go
the duplicated list, the comparison in `check_workspace.py`, the paragraph in `docs/lints.md` and the entry
`"/clippy.toml"` in the crate's `exclude`. The tests call `Instant::now` a few hundred times: brokkr's textlint can skip test
code by `test_code = "skip"`, which clippy cannot, so a textlint on `crates/*/src/**` is the cheaper form. Enforceable: yes.

`#![deny(clippy::disallowed_methods)]` in the crate's `lib.rs` repeats the workspace's lint table.

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*
*`clippy.toml` repeats the root's list, and only half of it is guarded.*

The copy of the root list is a forced duplicate and `scripts/check_workspace.py`
compares it. But the reason that this file exists at all is its first two entries,
`Instant::now` and `SystemTime::now`, and nothing requires those: the script asks only
that the root's bans are **kept**. Whoever regenerates the file from the root loses the
clock rule of this crate, and the gate stays green. Either the script lists what a
crate's own file must add, or the clock ban moves to the root with exceptions in the
crates that own clocks, which would also drop the duplicate.

Two small ones beside it: `#![deny(..., clippy::disallowed_methods)]` in `lib.rs`
repeats what `[workspace.lints.clippy]` denies already; and `wall_now` in `tuning.rs`
has an `#[allow]`, where `docs/lints.md` asks for `#[expect]`.

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*
*Direct uses of the system's clock in the scope.*

`time::retry` (measures how long one
call took, which is right), `tls::Acceptor::accept` (it has an
`accept_with_clock` beside it), and `ShutdownHandle::now` for as long as no clock is set, see BUG-042.
Outside the scope but on the same connections: `web/sync.rs`, `Poller::pause`,
`Exec::pace`. The lint above would list them.

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*
*Parts of the layer ignore the configured clock, and only one says so.*

`docs/timeouts-and-errors.md` and the rustdoc name one exception,
`web::Concurrency`. These use `Instant::now()` in production as well:

- `Threads::rest`, `reserve` and `work`: `worker_idle_timeout`.
- `Exec::pace` in `web/blocking.rs`: `self.crowd.waits(Instant::now())`, and four lines
  below that the pause is computed from `self.slot.handle().now()`. Two clocks in one
  decision.
- `Poller::pause` in `park.rs`.
- `Outbox::room`, for its 1 ms pause. `fallback::Sys::wait_for`, for what is left of a
  poll. `PathLock::take` in `local.rs`.

The last three measure how long something really took, and are right to. `Crowd` and
`worker_idle_timeout` are policy.

Enforcement: the lint of SHR-014, with an `expect` and a reason on each of the few that stay.

Bench: N/A

## SHR-017 - Interrupted calls on a stream follow several rules

*From `foundations`; paths relative to `crates/`.*
*Interrupted reads and writes of a polled stream: three rules.*

- `straumr_time::poll_stream`: wake and return `Pending`, "giving the deadline a
  turn". Used by the sockets of http, proxy and ws dial.
- `straumr-tls/src/stream/asynchronous.rs`: `read_some` and the write loops
  `continue` at once, without bound.
- `straumr-ws/src/opening.rs`, `permit`: at once, but at most 64 calls a poll.
  The established driver: a budget of 64 too (`BUDGET` in `tokio.rs`, and a bare
  literal in `permit`).

`reference/error-model.md` ("Streams") states the second one for everybody:
"`Interrupted` is dealt with inside, by making the call again at once." The rustdoc
of `poll_stream` says the opposite. For the built-in sockets it makes no
difference, since `poll_stream` is below. For a transport of the caller's that
keeps saying `Interrupted`, a TLS stream spins inside one poll, the executor's
thread is gone, and no `Cutoff::race` above ever gets its turn.

Move: decide on the bounded one, state it once in the error model, and give
`straumr-time` a small `Turns` budget for the drivers to use. tls has
`limits::ASYNC_POLL_BUDGET` for the handshake already.

Enforceable: textlint on `ErrorKind::Interrupted` in files that define a
`poll_` function is too crude. A family test with a transport that always says
`Interrupted`, driven under `Cutoff::race`, is the right check. ws has one for its
own opening.

*From `foundations`; paths relative to `crates/`.*

- `reference/error-model.md`, "Streams": `Interrupted` "at once", against
  `poll_stream` (SHR-017).

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*
*An interrupted call is repeated in six places.*

`transport::retry`, `retry` in `driver/tokio.rs`, `Shared::attempt`, `write_batch`, which does it
by hand between two calls of `attempt`, the loop in `driver/tokio/stderr.rs`, and
`straumr_time::poll_stream`, which is `retry` of the Tokio driver plus a rule about
timeouts.

They are not all the same. The blocking ones must look whether the session is over first,
and `write_batch` has to claim its bytes under a lock. But the one of the Tokio driver
is a copy, and it has diverged: `poll_stream` turns a `TimedOut` or `WouldBlock` of the
stream into `ConnectionAborted`, as `reference/error-model.md` demands under "Streams". A
stream given to `tokio::Sftp::from_io` whose connection the system gave up on ends there
as a `Failure` with a bare `TimedOut` in it. In this crate that is a cause and not a kind,
so the harm is small: a caller that looks for `TimedOut` in the chain takes the death of a
connection for a limit that ran out.

Move: `poll_stream` for the transport. For local sources and sinks, which are not that
stream, keep `retry` and say why.
Enforce: a textlint on `ErrorKind::Interrupted` in `src/` outside `transport.rs` and
`Shared::attempt`.

Bench: PARTLY - `brokkr bench tls-stream --driver tokio,futures-io --read-bytes 1` (wall, kv.ns_per_read) for a budget in the TLS loops, and `brokkr bench sftp-ops --driver tokio` (us_per_op) for `poll_stream` in place of `retry`. Neither has a transport that says `Interrupted`, so the spin itself does not show.

## SHR-019 - What macOS says to an option of a dead socket, three times

*From `foundations`; paths relative to `crates/`.*

`straumr_time::sockets::no_linger` (`Errno::INVAL` on Apple is success),
`straumr-server/src/lib.rs` `refused_as_over` (`InvalidInput` on Apple), and
`TcpOptions::apply`, which adds `ConnectionReset`. The first two are the same
fact found by different means. The third says that a second code exists "from TCP
itself", which `no_linger` does not know, and it sets options on the same accepted
sockets. If `ConnectionReset` can come from `SO_LINGER` too, `TimedSocket::new`
fails there where the server goes on. I cannot tell from reading whether it can.

Move: one `refused_as_over(&io::Error)` in `straumr_time::sockets`, used by all.
Enforceable: textlint on `target_vendor = "apple"` near `INVAL`/`InvalidInput`; weak.
A macOS test that resets a peer and then applies each option is the real one.

Bench: NONE - needs macOS, and a peer that resets before the options are set.

## SHR-022 - How often a wait looks up is chosen per site

*From `foundations`; paths relative to `crates/`.*

`straumr_time::sockets::SAMPLE` (100 ms) is documented as "how often a wait that
nothing may wake looks for a reason to end". The same question has other answers:
50 ms in `straumr-server/src/stub.rs` (`pause`), 50 ms in
`straumr-server/src/web/sync.rs` (`ContextInfo::wait_stop`), 50 ms
`SIGNER_WAIT_SLICE` in straumr-tls, 50 ms `CF_RUN_LOOP_SLICE` in straumr-proxy,
and 100 ms `TransportConfig::read_slice`, a literal that is not `SAMPLE`. The
pause for a stream that says it is ready and is not is `PACE` (10 ms) in
straumr-time and `PAUSE` (1 ms) in `straumr-server/src/time.rs`, `retry`, for the
same situation.

Move: use the two constants, or say at each site why it is another. Enforceable:
no, except by the constants being the only ones there.

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*
*A 1 ms pause for a stream that lies, twice.*

`time::retry` has `const PAUSE` "for a stream that says it has to wait and does not".
`Outbox::room` has another `const PAUSE` "for a socket that says it has room and takes
nothing". Same value, same reason. The neighbouring case in `Crowd` uses
`straumr_time::sockets::PACE` instead.

Bench: PARTLY - `brokkr bench server-idle --server callback --state idle,sync`, `brokkr bench server-idle --server blocking --state sync,stalled` and, for the slice of a signer, `brokkr bench tls-connect --driver tokio --signer descriptor --wait-us 100000`. Read voluntary_switches_per_connection_s for the servers and signer_done_to_resume for the signer. Misses the stub server, the macOS run loop, and the pauses for a stream that lies about being ready. See straumr#112.

## SHR-023 - Base64 and the civil calendar are written again

*From `foundations`; paths relative to `crates/`.*
*Base64 and `tchar` again.*

- Base64: `straumr_tls::der::base64_encode`/`base64_decode` (public),
  `straumr-ws/src/keys.rs` (`encode_base64`, with its own alphabet), and the
  `base64` crate in straumr-http, straumr-proxy and straumr-server. Two
  hand-written encoders and a dependency for one alphabet. ws can say that it
  wants a fixed-size array without allocating; `is_opening_key` needs only the alphabet.
- `is_tchar`: `straumr-server/src/web/forwarded.rs` has its own, ten lines
  below code that imports `trim_ows` from `straumr_http_core::grammar`, which
  exports `is_tchar`. Every other user in the family takes that one. Also
  `straumr-http-core/src/h2/conn/priority.rs` lists the characters inline.
  Delete both. Enforceable: textlint on `fn is_tchar` outside
  `grammar/class.rs`.

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*
*Two calendars and two Base64 encoders in the family.*

`x509/time.rs` and `straumr-http-core/src/date.rs` both have Hinnant's `days_from_civil` and `civil_from_days`, for `i64` and `i32` years. `der/pem.rs`
has Base64, `straumr-ws/src/keys.rs` its own encoder, and straumr-http, straumr-proxy and straumr-server depend on the `base64` crate.
straumr-tls and straumr-http-core do not depend on each other, and should not for this. straumr-tls does depend on
straumr-time, whose job is "what a timeout means". So for the calendar there is either a small home in straumr-time, or two copies with a reason.
Neither is a wrong answer today: both have tests. If they stay, the family tests could compare them over a range of days. That test is the enforcement.

*From `ws`; paths relative to `crates/straumr-ws/`.*

- `keys::encode_base64` with its own alphabet. straumr-tls has an encoder for PEM and exports it, and three other
  crates use the `base64` crate. The check of the output size there is an `assert_eq!` at run time over a const
  generic, where a type for the two sizes that occur (16 to 24, 20 to 28) would need none.

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

- The civil calendar is in `date.rs` and in `straumr-tls/src/x509/time.rs`, with the
  same names. `straumr-tls` cannot depend on this crate, so a copy is forced as
  long as there is no lower home. Both depend on, or could depend on, a small crate:
  `straumr-time` is under `straumr-tls` already, though its subject is timeouts.
  Nothing keeps the two in step; each has its own tests.

Bench: PARTLY - `brokkr bench ws-handshake --side client --transport memory` (us_per_handshake) has the encoder of straumr-ws, and `brokkr bench roots-load --source pem` (wall) the PEM decoder of straumr-tls. Misses the users of the `base64` crate, both calendars by themselves, and `is_tchar` in `web/forwarded.rs`.

## SHR-024 - Secrets are wiped with several strengths

*From `foundations`; paths relative to `crates/`.*
*Wiping secrets: three strengths.*

`straumr_tls::Zeroizing` (volatile writes, a fence), `Secret` in
`straumr-sftp/src/ssh.rs` (the same by hand, with an `unsafe` block), and best
effort through `black_box` in `straumr-http-core/src/buffer.rs` (`zero`),
`h2/hpack/mod.rs`, `straumr-ws/src/conn/memory.rs` (`wipe_vec`), `conn/send.rs`,
`keys.rs`. The last group explains itself: these crates forbid `unsafe`. But ws has
straumr-tls in every build and could use its volatile version from safe code for
the mask keys. `MaskGen::release` shows what a second copy costs: it fills the pool
with zeros and drops it without the `black_box` that `wipe`, ten lines above, uses for
the same buffer, so nothing keeps the compiler from removing those stores. The
same is true of the `pool.fill(0)` after a failed refill, though that one lives on.

Move: ws uses `straumr_tls::Zeroizing`. For straumr-sftp the duplicate is forced as
long as it does not depend on straumr-tls. Nothing keeps the copies in step.
Enforceable: textlint on `write_volatile` and `black_box` outside the owners.

*From `tls-symmetric`; paths relative to `crates/straumr-tls/src/`.*
*Other crates wipe in their own ways.*

`straumr-ws` has `black_box` wipes in `keys.rs`, `conn/memory.rs` and `conn/send.rs`,
although it depends on `straumr-tls`, whose `Zeroizing` is public. In
`MaskGen::release` the bytes are filled with zeros and freed with no barrier at
all, and on a failed refill filled with none, while `wipe` and `from_source` have one.
`straumr-http-core` has two forms (`buffer.rs`, `h2/hpack/mod.rs`), and
`straumr-sftp` its own volatile loop with its own `unsafe` (`ssh.rs`). The last two
do not depend on the TLS crate, which is the reason for the copies.

Move: a small crate, or a module of an existing leaf crate, that holds the volatile
wipe, used by all. That also takes `unsafe` out of `straumr-sftp`'s `Secret`.

Enforceable: a textlint on `write_volatile|black_box` in `crates/*/src` with one
owner.

*From `ws`; paths relative to `crates/straumr-ws/`.*
*Base64, entropy and wiping are the crate's own again.*

- Six wipes of its own: `MaskGen::from_source`, `wipe`, `release` and `next_key` in `keys.rs`, `wipe_vec` in
  `conn/memory.rs`, `Drop for DeferredPong` in `conn/send.rs`. They differ: `release` and the failed refill in
  `next_key` fill with zeros and have no `black_box`, and `release` frees the memory in the next line, which
  is the textbook store that an optimizer removes.

The rustdoc of `Connection::wipe` gives the reason: "a guaranteed wipe needs volatile writes, which need
`unsafe`, which this crate forbids". straumr-tls exports `Zeroize` and `Zeroizing` with volatile writes, for a `Vec` with
its spare capacity too, and straumr-proxy uses them. The crate can have the guarantee without a line of
`unsafe`. The comment in `wipe_vec` is about speed, and a message buffer is wiped on every free, so measure:
theirs writes a word at a time.

Enforced by: a text rule on `black_box` in `src/`, one on `getrandom::`, and one on the alphabet.

*From `sftp`; paths relative to `crates/straumr-sftp/src/`.*
*Volatile wiping, a second time, and only of the original.*

`Drop for Secret` is a copy of what straumr-tls has in `zeroize.rs`, with `unsafe` of
its own. The reason is good: this crate does no cryptography and does not depend on that
one. `notes/todo.md` has it in its list of unsafe code.

But the wipe does not reach what matters. `set_askpass` copies the secret into an
`OsString` for each spelling of the prompt. These copies live in `SshCommand`, in
`ValidatedSshConfig`, which is made to be kept for reconnects, and in the `Command` until
the session exists, and are freed as they are. `ValidatedSshConfig::command` clones them for
each connect. So with the built-in askpass, the only case where this crate passes the
secret on, the wiped copy is one of at least three. `docs/security.md` says
"`Secret` wipes its allocation", which is true and will be read as more.

Move: keep `Secret` in the template and make the variables in `render`. That leaves the
copies in `Command` and in the child, which nobody can wipe. Then say so in
`docs/security.md`. If the wiping is to have one owner, it is a crate of its own below both.
Enforce: `Environment` overrides typed as an enum with a `Secret` variant, so that a secret
cannot be an `OsString` before `render`.

Bench: PARTLY - `brokkr bench ws-messages --transport memory --size 1048576 --flow recv,send` (wall) for the message buffers, and `brokkr bench ws-messages --transport memory --flow send --side client --size 16 --send queued --depth 64` for the mask keys. The wipes of straumr-http-core are off by default and no bench turns them on, no bench uses the `Secret` of straumr-sftp, and whether a wipe really happens is for a test. See straumr#152.

## SHR-025 - A poisoned lock has several answers

*From `foundations`; paths relative to `crates/`.*
*Poisoned locks: one idiom written dozens of times, and three exceptions.*

Nearly every lock in production code is
`.lock().unwrap_or_else(PoisonError::into_inner)`. Two modules have a helper for it
(`straumr-proxy/src/util.rs` `lock`, `straumr-server/src/web/h2/mail.rs` `lock`),
several types have a private `fn lock(&self)`, and the rest write it out. The
exceptions:

- `straumr-http/src/client/pool.rs`, `Pool::lock`: a poisoned lock is
  `Error::invariant()` for ever, "a poisoned topology cannot safely admit more
  work". One panic under it leaves a client that refuses every request until the
  application builds another, and `Ticket::failed` skips its cleanup in silence
  (`&& let Ok(mut origins) = ..`). Nothing reports that the client is dead. It
  can be right, but it is the opposite of `session.rs`, `slots.rs` and
  `waiting.rs` in the same crate, and nothing says why those are safe.
- `straumr-server/src/stub.rs`: `.lock().unwrap()` in the serving path, and
  recovery in `Incomplete::drop` in the same file. The caller's closures
  (`matches`, `reply`) seem to run without the lock, so I know of nothing that
  poisons it. The two spellings still contradict each other.
- `straumr-tls/src/tls/keylog.rs`: `.expect("keylog mutex")` in one method and
  recovery in the next.

Move: a `Lock` wrapper around `Mutex` whose `lock()` recovers, in the shared crate, and
`Mutex` itself for those who want to know. Enforceable: `std::sync::Mutex::lock`
in `disallowed-methods`, with the wrapper as the one `expect`.

*From `http-client`; paths relative to `crates/straumr-http/src/`.*
*Lock poisoning has four answers.*

| Lock | What a poisoned one does |
|---|---|
| the pool's origins (`client/pool.rs`) | every later request of the client fails with `Local(Invariant)`, for good |
| `Slots`, `Waiting`, `Capacity`, `LastWord`, `Bin`, `Progress` | taken anyway (`PoisonError::into_inner`) |
| the body buffer of a pipe | that exchange fails |
| `Place::stage` in `Drop for Lease` | `is_ok_and(..)`: a poisoned lock counts as "not on the wire", so the lease is not given back |

The first three have a stated reason. The last contradicts `Shared::settle`, which takes the same lock with
`into_inner` a few lines above. If that lock were ever poisoned, `leases` would stay above zero, the connection
would never expire and never leave, and its slot would be gone. I found no way to panic under it, so this is
a divergence and not a defect.

Repair: `stage` needs no lock of its own. Its comment says that it is changed "only by `Shared::settle`, under
the capacity's lock". Keep the stage inside `Shared`, keyed by a place number, and the question is gone.

Enforce: by the structure.

Bench: N/A

## SHR-028 - PEM is split into blocks at many places, by different rules

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*
*Labels of PEM, and five scanners for its markers.*

`"PRIVATE KEY"` is spelled in `ec/boxed.rs`, `ec/x25519.rs`, `rsa/codec.rs`, `x509/privkey.rs` (with the full header line again beside it),
and `straumr-server/src/tls.rs`; `"ENCRYPTED PRIVATE KEY"` in `pbes2.rs` and `privkey.rs`; `"EC PRIVATE KEY"`, `"RSA PRIVATE KEY"`
and `"CERTIFICATE"` in both crates.

Worse is the finding of blocks, since `pem_decode` handles one block of one label:

- `der::pem_decode`: the marker anywhere, also in the middle of a line; a second one of the same label is an error;
- `AnyPrivateKey::from_pkcs8_pem`: `contains` of two full headers;
- `rsa/jose.rs::from_pem`: the text has to *start* with the RSA header, so a comment before a PKCS#1 key makes it look for PKCS#8;
- `roots.rs::add_file`: only a header at the start of a line, "a marker embedded in a broken header or a comment cannot start a
  new trust anchor";
- `straumr-server::tls::Identity::from_pem`: splits the chain at `END` lines and the key at `-----BEGIN `.

The rule that `roots.rs` thought through for trust anchors does not hold for certificates of an identity or for keys. And
"whatever private key is in this PEM" (PKCS#8, SEC1, PKCS#1) exists only in straumr-server, although `AnyPrivateKey` calls itself
the way to "load whatever key is in this file". Move: a sans-IO `pem::blocks(&str)` iterator of `(Label, Result<body>)` with the
rule of `roots.rs`, an `enum Label`, and `AnyPrivateKey::from_pem`. Enforce: yes, a text rule for `-----BEGIN` outside
`der/pem.rs`, tests skipped, over `crates/*/src`.

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*
*PEM is split in `roots.rs`, beside the decoder.*

`native::add_file` has its own `BEGIN` and `END`, its own rule for where a block may start, and
then calls `der::pem_decode` for one block. `RootCertStore::add_pem` and `CrlStore::add_pem`
take exactly one block and refuse a document with two.

So nobody can load a bundle of private CAs from a string. The natural call,
`add_pem(bundle)`, fails with "the trust anchor is not a usable certificate", caused by a bare
PEM error. The tolerant reader exists and is out of reach unless the bundle is a file.

The `tls-x509` reading lists the scanners of markers. From this side the wish is
a public `add_pem_bundle(&str) -> report`, on the one iterator over blocks that `add_file` would
use as well.

Enforce: a textlint on `-----BEGIN ` outside `der/pem.rs`.

*From `tls-pubkey`; paths relative to `crates/straumr-tls/`, or its `src/`.*
*PEM labels are literals at every use.*

`"PRIVATE KEY"` is spelled in `rsa/codec.rs` (three times), `ec/boxed.rs` (twice),
`ec/x25519.rs` (twice) and `x509/privkey.rs`. `"RSA PRIVATE KEY"` is in
`rsa/codec.rs` three times, `"EC PRIVATE KEY"` in `ec/boxed.rs` twice.
`"ENCRYPTED PRIVATE KEY"` is a constant in `der/pkcs8/pbes2.rs` and a literal in
`x509/privkey.rs`. Some labels are constants already (`PUBLIC_LABEL` in
`rsa/codec.rs`, `SPKI_LABEL` in `x509/pubkey.rs`).

The rule for recognising a document has already diverged:

- `Ps256Signer::from_pem` (`rsa/jose.rs`) decides with
  `trim_start().starts_with("-----BEGIN RSA PRIVATE KEY-----")`.
- `AnyPrivateKey::from_pkcs8_pem` uses `contains`.
- `pem_decode` uses `find`, so it allows text before the first boundary.

A PKCS#1 file with a comment above the key therefore loads through
`BoxedRsaPrivateKey::from_pkcs1_pem` and fails through `Ps256Signer::from_pem`,
which takes it for PKCS#8 and reports a bare PEM error.

An enum `PemLabel` taken by `pem_encode` and `pem_decode`, and one `pem_kind(text)`
in `der`, would fix both. Enforceable by the signature, or by a text rule on
`"[A-Z ]*PRIVATE KEY"` outside `der/pem.rs`.

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*
*The PEM grammar of a chain is parsed here.*

`Identity::from_pem` splits on
`-----END CERTIFICATE-----` and selects key labels itself, since `pem_decode` in
`straumr-tls` takes one block. `RootCertStore::add_pem` there takes one certificate as well, so
whoever has a bundle of roots has to write the same split again. An iterator over blocks belongs
in `der/pem.rs`, for both.

Bench: PARTLY - `brokkr bench roots-load --source pem,directory` (wall) has the splitter of `roots.rs`, so it shows what one shared iterator costs. Misses `Identity::from_pem` and the PEM forms of keys; key-load takes DER.

## SHR-031 - Defaults are copied into prose with nothing that compares them

*From `ws`; paths relative to `crates/straumr-ws/`.*
*`docs/timeouts-and-errors.md` names a method that does not exist.*

The table for straumr-ws has `Dialer::with_keepalive`. The method is `Dialer::with_tcp_keepalive`, and has
to be, since `Keepalive` is something else here. The row for `ProxyConnector::with_keepalive` is right,
which may be where it came from. Enforced by: compiling the names. The README of the crate is already a
doctest through `include_str!`. A `rust` block in the page with one call of each setting it lists, included
by a doc item in `straumr-family-tests`, would fail on a renamed method.

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

`docs/timeouts-and-errors.md`
(about twenty server values), `docs/security.md` (six of `Admission`), and `README.md`
(256 and 16). All that I compared are right today. Fact, of the same kind and found on the way: the same
table names `Dialer::with_keepalive`, and the method is `Dialer::with_tcp_keepalive`
(`crates/straumr-ws/src/dial.rs`).
Enforce: a unit test that reads the table and compares it with `Default`, or a `script_check`
that at least checks that every `Type::name` in the first column exists. The second would
have caught the wrong name.

*From `http-client`; paths relative to `crates/straumr-http/src/`.*
*Documentation restates defaults that no test compares.*

`docs/timeouts-and-errors.md` repeats nine defaults of this crate, `docs/security.md` five and the README
one. The rustdoc of `socket::dial` says "or 250 ms pass" where the code says `DEFAULT_ATTEMPT_DELAY`, and
that of `DnsPool` says "16 permits". `LimitKind::ResponseLine` says "8 KiB each" of a default that belongs to
`straumr_http_core::Limits`. All agree today.

This copy is forced: a guide has to say numbers. What is missing is something that keeps the two in step.

Enforce: a unit test that reads the table of the guide and compares, or the asserting doctest of HTTP-044 with the
guide linking to it. For rustdoc, name the constant.

*From `proxy`; paths relative to `crates/straumr-proxy/src/`.*
*Defaults and limits are copied into prose in four places.*

`tuning.rs` owns the numbers. They are repeated in rustdoc ("9 seconds by default",
"3 seconds by default", "one minute", "30 seconds", "60 seconds", "more than 1 MiB"
at `SettingsFileFailure::TooLong`), in `docs/proxy-discovery.md` (20,000,000 loops,
recursion 400, 32 lookups, 1 MiB three times, 1,024, 64, 300 s, 4 addresses, 2/4/8 s),
in `docs/timeouts-and-errors.md` and in the README. "9 s" is moreover derived
(`DEFAULT_CONNECT_TIMEOUT` minus `CONNECT_MARGIN`), so a change in **straumr-http**
makes three texts here wrong. All agree today as far as I compared them.

Enforce: this is checkable. A script in `scripts/` that reads the constants and looks
for them in the docs' tables, or a test in this crate that includes
`docs/timeouts-and-errors.md` and asserts the rows. Else drop the numbers from
rustdoc and link to the table.

*From `foundations`; paths relative to `crates/`.*

- `docs/timeouts-and-errors.md`, table of straumr-ws: `Dialer::with_keepalive`
  does not exist. It is `Dialer::with_tcp_keepalive`.

*From `foundations`; paths relative to `crates/`.*

- Its tables leave out settings that exist: `Admission::accept_retry` (25 ms,
  mentioned above the table without its default), `Admission::accept_poll_interval`
  (5 ms), `blocking::Config::disconnect_poll_interval` (5 ms), `worker_idle_timeout`
  of both web servers (10 s), and `ResolverBuilder::refresh` (60 s) of the proxy.
  "Every timeout below" is then true and not the answer to "what can I tune".
- The same file says which crates honour `Duration::MAX`: time, http, server, ws and
  proxy. straumr-tls does too (`Readiness::wait_timeout`).

Bench: N/A

## SHR-032 - Names in `straumr-time` that collide, and hidden API that nothing compares

*From `foundations`; paths relative to `crates/`.*

- `Limit`, "which of two limits came first", stands beside `Limit` in straumr-sftp and `Limits` in http-core. `Waits`,
  the mark of a transport, stands beside `straumr_http::socket::Waits`, which hears what a dial waits for, and straumr-ws
  and straumr-proxy have both in reach. Either rename touches several crates at once.
- `sockets` is public and hidden from the documentation, and its siblings use it by a caret requirement. It promises
  the same as the visible API now. Nothing checks that before a release: a comparison of the public API that includes
  hidden items would.

Bench: N/A

## SHR-033 - Every crate's tests make clocks of their own

*From `foundations`; paths relative to `crates/`.*
*Clocks for tests.*

`HandClock` is the shared one. Beside it I count some twenty-five implementations of `Clock` in
test code: `Manual(Mutex<Instant>)` with a sleep that never ends in
`straumr-time`, `straumr-http/src/client.rs`, `straumr-proxy` (`connector.rs`,
`logins.rs`, `work.rs`, `tuning.rs`, `testing.rs`, `pac/script.rs` more than once) and
`straumr-http/tests/driver.rs`; `Ticking` and `Leaping` in `straumr-http/src/client.rs`,
`socket.rs` and `straumr-ws/tests/async_driver.rs`; `Still`, `Jump`, `Slow`,
`Late`, `Behind`, `ManualClock`. Most are one of four behaviours: moved by hand
without waking, one step per reading, every sleep ready at once and recorded,
stopped. `HandClock` does the first (`slip`) and the last already.

`straumr-time` itself cannot use `straumr-test-support` without a dev-dependency
cycle, which cargo allows but the crate then compiles twice. That copy is forced.

Move: `HandClock::ticking(step)` and `HandClock::leaping()`, then delete.
Enforceable: textlint on `impl .*Clock for` in test code outside
`straumr-test-support` and `straumr-time`, with a marker for the odd ones.

*From `http-client`; paths relative to `crates/straumr-http/src/`.*
*Ten hand-made clocks beside the one in the support crate.*

`straumr_test_support::HandClock` can be moved with and without waking. This crate still has: `TestClock`,
`Ticking` and `Manual` in `client.rs`, `Ticking` and `Leaping` in `socket.rs`, `Still` in
`socket/connect.rs`, `Behind` in `transport.rs`, `Script` in `session.rs`, `Manual` and `Recorder` in
`tests/driver.rs`.

`Manual` in `client.rs`, `Still` and `Behind` are a `HandClock` that nobody moves or that is moved by
`slip`. `Manual` in `tests/driver.rs` is a second implementation of it, with waiters released by a dropped
channel; the only thing it adds is a count for one deadline (`waiting_for`). `Ticking` is there twice, the
same but for one type path. `Leaping` is also in `straumr-time/src/clock.rs`. `Script` and `Recorder` do
something of their own. The other crates have several more of each kind.

Repair: `HandClock::waiting_until(at) -> usize`, and `Ticking` and `Leaping` as modes of the support clock.

Enforce: a textlint on `impl .*Clock for` in tests, with a list of owners, as `test-environment-owners` does.

Bench: N/A

## SHR-034 - Test peers, identities and their dates are set up again in each file

*From `foundations`; paths relative to `crates/`.*
*The same loopback peers, five times.*

- A self-signed `localhost` identity with its trust: `identity` in
  `straumr-proxy/tests/support/mod.rs` and `straumr-ws/tests/dial.rs` are the same
  function to the letter. `straumr-http/tests/tls_errors.rs`,
  `straumr-family-tests/tests/stuck.rs` (`configs`), `straumr-server/tests/tls.rs`
  and `peers.rs`, `straumr-tls/tests/support/mod.rs` and `ureq_projects.rs` have
  close relatives. The validity (2024 to 2044 or 2045) is written out in well over a dozen
  places, half with one end and half with the other.
- `serve` (a thread per connection, `Peer::new(socket, LIMIT)`): the same
  function in the same two files; a serving-once version in
  `straumr-http/tests/{driver,tls_errors}.rs`.
- Reading a head byte by byte up to the empty line: `head` or `read_head` in
  `straumr-family-tests/tests/errors.rs`, `straumr-http/tests/driver.rs`,
  `straumr-http/tests/tls_errors.rs`, `straumr-proxy/tests/support/mod.rs`
  (twice), `straumr-ws/tests/dial.rs`. They differ in what an early end does:
  return what there is, or panic.
- A `CONNECT` proxy: `tunnel` in `straumr-family-tests/tests/common`, `proxy` in
  `straumr-ws/tests/dial.rs`, the full one in straumr-proxy.

Move: `straumr_test_support::http` (`head`, `serve`, `serve_once`, `tunnel`) and a
`straumr-test-support` feature or second crate for the TLS identity. It
would depend on straumr-tls, which has test-support as a dev-dependency. That is
the cycle to weigh: a separate `straumr-test-tls`, unpublished, avoids it.
Enforceable: no, except the date by a textlint on `Time::utc\(204`.

*From `tls-surface`; paths relative to `crates/straumr-tls/src/`.*
*Validity periods of test certificates are written out everywhere, and expire.*

`Time::utc(2024, 1, 1, ..)` to 2034, 2044 or 2045 is written out in some twenty places in `tls/tests/`, `stream/tests.rs` and `tests/`,
with at least three different ends. Tests that pin no `verification_time` go by the clock of the machine. Those
with 2034 begin to fail then, all at once, and on any machine whose clock is before 2024 today. Some tests are
right about it: `options.rs` has a `now()` of 2030 and pins it.

Move: `test_util::validity()` for unit tests and one in `tests/support`, and a pinned clock in the
configurations that the helpers build. `x509::Certificate::loopback_server` takes a `Validity`, so the helper can be a single
function. Enforced by: a textlint for `Time::utc(2024, 1, 1` outside the two helpers.

*From `tls-x509`; paths relative to `crates/straumr-tls/src/`.*
*Test keys and dates are set up again in each file.*

`test_util::rsa_test_key_a` and `rsa_test_key_b` in `lib.rs` load the two RSA test keys. `crl.rs` and `ocsp.rs` each have `rsa_a` and `rsa_b`
with their own `include_str!`, `tls/pki/crls.rs` one more, and `tls/pki/revocation.rs` three inline. (`sct.rs` calls the shared one, then encodes and decodes the
key to get a copy, though the type is `Clone`.) `fn validity()` from 2024 to 2034 is written eight times. Nobody compares it with the real clock as far as I saw, so
2034 is no deadline. Move: `test_util`. Enforce: yes, a text rule that `testdata/rsa2048_test_` occurs in `src/lib.rs` only.

*From `tls-trust`; paths relative to `crates/straumr-tls/src/`.*
*The limit of 825 days on macOS is known to three test files.*

`crates/straumr-tls/tests/system.rs`, `system/tests.rs` and the tests of
`crates/straumr-http/src/tls.rs` each build "valid from yesterday for 90 days" and explain it
with macOS. `straumr-test-support` is the place for it. That crate would have to return plain
Unix seconds, so as not to depend on `straumr-tls`.

Enforce: no, short of review.

Bench: N/A

## SHR-035 - Many tests still choose their own patience

*From `foundations`; paths relative to `crates/`.*

`straumr_test_support` has `patience()`, set by `STRAUMR_TEST_PATIENCE`, with `watched`, `guarded` and `eventually` on top
of it. The guards of straumr-tls and the family tests use them. Many tests in straumr-server, straumr-proxy, straumr-sftp,
straumr-http and straumr-ws still give `recv_timeout` a number of their own where they mean "long enough that only a hang
reaches it", and a slow machine cannot raise those.

Move: go through them, and leave alone each time that is what the test is about. A text rule would be noisy, for the same
reason.

Bench: N/A

## SHR-037 - Host programs are required by some tests and optional in others

*From `foundations`; paths relative to `crates/`.*

`require_peer` fails, `has_peer` prints `SKIPPED` and passes. The choice is made
per test: `node` and `curl` are optional in `straumr-http/tests/interop.rs` and
`straumr-proxy/tests/http.rs` and required in
`straumr-server/tests/{peers,http2,tls,web,blocking}.rs`. On Unix it does not
matter, since `host_peers_are_installed` fails first, but only if that crate's
tests run: `brokkr test -p straumr-http` skips on a host where `-p straumr-server`
fails. Under nextest a passing test's output is not shown, so "stay visible" in
the comment in `has_peer` is true of libtest only; `scripts/ci_required_tests.py`
exists because of that, and names no interop test.

Move: the platform decides, in one place: required on Unix, optional on Windows.
Then `has_peer` can be private to test support.

`find` in test support and `resolve_program` in `straumr-sftp/src/ssh.rs` are two
PATH searches with the same rules (executable file, `.exe`, absolute). They agree
today. The production one could be used by nobody else, so that duplicate is
fine as it is, except that a difference would let a sftp test find an `ssh` that
the crate would not.

Bench: N/A

## SHR-039 - Nothing says when a public error type is missing from the family's lists

*From `foundations`; paths relative to `crates/`.*

`straumr-family-tests/tests/errors.rs` lists every public error type by hand, and `straumr-server/src/lib.rs` a second
time for its own. A new type has two places to be forgotten in. A search of the sources is not enough, since it does not
see re-exports and features. Move: an `error!` macro that defines the assertion with the type, or a comparison with the
output of rustdoc.

Bench: N/A
