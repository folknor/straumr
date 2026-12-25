# Hygiene hunt: foundations

Scope: `straumr-time`, `straumr-diagnostics`, `straumr-test-support`,
`straumr-family-tests`, the documents that carry their rules, and whether the
family uses them. Everything here is from reading. Nothing was built or run.
Numbers in brackets are the questions of the brief. Paths are relative to
`crates/` unless they begin with `docs/`, `reference/` or `scripts/`.

What looked sound: no production output goes around `straumr-diagnostics`
(every `println!`/`eprintln!` in `src/` is a test, a doc example or a table
generator, though for `straumr-tls` the CPU kernel report is one more, behind
its own owner). `limit`, `Deadline`, `Cutoff`, `Alarm` and `sockets::wait` are
used rather than rebuilt in most places. The timeout defaults in
`docs/timeouts-and-errors.md` that I compared with the code (HTTP client,
server, WebSocket, SFTP, proxy) all match it.

## A. One rule, several owners

### A1. The TCP keepalive rule exists twice and has diverged [1, 2, 5]

- `straumr-http/src/socket/connect.rs`, `prepare`: hands the duration to
  socket2 as it is. A time the kernel does not take fails the dial as
  `DialError::Local`. The rustdoc of `Config::tcp_keepalive` says so (Linux
  takes 1 to 32767 seconds, Unix drops a fraction).
- `straumr-server/src/lib.rs`, `TcpOptions::set`: rounds up to a whole tick
  (`socket_timer`) and clamps to 32767 seconds, with a comment saying why: "Linux
  refuses more, and then every connection would fail over a setting."

So `Duration::from_millis(500)` works on an accepted socket and fails every dial
on Linux. The Windows part, one second between probes with a seven-line comment,
is copied word for word in both. The default of 60 s is written twice as well:
`straumr_http::socket::DEFAULT_TCP_KEEPALIVE`, which straumr-proxy and straumr-ws
read, and the literal in `TcpOptions::RUNTIME`.

The client's version is also the "typo fails hours in" case:
`Config::validate` checks `connect_timeout`, `ping_timeout` and every limit, and
not `tcp_keepalive`, so a value that no dial can use passes construction. The
same goes for `Dialer::with_tcp_keepalive` and `ProxyConnector::with_keepalive`,
whose rustdoc does not mention the range. `Duration::MAX` is mapped to "off" three times on the
way (`Client::acquire` or `Dialer::prepare`, then `prepare`), because the field
in `Target` is a bare `Option<Duration>`.

Move: one type, say `straumr_time::sockets::Keepalive`, made from a `Duration`
once, that holds the rounding, the clamp, `MAX` as off, the Windows interval and
the default, and that applies itself to a socket. Both crates take that type.

Enforceable: yes. Put `socket2::Socket::set_tcp_keepalive` in no
`expect(clippy::disallowed_methods)` outside that module: the ban is there
already, so a textlint for `TcpKeepalive::new` with one excluded file is enough.
The type makes an unchecked value unrepresentable in `Target`.

### A2. "Nobody is quoted in Debug" is implemented seven times, and the copies differ [1, 5, 9]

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

### A3. A day is spelled five times, and the way to cap by it about fifteen [1]

`straumr_time::MAX_WAIT` is the owner. Copies:

- `straumr-server/src/tls/stream.rs`, `READ_TIMEOUT`, and
  `straumr-server/src/web/blocking.rs`, `READ_TIMEOUT`: the same constant with the
  same meaning (how long a taken-over stream reads unless told otherwise), defined
  twice in one crate.
- `straumr-sftp/src/types.rs`, `MAX_TIMEOUT` (86 400): the upper end of a
  `SessionTimeout`. `docs/timeouts-and-errors.md` calls both "one day" as if it
  were one rule.
- Tests: `straumr-http/tests/driver.rs` (`Recorder::check`), the `day` in
  `straumr-tls/src/tls/signer.rs`.

`Deadline::wake` exists so that nobody writes the cap. It returns an `Instant`,
while most callers in straumr-server need a `Duration`, so they write
`end.instant().map(|_| end.left(now).min(MAX_WAIT))` or
`left.min(MAX_WAIT)`: `admission.rs`, `blocking/listener.rs`, `web/runtime.rs`,
`web/concurrency.rs`, `web/park.rs`, `tls/stream.rs`, `blocking/context.rs`,
`blocking/transport.rs`. `straumr-server/src/web/sync.rs` and `straumr-tls/src/tls/signer.rs` do call
`wake`, and then subtract `now` again.

Move: `Deadline::step(now) -> Option<Duration>` (what is left, at most
`MAX_WAIT`, `None` for never), use it in all of these, and make `MAX_WAIT` private
to `straumr-time` except for `straumr-sftp`'s limit, if that is meant to be the same day.

Enforceable: a textlint on `\.min\((?:crate::time::)?MAX_WAIT\)` and on
`24 \* 60 \* 60|86_400` in `crates/*/src/**` outside `straumr-time`, or simply
the constant no longer being public.

### A4. `run_both` and `contain` are copied between two crates, with relatives in two more [1, 5]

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

The last two have diverged into a hole. `drop(std::panic::catch_unwind(go))`
drops the panic payload outside any guard. Every other version documents that the
payload "may panic again" and contains or forgets it. A payload whose own `Drop`
panics leaves `Guarded::drop` or `Cause::drop` as a panic, in the middle of
taking a connection's task down, which is what both comments say must not happen.
From reading, not reproduced. It takes a caller whose reader or error panics with
such a payload.

Move: one small module (`contain`, `run_both`, `to_each`) in a shared crate.
`straumr-time` is the only one everybody has, and the subject does not fit its
name. It would justify a hidden module there, as `sockets` is, or a small
unpublished-API crate.

Enforceable: textlint on `catch_unwind` in `crates/*/src/**` outside that module
and the few places that carry a panic to somebody (`perform`, `Worker::run`,
`drive`, `unless_it_panics`), which get a marker.

### A5. Three wall clocks, two monotonic ones [6]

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
no reason to exist (see F1).

### A6. The system's clock lives in the HTTP client [2, 6]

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

### A7. Interrupted reads and writes of a polled stream: three rules [5]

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

### A8. "Not a kind that asks for another try" is spelled five times [1, 5]

`WouldBlock | Interrupted => Other` in `straumr-server/src/failure.rs` (`lasting`),
`straumr-server/src/web/filter.rs` (`Chain::fail`), `straumr-server/src/web/sync.rs`
(`terminal`), `straumr-sftp/src/error.rs` (`From<Error> for io::Error`), and
`straumr-tls/src/connector.rs` (`Wire::write`). The rule is the error model's
("Streams") and `over` is the version for a stream that has ended. The five agree
today on the kinds. `TimedOut` is the open question: `over` treats it as "go on",
sftp passes it through on purpose, the server's two leave it alone without a word.

Move: `straumr_time::lasting(kind)` beside `over`, with the `TimedOut` question
answered in its rustdoc.

Enforceable: textlint on `WouldBlock \| (io::)?ErrorKind::Interrupted => .*Other`.

### A9. What macOS says to an option of a dead socket, three times [1, 5]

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

### A10. "This process has run out of something" is classified three times [1]

`straumr-http/src/socket/connect.rs` (`os::EXHAUSTED`, `exhausted`),
`straumr-server/src/blocking/listener.rs` (the recoverable accept errors),
`straumr-proxy/src/pac/script.rs` (`lookup_broke`). Each has EMFILE, ENFILE and
ENOBUFS or 10024 and 10055, and `OutOfMemory`. The Winsock numbers are bare
literals in three files. They agree today. The accept list has more on top, which
is its own.

Move: `straumr_time::sockets::exhausted(&io::Error)`. Enforceable: textlint on
`\b100(24|55)\b` outside the owner (excluding `straumr-tls`, where RFC 10024 is
cited).

### A11. Doubling pauses: three small types and one inline [5]

`Backoff` in `straumr-tls/src/stream/signing.rs` (50 us to 10 ms), `Backoff` in
`straumr-sftp/src/process.rs` (1 ms to 50 ms), and inline in
`straumr-sftp/src/driver/tokio/child.rs`, `orphans::run` (1 ms to 1 s), in the
file that uses the crate's own `Backoff` a hundred lines above. The proxy's login backoff is
computed from a count and is another thing.

Move: `straumr_time::Backoff::new(first, longest)`. The upper ends then stand where
they are chosen. Not enforceable beyond review.

### A12. How often a wait looks up is chosen per site [1, 2]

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

### A13. Entropy: four shapes and two sources [6]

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

### A14. Base64 and `tchar` again [1]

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

### A15. Wiping secrets: three strengths [1, 9]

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

### A16. Poisoned locks: one idiom written dozens of times, and three exceptions [5, 7]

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

### A17. Thread names [3]

`straumr-http`, `straumr-pac`, `straumr-conn`, `straumr-stub`, `straumr-poll`,
`straumr-worker`, `straumr-tls-timer`, `straumr-tls-worker`. But `sftp-read`,
`sftp-write`, `sftp-process`, `sftp-interrupt` and `sftp-orphans` in straumr-sftp, and no name
in `straumr-proxy/src/aside.rs`, whose threads are the ones that can be left
behind for hours on a dead file server and that an operator will find in a thread
list. Also, only sftp and the server's poller report a thread that could not be
started; `aside`, the PAC worker, `straumr-http/src/session/home.rs`,
`reactorless.rs` and `Threads::start` leave that to the returned error.

Move: `spawn_named` (`straumr-server/src/lib.rs`) into the shared crate, adding the
`straumr-` prefix and one diagnostic event. Enforceable: textlint on
`thread::(Builder::new|spawn)` in `crates/*/src/**` non-test code.

## B. straumr-diagnostics

### B1. Every new event is a debug event unless somebody remembers [3]

`Event::level` ends in `_ => Level::Debug`. The enum is in the same crate, so the
match could be exhaustive at no cost, and the compiler would ask the question. The
wildcard shows:

- `EntropyUnavailable` and `TlsEntropyUnavailable` are Debug: a host without
  randomness, where a handshake fails or, in `ambient_salt` in
  `straumr-tls/src/rsa/private_op.rs`, the RSA blinding goes on with a zero salt.
  `TlsKeyLogUnavailable`, a development aid, is Warn.
- `SftpWorkerStartFailed`, `ServerPollWorkerSpawnFailed`, `ServerPollWaitFailed`,
  `ServerPollRegistrationFailed` and `ServerAcceptRetry` (out of descriptors) are Debug.
  `SftpReadFailed` is Warn.
- `WsRefusalWriteFailed` is Warn: a best-effort answer to a peer that is gone,
  which any stranger can cause at will. `ServerFailed` for the same thing is Debug.
- `HttpPingTimeout` is Warn, `WsIdleTimeout` and `WsCloseTimeout` are Debug.
- `ServerDrained` with survivors (connections cut off at a stop) is Debug, the
  same as without.

Write the rule down: Error for a bug, Warn for what an operator has to act on
(this host, this configuration), Debug for whatever a peer can cause. Then sort
them. Enforceable: remove the `_` arm. That is the whole fix for the future.

### B2. The same failure has two names [1, 3]

`EntropyUnavailable` and `TlsEntropyUnavailable`. The second comes from `ConfigRng`
and `translate::entropy`, the first from ws, http, sftp, proxy, the server's
self-signed identity and from inside straumr-tls itself (`ambient_salt`). So the
prefix does not tell the crate, and an observer that watches for one misses the
other. `straumr-tls/tests/diagnostics.rs` watches the `Tls` one alone.

Also, who reports is repeated: six sites wrap a source in `inspect_err(|_|
report!(EntropyUnavailable))`. With one entropy source type (A13) the source
reports, and a site cannot forget.

### B3. What the events leave out [3]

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
- `HttpRetirement::PoolDropped` for three different reasons is in
  `notes/todo.md` already.

Enforceable: that an event has an id, by construction: give the connection types a
`Reporter { id }` that `report!` requires. Not the rest.

### B4. The observer cannot be handed in, so each test of an event needs a process [2, 6, 7]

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

### B5. Smaller things

- `HttpRetirement`, `ServerPhase` and `Level` are exhaustive, `Event`,
  `ProxyRouteFailure`, `ProxySettingsOrigin`, `CertificateRejection` and
  `CrlRejection` are `#[non_exhaustive]`. The first two are lists that
  grow, by the look of them. `ServerPhase` is re-exported as `straumr_server::Phase`.
- `ProxyRouteFailure::Lookup` documents itself as never produced ("Route
  attempts do not produce them today"). [10]
- `emit` is public beside `report!`, and calling it from a crate evaluates the
  payload in builds without diagnostics, which is what the macro is there to
  avoid. Nobody does. Hide it (`#[doc(hidden)]`) or lint it. 
- The `log` target `"straumr"` is a literal in `emit` and in `enabled`, and the test has a third.
  One target for the whole stack also means that an application cannot turn on
  TLS and leave out the server; `straumr::tls` and so on would cost nothing,
  since loggers match by prefix.
- The log line is the `Debug` of the variant. There is no text that says what
  to do, and renaming a variant changes what operators grep for.

## C. straumr-time

- **`sockets` is `pub` and `#[doc(hidden)]`, "may change with any release".**
  Siblings ask for each other by caret (`reference/releasing.md`), and under
  `0.0.x` that is an exact pin, so it holds now. From `0.1.0` on, a server 0.1.1
  can be resolved against a time 0.1.2. The releasing guide says that this has to work and calls
  changes to "any public API" breaking; this module's own text says the opposite.
  One of the two sentences has to go before 0.1. Enforceable: a public-API diff in
  the release check that includes hidden items. [1]
- **`Limit` is a poor name** for "which of two limits came first": straumr-sftp has `Limit`
  and http-core `Limits`, and callers write `straumr_time::Limit::Added` in
  full (`straumr-proxy/src/connector.rs`). Also `straumr_time::Waits` (a transport's
  mark) and `straumr_http::socket::Waits` (hears what a dial waits for) are
  unrelated types with one name, and straumr-ws and straumr-proxy have both in reach.
- **`exchange` and `complete` read the real clock for `PACE`** while everything
  else of `exchange` goes by the clock of the `Watch`. `waits_that_lead_nowhere_are_spaced_out`
  therefore really sleeps. `complete` got it right with `Steps::now` and
  `Steps::pause`. [6]
- **`straumr-tls/src/tls/signer.rs`, `poll_until_ready`,** is a third loop around
  `poll` that keeps a deadline over `EINTR` (after `complete` here and the
  server's), with its own conversion to milliseconds where `sockets::timespec` takes the
  duration. It needs the `socket` feature of straumr-time, which straumr-tls does not
  turn on. The conversion through a rounded-up millisecond count is a left-over of
  `poll(2)`: it goes back into a `Timespec` in the same function. On a system that is not Unix,
  `Readiness::wait_timeout` says "ready" at once whatever the limit, which its rustdoc hints at. [1, 11]
- The README names `without_waiting` and `Waits` and not `exchange`, which is
  what the module is mostly about, nor `Cutoff::cap` with `Limit`.

## D. Test support, and what the crates' tests build beside it

### D1. Clocks for tests [1]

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

### D2. The same loopback peers, five times [1]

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

### D3. "Fail rather than hang", per file [1, 5]

`watched` in `straumr-family-tests/tests/sftp_process.rs` and again in
`straumr-sftp/src/driver/blocking.rs`; `guarded` in
`straumr-family-tests/tests/stuck.rs`; the guard thread in
`straumr-time/src/socket.rs`; the same in
`straumr-tls/src/stream/reactorless.rs`. `HandClock::sleep_after` and
`HandClock::run_out` are themselves without a bound: a sleep that never comes
hangs the test until nextest's limit, without a word about what it waited for.
Move: `watched(limit, work)` and `eventually(what, condition)` in test support, and
use the first inside `sleep_after`. The limits of these waits are a private
`LIMIT` of 2, 3, 5, 10, 20 or 60 seconds in each file. There is no way to raise them all on a
slow machine; one constant with an environment variable
(`STRAUMR_TEST_PATIENCE`) in test support would be one.

### D4. Nine counting allocators [1]

`GlobalAlloc` is implemented in `tests/alloc.rs` of http-core, sftp and tls,
`tests/web_alloc.rs` of server and `tests/{connections,memory,read_into,soak,wipe}.rs`
of ws. Each repeats four `unsafe` forwarding methods. Eight of them count, one
scans. A `straumr_test_support::Counting` with per-thread counters covers most of
them; test-support forbids `unsafe` today and would have to scope it to that
module. It would take eight entries off the unsafe list in `notes/todo.md`.
Enforceable: textlint on `impl GlobalAlloc` outside test support.

### D5. Host programs: required here, optional there [5]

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

### D6. The lint for this has gaps [enforcement]

`test-peer-resolution` in `brokkr.toml` covers `crates/*/tests/**` and nine
names. Unit tests in `src/` are outside, and so are `sh`, `sleep`, `mkfifo`,
`kill`, `cat`, `id`, which the tests do take from test support. It would hold more as "any
`Command::new("` with a literal in test code". What it would find:
`Command::new("valgrind")` in `straumr-tls/src/mldsa/memcheck.rs`, and in
`devtools/bench/src/sftp/idle.rs` `"sh"` and `"kill"`.

### D7. Scratch [4, 11]

- `Scratch::drop` discards the result of `remove_dir_all`. A test that leaves a
  directory without permissions behind (there are such tests, "unreadable")
  leaves it in the temporary directory for good and nobody hears. It should fail
  the test unless it is already panicking.
- Names are `straumr-LABEL-PID-N` and what exists is passed over, so left-overs
  of killed runs collect and are never seen.
- `straumr-server/src/web/local.rs` binds Unix sockets below it. A long
  `TMPDIR` (macOS has one of some fifty bytes) plus the label can exceed
  `sun_path`. `docs/test-environment.md` asks for a writable directory and says
  nothing of its length.

### D8. The family's tests

- `errors.rs` lists every public error type by hand, and the error model says
  "add new ones there". `straumr-server/src/lib.rs` has a second list with the
  server's part, so a new one has two places to be forgotten in. As far as I could compare
  by reading, the lists are complete today. Enforceable: a script that collects
  `impl .*Error for (\w+)` from `crates/*/src` outside `cfg(test)` and wants each
  public name in the list, or an `error!` macro that defines the assertion with the type.
- The rule of the error model that a chain says nothing twice and quotes nobody
  (`reads_well`) is run over http and ws errors. No SFTP, server or bare TLS error
  goes through it, though it "binds every crate". Test helpers there are ready
  for it.
- `signals.rs` declares `signal`, `kill` and `pthread_kill` by hand with the
  numbers of Linux, for want of `libc`. rustix is a dependency of the workspace
  already, and straumr-sftp's tests ask it about processes
  (`test_kill_process`). Its `kill_process` would do for `kill`, and only
  `signal`, `pthread_self` and `pthread_kill` would need the block.
- `accept_until` of `common` sleeps a millisecond at a time because std's `accept` has no
  timeout; `straumr-tls/tests/ureq_projects.rs`, `straumr-proxy/tests/tunnel.rs` and
  others do the same with `set_nonblocking(true)`. `Peer::accept_within(listener, limit)`
  belongs into test support: `Peer::accept` waits for ever if the client never comes.

## E. Documents that no longer say what is

All small, all in documents that "must be true".

- `docs/timeouts-and-errors.md`, table of straumr-ws: `Dialer::with_keepalive`
  does not exist. It is `Dialer::with_tcp_keepalive`.
- The same file on keepalive ("`None` or `Duration::MAX` keeps the OS default")
  leaves out that the client refuses at the dial what the server rounds (A1).
- Its tables leave out settings that exist: `Admission::accept_retry` (25 ms,
  mentioned above the table without its default), `Admission::accept_poll_interval`
  (5 ms), `blocking::Config::disconnect_poll_interval` (5 ms), `worker_idle_timeout`
  of both web servers (10 s), and `ResolverBuilder::refresh` (60 s) of the proxy.
  "Every timeout below" is then true and not the answer to "what can I tune".
- The same file says which crates honour `Duration::MAX`: time, http, server, ws and
  proxy. straumr-tls does too (`Readiness::wait_timeout`).
- `docs/test-environment.md` has a table of variables that ends at those with the
  prefix. `LIMBO_JSON` is only in the text below; `SURVEY_HOSTS` and
  `SURVEY_GROUPS` (`straumr-tls/tests/pki.rs`) are nowhere, and neither is that the
  constant-time test needs valgrind. The lint `test-environment-owners` matches
  `"STRAUMR_[A-Z_]+"` only, so a variable without the prefix escapes both it and
  the document. Turn it around: `env::var` in test code is allowed in the owners
  alone. The first two are also read with `.unwrap()`, which names no variable when it
  fails.
- `reference/error-model.md`, rule 5: "The READMEs show the loop". Those of
  straumr-http, straumr-proxy, straumr-server and straumr-sftp do. straumr-tls and straumr-ws do not.
- `reference/error-model.md`, "Streams": `Interrupted` "at once", against
  `poll_stream` (A7).
- `Cargo.toml` above `[workspace.lints]`: "A crate opts in once it is clean;
  docs/lints.md lists which have." `docs/lints.md` says that every member has to,
  and the manifest check enforces it. There is no such list.
- `straumr-diagnostics/README.md`: "connection IDs", see B3.
- The version `0.0.1` is in the dependency lines of the root README, the READMEs of
  diagnostics, tls and ws, and in `docs/timeouts-and-errors.md`. With `0.0.x` a
  stale one resolves to a crate whose types do not match its siblings.
  `scripts/check_release.py` compares manifests and lockfile and, as far as I saw, none of
  these lines, and `reference/releasing.md` has no step for them. Enforceable
  there with one regular expression.

## F. Enforcement itself

### F1. The two `clippy.toml`

`straumr-proxy/clippy.toml` repeats all sixty-odd bans of the root to add two, and
`scripts/check_workspace.py` compares them. The duplicate is forced by clippy and
has its guard. But the two extra bans (`Instant::now`, `SystemTime::now`) are what
the whole family should have (A5). Moved to the root, the second file goes, and the check with it.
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

### F2. Lists of packages and features

Every sweep in `brokkr.toml` (`all`, `doctests`, `windows-all`, `macos-all`) spells
all packages and features again. The workspace check compares three of them with
the manifests; `doctests` is not in `FULL_SWEEPS`, though its comment says "with
the same build as 'all'". A feature added to three lists and forgotten in the
fourth passes. One word in `scripts/check_workspace.py`.

## G. What a shared crate should own and none does

If only one thing comes of this scope: A2, A4, A8, A9, A10, A16 and A17 are all
"how this family treats an `io::Error`, a panic, a lock and a thread". Every crate
needs them, `straumr-time` has collected two of them by accident (`over`,
`sockets`), and the rest are copied because there is no place to put them. A small
crate for it (`straumr-base`, published because the others are, documented as
theirs alone) would give them one, let `straumr-time` be about time again, and
make most of the textlints above one-liners of the form "this name only in that
crate". I would do that first, and the clock (A5, A6) second.
