# Hygiene hunt: server-core

Scope: `crates/straumr-server` below `src/web/`. From reading only; nothing was built
or run. Findings are numbered for reference, not ranked. "Fact" means that the copies or
rules already differ in the tree, "latent" that I found no path that reaches it today.
Paths are relative to `crates/straumr-server/` unless they start with `crates/`,
`docs/` or `reference/`.

Read in full: every source file in scope, `README.md`, `Cargo.toml`, the examples, the
two scale tests and `tests/keepalive.rs`. The other integration tests I searched (sleeps,
constants, harnesses, clocks) and did not read through.

## The three that change structure

- The diagnostics channel cannot tell an operator that the server is in trouble (11 to 18).
- There is no `validate` and no single place for the tunables (6 to 10).
- Markers of an error's origin are kept in lists that are maintained by hand in several
  places and have diverged (20 to 23).

---

## 1. One value, one owner

**1. "A day" is spelled three times. Fact: two constants with one name.**
`tls/stream.rs` has `pub(crate) const READ_TIMEOUT = 24 * 60 * 60 s`, `web/blocking.rs`
has a private `READ_TIMEOUT` of the same value and the same doc comment, and
`straumr_time::MAX_WAIT` is the same day a third time. They are two halves of one rule
("the read timeout of a stream that was taken over"), one for TLS and one for plain. If one
is changed, a session behaves differently over HTTPS. The TLS one is also used as the
default *write* timeout under a name that says read, while the web stream takes
`TransportConfig::write_timeout`.
Fix: one `TAKEN_OVER_TIMEOUT` in `time.rs`, defined as `MAX_WAIT` if that is what it means.
Enforce: textlint for `24 * 60 * 60` outside `straumr-time`.

**2. `DEFAULT_UPLOAD_TIMEOUT` is one constant for two meanings.** `blocking::Config::body_timeout`
is the time for the *whole* body. `web::Config::upload_timeout` is the time for each
16 KiB. Both take their default from it (`lib.rs`), so whoever tunes one moves the
other. The reverse of duplication, with the same result. Fix: two constants, or the
literals in the two `Default` impls. Enforcement: none that is worth it; a test on the
defaults (see 10) would show the coupling.

**3. `ACCEPT_RETRY` is also the default of `web::blocking::Server::poll_retry`**, a retry of
the poller and of deferred dispatch that has nothing to do with accepting. Same fix as 2.

**4. `h2` as an ALPN name has no public owner.** `straumr_tls` exports `ALPN_HTTP_11`.
`h2` is `pub(crate) const H2` in `crates/straumr-tls/src/tls/config.rs`, `ALPN_H2` in
`exchange.rs`, and a literal in `crates/straumr-http/src/transport.rs`. So a pair of names
that is always used together has one half exported. Fix: `straumr_tls::ALPN_H2`.
Enforce: textlint for `b"h2"` in `crates/*/src` with `test_code = "skip"`, as
`tls-codepoint-owner` does.

**5. TCP keepalive: one rule, two implementations. Fact: they disagree.**
`TcpOptions::set` in `lib.rs` rounds up to a whole tick, makes zero the shortest time and
clamps to 32767 s ("Linux refuses more, and then every connection would fail over a
setting"). `prepare` in `crates/straumr-http/src/socket/connect.rs` does none of that and
says so: the same `Duration::ZERO` or ten hours that a server accepts makes every dial of
a client fail. The Windows part (interval of one second) is copied word for word with its
comment. The 60 s default is there twice too: `TcpOptions::RUNTIME` here and
`socket::DEFAULT_TCP_KEEPALIVE` there. Each side documents its choice, but the family has two
answers to one question, and the client's answer comes at the dial and not from
`Config::validate`, which does not look at `tcp_keepalive`.
Fix: a `keepalive(Duration) -> TcpKeepalive` in `straumr_time::sockets`, which already owns
"what waiting takes on each system", with one policy. Enforce: a textlint that allows
`TcpKeepalive::new` in that file alone.

**The thread and worker defaults.** `worker_idle_timeout` is `Duration::from_secs(10)` in
`web/runtime.rs`, in `web/blocking.rs` and in `Threads::default` (`web/sync.rs`). Still
equal. One constant; the web hunter may have it as well.

**`16 KiB`** is `exchange::BLOCK`, one owner in the code, but the figure is written out in
the rustdoc of `TransportConfig`, `web::Config` and `session_output`, in
`docs/timeouts-and-errors.md`, and in tests as `16384`, `16 * 1024` and `16 << 10`
(`tests/failures.rs`, `tests/web_alloc.rs`, `tests/filter.rs`). Tests cannot see a
`pub(crate)` constant. If the block is part of the contract, as the docs treat it, make it a
public constant, and docs and tests can name it.

## 2. Values nobody can find, change, or trust

**6. Nothing answers "what are the tunables of the server".** They are in
`TransportConfig`, `ExchangeConfig`, `HeadTimeouts`, `Admission`, `TcpOptions`
(`lib.rs`), `blocking::Config`, `web::Config`, and as bare fields on the two web servers
(`worker_idle_timeout`, `poll_retry`, `session_output`, `listener`). Half of the defaults
are named constants at the top of `lib.rs`, the others are literals inside `Default`
impls. `docs/timeouts-and-errors.md` is the closest to a list, and `README.md` calls it
"every timeout and its default". Fact: that is not so. Missing are `worker_idle_timeout`,
`poll_retry`, `Admission::accept_retry` as a row (it is only an aside),
`accept_poll_interval`, `disconnect_poll_interval` and `linger_bytes`.

Besides these there are internal polling and pause intervals that only a reader of the code
finds: `time::retry` 1 ms, `stub` 50 ms, `endpoint::SAMPLE` 100 ms, `PACE` 10 ms,
`web/park.rs` 100 ms, `web/outbox.rs` 1 ms, `web/sync.rs` 50 ms, `web/drive.rs` 1 ms,
`PROBE_READS` 16, `DISCARD_BLOCK` 4096. Together they decide how fast a stop is noticed.
Fix: one module `limits.rs`/`tuning.rs` for all named constants and defaults of the
crate. Enforce: exactly as `tls-limits-owner` does, a textlint that forbids
`const X: Duration` outside that file.

**7. `Admission::accept_poll_interval` is a public setting that no supported platform reads.**
Its one use, in `Listen::accept_loop`, is behind `#[cfg(not(any(unix, windows)))]`. The Tokio
listener never looks at it. On Linux, macOS and Windows a caller sets it and nothing says
that it is ignored. See 37 for why the branch itself is dead.

**8. No configuration is validated.** `straumr_http::Config` has `validate()` and names the
setting at fault (`InvalidSetting`). The server has only two checks on
`cancel_on_disconnect`, in four call sites: `validate_simple` from `serve`,
from `serve_connection` and from `Stub::start_with_retention`, and a second rule
written out in `serve_with_context`. Neither error has a type or an accessor, only a
sentence. Everything else is accepted and fails on each connection:
  - `write_timeout` zero: no reply can be sent, and each connection ends with a timeout
    that is reported as if the client had been slow.
  - `HeadTimeouts::head` zero, `handshake_timeout` zero, `body_timeout` zero: every
    request, handshake or upload is refused, and the client gets the blame (408).
  - `connection_timeout: Some(ZERO)`: the queue silently has no capacity
    (`AdmissionQueue::new`) and every connection ends at once.

  For some, zero has a documented meaning (`linger_timeout`, `max_pending`,
  `max_connections`), which is a reason to have the others checked. `Server::bind(addr,
  config)` has both in its hand and returns `io::Result`, but the refusal comes from `serve`,
  after the port has been opened.
  Fix: `Config::validate() -> Result<(), InvalidSetting>` for all three server kinds,
  called by `bind`/`from_listener` and by each `serve`. Or use `NonZeroDuration`, which
  the crate already has for three intervals, so that zero cannot be written. The second is
  the enforcement.

**9. The two web servers have different TCP defaults and only one says why not.**
`web::runtime::Server::new` installs `TcpOptions::RUNTIME` (60 s, 90 s).
`web::blocking::Server` has `None`, `None` for the same `web::Config`. `server.config = web::Config::default()`,
or any configuration built from that, silently drops the keepalive on the Tokio server too,
since its defaults are applied in `new` and not in the type. A dead peer of an idle upgraded
session is noticed on one server and kept on the other for as long as the session is quiet.
Documented in the table, but no reason is given anywhere. Decide one default. A test on
`Default` can hold it.

**10. Defaults are copied into prose with nothing that compares them.** `docs/timeouts-and-errors.md`
(about twenty server values), `docs/security.md` (six of `Admission`), and `README.md`
(256 and 16). All that I compared are right today. Fact, of the same kind and found on the way: the same
table names `Dialer::with_keepalive`, and the method is `Dialer::with_tcp_keepalive`
(`crates/straumr-ws/src/dial.rs`).
Enforce: a unit test that reads the table and compares it with `Default`, or a `script_check`
that at least checks that every `Type::name` in the first column exists. The second would
have caught the wrong name.

## 3. One channel, one implementation

There are no writes to standard output or error in the scope, and `diagnostic-facade-owner`
covers the loggers. What is wrong is what goes through the channel.

**11. A fatal accept error is told only after the drain, up to 30 s later.** In
`Listen::serve` the error of `accept` is put aside, then come `stop.shutdown()`,
`stop.drained()`, and only then is it returned. Meanwhile the only event is
`ServerStopping { forced: false }`, the one of an orderly stop. The Tokio `run` does the
same. An operator sees a server that has stopped for no reason, and with a long
`drain_timeout` (`Duration::MAX` is allowed) or a session that stays, never hears why.
Fix: an event `ServerAcceptFailed { listener, kind }` and a `ListenerEvent` of that name at the
moment it happens. Hold it with a test in `tests/failures.rs`.

**12. Which listener it was is lost.** `accept_loop` returns the bare `io::Error` of
`bound.accept()`. A server on port 80, on 443 and on a Unix socket says "Bad file descriptor" and
no more. The index is in the variable `source` at that very line. The same in the Tokio
loop, and for `bound.prepare()?`.

**13. Levels do not follow severity.** In `crates/straumr-diagnostics/src/lib.rs`,
`Event::level` ends in `_ => Level::Debug`. So these are Debug, and invisible in a normal
production log:
  - `ServerAcceptRetry`: no file descriptors left, the server takes nobody.
  - `ServerPollWaitFailed`: on the callback path this is the end of the server.
  - `ServerPollWorkerSpawnFailed`, and `ServerFailed` with phase `Spawn`: the host gives no
    threads.
  - `ServerRejected`: load is being shed.
  - `ServerDrained` with survivors, and `ServerStopping { forced: true }`.

  `ServerStubFailed`, which belongs to a test fixture, is Warn.
  Fix: no wildcard arm. Enforce: `clippy::wildcard_enum_match_arm` on that function, so a
  new event does not compile until somebody has given it a level.

**14. `ServerFailed` omits whose failure it was.** `ListenerEvent::Failure` has a
`FailureCause`, which `reference/error-model.md` calls the fact that is decided first hand.
`ListenerEvent::diagnostic` drops it and gives `phase` and `kind`. By the crate's own
argument (header of `failure.rs`) neither of these tells the client's connection from the
application's database. So with diagnostics alone nobody can count application failures, and
no level can be chosen (13: a client that left should be Debug, `Application` and
`Internal` Warn or Error). Fix: a payload-free `ServerCause` in the diagnostics crate, the
way `ServerPhase` is already shared.

**15. Identifiers that are at hand are left out.**
  - `Event::ServerAcceptRetry`: no `listener`, although the `ListenerEvent` it is made
    from has it.
  - `Event::ServerRejected`: no `listener` and no `total`.
  - `ListenerEvent::LingerLimit { id }`: no `peer` and no `listener`, unlike its three
    siblings, although `Whose::linger_limit` has both in `self`.
  - `ServerTaskPanicked`, `ServerStubFailed`, `ServerRequestTimeout`: no id at all.

  Fix: one `Whose`-like struct as a field of all events of a connection. Then a new variant
  cannot forget a part of it.

**16. Two channels with different contents.** `docs/timeouts-and-errors.md` promises
that every `ListenerEvent` is also a diagnostic. The reverse does not hold and is not said:
an application that uses `with_events` never hears of `ServerPollWaitFailed`,
`ServerPollRegistrationFailed`, `ServerPollWorkerSpawnFailed`, `ServerEvicted`,
`ServerStopping` or `ServerDrained`. The first three are failures of its server. They
bypass `EventSink` and call `report!` themselves (`blocking/listener.rs`, `web/park.rs`).
Fix: everything goes through `EventSink::emit`. Enforce: textlint, `report!` in
`crates/straumr-server/src` only in `events.rs` and `stub.rs`.

**17. `ServerPollWaitFailed` means two opposite things.** From `web/park.rs` it is a fault
that is retried. From `Listen::accept_loop` it is one that ends the server. The payload
(`kind`) is the same. See 24 for the policy behind it.

**18. Significant things that nobody reports.**
  - The first event that is dropped because the channel is full. There is a counter, but
    whoever does not poll it never learns that the log has gaps.
  - The end of a streak of accept failures. `AcceptRetry` is told once per streak, so
    after it an operator cannot tell a server that has recovered from one that has been
    deaf for an hour.
  - The start: which listeners, plain or TLS. `ServerAccepted` numbers a listener that no
    event has introduced.
  - An identity that has expired or is about to. `Identity::self_signed` lasts a year, its
    doc says that a process that lives longer has to renew it, and neither `Acceptor::new`
    nor a handshake says anything once that is overdue. As far as I read,
    `tls::Identity::new` does not look at the validity either. The clients see it, the server
    does not.

**19. `blocking::serve_connection` cannot say whom it serves.** Its events carry the id zero,
listener zero and `Peer::InProcess`, whatever the socket is. With an accept loop of one's own, and
the one `EventSink` that its doc recommends for all of its connections, no event can be
assigned to a connection. `web::serve_connection` takes a `ContextInfo` for that. Fix:
take `ContextInfo`'s first three fields here too.

## 4. Errors

**20. `Kept::told` and `Shown` are two lists of "our" error types, kept by hand. Fact: they
differ.** (`failure.rs`)

| Payload | `Shown` (full `Debug`) | `Kept::told` (survives sharing) |
|---|---|---|
| `BodyError`, `Cancelled`, `UsageError`, `Http2Error`, `ResetCause`, `NoPlace`, `NoWorker`, `tls::Error`, `Expired` | yes | yes |
| `PeerError`, `HandoffRefused`, `BufferedFinalRequired`, `Silent`, `IdentityError` | yes | no |
| `CutShort`, `WireTimeout` | no | no |
| TLS's `TransportError`, `straumr_time`'s `Over`, an `io::Error` in an `io::Error` (from `time::of_stream`) | no | no |

  What follows:
  - `Debug` of a failure below TLS, or of a timeout that ended a stream, shows a kind and
    nothing more, although every part of it is ours and follows rule 6 of the error model.
  - `&str` payloads of our own ("HTTP parser requested input without space", "unexpected HTTP
    head state", "the TLS handshake is not complete") are hidden the same way. These are
    invariants whose text is all there is.
  - Latent: a shared `CutShort` comes back as `Kept`, and `cut_short()` is false for it, so
    the server's own cut would be reported as a failure. The same goes for a `Cancelled` below
    TLS, which `time::cancelled` no longer finds. I found no path that shares either: a
    `CutShort` needs a connection that reads a head, and `blame` replaces the error once
    the connection is over. So it rests on the order of calls. The test
    `a_kept_error_is_recognised_the_same_whoever_holds_it` has six of the types and none
    of these.

  Fix: one trait or one enum `Ours` with "how to copy it" and "may be shown", implemented
  beside each type, and both functions ask that. Enforce: a macro that makes both lists
  from one, and the family test that already lists all public error types.

**21. "The peer is gone" is three lists of `io::ErrorKind`. Fact: they differ.**
  - `Driver::admitted` in `blocking.rs`: `ConnectionReset`, `ConnectionAborted`, `TimedOut`.
  - `failure::departed`: `BrokenPipe`, `ConnectionAborted`, `ConnectionReset`,
    `NotConnected`, and `UnexpectedEof`.
  - `failure::stands`: the first four of these.

  So an upload whose read says `NotConnected`, `BrokenPipe`, or something like "no route to
  host" still runs the application's handler and then tries to send a reply, where a reset
  ends the connection. Whether that is wanted for some of them is said nowhere.
  Fix: one function `is_gone(kind)` in `failure.rs`, with named exceptions at each caller.
  Enforce: textlint on `ErrorKind::NotConnected` outside `failure.rs`, with
  `Endpoint::end` as the one exception.

**22. The same function rebuilds ownership with a panic.** `Arc::into_inner(e).expect("nobody
was told of it")` in `Driver::admitted` holds only because `collect` has made the `Arc` a few lines
before. If `collect` returned the `io::Error` and `BodyError` were made after the check,
there would be nothing to expect.

**23. Three private markers mean "a time ran out".** `Expired` (`time.rs`), `WireTimeout`
(`tls/stream.rs`) and `Over` (`straumr-time`), and `handshake_error` translates the second to the
first. Each has its reason, but which one a new wait should use can only be learnt by
reading all three. One table in the header of `time.rs` would do. No enforcement.

**The mirror: aborts on input of a caller.**
  - `Router::insert` panics on a bad pattern with "invalid route pattern" and "empty route
    parameter name", and `App` with "duplicate route" and "invalid rest capture". None
    names the pattern or the method, there is no `# Panics` in the rustdoc, and no
    `#[track_caller]`, so the location is a line in `router.rs`. An application that registers fifty
    routes at startup is told that one of them is wrong. Routes can also come from a
    configuration file. Fix: `try_insert -> Result<_, RouteError { pattern, reason }>`, and
    the panicking form over it with `track_caller`. `clippy::missing_panics_doc` would hold
    the documentation.
  - `/:id/:id` is accepted, and one of the two values is out of reach by name.

**What `Stub` keeps to itself.** The panic message in `Drop` says how many calls were
unmatched and the method of the first, but not that it says nothing of the target on purpose. The target is
what a test author needs. If rule 6 is the reason, point to `Stub::calls()` in the message.
And `Drop` waits with `stop.wait(Duration::MAX)`: a rule's closure that hangs makes the test
hang without a word about what it waits for. The condition for "all is well" is written twice,
in `verified` and in `Drop`.

## 5. Policy invented per call site

**24. Running out of memory in `accept` is retried, in `poll` it ends the server. Fact.**
`retryable_accept` lists `OutOfMemory`, `NFILE`, `MFILE`, `NOBUFS`. A few lines on, any
error of `poll` but `INTR` is returned from `accept_loop`, `ENOMEM` included. The poller in
`web/park.rs` waits and tries again in the same case, with a comment on why. One server
thus has two answers to one system call. Fix: one `retryable_wait`, with `accept_retry` as the pause.

**25. One bad listener ends all.** Whatever is not on the list in `retryable_accept` ends the
accept loop, and with it every other listener of the server. An allow-list is a choice
that fails hard on whatever a system adds: Linux documents `EPERM` for `accept` when a
firewall forbids the connection, which is about one peer. Turn it around: only `EBADF`,
`EINVAL`, `ENOTSOCK` and the like end a listener, anything else backs off, and a
listener that has ended leaves the others alone and is an event. The existing test
`linux_retries_pending_errors_and_resource_pressure` has the place for it. The Winsock
codes there are bare numbers with no names; `windows-sys` is only a dev-dependency, so
comment each one or pin them in a Windows test.

**26. The accept loop, admission and drain exist twice.** `Listen::accept_loop` and
`web::runtime::Server::run` share the data structures (`AdmissionQueue`, `Places`,
`AcceptBackoff`) and each write the policy around them: expire, evict, compute the next
wait from three sources, number a peer, admit or queue or reject, count, report, stop,
drain, cut. `reject` is the same function twice, with the two counters in
`ShutdownHandle` and in `AdmissionStats`. Differences visible now:
  - The blocking one runs up to one accept for each listener per turn, the Tokio one
    rotates. Both are fair, by separate code.
  - A blocking `serve` returns the number of survivors, the Tokio one returns `()` and
    tells it to diagnostics alone.

  The project has a sans-IO rule for protocols, and this is the same case: an
  `AdmissionCore` with "what happened" in, "what to do" out, and two thin drivers. That is
  a real rewrite, and the one that would pay most in this scope: findings 11, 12, 18, 24
  and 25 each have to be fixed twice without it. Enforced by structure.

**27. "Cutting a handshake short is no failure" is decided twice**, with the same comment, in
`Server::serve_with_context` (`slot.stopping() || failed.cut_short()`) and in
`web/blocking.rs` (`phase != Handshake || !cut`). Both swallow *every* handshake failure
once a stop has begun, also a wrong ALPN list or `Failed::internal`. `Conn::blame` and
`settle` have been built to tell exactly that apart for heads. Move it to `Slot::failure`
or `Failed`, and let `stands` decide.

**28. `Router` has two policies behind a `bool`.** `insert` replaces a duplicate in silence and
takes `*rest` for a literal. `insert_app` panics on the one and captures the other. A
caller who moves from `Router` to `App` meets both. `Router` is public and used by nobody
but `App` and tests. There is no compatibility to keep, so give it the rules of `App`.

**29. `cfg` for Linux differs within the crate.** `retryable_accept` treats Android as Linux.
`TcpOptions::set` asks for `target_os = "linux"` alone, so `user_timeout_floor` does nothing on
Android, without a word, and the kernel has the option.

## 6. Ambient dependencies

**30. `Clocks` takes `fn() -> Instant`, so a clock cannot have state.** Every other crate of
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

**31. Direct uses of the system's clock in the scope.** `time::retry` (measures how long one
call took, which is right), `tls::Acceptor::accept` (it has an
`accept_with_clock` beside it), and `ShutdownHandle::now` for as long as no clock is set, see 32.
Outside the scope but on the same connections: `web/sync.rs`, `Poller::pause`,
`Exec::pace`. The lint above would list them.

## 7. Shared state whose safety is not structural

**32. The clock of a `ShutdownHandle` depends on who calls first.** It is a `OnceLock` that
falls back to `Instant::now`. `blocking::Server` sets it at construction.
`web::blocking::Server` has its `config` as a public field and can only call
`initialize_clock` in `serve`. A stop before that, which the handle is made for ("take this
before serving"), records `Stop::Draining` with the system's instant, and `Registry::check`
then compares that with the application's clock. If that one is behind, the drain ends
that much later, and if it is ahead by more than the drain time, everybody is cut off at once. `set_drain` and
`grace` are set late for the same reason, with `Admission::default()` as stand-in until then.
Fix: `Stop::Requested` until the server serves, and an instant from its own clock when it
starts to drain. Or a handle that exists only once the configuration is final.

**33. `ShutdownHandle` has a public `Default`** (derived, and needed by `Events`). A handle
that belongs to no server compiles, and `shutdown()` on it does nothing and says nothing.
Fix: `pub(crate) fn detached()` in place of the derive.

**34. `Acceptor::set_identity` builds under the write lock.** It holds the `RwLock` while it
builds three configurations and checks the signer. `Acceptor::connection` waits for that lock
in `read()`, on the connection's thread or, on Tokio, on the executor's. The comment there says
that building must not hold up a swap; here the swap holds up everybody who builds. The lock is
needed only so that two swaps do not lose each other's change. Fix: a `Mutex` for the
writers, build, then a short write.

**Checked and in order:** the registry lock is never held over the application's clock or
hooks (there is a test for the clock), poisoning is dealt with everywhere but in the stub,
and `Slot`'s field order is what releases the registration last, with a comment. That one
is not enforced, and a test that watches the order in which they are dropped would do it.

## 8. Unbounded growth

Nothing without a bound in the callback server: connections, the queue, collection
(`addressable`), linger (`linger_bytes`) and the stub's calls (64) all have one. Two remarks:

**35. The default permits a lot at once.** `collection_limit` 1 MiB for 256 connections, with
a thread each. That is a documented product, but nobody multiplies it for the reader. A sentence
at `blocking::Config`.

**36. `Context::wait` wakes 200 times a second for each waiting handler**, also when there is
nothing to look for. `disconnect_poll_interval` (5 ms) caps each `recv_timeout`,
whether or not `cancel_on_disconnect` is on. Off is the default, and then only a stop or an
abort can come, for which every other wait here takes 100 ms (`SAMPLE`,
`read_slice`). With 256 connections in a queue, which is what the module's own example is for,
that is some fifty thousand wake-ups a second for nothing. Fix: use `read_slice` if there
is no monitor. A test with a counting clock can hold it.

## 9. Secrets and personal data

Nothing leaks that I could find. `Shown` hides foreign text, and `Info`'s `Debug` shows neither
the server name nor the certificates. One deliberate exception to know of: `Debug` of a `ListenerEvent`
prints the peer's IP address, which is personal data in many places, while the diagnostics omit it. The
rustdoc of `ListenerEvent` should say so, since the README's example is one step from
logging the whole event.

## 10. Code that is no longer load-bearing

**37. The branches for neither Unix nor Windows.** `Listen::accept_loop` (polling, with
`accept_poll_interval`), `retryable_accept` (`false`), and about ten `#[cfg(any(unix, windows))]`
around everything else, in this scope alone. What tells me it is dead: `blocking/endpoint.rs`
and `tls/stream.rs` use `rustix::event` and `straumr_time::sockets` without any such `cfg`,
the server needs a thread for each connection, no sweep in `brokkr.toml` and no workflow
builds such a target, and `docs/` names none. What is left would be WASI, which has no
threads by default. Remove the branches, the setting (7) and the `cfg`s, and say
`compile_error!` for the rest, which is the enforcement.

**38. `allow` where the house rule is `expect`.** `docs/lints.md` says "`expect` rather than
`allow`". In scope: `Origin` and `Source::Unix` (`cfg_attr(not(feature = "web"),
allow(dead_code))`, no reason), `Endpoint::fd` and `Endpoint::poll_fd`
(`allow(dead_code, reason)`), `Router::resolve` (`allow(clippy::result_large_err)`, no
reason). The first two can be `expect` as they are. The textlint
`tls-no-allow-dead-code` has the pattern already and only covers `straumr-tls`.
Extend its `paths` to `crates/*/src/**`.

**39. The scale tests print and hardly check.** `scale_idle` and `scale_idle_blocking` are
there to say "what idle connections cost", and print RSS and threads without a bound, so a
thread for each idle connection would pass. They are `#[ignore]`, and no workflow and no
step of `reference/releasing.md` runs them. The command in the first one's `ignore` text
matches the second as well, if the filter goes by substring. Either assert (threads far
below the number of connections) and add them to the release steps, or make them benches
beside `http-idle`, which already measures an idle fixture.

## 11. Where it assumes it runs

**40. `wake_pair` needs a loopback interface on Windows**, and says so by failing `serve`
with the bare error of a bind or connect. It does try IPv6. Add what it was for.

**41. Settings that a host ignores.** `user_timeout_floor` off Linux, `keepalive` on Unix
sockets, a keepalive above 32767 s. All are in the rustdoc, none is told at run time. See 5
and 29.

No writes outside the crate's own places. The tests use `Scratch`.

## Noticed on the way

**42. A certificate whose key is in a device cannot be rotated.**
`Acceptor::with_config` takes a `HandshakeSigner` by way of `tls::Identity`, and its
rustdoc recommends that. `set_identity` takes the server's own `Identity`, which can only come from
PEM or DER: there is `From<Identity> for tls::Identity` and nothing the other way.
A stapled OCSP response cannot be renewed either: `set_identity` drops it, and there is no
`set_config`. For a server that runs longer than its certificate that means a restart.
Fix: `Acceptor::set_config(&ServerConfig)`, or `set_identity(impl Into<tls::Identity>)`.

**43. The PEM grammar of a chain is parsed here.** `Identity::from_pem` splits on
`-----END CERTIFICATE-----` and selects key labels itself, since `pem_decode` in
`straumr-tls` takes one block. `RootCertStore::add_pem` there takes one certificate as well, so
whoever has a bundle of roots has to write the same split again. An iterator over blocks belongs
in `der/pem.rs`, for both.

**44. `README.md` lists the parts of `blocking::Config` as `transport`, `exchange` and
`collection_limit`.** It also has `admission`, `body_timeout`, `cancel_on_disconnect` and
`disconnect_poll_interval`.

**45. Each integration test has a harness of its own.** `threads.rs`, `concurrency.rs`,
`disconnect.rs`, `tls.rs`, `http2.rs`, `making_room.rs` and `failures.rs` each have a
`start` or `serve` with a `Running` that stops a server, a `head` that reads to the empty line,
and their own `TIME` (3 s, 5 s, 8 s, 10 s for the same "it should have happened by now") and
`SHORT` (75, 100, 150, 200 ms). A slow host needs these changed one by one. Many of the
sleeps wait to show that something does *not* happen, which 30 would replace. Move
`Running`, the reader and the two times to one `tests/support` module. A textlint for
`const TIME: Duration` in `tests/*.rs` holds it.

## What could be enforced, in one table

| Finding | By |
|---|---|
| 1, 4, 5, 16, 21, 38, 45 | textlint in `brokkr.toml`, after a pattern that exists there |
| 6 | textlint after `tls-limits-owner` |
| 8 | `NonZeroDuration` in the signatures |
| 10 | script check of the doc table against the types |
| 13 | `clippy::wildcard_enum_match_arm` on `Event::level` |
| 14, 15, 19, 26, 32, 33 | types: a cause and a "whose" in every event, one admission core, a stop without an instant |
| 20 | one macro for both lists, and the family's list of error types |
| 30, 31 | `disallowed_methods` for `Instant::now` |
| 11, 24, 25, 36 | tests |
| 37 | `compile_error!` |
| 2, 3, 23 | nothing sensible |
