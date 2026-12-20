# Hygiene hunt: crates/straumr-server

Read-only reading of the whole crate: the engine (`server.rs`, `head.rs`, `raw.rs`, `body.rs`, `write.rs`, `limits.rs`, `date.rs`, `redact.rs`, `forward.rs`), the blocking driver and listener (`blocking.rs`, `blocking/*`), the `web` layer (`web.rs`, `web/drive.rs`, `web/blocking.rs`, `web/runtime.rs`, `web/park.rs`, `web/sync.rs`, `web/files.rs`, `web/compress.rs`, `web/local.rs`), TLS (`tls.rs`, `tls/stream.rs`), `stub.rs`, `Cargo.toml` and the tests. Line references are given as file plus symbol.

The overall picture first, since the findings below add up to it. The crate has **four connection loops**: `blocking::Driver`, `web::drive::drive` with its `Wire` impls, the tokio `runtime::Server::run`, and `stub::serve_call`. It has **three listener or admission loops**: `blocking::listener::Listen::accept`, `runtime::Server::run`, and the stub's accept loop. It has **five configuration surfaces** that overlap but share no definitions: `blocking::Config`, `web::drive::Config`, the fields on `web::blocking::Server`, the fields on `runtime::Server`, and `Limits`. Most of the duplicated values and per-site policies below exist because each loop wrote its own copy. The structural fix is a single transport-policy type that owns timeouts, retry, linger, admission and date stamping, read by every loop, plus one diagnostics channel shared by all three listeners. That is a rewrite of the configuration layer, and I think it is worth doing before the other projects take hard dependencies on today's field names.

---

## 1. One value, one owner

**1a. The "a day at most" cap on socket and poll timeouts is spelled seven times.**
- `blocking.rs` `Driver::attempt`: `.min(Duration::from_secs(86400))`
- `blocking.rs` `Driver::close`: `.min(Duration::from_secs(86400))`
- `tls/stream.rs`: `const LONG`
- `web/blocking.rs` `Worker::run`: `read: Duration::from_secs(86400)`
- `web/blocking.rs` (the upgraded `Stream` write path): `budget.min(Duration::from_secs(86400))`
- `web/park.rs` `timespec`: the only copy that says why (old Linux kernels refuse timeouts past 24 days)
- `web/park.rs` kqueue `Sys::wait`: `t.min(Duration::from_secs(86400))`

Only one copy carries the reason, so the other six look arbitrary. Related "an hour at most" caps appear in `listener.rs` (`wait_until` and `StopToken::wait`) and in `park.rs` `watch` (`now + 3600s`). Enforceable: put one `pub(crate) const MAX_OS_TIMEOUT` (and a `clamp_os(d)` helper) in one module, and add a `[[textlint]]` that forbids `from_secs(86400)` and `from_secs(3600)` under `crates/straumr-server/src`.

**1b. Accept retry backoff: one knob, four spellings, two of them not wired to the knob.**
- `blocking::Config::accept_retry` defaults to `Duration::from_millis(25)`.
- `web/blocking.rs` `Server::serve` passes `accept_retry: Duration::from_millis(25)` as a literal. `web::blocking::Server` has no field for it, so the documented tunable does not exist on the application server.
- `web/runtime.rs` `Server::run` uses `Duration::from_millis(25).saturating_sub(..)` as a literal. Not tunable either.
- `web/park.rs` `const RETRY = 25ms` is the thread-spawn retry, a different event with the same number.

The three copies have not diverged in value yet, but they have diverged in reach: only the plain blocking server can change it. Enforceable through a shared admission config struct used by all three servers (a structural rule), plus a textlint against `from_millis(25)`.

**1c. Server-level defaults are restated per server, and have already diverged.**

| Value | blocking::Config | web::blocking::Server | runtime::Server | web::drive::Config |
|---|---|---|---|---|
| max_connections | 64 | 256 | 1024 | - |
| head timeout | 10 s (`head_timeout`) | - | - | 30 s (`head_timeout`) |
| body/upload | 30 s (`body_timeout`) | - | - | 30 s (`upload_timeout`) |
| handshake | 10 s | 10 s | 10 s | - |
| drain | 30 s | 30 s | 30 s | - |
| admission | none (`ZERO` forced in `serve_with_context`) | 5 s | 5 s | - |
| max_pending | 0 forced | 16 | 16 | - |
| linger bytes | 1 MiB | - | - | 1 MiB |
| write / linger timeout | 10 s / 1 s | - | - | 10 s / 1 s |

`head_timeout` means "next complete head, including keep-alive idle" in `blocking::Config`, but "head after first byte" in `web::drive::Config`, which splits off `idle_timeout`. Both the name and the meaning differ, and the default triples. `max_connections == 0` means "rejects new connections" in `blocking::Config` (see its doc comment), but is an `InvalidInput` error in both web servers. Different semantics for the same field name.

Enforceable by structure: one `Transport` or `Admission` sub-struct embedded in all three, with a single `Default`. A test can assert that the defaults match where they are meant to.

**1d. 16 KiB as "the block" has no single owner.**
`limits.rs` `BODY_WINDOW`, `web/drive.rs` `pub(super) const BLOCK = 16384` (and the `Meter` doc "each 16 KiB"), `web/sync.rs` (uses `BLOCK`, good), `web/compress.rs` `[0; 16384]` twice, `web.rs` `Body::collect` `cap.clamp(1, 16384)`, `runtime::sse` `tokio::io::duplex(16384)`. `web.rs` also uses `Unblock::with_capacity(32768, ..)`, a different number with no reason given. Enforceable: make `BLOCK` the one constant and textlint `16384` under `src/web`.

**1e. 4096-byte discard buffers and the 16-read probe.**
`blocking.rs` `Driver::close` uses `[0; 4096]`, `runtime.rs` `Socket::close` uses `vec![0; 4096]`, and both `context.rs` `probe` and `tls/stream.rs` `probe` use `[0; 4096]`. `context.rs` `probe` loops `for _ in 0..16`, while `tls/stream.rs` names the same bound `const PROBES = 16`. That is two owners of the "how much one disconnect probe may discard" rule. Enforceable: move the constant into `blocking` and share it.

**1f. Lingering close is implemented twice.**
`blocking::Driver::close` (half-close under `min(remaining, write, linger, day)`, discard up to `linger_bytes`, treat `UnexpectedEof` as clean, report other errors as `ListenerEvent::Failure`) and `runtime::Socket::close` (shutdown under `write_timeout`, discard under `linger_timeout`, every error is `break`). The two have diverged:
- the tokio copy ignores `linger_timeout.is_zero()`, so it discards with a zero deadline, which `timed` turns into an immediate `TimedOut`;
- it discards on `unread` only, while the blocking copy also discards when `discarded` is set;
- it reports nothing.

Not enforceable by a lint. Enforceable by structure: a sans-IO "linger plan" in the engine that both drivers execute.

**1g. The Date header is built from `SystemTime::now()` at four sites.**
`blocking.rs` `Driver::send`, `web/drive.rs` `answer`, `stub.rs` `Reply::reply`, and (as raw seconds for validity) `tls.rs` `Identity::self_signed`. The crate exports `DateCache` and its docs (`server.rs`, at `respond_head_dated`) recommend one per driver thread, but none of the crate's own drivers uses it. Each formats a fresh date per response. See also 6a.

**1h. The year-9999 bound is spelled twice.**
`date.rs` `MAX_SECONDS = 253_402_300_799` and `web/files.rs` `Directory::find` `d.as_secs() < 253402300800`. The two agree today (`<=` against `<` one apart), but there is no shared constant. HTTP dates are also formatted twice: `date.rs` `HttpDate` and `httpdate::fmt_http_date` in `files.rs`. The `files` feature pulls in `httpdate` to format and parse when the crate has its own formatter, and `last-modified` is formatted by one implementation and `Date` by the other. Either add parsing to `date.rs` and drop `httpdate`, or use `httpdate` for both.

**1i. The thread name `"straumr-http"` is used by two different pools.**
`blocking/listener.rs` `Listen::admit` (per-connection threads of both blocking servers) and `web/park.rs` `Poller::dispatch` (poller workers). A server crate names its threads after the client crate, and nothing tells the two pools apart in `ps`/`top`. `web/sync.rs` `launch` and `pipe` spawn **unnamed** threads. Enforceable: one `fn spawn_named(kind, f)` helper, with a textlint that forbids `thread::Builder::new()` outside it.

**1j. The platform cfg list for the poller is spelled three times** in `web/park.rs`: the kqueue `mod sys`, the `fallback` cfg, and the `use fallback as sys` cfg. Adding a BSD means editing three lists that must stay complements. Enforceable: define a `cfg_aliases`-style `#[cfg(kqueue)]` in `build.rs`. Without a build script, declare the set once with a `macro_rules!` and add a test that exactly one `Sys` exists.

**1k. Unix-socket binding is implemented twice.**
`web/blocking.rs` `Server::bind_unix` and `web/runtime.rs` `Local::bind` both do `absolute`, `bind` and `SocketFile::new`. Same rule, two owners. Both also inherit the leak in 4e.

**1l. Same values across crate boundaries (known, in flight).**
`redact.rs` (`CREDENTIAL_PARTS`), `forward.rs` (`HOP_BY_HOP`) and `head.rs` exist in `straumr-server`, `straumr-http-core` and `straumr-http/src/h1`. That is the subject of the http-core extraction. When it lands, check that the server copy is **deleted**, not left beside the new crate. `tls.rs` `const HTTP = b"http/1.1"` is the ALPN id, also spelled in `straumr-http/src/transport.rs`, `straumr-proxy/src/connector.rs` and the TLS crate. It belongs in http-core or straumr-tls as a named constant.

**1m. `collection_limit` and `limits.max_body` are two 1 MiB knobs for the same body** in `blocking::Config`. The doc explains why both exist (routing may see a declared length above the application limit). But the defaults are independent literals (`1024 * 1024` in `Config::default` and `Limits::new`), so changing one default silently changes their relation. `stub.rs` reads `collection_limit` and ignores `max_body`.

---

## 2. Values nobody can find, change or trust

**2a. There is no single answer to "what are this server's tunables".** Besides the five structs in 1c, these are hard-coded with no injection point:
- `park.rs` `SPARE` (10 s spare-thread lifetime) and `RETRY`
- `web/blocking.rs` `SLICE` (100 ms cancellation slice)
- `runtime.rs` `Setup for TcpStream`: TCP keepalive 60 s and `TCP_USER_TIMEOUT = max(write, 90 s)`, Linux only
- `sync.rs` `Workers::default` (256) and `wait_stop`'s 50 ms poll
- `listener.rs` accept-loop `pause(5 ms)`
- `context.rs` `Context::wait` 5 ms poll
- `blocking.rs` `Driver::attempt` 1 ms WouldBlock sleep, also in `tls/stream.rs` `Wire::bounded`
- `drive.rs` `Upload::run` yield every 128 events
- the `idle_read` first read of 512 bytes
- `compress.rs` zstd level 1
- the gzip header bytes
- `web.rs` `Unblock` capacity 32768

Several of these are latency floors that an operator would want to know about (5 ms accept poll and 5 ms `Context::wait` poll). Enforceable: a `docs/`-level or rustdoc table of tunables is not enforceable. A struct is, because a field cannot be missing from it.

**2b. Limits clamp instead of refusing.** `Limits::with_max_head_bytes` clamps to `24..=32 MiB`, and `with_max_start_line` clamps to `16..=16 MiB`. Other setters follow the same pattern. An operator who writes `with_max_start_line(1)` (the doc example does exactly this) gets 16 silently. That is a typo turned into a different value rather than a refusal. A `const fn` cannot return `Result` cheaply, but a `Limits::validate() -> Result` called at `Server::bind` and `Server::new().serve()` can. A test can hold it.

**2c. Configuration validated at use, not at start.**
- `ConnectionPolicy::CancelOnDisconnect` with `serve` is refused at `serve` time by `validate_simple`. That works, but `serve_connection` refuses only per connection.
- `Context::check`'s probe does `self.slot.expect("socket monitor")`. It is safe only because `validate_simple` runs first on every path that lacks a slot. That is order, not structure (see 7c).
- `runtime::Server::run` returns a bare `ErrorKind::InvalidInput` with no message when `max_connections` or `max_pending` is 0. `web::blocking::Server::serve` has a message, and the tokio path does not.
- `web::blocking::Server::serve` only refuses `max_connections == 0` after `places` is consumed, which is fine. But a TLS `Acceptor` with a bad config is caught at `Acceptor::new` (good), while ALPN conflicts surface there too. Consistent.

Enforceable: make zero unrepresentable (`NonZeroUsize`) for `max_connections` and `max_pending` where zero is an error, and give the blocking server's "zero rejects all" its own enum variant.

**2d. Timing values without an injection point force tests to wait them out.** `blocking::Driver` takes a clock (`&dyn Fn() -> Instant`) and its unit tests use it (`blocking/tests.rs`). That is the one place done right. Everything else reads `Instant::now()` directly: `listener.rs` (admission expiry, accept backoff, drain), `park.rs`, `runtime.rs`, `drive.rs` (`budget`, `Meter`), `tls/stream.rs`, `stub.rs`, `sync.rs`. The integration tests correspondingly sleep: `tests/threads.rs`, `tests/tls.rs` and `tests/blocking.rs` have dozens of `thread::sleep(20..200 ms)` and `elapsed() < 1-2 s` assertions. `SPARE` (10 s) cannot be exercised at all without waiting 10 s. Also, `Driver`'s injected clock is honoured for deadlines, but the socket timeouts it sets are real, so the injection covers only half of the timing.

---

## 3. One channel, one implementation

The crate has no logging dependency and no print statements (grep finds no `println!`, `eprintln!` or `dbg!` in `src`). Its diagnostics channel is `ListenerEvent` over a bounded `SyncSender`. Findings on that channel:

**3a. The tokio server has no diagnostics channel at all.** `runtime::Server::run` spawns each connection into a `JoinSet` and reaps with `_ = tasks.join_next() => continue`. Every connection error (handshake failure, handshake timeout, write timeout, upgrade callback error) and every **panic** is discarded. The blocking servers report all of these as `Failure` or `Panicked`. Accept errors that are retryable are swallowed without the "once per streak" `AcceptRetry` the blocking listener emits. Admission-queue expiry (`pending.pop_front()`) and the over-`max_pending` close are silent, with no `Rejected` event and no `rejected()` counter. The tokio server is the default for bifrost-style async services, and it is the one that tells an operator nothing. Enforceable by structure: one `Events` type taken by all three servers, plus a test per server that a panicking handler yields `Panicked`.

**3b. `Failure` names a connection id but never its peer.** `ListenerEvent::Failure { id, phase, error }`. Only `Rejected` carries `peer`, and there is no `Accepted { id, peer, listener }` event to join against. An operator who sees `Failure { id: 9123, phase: Handshake, .. }` cannot tell which client or which listener it was. `web::blocking::Server` serves several listeners (`ContextInfo::listener`), and `Failure` does not carry the listener index either. Fix: carry `peer: Option<SocketAddr>` and `listener: usize` in `Failure` and `Panicked`, or emit `Accepted`.

**3c. There is no event for significant moments:** stop requested, drain started, drain expired with N survivors (only returned from `serve`), forced abort, poller wait error (`park.rs` `watch` sleeps on error silently), registration failure in `Poller::park` (silently falls back to a thread), thread-spawn failure in `park.rs` `dispatch` (silently backlogged), worker spawn failure in `sync.rs` `launch` (becomes a silent 503), producer thread spawn failure in `sync.rs` `pipe`, zstd compressor construction failure in `compress.rs` (silent 500), and an eviction of an idle keep-alive peer under admission pressure.

**3d. `ListenerEvent` has no `Display`.** Every consumer will format `{:?}` ad hoc, which also means every consumer chooses its own level. There is no notion of severity in the type: `Rejected` (expected under load) and `Panicked` (a bug) are the same kind of value. A `level()` method or a `Display` impl owned by the crate would fix the "levels used inconsistently" problem before the dozen downstream projects each invent theirs.

**3e. Dropped events are counted (`dropped_events`) but the count is never surfaced by an event.** That is reasonable for a lossy channel. Note it only so nobody adds a "dropped" event that itself drops.

---

## 4. Errors

**4a. Swallowed at the connection boundary (tokio).** See 3a. Also, in `runtime.rs` the `request_timeout` layer turns *any* `timed` error into 503. Today only `TimedOut` can come out, but the `unwrap_or_else(|_| ..)` would hide a future error kind.

**4b. Errors that travel without a subject.**
- `bind_unix` and `Local::bind`: `UnixListener::bind` errors and `SocketFile::new`'s `ErrorKind::InvalidInput` (`local.rs` `identity`, "not a socket") carry no path. An operator with three sockets gets "invalid input".
- `files.rs` `Directory::open`: `NotADirectory` without the path.
- `runtime::Server::run`: bare `InvalidInput` (2c).
- `tls.rs` `invalid(..)`: `Identity::from_pem` errors say "unterminated certificate" or relay the parser error, without saying which certificate in the chain, nor whether it was the chain or the key.
- `stub.rs` `Drop for Stub` asserts with "unmet HTTP expectations, unmatched call or worker failure". It is three causes in one message, and names neither the rule index with remaining count, nor the unmatched call, nor the worker error. All three are known at that point (`counts.remaining`, the 404 path in `serve_call`, the `join()` result). The worker's `io::Error` is thrown away by `matches!(.., Ok(Ok(())))`. Per-connection `serve_call` errors are dropped with `let _ =`.
- Test helpers `Command::new("curl"|"node"|"openssl"|"gzip"|"zstd").output().unwrap()` in `tests/blocking.rs`, `tests/peers.rs`, `tests/tls.rs` and `tests/web.rs` panic with `NotFound` and do not name the tool (see 11c).

**4c. Swallowed where a caller could decide.**
- `files.rs` `Directory::find` maps *every* failure to 404 via `.ok()?`: `EACCES`, `EMFILE`/`ENFILE` (descriptor exhaustion), `EIO`, and a `seek` failure. Descriptor exhaustion served as "not found" is the dangerous one. It looks like content went missing and leaves no trace. Only `ENOENT`, `ELOOP` (NOFOLLOW) and `ENOTDIR` are legitimately 404. The rest should be 500 or 503 and surface somewhere.
- `compress.rs` `Reply::compress` returns `Response::new(500)` when `self.source` is `None` or zstd fails, and it drops the original headers.
- `drive.rs` `answer` replaces any `respond_head_dated` error with a 500 and drops the error. The blocking driver reports the same case as `Failure { phase: Response }` (`blocking.rs` `Driver::send`). The two drivers have diverged.

**4d. Panics on peer-controlled input.** I found none reachable from the wire in the engine. `drive.rs` `drive` has `assert_eq!(c.feed(&first[..n]), n)`, which holds because `shrink_idle` precedes it and 512 is less than the minimum buffer. It is correct by arithmetic on two distant sites (the `MIN_ALLOC = 4096` in `buffer.rs` versus the 512 literal), not by type. I would make it a debug assertion with a fallback, or derive 512 from the buffer.

**4e. `bind_unix` leaks the socket file on its own error path.** `UnixListener::bind(&path)?` succeeds and creates the file. Then `SocketFile::new(path)?` can fail (metadata race, or a non-socket at the path after a replace). The listener and the file stay on disk, and the next start fails with "address in use". The same applies in `runtime::Local::bind`.

---

## 5. Policy invented per call site

**5a. WouldBlock/TimedOut handling on blocking sockets** is written twice with the same 1 ms sleep: `blocking.rs` `Driver::attempt` and `tls/stream.rs` `Wire::bounded`. Both say "socket timers may fire early, only the deadline decides". That is one policy with two implementations.

**5b. Timeout budget construction** has three idioms: `Deadline::new(Instant::now(), d)` (blocking, listener, TLS, stub), `drive::budget(d)` (web), and `tokio::time::timeout(d, ..)` directly (runtime handshake and drain), alongside `timed(Deadline, ..)` in the same file. The tokio handshake uses a raw `timeout`, so it ignores the drain budget and the connection deadline. The blocking handshake goes through `Driver` and honours both.

**5c. Accept-error classification** is shared (`retryable_accept`, good), but it is a raw errno table (see 11a). The backoff around it is implemented twice: per-source `Backoff` with reporting in `listener.rs`, and a single `retry: Option<Instant>` without reporting in `runtime.rs`.

**5d. "Invalid response" fallback.** `blocking.rs` `Driver::send` uses `Response::text(500, "Invalid response").close()`, `stub.rs` uses `Response::text(500, "Invalid response")` without `close()`, and `drive.rs` `answer` uses `Response::new(500).close()` (empty body), in three places. The stub one keeps the connection open after a framing error. It is harmless there because the stub disables keep-alive, but it is the same rule three ways.

**5e. The upgrade/tunnel validity rule** lives in `drive.rs` `answer` (`tunnel != reply.upgrade.is_some()`), with an `unreachable!("refused before the 101")` in `web/blocking.rs` `Worker::run` and an `unreachable!("only the blocking server takes it")` in `web.rs`. They rely on `Wire::takes` being consistent with which drivers can carry `Upgrade::State`. That is a three-site invariant. A type per driver for what it accepts (instead of `takes(&Upgrade) -> bool`) would make the `unreachable!`s unrepresentable.

**5f. `HEAD` detection by string:** `drive.rs` `drive` uses `h.method_str() == "HEAD"`, `files.rs` uses `matches!(h.method_str(), "GET" | "HEAD")`, and `stub.rs` uses `head.method() == crate::Method::Head`. The engine has a `Method` enum, so use it everywhere.

---

## 6. Ambient dependencies

**6a. Wall clock.** `SystemTime::now()` in four production sites (1g). The `Date` header cannot be pinned in tests of the drivers, so tests of full responses must mask it. `DateCache`, the existing injection point, is unused by the drivers.

**6b. Monotonic clock.** Only `blocking::Driver` is injected. See 2d.

**6c. Randomness.** `tls.rs` `Acceptor::set_identity` regenerates the ticket key with `OsRng.fill_bytes` **directly**. `prepare` installs `config.rng`, and an operator who configured a deterministic or HSM RNG in `Config::rng` gets it ignored for ticket keys. That is a correctness finding, not only hygiene: use `config.rng`.

**6d. Environment, via a dependency.** `web.rs` wraps blocking readers in `::blocking::Unblock`. The `blocking` crate runs a global thread pool sized by the **`BLOCKING_MAX_THREADS` environment variable** (default 500), read on first use. So the `web` feature brings an environment-variable knob nobody in this crate defines or documents. It also brings a second thread pool, outside `max_workers` (`sync.rs` `Workers`) and outside `max_connections`, with its own idle policy. Either drop the `blocking` dependency for the crate's own `pipe`-style thread (it already has one in `sync.rs`), or document `BLOCKING_MAX_THREADS` as a tunable of this crate.

**6e. tokio runtime handle.** `sync.rs` `launch` captures `Handle::try_current()` ambiently. That is reasonable, but it means a `blocking_route` behaves differently depending on whether the caller happened to be inside a runtime.

---

## 7. Shared state and locking

**7a. Blocking mode of a shared descriptor is toggled by whoever reads.** `Endpoint` is an `Arc` clone shared by the registry `Entry`, the `Slot`, the poller table and the `Transport`. `endpoint.rs` `try_read`, `context.rs` `probe` and `tls/stream.rs` `probe`/`try_read`/`Wire::write` all call `set_nonblocking(true)` and later `set_nonblocking(false)` on that shared descriptor. Each is safe only because "only the driving thread performs I/O" (comment in `context.rs`). That is a convention, not a structure. The `set_nonblocking(false)` on the error path is also skipped when an earlier `?` returns: `tls/stream.rs` `try_read` returns `self.socket.set_nonblocking(false)?` after the read, which is fine, but `Wire::write` returns early on the first `set_nonblocking(false)?` failure and leaves the socket in the wrong mode. Structural fix: per-call `MSG_DONTWAIT` (rustix `recv` with `RecvFlags::DONTWAIT` on Unix), which needs no mode change at all.

**7b. `Driver` is rebuilt per I/O operation** in `blocking/adapter.rs` (`Socket::driver()` and `Link::with`), with `start = Instant::now()`. `total` (from `connection_timeout`) is therefore recomputed from *now* on every read. Today `connection_timeout` is `None` on those paths (`transport()` takes `..Config::default()`), so this is latent. Setting it would make it a per-operation timeout silently. The invariant "connection_timeout is unset on adapter paths" is maintained only by `transport()` happening to use the default.

**7c. `expect("registered")` in `Slot::transition` and `Slot::idle`, `expect("registered socket")` in `Slot::socket`, `expect("socket monitor")` in `Driver::probe`, and `expect("stopped")` in `Listen::serve`** all rest on call order across `admit`, `Drop for Slot` and `validate_simple`. They are correct as read, but each is a cross-function invariant with no type behind it. `Driver::probe`'s is the most fragile: `serve_connection` refuses `CancelOnDisconnect` today only because `validate_simple` is called first.

**7d. Poller `table` and `sys` are two writers kept in step by hand.** `park.rs` `Poller::park` inserts into `table.parked` and registers with `sys.add` under the table lock. `take` removes from the table, then `sys.delete`s **outside** the lock. `watch` reads epoll keys and calls `take` per key. The kqueue comment relies on "deleted from the queue before it is handed back". This holds, but the epoll ONESHOT plus delete-after-unlock ordering is the kind of thing that breaks when someone "simplifies" `take`. A short comment block on the protocol (which side owns registration at each state) would help. A loom-style model test would hold it.

**7e. `ShutdownHandle::stop` runs the `on_stop` hook while holding the `on_stop` mutex.** The hook (`web/blocking.rs` `serve`) calls `poller.stopping()`, which dispatches tasks, which may spawn threads that call `ShutdownHandle` methods. They take `state`, not `on_stop`, so there is no deadlock today. But a hook that calls `stop()` again would self-deadlock on `on_stop`. Clone the hook out (store `Arc<dyn Fn>`) before calling it.

---

## 8. Unbounded growth

**8a. The `blocking` crate's thread pool** (6d): up to 500 threads by default, not counted anywhere.

**8b. `sync.rs` `pipe`** spawns one thread per streamed producer response with no permit. On the tokio server, `Reply::push`-style producers run through `pipe` with no cap. `blocking_route` workers are capped by `Workers`, and producers are not.

**8c. `park.rs` `Poller::dispatch`** spawns a new thread whenever no spare is waiting. That is bounded by the number of parked connections (bounded by `max_connections`), so it is fine. The spawn-failure `backlog` is bounded the same way. Recorded so nobody worries about it.

**8d. `tls::Info::client_certificates`** copies the whole client chain into every connection's `ContextInfo`. It is bounded by the TLS crate's handshake limits, so this is a cost and not a leak.

**8e. `stub.rs` `calls`** grows forever. It is acceptable for a test fixture, but `Stub` is a published feature (`stub`). A long-lived stub in another project's integration harness accumulates every body.

**8f. The tokio `JoinSet`** holds finished tasks until `join_next` reaps them, and it reaps one per loop iteration with `biased` select ordering after `shutdown`. Under a burst the set can hold many completed tasks. That is bounded by `max_connections` because admission counts `tasks.len()`, which includes finished-but-unreaped tasks. So completed connections that are not yet reaped **count against admission** and can cause spurious queueing. That is a small correctness wobble.

---

## 9. Secrets or personal data in diagnostics

**9a.** Engine `Debug` output goes through `redact.rs` (credential headers and the query string are redacted). Good, and http-core is taking it over. `web::Request`, `ContextInfo` and `Reply` have no `Debug` at all. That is safe, but it means downstream code will write its own formatting of heads and bypass the redaction. A redacting `Debug` on `web::Request` would put the one channel where users will look.

**9b. `tls::Info` derives `Debug`** and prints `server_name` and the full DER `client_certificates`. A client certificate is personal data in most mTLS deployments (subject CN, email SAN). `{:?}` of a `ContextInfo`-adjacent value in a log line dumps it. Print lengths or fingerprints only.

**9c. `ListenerEvent::Failure` carries `io::Error`s that wrap `HttpError`.** I did not find an `HttpError` variant that embeds field values, so this is fine as read. A test could hold it by formatting every `HttpError::ALL` and asserting that it contains no input bytes.

---

## 10. Code that is no longer load-bearing

**10a. The `public-suffix` default feature on straumr-server** forwards to `straumr-tls?/public-suffix`. In the TLS crate it governs wildcard matching against multi-label public suffixes, which is a *client-side* name check. The server's `Acceptor` does no host-name verification of peers. Unless client-certificate verification with DNS names uses it (I could not find such a path in this crate), the feature does nothing for a server. Evidence that it is dead: no code in `crates/straumr-server/src` mentions it, and the server enables `straumr-tls` with `default-features = false, features = ["server"]`. It still has to be enumerated in `brokkr.toml`. Before deleting it, confirm with the TLS hunter whether `ClientAuth` name checks read the public-suffix list.

**10b. `tokio = [.., "straumr-ws/tokio", ..]`** names `straumr-ws`, which is only a **dev-dependency**. For a consumer of the published crate this term does nothing. It exists to make the test build compile. It belongs on the test target (`[[test]] required-features`, or a dev-only feature), not on the public `tokio` feature.

**10c. `blocking::Driver`'s `clock` parameter** is passed `&Instant::now` at every production call site (`blocking.rs`, `adapter.rs` x3, `listener.rs`). It is load-bearing for `blocking/tests.rs` only. That is fine and intended. I note it because 2d argues for extending it, not removing it.

**10d. `blocking::Config::handshake_timeout`** is documented "Unused without TLS". With `tls` off it is a field nothing reads. It could be `#[cfg(feature = "tls")]`, but that makes struct literals feature-dependent. Leave it, but know it is a dead knob in the default build.

**10e. The `brokkr.toml` single all-features sweep never builds this crate with only some features.** The `#[cfg(not(feature = "tls"))] tls: false` branches (`listener.rs`, `web/blocking.rs`), `web` without `tokio`, `stub` alone, and the default build are never compiled by the gate. Those branches are de facto unverified. `files` on Windows compiles to a feature with no `Directory` (it is `#[cfg(unix)]`), and nothing checks that. The `lib.rs` README doctest only runs with `tokio` and `tls` both on. This is not dead code, but it is code the build cannot vouch for. Enforceable: add `[[check]]` entries for default features, `web` only and `stub` only (the cost note in `docs/check-time.md` applies).

**10f. Superseded duplicates inside the crate:** `redact.rs`, `forward.rs` and much of `head.rs` once http-core lands (1l). `stub.rs` is a fourth driver loop that could be a `blocking::Server` with a rule-matching handler plus a transport-fault hook. Today it re-implements head and body collection, the `417` and expect-continue handling, the deadline handling and the response writing.

---

## 11. Where it assumes it runs, and what it touches

**11a. `retryable_accept` hard-codes errno numbers by OS, not by architecture.** Under `cfg!(any(target_os = "linux", target_os = "android"))` it matches `23 | 24 | 64 | 71 | 92 | 95 | 100 | 101 | 105 | 112 | 113`. Those are asm-generic values, and the comment says so. On **MIPS, SPARC, Alpha and PA-RISC Linux** the errno numbering differs: for example `ENOBUFS` is 132 on MIPS rather than 105, and `ENONET` is 64 on asm-generic but different on MIPS. On those hosts a transient `ENOBUFS` becomes **fatal** (the listener stops). The BSD/macOS branch (`23 | 24 | 55`) and the Windows branch have the same shape. `rustix::io::Errno::{NFILE, MFILE, NOBUFS, ..}` gives named, per-target values, and `rustix` is already a dependency of `web` and `stub`, though not of the plain blocking server. Enforceable: a textlint that forbids `raw_os_error()` compared against integer literals, and named constants from `rustix` or `libc`-free tables per `target_arch`.

**11b. The poller's wake-up bell is a UDP socket on loopback** (`park.rs` `Bell::new`: `127.0.0.1:0`, else `[::1]:0`). In a network namespace or sandbox without `lo` up (some container runtimes, some systemd `PrivateNetwork=` units) `Poller::start` fails, and `web::blocking::Server::serve` refuses to start. The refusal is visible, but the error is a bind error with no hint that it came from the poller. On Linux and BSD a pipe or `eventfd` (rustix has both) needs no network. Only the Windows fallback needs a socket.

**11c. Tests assume host tools:** `curl` (`tests/blocking.rs`, `tests/peers.rs`), `node` (`tests/peers.rs`, `tests/tls.rs`), `openssl` (`tests/tls.rs`), and `gzip`/`zstd` (`tests/web.rs` `independent_codecs`). On a host that lacks one, the test panics with an unnamed `NotFound` (4b). None of these tests are `#[ignore]`d or skip-with-message. `docs/check-time.md` says "the gate needs no internet", but nothing states "the gate needs node, openssl, curl, gzip, zstd". Enforceable: a helper `tool("node")` that names the tool on failure, or a `script_check` that verifies the tools exist before the test phase.

**11d. A test writes into the source tree.** `tests/web.rs` `disk_variants_and_traversal` creates `test-tree-<pid>` relative to the **current directory**, which cargo sets to the crate root. So it writes into `crates/straumr-server/` beside `src/`. It cleans up in `Drop`, but a killed test, a panic inside the cleanup's own `remove_dir_all(..).unwrap()`, or an abort leaves an untracked directory in the source tree. It also depends on the cwd and breaks under a runner that sets another one. It also creates the symlink `../Cargo.toml`, which resolves to the crate's real manifest. The test relies on that file existing, which couples it to the cwd once more. `tests/tls.rs` already does the right thing with `env!("CARGO_TARGET_TMPDIR")`, which cargo owns for integration tests. Use that here. Enforceable: a textlint against `create_dir(`/`fs::write(` with relative paths in `tests/`, or more simply against `std::process::id()` in path construction outside `CARGO_TARGET_TMPDIR`.

**11e. `files.rs` precompressed siblings require `mtime(sibling) >= mtime(original)`.** On filesystems with coarse mtime (FAT 2 s, some network filesystems) or when a deploy tool preserves source mtimes (rsync `-t`, `cp -p`, tar), a correctly refreshed `.gz` can compare *older* and is skipped. The degradation is silent (the identity variant is served). Also, the weak ETag includes `dev` and `ino`, so the same content served from two replicas or after a restore gets different ETags, and caches miss. That is a silent degradation across hosts.

**11f. `bind_unix` documents "a directory that only the operator can write to"** but does not check it. The requirement is stated and not detected. On a world-writable directory the "replaced since" protection in `SocketFile` is the only guard.

**11g. Linux-only `TCP_USER_TIMEOUT`** in `runtime.rs` `Setup`: on other OSes a dead peer is detected only by write timeout and keepalive. Expected, but the behaviour difference is not documented on `runtime::Server`. The blocking servers set **no** keepalive and no user timeout at all, a divergence from tokio's 60 s keepalive.

**11h. `Entry::wake` uses `Shutdown::Read` for TLS peers except on Windows.** It relies on `shutdown(SHUT_RD)` waking a blocked `recv`. That holds on Linux, and on macOS and the BSDs only for some socket states. The Windows case is handled, and the BSD case is assumed. A test on macOS would hold it (the gate is Linux-only).

---

## Bugs and surprises found on the way

1. **`Acceptor::set_identity` ignores `Config::rng`** for the new ticket key (6c).
2. **Tokio server drops every connection error and panic** (3a).
3. **The tokio linger runs with a zero deadline when `linger_timeout` is zero** and ignores `discarded` (1f).
4. **`files.rs` serves 404 on descriptor exhaustion and permission errors** (4c).
5. **`bind_unix` and `Local::bind` leak the socket file when `SocketFile::new` fails** (4e).
6. **`retryable_accept` misclassifies on non-asm-generic Linux architectures** (11a).
7. **Unreaped finished tasks count against tokio admission** (8f).
8. **`compress` 406 path:** when compression is *not allowed* (HTTP/1.0, ETag present, `no-transform`) and the client sent `identity;q=0`, the reply becomes `406`. The server's own policy refusal is reported as the client's fault, and the original response, including its status and its `vary`, is discarded. `compress` also appends `vary: Accept-Encoding` even when a `Vary` already lists it, which duplicates the field.
9. **`web::blocking::Server` and `runtime::Server` reject `max_connections == 0`, while `blocking::Config` documents zero as "rejects new connections"** (1c). Same name, opposite meaning.
10. **Server threads are named `straumr-http`**, the client crate's name (1i).
11. **`Limits` doc cites "LexerSketch Studio's localhost server"** as the origin of the defaults. That is a project-specific provenance in a published crate's rustdoc, and it will go stale. Reword it to state the budgets on their own merits.
12. **The accept loop polls every 5 ms** (`listener.rs` `Listen::accept`, `stop.pause(5 ms)`) on a non-blocking listener, while the same crate has a readiness poller (`park.rs`). It adds up to 5 ms of accept latency and causes constant wakeups on an idle server. On `web::blocking::Server` the listeners could be registered with the poller.

## What could hold the fixes

- **Textlints** (`brokkr.toml` `[[textlint]]`, scoped to `crates/straumr-server/src`) against: `from_secs(86400)`, `from_secs(3600)`, `from_millis(25)`, `16384`, `SystemTime::now` (outside one clock module), `thread::Builder::new` (outside one spawn helper), `Instant::now` in `web/` and `blocking/listener.rs` (once a clock is threaded), `raw_os_error()` with literal comparisons, and `"HEAD"`/`"GET"` string compares where `Method` exists.
- **Structural:**
  - one `Transport`/`Admission` config struct embedded in all three servers;
  - one `Events` sink taken by all three listeners;
  - a sans-IO linger plan;
  - `NonZeroUsize` for limits where zero is an error;
  - per-driver upgrade types instead of `takes() -> bool` plus `unreachable!`;
  - `stub` rebuilt on `blocking::Server`.
- **Tests:**
  - a defaults-agreement test across the config structs;
  - a "panicking handler yields `Panicked`" test per server, including tokio;
  - `Limits::validate` refusing out-of-range values;
  - `HttpError` Display containing no input bytes;
  - `retryable_accept` against `rustix::io::Errno` names.
- **Build:** `[[check]]` entries for default features, `web` only and `stub` only, so the `not(feature = ..)` branches are compiled (10e), and a tool-presence `script_check` for the external peers used by tests (11c).
- **Not mechanically holdable:** the choice of default values themselves (1c), and the tunables table (2a), except by turning it into fields.
