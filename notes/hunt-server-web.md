# Hygiene hunt: server-web

Scope: `crates/straumr-server/src/web.rs` and `src/web/`, and the tests that
exercise them. Paths below are relative to `crates/straumr-server/` unless they say
otherwise. Everything here comes from reading. Nothing was built, run or measured.
"Fact" marks a divergence that is in the source today. "Prediction" marks one that
the shape invites.

Read in full: every file under `src/web/` except the inside of
`compress/deflate.rs`, `compress/huffman.rs` and `h2/tests.rs`, plus `events.rs`,
`failure.rs`, `exchange.rs`, `time.rs`, `clock.rs`, `admission.rs`, `router.rs`,
`lib.rs`, `blocking/transport.rs`, `blocking/endpoint.rs`, most of
`blocking/listener.rs`, `straumr-diagnostics/src/lib.rs`, and the docs that bear on
it. Of the tests, `web_alloc`, `scale`, `projects` and `peers` were read in full, and
the others by their helpers, constants and waits.

The findings that reach furthest are 1 (a server that is out of capacity says nothing),
2 (six policies for "the system has no thread"), 7 (the server cannot take the
family's clock), 12 (each rule about a body's time is written two or three times) and 30
(the memory of `collected_route` on HTTP/2).

---

## Diagnostics: one channel, and what never reaches it

### 1. Running out of capacity is silent on every path (fact)

These all answer 503, or refuse a stream, and report nothing to the `EventSink` or
to `straumr-diagnostics`:

- `Workers::run` in `sync.rs`: no permit under `App::max_workers`, so
  `return unavailable()`.
- `Offload::admit` in `sync.rs`: `NoWorker(None)`. `drive::furnish` maps that to
  `Unsent::Busy` with `map_err(|_| ...)`, and `stand_in` makes the 503.
- `sync::admitted`: reports only `NoPlace::NoThread`. `NoPlace::Full` and
  `NoPlace::TimedOut` pass without a word.
- `collected_route`: `if parallel.is_full() { return unavailable(); }`.
- `launch` in `sync.rs`: the `Err(_) => unavailable()` arm ("No worker ever ran it").
- `h2::Conn::request`: `self.places() >= self.max_streams` resets with
  `REFUSED_STREAM`. The neighbouring `Event::Rejected` arm does report its refusals.

Admission has `ListenerEvent::Rejected` and a counter (`AdmissionStats::rejected`)
for the same class of event one layer down. Here there is no event and no counter,
so an operator who sees 503s cannot tell `max_workers` from a `Concurrency` queue
from the application's own 503. `Reply::error()` is `None` too, on purpose, so a
logging layer cannot tell either.

Direction: one `ListenerEvent::Refused { id, peer, listener, limit }`, with an enum for
the limit (workers, concurrency full, concurrency timed out, streams), and a counter
beside `rejected`. Give `Reply` an accessor like `timed_out()` for it.

Enforcement: yes, by type. Make `unavailable()` take the reason and the `Whose`, and
make it the only constructor of a 503 in the crate. A textlint on
`SERVICE_UNAVAILABLE` in `src/web/**`, with one owner file, keeps it so. Four sites
spell it today: finding 3.

### 2. "The system has no thread to give" has six policies (fact)

| Where | Report | What happens |
|---|---|---|
| `Listen::admit` (`blocking/listener.rs`) | `Failure`, `Phase::Spawn`, `Internal` | drops the peer, stalls the accept loop for `accept_retry` |
| `Poller::submit` (`park.rs`) | diagnostic only, `ServerPollWorkerSpawnFailed` | backlog, tried again after `poll_retry` |
| `Poller::call` (`park.rs`) | the same | hands it to the watcher, which tries at once |
| `sync::launch`, `Offload::admit` | `Failure`, `Phase::Spawn` | 503 |
| `Borrowed::poll_feed` (`web/blocking.rs`) | `BodyError::NoThread`, so `Failure` in `Phase::Body` | 503 |
| `Shared::keep` (`concurrency.rs`) | only if it came through `sync::admitted` | 503 |

The last row loses a failure. A handler that uses `limit.acquire().await?` goes through
`From<NoPlace> for Reply`, or through `From<io::Error> for Reply`, and both call
`sync::unavailable()` and drop the error. The comment on that impl says "nothing has
failed", which is untrue for `NoThread`. The host is out of threads, and nobody is
told. The rustdoc example of `Concurrency::acquire` is exactly this shape. `Kept::told`
keeps the payload only for it to be thrown away here.

The first event is in the bounded channel, the second only in the process-wide
diagnostics, so a consumer of `with_events` never hears that the poller cannot get a
thread.

Direction: report in `Threads::reserve`, which is where all but the first ask. Give
it a `Whose` (or a "none") and let it emit one event. The response policy can stay
different per caller; the report should not.

Enforcement: partly. If `reserve` reports, no caller can forget. That it stays the only
way to a thread can be held by a textlint on `spawn_named` with its three owners.

### 3. Four constructors of the 503 (fact)

`sync::unavailable()`, `Unsent::stand_in` (`drive.rs`), `App::request_timeout`
(`runtime.rs`, with `.close()`), and `BodyError::status` for `NoThread`. They already
differ: the one in `stand_in` is `decorate`d explicitly since it is made after the
app, the one of `request_timeout` closes the connection. None offers a `Retry-After`, and
a caller has no place to add one: the choice is made in four places and exposed in
none.

Enforcement: the same as in 1.

### 4. Events without the identifiers needed to act on them (fact)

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

### 5. Levels do not separate what needs attention (fact)

`Event::level` puts everything that is not listed under `Debug`. For this scope that
covers `ServerFailed` (a handler that returned an error, an internal failure and a
client that hung up are all `Debug`), `ServerPollWorkerSpawnFailed`,
`ServerPollWaitFailed`, `ServerPollRegistrationFailed`, `ServerRequestTimeout` and
`ServerStopping { forced: true }`. By contrast a failed read of `ssh` and a failed stub
are `Warn`. `ServerFailed` carries no `cause`, so neither a level nor a log filter can
tell the application's failure from the client's, although `FailureCause` was
decided right there.

Direction: put a small cause enum into `ServerFailed` and derive the level from it.
Replace the `_ => Level::Debug` arm with an exhaustive match, so that a new event has
to choose. The compiler holds that, since `#[non_exhaustive]` does not apply within the
crate.

### 6. A listener that dies says so only after the drain (fact)

In `web/runtime.rs`, `Server::run` leaves its loop with `break Err(e)` on an accept error
that is not retryable. It then reports `ServerStopping { forced: false }`, the event of an
ordinary stop, waits up to `drain_timeout` (30 s by default, for ever with
`Duration::MAX`), and only then returns the error. `Listen::serve` in
`blocking/listener.rs` does the same with `accept`'s result. Until then nobody is told
that the server has stopped accepting, or why. One failing listener of several also ends
all of them.

Direction: an event with the listener and the error at the moment of the `break`.

---

## Clocks and waiting

### 7. The server has a clock type of its own, and it cannot carry state (structural)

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
second, scaled by per-file constants (finding 34).

Direction: replace `Clocks::monotonic` with `Arc<dyn straumr_time::Clock>`, keep `wall`
beside it, and route the waits through it. `Config` stops being `Copy`, which is no
reason not to. This is the big rewrite of this report, and it removes findings 8, 9 and
most of 34 along the way.

Enforcement: yes. After it, `Instant::now` and `SystemTime::now` can go into
`disallowed-methods` for the crate (`clippy.toml` reads only the nearest file, so the
crate would need its own copy, which the `workspace` script already compares).

### 8. Parts of the layer ignore the configured clock, and only one says so (fact)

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

Enforcement: the lint of 7, with an `expect` and a reason on each of the few that stay.

### 9. `ContextInfo::wait_stop` polls every 50 ms (fact)

On Tokio (`self.shutdown.is_some()`), `ContextInfo::wait_stop` in `sync.rs` loops over
`thread::sleep(50 ms)`. `Reply::events` tells its producers to use exactly this between
events, so each open event stream of a synchronous producer wakes a thread twenty times a
second for nothing. The step is a literal. The crate's named interval for looking for a
stop is `TransportConfig::read_slice`, which is configurable and 100 ms.

There is no need for a step: `block_on` of an `or` between `watch::Receiver::wait_for`
and the token's `Condvar` side, or one stop type for both servers (finding 10), waits
once.

### 10. Two mechanisms for one stop (structural)

`ContextInfo` has `shutdown: Option<watch::Receiver<bool>>` for Tokio and
`stop: Option<StopToken>` for the blocking server, and `stopping()` and `wait_stop()` or
them together. Application code that wants to await a stop has to know which server it
is on, since `StopToken` has no future. The comment in `wait_stop` ("A caller can supply
both kinds") exists only because of the two fields.

Direction: one `StopToken` with `stopping()`, `wait(timeout)` and an async `stopped()`.

### 11. `ContextInfo::clocks` is overwritten without a word (fact)

It is a public field of a struct that the caller of both `serve_connection`s fills in.
`drive::drive` begins with `info.clocks = cfg.transport.clocks`. So a caller who sets
the clocks there gets the ones of the `Config`, and nothing documents that. The rustdoc
says only "The connection clocks, also used for handler deadlines".

Direction: make it a method, or let the driver own it. A private field with a getter
makes the wrong spelling impossible.

---

## One rule, written several times

### 12. The time rules of a body exist two or three times each

- **Silence and heartbeat of a source**: `Socket::pull` (`drive.rs`), `Runs::source`
  for the Tokio `Socket` (`runtime.rs`) and `Runs::source` for `Page` (`h2/job.rs`).
  Each computes `Deadline::after(clock(), cfg.silence)`, filters `cfg.beat()` by
  `reader.beats()`, keeps a tick, calls `reader.beat()` and checks the deadline again
  after a ready poll. I found no difference in outcome, but the `drive.rs` test
  "a late heartbeat is still silence" covers one of the three.
- **16 KiB of upload progress per `upload_timeout`**: `UploadPump` (`exchange.rs`) with
  `window`/`full`/`progress`, and `Mail::deliver`/`read_deadline` (`h2/mail.rs`) with
  `waited`/`pace`/`progress`. The comment in `Inner` says "HTTP/1.1 counts in the same
  way", which is a promise between two files and nothing more.
- **16 KiB of output per `write_timeout`**: `h2::Stall`, a third copy of the same
  accounting, now for the other direction.

Direction: one sans-I/O `Pace { budget, spent, progress }` with `moved(n)`,
`watch(waiting, now)` and `end()` for the last two bullets (`Stall` is nearly that), and
one `Quiet { end, tick }` state machine with
`poll(now, ready) -> Beat | Silent | WaitUntil` for the first.

Enforcement: by type, once `Config::silence` and `Config::heartbeat` are read only by the
constructor of `Quiet`. A textlint on `\.silence\b` outside of it would do.

### 13. The held-back last block is written five times

"Once the declared length is on the wire a late error cannot be told, so hold the last
block": `Sink` and the loop in `drive::answer`, `h2::job::answer`, `PipeWriter::join`
with its `left`, and `Chain`/`BodyReader` for the count. `drive::answer` and
`h2::job::answer` as a whole are two versions of one algorithm (hand-off check, head,
`furnish`, `stand_in`, body loop, trailers) over two sinks. They share `furnish`, `pull`,
`expect_eof`, `ended` and `stand_in` already.

They also differ in what they do with trailers on a buffered reply (HTTP/1.1 drops them,
HTTP/2 sends them), which is documented and must stay.

Direction: a body source that yields `Block { bytes, last }` with the length already
checked, consumed by both.

### 14. Two goodbyes

`Socket::say_goodbye` in `runtime.rs` and `Conn::say_goodbye` in
`blocking/transport.rs` have the same steps: phase, `Closing::new`, shut the write side,
discard up to `linger_bytes`, `UnexpectedEof` is fine, any other error is a failure of
`Phase::Linger`, and a `LingerLimit` at the end. Only `Closing` is shared. The special
cases already sit in different places: an evicted connection is handled at the top of
one, and after the fact by `close()` in the other.

### 15. Two implementations of the wake-up socket (fact)

`Bell` in `park.rs` and `AcceptWake` in `blocking/listener.rs`: a datagram pair on Unix, a
TCP pair on Windows, non-blocking, `send_wakeup`, and a drain loop of 64 reads into a
64-byte buffer. `wake_pair` and `send_wakeup` are shared, the rest is not.

Direction: `Bell` in `blocking/endpoint.rs`, used by both.

### 16. A failed `poll` is fatal in one place and a pause in the other (fact)

`Poller::watch` reports `ServerPollWaitFailed`, pauses for `poll_retry` and goes on.
`accept_loop` in `blocking/listener.rs` reports the same event and returns the error,
which stops the server. Both are the same system call failing for the same reasons in the
same process.

### 17. Opening a TLS connection on Tokio is written twice (fact)

The closure in `Server::encrypted` (`runtime.rs`) and the `Tls` arm of `Accepted::open`
(`runtime/listener.rs`): `accept_any`, `Failed::wire`, `handshake.within`,
`end_before_answer`, `Ready { tls: Some(info) }`. The next thing that has to be done to a
fresh stream will be done to one of them. `end_before_answer` is the kind of call whose
absence nobody notices.

Enforcement: by making `Ready` constructible for TLS only from one function.

### 18. A private copy of the HTTP grammar in `forwarded.rs` (fact)

`is_tchar`, `is_ows` and `trim_ows` are defined there, and
`straumr_http_core::grammar` exports all three. `straumr-proxy` uses the exported ones.
Beside it `RawPath::decode` in `params.rs` has its own hex digit, since the core's
`hex_value` is `pub(crate)`.

The file is adapted from serve-net and still speaks as that crate: "no field serve-net
reads", and `parse_v4_fast` claims that its accepted set stays the standard one, citing
the test `test_v4_fast_agrees_with_std`, which does not exist anywhere in this
repository. The claim matters, since the address decides whom to trust.

Direction: use the core's grammar. Drop `parse_v4_fast` (`Ipv4Addr` parses from ASCII
quickly enough for a header) or bring the test along.

Enforcement: a textlint for `fn is_(tchar|ows|token)\b` outside of
`straumr-http-core/src/grammar`.

### 19. A 1 ms pause for a stream that lies, twice

`time::retry` has `const PAUSE` "for a stream that says it has to wait and does not".
`Outbox::room` has another `const PAUSE` "for a socket that says it has room and takes
nothing". Same value, same reason. The neighbouring case in `Crowd` uses
`straumr_time::sockets::PACE` instead.

---

## Values nobody can find, change or trust

### 20. No answer to "what are the tunables", and the page that claims to be one is short (fact)

The README says that `docs/timeouts-and-errors.md` has "every timeout and its default".
Its server table lacks:

- `Server::worker_idle_timeout` (10 s), on both web servers.
- `blocking::Server::poll_retry` (25 ms).
- `App::request_timeout`, the only budget on a handler, on Tokio.
- The read timeout of a `blocking::Stream` (`READ_TIMEOUT`, a day).
- The values of `Admission::accept_retry` (25 ms) and `accept_poll_interval` (5 ms).

The settings themselves are in six places: `TransportConfig`, `ExchangeConfig`,
`Admission`, `web::Config`, the public fields of two `Server` types, and methods on `App`
(`max_workers`, `request_timeout`, `compress`). `max_workers` is on the app and
`worker_idle_timeout` on the server, though both are about the same threads.

Constants that are defined once, where they were first needed, and that nobody could
find or set:

| Constant | Where | Value |
|---|---|---|
| `KEPT` | `h2.rs` | 1 MiB of cancelled uploads per connection |
| `OUTPUT`, `ROUNDS` | `h2.rs` | 64 KiB, 32 |
| `KEEP` | `compress.rs` | 2 encoders per codec per thread, a few hundred KiB each |
| `PATIENCE`, `PAUSE` | `local.rs` | 1 s, 2 ms |
| `PAUSE` in `pause()` | `park.rs` | 100 ms |
| `Vec::with_capacity(1024)` | `park.rs`, epoll and kqueue each | events per wait |
| `[0; 512]` and `cap.min(512)` | `drive::drive` | first read of a head |
| `Crowd::MOST`, `EMPTY` | `blocking.rs`, `chunks.rs` | 32 |
| `DEEPEST` | inside `Failure::is_behind`, `outbox.rs` | 64 |
| `pairs.len() >= 16`, `8192` | `multipart.rs` | parameters of a field, bytes per read |

Not all of these should be settings. They should be in one `web/limits.rs`, as the TLS
engines have theirs.

Enforcement: yes, and the precedent is `tls-limits-owner` in `brokkr.toml`, whose pattern
can be repeated for `src/web/**`. For the docs table, a test or script that lists the
public `Duration` fields of the config types and requires each name on the page.

### 21. Defaults spelled at more than one site

- Ten seconds for an idle worker: `Threads::default`, `blocking::Server::new`,
  `runtime::Server::new`, and the rustdoc "Idle threads end after ten seconds".
- 256 workers: `Workers::default`, the rustdoc of `App::max_workers`, that of
  `Reply::into_reader` ("256 of them") and `docs/security.md`. `Admission` has another
  256, which a comment on `Workers` has to explain is unrelated.
- `poll_retry` defaults to `crate::ACCEPT_RETRY`, so the accept backoff cannot be tuned
  without moving the poller's. The poller's tests use the same constant.
- 16 KiB (`exchange::BLOCK`) in prose: `lib.rs` (`write_timeout`), `web/blocking.rs`
  (`session_output`), `drive.rs` (three times), `mail.rs`, `docs/`. 1 MiB (`KEPT`) in
  `drive.rs`, `docs/security.md` and `docs/timeouts-and-errors.md`. 64 causes
  (`DEEPEST`) in the rustdoc of `Session`. 128 KiB (`2 * OUTPUT`) in `docs/security.md`.
- `tests/web_alloc.rs` has `const BLOCK: usize = 16 * 1024`, "a block of a response, as
  the server reads and writes one". The real one is `pub(crate)`. If the server's
  shrinks, the counters see no block at all, and the reuse test passes for nothing.

A test cannot import a private constant, so that copy needs a check instead: assert that
the first reply does allocate one block of that size. The defaults can be held by a named
constant each. Prose about a value is best worded without it where the value is not a
contract ("a block").

### 22. The process-wide workers cannot be configured (fact)

`Threads::shared()` and the `static WORKERS` inside `Reply::into_reader` are fixed at
their defaults, 10 s idle and 256 at once. They serve everything without a server: both
`serve_connection`s, `App::exchange`, `App::call`, every `Concurrency`, and a reply that
went through no app. The rustdoc points to `Request::set_threads`, but the two
`serve_connection`s overwrite that: `drive` sets `req.threads = Some(threads.clone())`
from `Threads::shared()`, and neither takes a `Threads`. `Concurrency::on` has the
injection point, and it is private and used by one test.

Direction: a `Threads` (and an event sink, and a stop) in one `Driver` or `Host` value
that every `serve_connection` takes.

### 23. No configuration of the web servers is validated (fact)

`blocking::Config` has `validate_simple`, `straumr_http::Config` has `validate`.
`web::blocking::Server::serve` and `web::runtime::Server::run` check only that there is a
listener. What a typo does instead:

- `silence: Duration::ZERO`: every asynchronous reply breaks off after its head.
- `write_timeout: Duration::ZERO`: every reply fails, reported as the client's timeout.
- `App::max_workers(0)`: every synchronous route on Tokio, and on HTTP/2, is a 503 that
  nobody reports (finding 1).
- `heartbeat` over half of `silence`, and `session_output` under 16 KiB: changed without
  a word. Both are documented, neither is visible at run time.
- `Http2::limits`: three values that the caller can set are replaced in `Conn::new`. The
  rustdoc says so. The type could: a server-side wrapper without those three.
- An empty listener list on Tokio says "invalid listener range", the same as an
  overflowing `Server::listener`. The blocking server says "the server needs at least one
  listener".

Direction: `Config::validate() -> Result<(), ConfigError>` called by both `serve`s, with
`NonZeroDuration` for what may not be zero, as `heartbeat` and `poll_retry` have.

Enforcement: by type for the zeros, by one table-driven test for the rest.

### 24. `App::request_timeout` panics per request on the other server (fact)

It is a method of the shared `App`, wraps the chain in `tokio::time::timeout`, and says
"Requires a Tokio runtime with time enabled". The same `App` may be given to
`web::blocking::Server`, which is the design. There the first poll of the timer has no
runtime and panics, so with any finite budget every request ends its connection. The refusal belongs in
`serve()`, where both the app and the server are known, or better nowhere: with finding
7 the clock can wake it on any server. As it is, the blocking server has no deadline for
a handler at all, though it does drop async handlers at `connection_timeout`.

### 25. Two owners for the size of a request head (fact)

HTTP/1.1 takes `config.exchange.limits` (`Limits`), HTTP/2 takes
`config.http2.limits` (`h2::conn::Config`). `Conn::request` reads only
`exchange.limits.max_body()` from the first. An operator who lowers
`max_header_bytes`, `max_headers` or `max_field_line` has done so for one of the two
versions that the same port speaks, and the client chooses which. Neither rustdoc
mentions the other. `docs/security.md` lists the HTTP/2 defaults and not this.
`RequestBuilder::limits` ("The limits a server for this request would have") means the
first only.

Direction: derive the overlapping HTTP/2 values from `Limits` unless set, or refuse a
pair that differs, in the validation of 23.

---

## Errors

### 26. A file that cannot be read is an error without a file (fact)

`Directory::serve` ends with `Err(error) => error.into()`. For a file with the wrong
permissions the operator gets `Failure { phase: Handler, cause: Application }` and
"Permission denied (os error 13)", with no name and nothing to look for. The error model
(rule 6) keeps paths out of errors, with an exception for SFTP. Something has to give:
the raw path is the client's own, so its length and the coding tried (`.gz` sibling or
the file itself) can be told at least, and an accessor on the reply can hold the rest,
as errors elsewhere do.

### 27. Failures around the Unix socket path are swallowed (fact)

- `SocketFile::drop`: `drop(prepare(&self.path))`. A path that stays behind says nothing.
  It happens if the server has given up its privileges after the bind, for one.
- `PathLock::take` returns `None` for "cannot create", "file system has no locks" and
  "somebody has had it for a second" alike, and the caller goes on without. That is the
  documented policy. That it happened is worth a diagnostic, since the race it guards
  against is then open.
- `PathLock::drop` ignores a failed removal of the lock file.

There is no event for any of this in `straumr-diagnostics`.

### 28. The list of "our" errors is kept in two places that disagree (fact)

`Shown` (the redaction rule for `Debug`) and `Kept::told` (what keeps its payload when an
error is shared) in `failure.rs` each enumerate the crate's payload types. `Shown` knows
`PeerError`, `HandoffRefused`, `Silent`, `IdentityError` and `Kept`. `told` has none of
these. And neither knows `outbox::Failure`, the private payload of every error from a
parked session whose output failed. So the event for "a peer took nothing for the write
timeout" prints as `Error { kind: TimedOut }`, although the type is ours, has a sentence
and redacts its own cause.

Enforcement: yes. A private trait `Ours` implemented by each payload type, or one macro
table that both read. Today a new payload type compiles and is wrong in both.

### 29. Refusing any `content-encoding` is a rule nobody wrote down (fact)

`App::dispatch` answers 415 if the header is there at all, before routing. That covers
`content-encoding: identity`, a GET, a path that does not exist (415 instead of 404), and
a handler that wants the encoded bytes, such as a proxy or an object store. The tests
(`reject_bombs_before_admission`) show that it is meant against decompression bombs, but
this crate decompresses nothing. It is not in the rustdoc of `App`, `route` or `Config`,
nor in `docs/`, and cannot be turned off.

Direction: a policy per route or app, `identity` let through, and routing first.

---

## Growth, state and locks

### 30. `collected_route` holds one body per stream, not per connection (fact)

Its rustdoc says "Every connection can have up to `limit` bytes in memory for this". On
HTTP/2 a connection has up to `max_concurrent_streams` requests, 100 by default, and
each one collects into a `Vec` of its own. Reading a block releases it to the client's
window, so the window bounds nothing here. With the defaults (256 connections, 100
streams, HTTP/2 on) and the `BodyLimit(1 << 20)` of the rustdoc example the bound is 100
MiB per connection and 25 GiB for the server. The early `is_full()` check looks only at
the queue as it is when the head comes, and 100 heads can pass it together.

`Body::collect` in an async route has the same product, but does not promise otherwise.

Direction: count the collecting requests, or their bytes, against the `Concurrency` that
is already there (a place in the queue before the upload), and correct the sentence.
Until then `docs/security.md` should have the product.

### 31. A thread is started under the lock of a `Concurrency` (fact)

`Turn::poll` holds `shared.line()` while `shared.keep(&mut line)` calls
`Threads::reserve()`, which may spawn a thread. This is polled on the executor of an
async handler, and everybody else who acquires or gives back a place, on any thread,
waits for that spawn. The comment explains why the two have to be one step. A `kept`
state of "being started" would do that without holding the lock across the call: reserve
first, then lock, and give the reservation back if somebody was faster. `Reserved` was
made for that.

### 32. The socket moves by promise (prediction)

- `Direct::link` is an `Option<Socket<Transport>>` that `exchange` takes and puts back.
  Six sites say `expect("returned by the exchange")`.
- `Socket::stream` in `runtime.rs` is an `Option` for the time after HTTP/2 lets go. Nine
  sites say `expect(HELD)`.
- `furnish` takes `reply.offload.take().expect("set by Next::run")`, a promise between
  `drive.rs` and `app.rs`.
- `Source` can be in four states, and `reader()`, `launch()`, `work()`, `drain()` and
  `launch_empty()` each have an `unreachable!` for the ones that must not be there.
- `Exec::advance` and the future it polls talk through a `ParkCell`: whoever returns
  `Pending` has to have left an `Ask`, or means "only wake me". Nothing checks that. The
  failure mode is a connection that sleeps on.

All of these hold as far as I could follow them. They are held by the order of calls. A
violation is a panic in the middle of a connection, or a hang.

Direction: for the first two, states in the type (`Idle(Link)`, `Lent(Lease)`), with the
operations only on the first. For `Source`, separate `Unstarted` and `Started`.

Enforcement: `brokkr.toml` has the precedent, `tls-engine-no-expect-set`, which forbids
`expect("... set ...")` in the TLS engines for just this reason. The same rule fits
`src/web/**` once these are gone.

### 33. The ids of two servers collide (fact)

Every server counts its connections from one, and the blocking server its listeners from
zero with no counterpart to `runtime::Server::listener`. Sharing one `App` between
servers is supported and in the README. Their `ServerFailed { id, listener }` cannot be
told apart in the process-wide diagnostics, and neither can `req.info.id` in the app's own
log.

Direction: one process-wide counter for ids, or a server number in `Whose`. The offset
for listeners on both servers.

---

## Tests

### 34. The same server under test is built five times

`Running` with `addr`, `stop`, `join`, an `ended()` that polls with a 5 ms sleep, and a
`start` or `start_with` are in `tls.rs`, `http2.rs`, `making_room.rs`, `threads.rs` and
`concurrency.rs`. `everywhere` with its panic collection is in `http2.rs` and
`making_room.rs`, nearly word for word. `enum Kind` is in three. The patience for "it
never happens" is `TIME` = 3 s, 5 s, 8 s or 10 s or `LONG` = 5 s or 10 s, and `SHORT` is
75, 100, 150 or 200 ms, by file. The bound of `ended()` is a literal 2 s in `tls.rs` and
`threads.rs`, and `TIME` in `concurrency.rs`.

Direction: `tests/support/` in this crate (as `straumr-ws` has one), or `Running` in
`straumr-test-support`, with one `PATIENCE` that a slow machine can raise in one place.

Enforcement: a textlint against `const TIME: Duration` and `struct Running` in
`crates/straumr-server/tests/*.rs`.

### 35. The names of the threads are an interface to the tests

`"straumr-worker"` is spelled in `sync.rs`, `tests/runtime.rs` and
`tests/concurrency.rs`, which counts threads by it. `"straumr-poll"` is spelled in
`park.rs` and its tests, where a clock panics only on that thread. `workers()` there is used as
`while workers() > WAITING / 2`, so if the name of the thread changes, the count is zero
and `routes_share_a_limit_and_wait_without_a_thread` passes without having looked. The
integration tests cannot see the crate's constants, so the copy needs a guard: assert once
that a known worker is found.

### 36. The diagnostics of this layer have no test of their own

I found no test that names `ServerEvicted`, `ServerRequestTimeout`,
`ServerPollRegistrationFailed`, `ServerPollWaitFailed` or `ServerPollWorkerSpawnFailed`.
The observers in
`tests/runtime.rs` and `tests/conformance.rs` are there for panics and failures.

---

## Dead or inert code

### 37. `Admission::accept_poll_interval` does nothing on any supported system (fact)

It is read once, in `accept_loop`, under `#[cfg(not(any(unix, windows)))]`. Its rustdoc
says "on drivers without a readiness poller", which reads like a property of a driver a
Unix user might have. Tokio ignores it as well. The same `cfg` carries a UDP `Bell` in
`park.rs`. No sweep in `brokkr.toml` compiles such a target, `docs/security.md` lists none
as tested beyond "WebAssembly", and the crate needs threads, sockets and `poll`, so I
doubt that one exists where it runs. What tells me it is dead is the `cfg`. What I did not
do is try to compile it.

Direction: remove the field, the loop and the UDP bell, and refuse such a target with a
`compile_error!`.

### 38. `Sys::wait` takes an `Option` that is always `Some`

`timeout: Option<Duration>` in all three backends of `park.rs`. The one production
caller passes `Some(timeout)`, and so do the tests. Beside it, the kqueue backend caps
the time at `MAX_WAIT` itself, and the other two get their cap from `timespec`. `plan`
has already capped it for all three.

### 39. The same list of eight systems three times in `park.rs`

The `cfg` of the kqueue module, the negated one of `fallback`, and the one of the alias.
The comment says that a gap or an overlap fails to compile, which is true, and only on
the target concerned, and none of the BSDs is compiled here. So this copy has a reason
and a weak guard. `cfg_select!`, or a `build.rs` that sets one `cfg` (which
`build-scripts-set-no-rustc-env` does not forbid), makes it one list.

---

## The host

### 40. The entity tag of a file on disk is its device, inode and time (fact)

`local_tag` in `files.rs` formats `dev-ino-len-mtime-nsec` into the `ETag`. Two
consequences on hosts that differ:

- Replicas behind one address, a container whose overlay gives new numbers, or a volume
  mounted again give other tags for the same bytes, and every client downloads anew. That
  is silent. `open_release` is the documented way out, but `open` does not mention it.
- It tells every client the inode and device numbers. Little, but not something a static
  file server has to say.

On Windows the tag has creation time, write time and size. A replacement that keeps all
three, as an unpacked archive can, is the same tag for other bytes.

Direction: hash the fields (that settles the second point), and say in `open`'s rustdoc
what `open_release` is for.

### 41. The two `bind`s for Unix sockets share their code and copy their contract

`runtime::Local` and `blocking::Server::bind_unix` have the same nine lines of rustdoc
about the parent directory, the lock file and the error kinds, with the lock's name and
the wait of one second in them (`.NAME.straumr-lock` and `PATIENCE` in `local.rs`). A doc
link to one place would do. The lock file itself is written beside the socket, in a
directory that must be the server's own, so it is where it should be.

---

## Smaller things seen on the way

- `reference/error-model.md` says that the driver takes the mark of an expired budget off
  "whatever a stream returns (`time::of_stream`)". On Tokio only `Inlet::poll_stream` does.
  `Socket::write`, the flush, the shutdown in `say_goodbye`, and `poll_write` and
  `poll_flush` of the HTTP/2 `Line` do not. I found no path on which that changes an
  answer, since only reads lead to a 408, but the document says more than the code does.
- `sync::Workers` changes its limit through an atomic with `Relaxed`, while
  `App::max_workers` takes `&mut self`. Either the limit is fixed once the app is shared,
  and a plain field, or it can change while serving, and the method could say so with
  `&self`.
- `ListenerEvent`'s `Debug` prints the client's address (`Peer`). The process-wide events
  leave it out on purpose. Whoever logs the first with `{event:?}` logs personal data.
  Worth a sentence in the rustdoc.
- `Session`'s and `Stream`'s rustdoc explain the order of failures of a parked session
  in prose that only the tests in `threads.rs` hold. That is fine, but it is one of the
  places where a table in `reference/` would be easier to keep true.
- `App::route` panics on a bad pattern or a duplicate route, with
  "invalid route pattern" and no pattern in it. The input is the program's own, so a panic
  is right. The message should name the pattern: it is what the caller typed, not a
  client's secret.
- `multipart::Limits` (50 MiB a part, 52 MiB in all) works beside the `BodyLimit` of the
  route, and the smaller wins without either knowing. `total` has no use unless the route
  is wider.
- `Preferences`, `EntityTag` and the range parser are each the only implementation of
  their rule in the workspace as far as I saw, and `cors::preflight` and `multipart` use
  the core's `is_token` and `list_members`. `forwarded.rs` is the exception.

## Looked for and not found

- **Prints.** No `println!` or `eprintln!` in `src/`. The only ones are in an example and
  in `scale.rs`.
- **Environment variables and the working directory.** None are read, but for
  `std::path::absolute` in `local::bind`, on the path that the caller gave.
- **Randomness.** None in this layer.
- **Secrets in diagnostics.** `Request`, `Params`, `RawPath`, `RequestBuilder`,
  `Trailers`, `EntityTag` and `multipart::Event` have a `Debug` that shows names and
  lengths. `Request::query` and `Body::json` drop what the parser said. `Shown` keeps the
  text of foreign errors out.
- **Locks held across an application's code.** The poller, the outbox, the mail and the
  concurrency line each say that they call no clock, waker or job under their lock, and
  the code I read does as they say. The one blocking call under a lock is finding 31.
- **Unbounded queues.** The outbox, the pipe, the packets, `Ahead` and the kept uploads
  have bounds. `Line::settled`, `Table::backlog` and `Conn::left` grow only with callers
  that something else has admitted. `BodyFilter` output has none, and says so.
