# Hygiene findings: HTTP client, server and WebSocket

Everything whose fix lands in `straumr-http-core`, `straumr-http`,
`straumr-server` or `straumr-ws`.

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

## HTTP-010 - No place answers what the tunables of the HTTP core are

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`limits.rs` looks like the place and has some of them. The rest:

| Value | Where | Reachable by a caller |
|---|---|---|
| smallest allocation 4096 | `buffer.rs` | no |
| body window 16 KiB | `limits.rs` | no |
| chunk size digits 16 | `body.rs` | no |
| empty transfer codings 16 | `FieldScanPolicy` in `parse/interpret.rs` | no |
| inline upgrade fields 16 | an array length in `parse/scanner.rs` | no |
| floor of 64 KiB for the default header block budget | `Config::get_max_header_block` | by setting the result |
| remembered resets 256, factor 2 | `Connection::with_config` | no |
| floor of 100 streams, factors 2 and 10 | literals in `Config::per_stream` and its callers | by setting the result or stream count |
| 2 window updates per KiB, capped at 32,768 | `h2/conn/budget.rs` | no |
| adaptive window limit 16 MiB, first delay 100 ms, longest 10 s, growth at 2/3 | `h2/conn/bdp.rs`, including the `LIMIT` constant | no |
| when an update is due, half a window or the remaining credit | `credit_is_due` | no |
| HPACK integer continuation bytes 4 | `h2/hpack/int.rs` | no |
| fields never indexed, "over half the table" | `h2/hpack/encoder.rs` | no |
| HTTP/2 settings | `Config::new` and its getters | yes |

`straumr-tls` put its peer-facing bounds in `tls/limits.rs` with a lint
(`tls-limits-owner`), `straumr-proxy` has `tuning.rs`, `straumr-http` `limits.rs`.
This crate, which has the most of them that face a peer, has neither.

Move: `limits.rs` for everything that bounds a peer, HTTP/2 included, each with the
reason that is now in a comment or missing. Named defaults, so that `straumr-http`
can say `Config::new().get_max_header_block()` and not 64 KiB.
Enforce: the same textlint as in `straumr-tls`, for `^(pub.*)?const (MAX|MIN)_`
and for numeric literals in `Config::new`.

Bench: N/A

## HTTP-013 - The resets and connection ends of HTTP/2 have no event of their own

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

Continuation flood, an oversized header block, control flood and output backlog end a connection
as abuse (`is_abuse`). The core says it only in the returned error, which is right
for a sans-IO core as long as the drivers report it. The client maps the oversized block to
`LimitKind::ResponseHeaderList` and the others to `ErrorKind::Protocol`.

A connection whose reset budget is used up is no such error: `Event::ResetsSpent`
tells of it, and the web server tells its listener. The client retires the
connection with `HttpRetirement::Failure` and no `HttpFailure`, although its other
requests can still end well. A reason of its own in `straumr-diagnostics` would say
what happened.

Bench: N/A

## HTTP-026 - Two invariants of the HTTP core rest on order

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

Nothing with a lock or a suspension is in this crate. Two invariants rest on order:

- `Connection::poll` relies on "a step that lends a part of the connection queues
  no event", with a `debug_assert`. `Step` and `Queued` are two types, so half of
  it is structural.
- `Response` keeps `upgrade: bool` beside the `connection` and `upgrade` fields in
  its block. `without_header` has to clear both fields and the flag, and
  `h2::conn::ResponseHead::new` filters the fields out by name, trusting that "the
  two only come from the builders". An `Option<Protocols>` in place of the flag and
  the two fields would make the pair one thing; `header_fields()` would then have to
  yield them.

Bench: N/A

## HTTP-028 - Wiping exists for one protocol of two, and no driver can turn it on

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

`ServerConn::set_wipe` and `ClientConn::set_wipe` zero finished messages, and
`OwnedRequestHead::wipe` and `HeaderList::wipe` go with them. Tests cover growth,
compaction and drop.

- No caller outside this crate uses any of them. `straumr-server` and
  `straumr-http` have no setting for it. Whoever uses the servers or the client
  cannot have it.
- The HTTP/2 connection has no such setting. Credentials stay in `input`, `block`,
  `synth`, `list`, the HPACK tables and the decoder's scratch. `HeaderList::wipe` is
  called by nothing but its own test, and the engine's own list cannot be reached
  from outside.
- `OwnedRequestHead::wipe` zeroes the bytes on request only, so a head dropped on an
  error path, or cloned, is not wiped. The docs say it. A type that wipes on drop
  would not need them to.

Move: decide whether this is a feature. If so, a setting on `Limits` or `Config`
that the drivers pass on, and the same for HTTP/2. If not, remove it: it costs a
branch in the buffer, test hooks inside production functions
(`wipe_growth::inspect` in `spare` and `drop`), and gives a promise that no user of
the family can call in.
Bench: PARTLY - `brokkr bench http-send --protocol h1` and `brokkr bench server-reply --protocol h1`: wall and server_cpu_us_per_request with the branch and without it, probably below the noise. Missed: no bench turns wiping on, so what wiping costs needs a parameter once a driver has the setting.

## HTTP-040 - The server finds out again which method a response answers

*From `http-core`; paths relative to `crates/straumr-http-core/src/`.*

- `straumr-server/src/exchange.rs` `hands_off` finds out the request's method again to
  ask `Status::hands_off`. `ServerConn` knows the method that a response answers also
  after a failure (`answer_method`), and `response_kind`. A
  `ServerConn::would_hand_off(status)` would replace the string comparison and its
  comment on failed CONNECTs.

Bench: COVERED - `brokkr bench server-reply --protocol h1`: server_cpu_us_per_request, as every HTTP/1.1 reply asks this. Expect a difference near the noise.

## HTTP-049 - `Duration::MAX`, `None` and "no timer" are three spellings of off

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

For one pair of settings: `ping_interval` is `Option<NonZeroDuration>`, where `None` and `MAX` both mean off.
`tcp_keepalive` is `Option<Duration>` with the same double, `ping_timeout` a bare `Duration`, and
`IdlePool::timeout` a `NonZeroDuration`.

Byte limits have three spellings as well: `WireBytes` for `wire_limit`, `DecodedBytes` for
`Request::decoded_limit`, `BufferedBytes` for `buffered_body`, but a bare `u64` for `Config::body_limit`,
which is the default of `decoded_limit`.

Repair: one `Limit` type for times in `straumr-time` whose only "off" is a variant. `Config::body_limit:
DecodedBytes`, or better the name `decoded_limit` in both places.

Enforce: by the types.

Bench: N/A

## HTTP-055 - The same class of failure is told with a cause at one place and without at the next

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

- `HttpDialFailed` has no field. It is sent at one place, `DialTicket::failed`, which holds the `Error`.
  `HttpTlsFailed` has the `io::ErrorKind`, `ProxyRouteFailed` a whole enum.
- `HttpGoAway` has no code, although `h2::ErrorCode` is a number and the module says that events can include
  "numeric protocol codes".
- `HttpPingTimeout` is a warning. The other timeouts (connect, head, idle, total) are no event at all.
  Neither is a request that is refused for `PoolFull`, the first thing to look for when a client is slow under
  load.
- `HttpRedirect` is sent for a redirect that is followed. One that is refused, which is the unusual one, is
  not reported.
- `HttpConnectionRetired` has no counterpart for a connection that was opened, so reuse cannot be computed
  from the events. An HTTP/2 client that is served by a fallback to HTTP/1.1 is not told either.
- `HttpTlsFailed` is sent for a session that could not be built, with `certificate: false`, and for a
  handshake that failed. It is not sent for one that the deadline ended, and does not say whether it was the
  proxy's or the origin's.

Repair: one method of this crate that turns an `Error` into its event, called where a request's failure is
settled (`Hop::failure`) and where a connection ends. Then every kind has one level and one form.

Enforce: an exhaustive `match` over `ErrorKind` in that method, and a textlint in the shape of
`diagnostic-facade-owner` that keeps `report!(..Http..)` in the owning file.

Bench: N/A

## HTTP-058 - The lock order is prose in two files, for some of the locks

*From `http-client`; paths relative to `crates/straumr-http/src/`.*

`session/slots.rs` and `session/waiting.rs` both say "pool, slots, capacity, waiting". Not named there are
`Place::stage` and `Progress::record`, which are taken inside the capacity's lock, `LastWord`, which `next`,
`fail` and `close` take inside it too, and the lock of `Bin`. Many comments beside the code explain that a
waker, an error or a reader may not be dropped under a lock, and the code follows them everywhere I looked.
Nothing but review keeps it so: one reordered `drop` compiles and passes most tests.

Repair: a small `Ranked<T, const RANK: u8>` around `Mutex` that asserts in debug builds, through a
thread-local, that ranks only rise. The same thread-local answers "is any of our locks held?", which can be
asserted in `Calls::drop`, `Cause::drop` and `Guarded::drop`, where foreign code runs.

Enforce: that is the enforcement. A textlint can keep a bare `Mutex<` out of `client/` and `session/`.

Bench: N/A

## HTTP-068 - Nothing answers what the tunables of the server are

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*
*Nothing answers "what are the tunables of the server".*

They are in
`TransportConfig`, `ExchangeConfig`, `HeadTimeouts`, `Admission`, `TcpOptions`
(`lib.rs`), `blocking::Config`, `web::Config`, and as bare fields on the two web servers
(`worker_idle_timeout`, `poll_retry`, `session_output`, `admission`). Some defaults
are named constants at the top of `lib.rs`, the others are literals inside `Default`
impls. `docs/timeouts-and-errors.md` is the closest to a list, and `README.md` calls it
"every timeout and its default". Fact: that is not so. Missing are at least
`App::request_timeout` and the read timeout of the blocking web server's upgraded
`Stream`; `linger_bytes`, a byte count, is not there either.

Besides these there are internal polling and pause intervals that only a reader of the code
finds: `time::retry` 1 ms, `web/park.rs` 100 ms, `web/outbox.rs` 1 ms,
`web/drive.rs` 1 ms, `PROBE_READS` 16, `DISCARD_BLOCK` 4096. The endpoint imports
`SAMPLE` (100 ms) and `PACE` (10 ms) from `straumr-time`. Together they decide how fast a stop is noticed.
Fix: one module `limits.rs`/`tuning.rs` for all named constants and defaults of the
crate. Enforce: exactly as `tls-limits-owner` does, a textlint that forbids
`const X: Duration` outside that file.

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*
*No answer to "what are the tunables", and the page that claims to be one is short.*

The README says that `docs/timeouts-and-errors.md` has "every timeout and its default".
Its server table lacks:

- `App::request_timeout`, the only budget on a handler, on Tokio.
- The read timeout of a `blocking::Stream` (a day by default).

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
| `Vec::with_capacity(1024)` | `park/epoll.rs` and `park/kqueue.rs` | events per wait |
| `[0; 512]` and `cap.min(512)` | `drive::drive` | first read of a head |
| `Crowd::MOST`, `EMPTY` | `blocking.rs`, `chunks.rs` | 32 |
| `DEEPEST` | inside `Failure::is_behind`, `outbox.rs` | 64 |
| `8192` | `multipart.rs` | bytes per read |

Not all of these should be settings. They should be in one `web/limits.rs`, as the TLS
engines have theirs.

Enforcement: yes, and the precedent is `tls-limits-owner` in `brokkr.toml`, whose pattern
can be repeated for `src/web/**`. For the docs table, a test or script that lists the
public `Duration` fields of the config types and requires each name on the page.

Bench: N/A

## HTTP-086 - The accept loop, admission and drain exist twice

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*

`Listen::accept_loop` and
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
  a real rewrite, and the one that would pay most in this scope: what a server says of its
  start and of a listener that recovers had to be written twice without it, as had other findings of the two loops. Enforced by structure.

Bench: PARTLY - `brokkr bench server-connect --driver blocking,tokio,tokio-multi`, also with `--mode queue --clients 256 --places 32` and with `--mode evict`: wall, latency_p99_us, evictions and spare_evictions, which one shared core must not make worse. Missed: rejected peers, more than one listener, and connections cut at the drain.

## HTTP-101 - Every server test has a harness and patience of its own

*From `server-core`; paths relative to `crates/straumr-server/`, or its `src/`.*
*Each integration test has a harness of its own.*

`threads.rs`, `concurrency.rs`, `disconnect.rs`, `tls.rs`, `http2.rs` and `making_room.rs`
each have a `Running` that stops a server. `failures.rs` has its own `serve` and a `head`
that builds a request. In `threads.rs` and `disconnect.rs`, `head` reads to the empty line.
A slow host needs these changed one by one. Many of the
sleeps wait to show that something does *not* happen, which a clock that is moved by hand can
replace now that the server takes one. Move
`Running`, the reader and the two times to one `tests/support` module. A textlint for
`const TIME: Duration` in `tests/*.rs` holds it.

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*
*The same server under test is built five times.*

`Running` with `addr`, `stop`, `join`, an `ended()` that polls with a 5 ms sleep, and a
`start` or `start_with` are in `tls.rs`, `http2.rs`, `making_room.rs`, `threads.rs` and
`concurrency.rs`. `everywhere` with its panic collection is in `http2.rs` and
`making_room.rs`, nearly word for word. `enum Kind` is also in `tls.rs`. The patience for "it
never happens" is `TIME` = 5 s, 8 s or 10 s, or `LONG` = 10 s in `disconnect.rs`.
`SHORT` is 150 ms in `concurrency.rs` and `failures.rs` and 200 ms in `threads.rs`. The bound of `ended()` is a literal 2 s in `tls.rs` and
`threads.rs`, and `TIME` in `concurrency.rs`.

Direction: `tests/support/` in this crate (as `straumr-ws` has one), or `Running` in
`straumr-test-support`, with one `PATIENCE` that a slow machine can raise in one place.

Enforcement: a textlint against `const TIME: Duration` and `struct Running` in
`crates/straumr-server/tests/*.rs`.

Bench: N/A

## HTTP-106 - Two mechanisms for one stop

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

`ContextInfo` has `shutdown: Option<watch::Receiver<bool>>` for Tokio and
`stop: Option<StopToken>` for the blocking server, and `stopping()` and `wait_stop()` or
them together. Application code that wants to await a stop has to know which server it
is on, since `StopToken` has no future. `wait_stop` builds a `Sleeper` even for a
Tokio-only stop and polls the watch receiver with its waker.

Direction: one `StopToken` with `stopping()`, `wait(timeout)` and an async `stopped()`.

Bench: PARTLY - `brokkr bench server-idle --server blocking,tokio --state sync`: threads_start, cpu_ticks and voluntary_switches of handlers in wait_stop. Missed: an async wait for the stop, which no bench has.

## HTTP-108 - The time rules of a body exist two or three times each

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

- **Silence and heartbeat of a source**: `Socket::pull` (`drive.rs`), `Runs::source`
  for the Tokio `Socket` (`runtime.rs`) and `Runs::source` for `Page` (`h2/job.rs`).
  Each computes a deadline from the clock and the silence timeout, filters `cfg.beat()` by
  `reader.beats()`, keeps a tick, calls `reader.beat()` and checks the deadline again
  after a ready poll. I found no difference in outcome, but the `drive.rs` test
  `web_driver_a_late_heartbeat_is_still_silence` covers one of the three.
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

Bench: PARTLY - `brokkr bench server-upload --driver blocking,tokio --protocol h1,h2 --size 1048576` for the pace of uploads, `brokkr bench server-reply --driver blocking,tokio --protocol h1,h2 --reply stream --size 1048576` for silence and the pace of output: wall and server_cpu_us_per_request must not rise. Missed: heartbeats, and any of the times running out.

## HTTP-110 - Two goodbyes

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

`Socket::close` in `runtime.rs` and `Conn::close` in `blocking/transport.rs` each call
`end_output` and `discard`. Both set the phase, bound the write shutdown, distinguish a
shutdown that ends the reply from one after it, and limit the discard by time and bytes.
They share `Goodbye` and `failure::goodbye`, but each driver decides when to skip the
wait and when a shutdown error ends the reply as a failure.

Bench: PARTLY - `brokkr bench server-connect --closer server --driver blocking,tokio --tls no,yes`: wall and latency_p99_us of connections that the server ends. Missed: unread input to discard, the linger limit, and the goodbye of an evicted connection by itself (it is only part of `--mode evict`).

## HTTP-113 - The process-wide workers cannot be configured

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

`Threads::shared()` and the `static WORKERS` inside `Reply::into_reader` are fixed at
their defaults, 10 s idle and 256 at once. The two `serve_connection`s and `App::exchange` use shared threads, as do
`App::call` by default and `Concurrency` through its public constructors. `Reply::into_reader`
uses its own shared workers for synchronous work. The rustdoc points to `Request::set_threads`, but the two
`serve_connection`s overwrite that: `drive` sets `req.threads = Some(threads.clone())`
from `Threads::shared()`, and neither takes a `Threads`. `Concurrency::on` has the
injection point, and it is private and used by one test.

Direction: a `Threads` (and an event sink, and a stop) in one `Driver` or `Host` value
that every `serve_connection` takes.

Bench: N/A

## HTTP-118 - The server's socket is lent and given back by promise

*From `server-web`; paths relative to `crates/straumr-server/`, or its `src/web/`.*

- `Direct::link` is an `Option<Socket<Transport>>` that `exchange` takes and puts back.
  Six sites say `expect("returned by the exchange")`.
- `Socket::stream` in `runtime.rs` is an `Option` for the time after HTTP/2 lets go. Ten
  sites say `expect(HELD)`.
- `furnish` takes `reply.offload.take().expect("set by Next::run")`, a promise between
  `drive.rs` and `app.rs`.
- `Source::reader()` and `Streamed::launch()`, `work()`, `drain()` and
  `launch_empty()` each have an `unreachable!` for unexpected variants.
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

Bench: N/A

## HTTP-169 - A CONNECT over HTTP/2 with a target that is too long is answered with 431, not 414

*Paths relative to `crates/straumr-http-core/src/h2/`. From reading, not run.*

`over_budget` in `conn/fields.rs` picks the status for a field list over its budget. For every other request it takes the
length of `:path`, which `HeaderList` keeps even when the value is not stored. For `CONNECT` it looks `:authority` up,
and `:protocol` to tell an extended one, and neither is there if the field that broke the budget was discarded. An
authority that is too long by itself is then told as a header list that is too large. An extended `CONNECT` whose
`:protocol` was discarded is judged by its authority in place of its path, which can be wrong either way: 431 for a
path that is too long, or 414 for one that is not.

Move: in `hpack/mod.rs`, one private struct for what `HeaderList` remembers of fields that were not stored: the method
as now, with its wiping, and the length of the first `:path`, `:authority` and `:protocol`. `clear` resets it as a
whole. One accessor in place of `path_len` takes an enum of those three and gives the length of the first, stored or
not; a stored one always came first. `method()` stays apart, since it gives bytes too. `NAME_ROOM` becomes the length of
`:authority`, or a Huffman-coded name of either is not recognised. `over_budget` does not ask whether
`connect_protocol` is on: without it a `:protocol` is malformed, and HTTP/1.1 has nothing to compare with. Two cases
for the table in `a_request_over_a_limit_of_http1_has_the_error_that_it_has_there`, with a start line of 64 and a list
of 100: a `CONNECT` to an authority of 54 bytes, and an extended one to `x` with a path of 61. The test of the decoder,
`the_first_method_and_path_are_known_without_room_for_them`, takes the two new names as well.

Bench: N/A

## HTTP-172 - After a write fails, the client does not wait for an answer that is still on its way

*Paths relative to `crates/straumr-http/src/`. From reading, not run.*

When writing a request body fails, an answer that has already arrived is read, and one that the server sends later is
not waited for: the request ends with `ErrorKind::Transport`, and a `413` that says why is lost.
`docs/timeouts-and-errors.md` says so.

Move: decide first. Waiting would hold for every failed write, not for one kind of it, and needs a bound of its own.

Bench: N/A
