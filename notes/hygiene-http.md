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
- `OwnedRequestHead::set_path` splices a longer path into the vector. If that has to
  grow, the old allocation is freed as it is, with any `authorization` or `cookie`,
  and a later `wipe` of the head does not reach it. `set_headers` makes its vector in
  one piece and zeroes the one that it replaces. The rustdoc of `wipe` promises only
  the head's own bytes. It takes an `App::rewrite_path` that makes a path longer.

Move: decide whether this is a feature. If so, a setting on `Limits` or `Config`
that the drivers pass on, and the same for HTTP/2. If not, remove it: it costs a
branch in the buffer, test hooks inside production functions
(`wipe_growth::inspect` in `spare` and `drop`), and gives a promise that no user of
the family can call in.
Bench: PARTLY - `brokkr bench http-send --protocol h1` and `brokkr bench server-reply --protocol h1`: wall and server_cpu_us_per_request with the branch and without it, probably below the noise. Missed: no bench turns wiping on, so what wiping costs needs a parameter once a driver has the setting.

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

## HTTP-172 - After a write fails, the client does not wait for an answer that is still on its way

*Paths relative to `crates/straumr-http/src/`. From reading, not run.*

When writing a request body fails, an answer that has already arrived is read, and one that the server sends later is
not waited for: the request ends with `ErrorKind::Transport`, and a `413` that says why is lost.
`docs/timeouts-and-errors.md` says so.

Move: decide first. Waiting would hold for every failed write, not for one kind of it, and needs a bound of its own.

Bench: N/A

## HTTP-182 - A test of what `Debug` shows leaves out one of the client's own errors

*Paths relative to `crates/straumr-http/src/`.*

`only_what_is_known_is_shown` in `shown.rs` goes over `PolicyBesideFactory`, `UnofferedProtocol` and `WrongServerName`
and not over `TlsDisabled` (`tls.rs`), which the list `known` in the same file has too. Nothing goes wrong by it: the
test covers one type less.

Move: add it to the test.

Bench: N/A
