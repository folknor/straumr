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

## HTTP-101 - Many server tests sleep in real time to show that something does not happen

*Paths relative to `crates/straumr-server/`.*

The tests in `tests/` share one harness and one patience by now, but many still sleep, for 20 to 500 ms at a time: to
show that something does not happen, as in `disconnect.rs` and `http2/shutdown.rs`, or to let the server get somewhere
first, as in `threads/sessions.rs`. The first passes by mistake on a slow machine, the second can fail there. The server
takes a clock, so many of them can move `HandClock` of `straumr-test-support` instead, or wait for a count or an event.
Those that wait for the system, such as for bytes to pass through a socket, cannot.

Enforcement: `http-tests-no-sleep` in `brokkr.toml` holds the tests of straumr-http to that, with a marker for what has
to run in real time. The server's tests can join its paths once they are done.

Bench: N/A

## HTTP-172 - After a write fails, the client does not wait for an answer that is still on its way

*Paths relative to `crates/straumr-http/src/`. From reading, not run.*

When writing a request body fails, an answer that has already arrived is read, and one that the server sends later is
not waited for: the request ends with `ErrorKind::Transport`, and a `413` that says why is lost.
`docs/timeouts-and-errors.md` says so.

Move: decide first. Waiting would hold for every failed write, not for one kind of it, and needs a bound of its own.

Bench: N/A

## HTTP-183 - An HTTP/2 connection can report a head timeout although the server has stopped

*Paths relative to `crates/straumr-server/src/web/`. From reading, not reproduced.*

A connection looks for the stop (`hear_stop` in `h2.rs`) when a turn begins and for each request that it admits. If the
stop comes after the last of these looks, and the deadline for a head passes later in the same turn, `head_timeout`
runs first, from `turn` or from `heads`. It reports a timeout in the head phase, and an idle connection is closed at
once, without the `PING` that `docs/timeouts-and-errors.md` says a stop sends. It takes a stop and a deadline within one
turn, so it is rare and costs one event too many and a shorter goodbye.

Move: let `head_timeout` look for the stop once it has the time.

Bench: N/A
