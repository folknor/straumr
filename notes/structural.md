# Structural findings from the design hunt

Shape and placement: moves, splits and rewrites, each with the payoff a hunter
claimed for it. These are hunter readings and may be wrong. Scattered decisions
are in `consolidations.md`; many of the moves below are the home those entries
ask for, and they say so.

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

Paths are relative to the crate's `src/` unless they name the crate.

---

## Server

## STR-220 - A streamed reply's worker thread starts after its head

`Offload::admit` in `straumr-server/src/web/sync.rs` reserves a permit under
`App::max_workers` before the head. The thread itself is taken in `pipe`, after
the head is out, so when none can be started the client gets a 200 with a cut-off
body, where a 503 was still possible a moment before. Move: submit the job
before the head and let it wait for a go, which a failed head withdraws. From
reading, not run.

## STR-221 - Permission to block travels with the request, not the thread

`Request::inline` says that the current thread may block. It is set on a worker
and by the blocking server, and moves with the request. An async layer behind a
synchronous one that does `tokio::spawn(next.run(req))` takes it to an executor
thread, where `Workers::run` then runs a blocking handler in place: without a
permit, and holding up the runtime. Move: the thread says whether it may block,
asked when the work runs, with nested synchronous calls still on one worker and
one permit. From reading, not run.

## STR-222 - `connection_timeout` does not end every wait

It counts from acceptance and is checked by whoever uses the stream. Two waits
use none. A parked session of `web::blocking::Server` (`parked` in
`web/blocking.rs`) asks the poller for no deadline, so a silent peer keeps its
admission slot past the timeout; the idle wait of an HTTP connection does pass
`connection_end()`. A peer in the `AdmissionQueue` is let go only after
`admission_timeout`, also when the connection's own is shorter. Tokio's upgraded
sessions are cut off. The documentation of `connection_timeout` names both
exceptions and should lose them with the fix. From reading, not run.

## STR-154 - The server reads on after a socket timeout, which Windows does not allow

`time::socket_attempt` in `straumr-server` caps a socket timeout at a day and
tries again when the real budget is longer or the timer fired early. Microsoft
documents a socket whose `SO_RCVTIMEO` or `SO_SNDTIMEO` ran out as being in an
indeterminate state that should not be used again. From reading, and only
Windows is affected. The WebSocket TCP openings make one attempt with the
longest timeout and end there; the server could wait for readiness instead.

---

## TLS

## STR-230 - The macOS sweeps report five lints, and make a cfg redundant

`brokkr clippy --sweep macos-all` type-checks the workspace for macOS and is red
on lints, not on types:

- `straumr-server/src/web/park.rs`: two `u64` to `usize` casts and a
  `let _ =` on a `Result` in the kqueue `sys` module, and `timespec`, which only
  the epoll and `poll` backends use.
- `straumr-proxy/src/system/mod.rs`: `SystemSettings::configured`, which outside
  tests only `posix.rs` calls, so its `cfg` should not name every Unix.

With a sweep for the real target, `straumr_check_macos` has no use left. It
stands beside `target_os = "macos"` all over `straumr-proxy`, and in the root
`Cargo.toml`. Move: remove it, and fix the five so that the sweep is clean.

## STR-231 - A TLS 1.2 client judges one server at up to three times

`tls/conn/client12.rs` reads the clock for the chain when `Certificate` arrives,
again for the staple, and again for the caller's verifier, also without a
staple. TLS 1.3 uses one reading for all three. The chain can then expire
between its own check and a verifier's, so that no moment existed at which both
hold, and a clock that goes back or fails in between gives the verifier an
earlier time or none. `PeerCertificates::verification_time` documents it. Move:
judge the chain, staple and verifier together, at one reading, once the optional
`CertificateStatus` is in. From reading, not run.

---

## HTTP

## STR-150 - A connection's deadline is judged on two clocks

The HTTP client computes `Target::deadline` with its own clock on the driver's
timebase. `HttpConnector` in `straumr-proxy` implements `Connector::connect`,
not `connect_until`, so the clock it is given is lost, and `ProxyConnector`
compares the deadline with its own `clock.now()`. Two clocks that disagree, or
Tokio's paused time against the system clock, make a fresh deadline expired or
a late one fresh. Clones of a `ProxyConnector` given another clock have the
same trouble with the login and down lists they share. Move: the clock and the
driver travel with the deadline through `Plan`, and the shared lists keep the
clock they were made with. From reading, not run.

## STR-210 - A password no byte of which was sent counts as sent

`Permit::sending` in `straumr-proxy/src/logins.rs` notes the password as sent
before the transport is offered it. A first write that takes nothing until the
time runs out then makes the next login wait, though the proxy never saw it.
That errs on the safe side, and a fresh connection rarely refuses a first
write. Move: note it once the transport has accepted a byte. Under TLS a byte
the session accepted need not have left. From reading, not run.

## STR-240 - Two public clock traits, joined by an adapter

`straumr_http::Clock` takes a `Driver` on every call; `straumr_ws::tokio::Clock`
takes none and speaks Tokio's `Instant`. `DialClock` in `straumr-ws/src/dial.rs`
turns the first into the second, so a caller's clock serves a dialled
connection, but a clock for both dialled and accepted ones has to implement
both. Move, together with STR-150: one trait without a driver in `straumr-time`
(`now`, `sleep_until`, and the bounded `wait_until` nobody can replace), chosen
once where a driver starts (the caller's clock, or that runtime's own) and
carried with the deadline from there. `Driver` then only picks the sockets. The
blocking WebSocket can go on taking a function, since a plain `Read + Write`
cannot promise wakeups.

## STR-250 - An outgoing HTTP/2 pseudo-field cannot be marked never-indexed

`Event::Request` in `straumr-http-core` (`h2/conn`) lends the received section,
where a mark on `:path` or `:authority` shows, but `RequestParts` takes both as
plain values and `Section::encode` in `outgoing.rs` writes them with
`HeaderField::new`. A proxy that forwards such a request indexes them, which RFC
7541 section 7.1.3 forbids; a client with a token in its path cannot protect it
either. Nothing in this tree forwards HTTP/2 requests today. Move: `RequestParts`
says which of the two are sensitive. `straumr-http/src/session/http2.rs` builds
one. From reading, not run.

## STR-251 - A stray empty line makes an idle connection look busy

`ServerConn` skips empty lines before a request line but counts them as the
start of a head. After a complete request, a client that sends one more CR LF,
as some old ones do after a POST, leaves `progress()` at `Head`, and closing then
is `UnexpectedEof`. `straumr-server` with `HeadErrors::Detailed` answers that with
a 400, or with a 408 when the idle time is over, to a client that asked for
nothing. Move: while only empty lines have arrived, the connection stays `Idle`
and the end of input is a clean close, with their bytes still counted against the
start-line budget. The reference in `tests/common/reference.rs` states today's
rule and changes with it. The engine's part is tested; the server's is from
reading.

## STR-190 - An abandoned response frees its place only when the pump notices

Dropping an unfinished HTTP/1.1 response sets a flag that the pump in
`straumr-http/src/session.rs` acts on at its next step, and until then the
exchange holds the connection's only place. A caller that sends again at once
opens a second connection, or gets `NotSent` where `max_connections_per_host`
is 1. The client does this to itself: `Client::follow` drops the body of a
redirect and goes straight on, so a same-origin redirect with a body can fail
at a cap of 1. A response that ended with its headers is not affected. Move:
the drop itself retires the connection in `Capacity`, and the pool may replace
a connection that is retired and has no other user. From reading, not run.

## STR-191 - The pool cannot tell whether an eviction made room

`Pool::checkout` in `straumr-http/src/client/pool.rs` waits for a global slot
only if `retired` says that it made room, and otherwise evicts an idle
connection or answers `NotSent`. Two cases get this wrong. A pruned connection
that closed a moment ago does not count, though its pump still holds the slot:
with `limits.connections` at 1, a request right after a connection ended can
get `NotSent`. An evicted one always counts, though another origin may have
taken its slot already: the caller then waits for the connect timeout. Marking
every pruned connection as retired spreads the second case. Move: the slot's
ownership is something the pool can ask for, not a flag it infers. From
reading, not run.

## STR-192 - An HTTP/2 connection out of stream IDs stays in the pool

`send_request` in `straumr-http-core` answers `GoingAway` when the 31-bit
stream IDs are used up, with no event before it. `H2Engine::begin` in
`straumr-http` turns that into `NotSent` for the one request and nothing
retires the connection, so the pool keeps handing it out and every later
request on it fails. It takes about a billion requests on one connection. Move:
`begin` tells `Session::admit` when the engine will never take another request,
and that drains the connection. From reading, not run.
