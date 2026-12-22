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

## STR-260 - An async handler moved off the blocking server blocks where it reads

`Borrowed::poll_read` in `straumr-server/src/web/blocking.rs` reads the upload
from the socket in place, blocking, whoever polls it. Synchronous handlers no
longer run on a thread that may not block, but an async layer or handler of
`web::blocking::Server` that does `tokio::spawn` with the request reads the body
on an executor thread, which then waits for the peer. Move: a read outside the
connection's own scope (`sync::Leave`) asks the connection's thread for the
data, as the other drivers' upload channel does. From reading, not run.

## STR-261 - `into_reader` inside a layer leaves the app's worker limit

`App::serve` attaches the app's `Offload` to a reply after the last layer. A
layer that wraps a synchronous body, `next.run(req).await.into_reader()`, finds
none yet and gets the process-wide workers: not under `App::max_workers`, not on
the server's threads. A start that fails there is hidden in the new reader, so
the client gets a cut-off 200 and not a 503. Move: `Next::run` attaches the
`Offload` to a reply that has none, and the reader conversion can fail. From
reading, not run.

## STR-262 - A handler panic can go unreported when its waiter is cancelled

`launch` in `straumr-server/src/web/sync.rs` reports a handler's panic itself
only if handing it to the waiting exchange fails. If the exchange is cancelled
after the panic was queued and before it was received, by a request timeout for
one, the queue is dropped with it and nobody reports it. Move: the receiving side
reports what it drops unread. From reading, not run.

## STR-300 - A parked session waits for a peer that takes no output

A session of `web::blocking::Server` that is parked costs no thread, but one
that has to send does until the peer takes it, for as long as the write timeout
says. Under TLS that includes a read, which may have to answer a key update. The
poller watches for input only, so output that finds no room cannot wait there,
and a session's expired write ends its connection for the same reason. A few
peers that stop reading hold as many threads for ten seconds each by default.
Move: the stream keeps what it could not send, and the poller watches for room
as well. The asynchronous TLS stream in `straumr-tls` keeps its place in a
record already, the blocking one does not. From reading, not run.

---

## TLS

## STR-280 - `Config`'s offline checks read the clock a verifier was already given

`Config::verify_server_chain`, `verify_server_path` and `verify_client_chain`
in `tls/pki/verify.rs` take their time from the configuration. The README sends
verifier callbacks to the first, though a callback is handed
`PeerCertificates::verification_time`, so one that follows it judges the chain
at a second reading. That is the split the handshake itself no longer has. Only
`RootCertStore::verify_server` takes a time, and that one ignores the
configuration's CRLs and signature policy. Move: let the three take the time,
or a `PeerCertificates`. From reading, not run.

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
