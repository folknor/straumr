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

## HTTP-183 - An HTTP/2 connection can report a head timeout although the server has stopped

*Paths relative to `crates/straumr-server/src/web/`. From reading, not reproduced.*

A connection looks for the stop (`hear_stop` in `h2.rs`) when a turn begins and for each request that it admits. If the
stop comes after the last of these looks, and the deadline for a head passes later in the same turn, `head_timeout`
runs first, from `turn` or from `heads`. It reports a timeout in the head phase, and an idle connection is closed at
once, without the `PING` that `docs/timeouts-and-errors.md` says a stop sends. It takes a stop and a deadline within one
turn, so it is rare and costs one event too many and a shorter goodbye.

Move: let `head_timeout` look for the stop once it has the time.

Bench: N/A

## HTTP-185 - A blocking web server can panic after it has told `Drained`, in the drop of a clock

*Paths relative to `crates/straumr-server/src/`. From reading, not run. Contrived.*

`docs/timeouts-and-errors.md` says that a server which has panicked has no `Drained`. `web::blocking::Server::serve`
(`web/blocking.rs`) keeps its poller until after the listener has told `Drained`, since the poller has to serve the
drain, and the poller holds the clock of `Config::transport`. If the server has the last reference and the `Drop` of the
application's clock panics, the server panics behind its `Drained`. The handler and the other things of the
application are dropped before.

Move: let go of the poller's clock before the listener tells the end, or say the exception in the guide.

Bench: N/A

## HTTP-190 - A blocking `dial` can tell of a failed write where its time is over

*Paths relative to the repository. From reading and from the fuzz target `openings`; no test shows it.*

`docs/timeouts-and-errors.md` says of a client's opening whose request cannot be written that it waits for the server's
refusal "no more than is left of the whole opening. Then the error of the write is told". If the time of the whole
opening ends during that wait, the answer depends on which wait sees the end first. An opening on Tokio tells the
timeout, and so do the blocking openings that go through `By` (`crates/straumr-ws/src/blocking/handshake.rs`), which
ask the time again (`in_time`). `blocking::dial` can tell the error of the write: the race in `establish`
(`crates/straumr-ws/src/dial.rs`) passes on an error that the work ends with, although the time is over by then. Both
errors are true. The target `openings` lets either pass.

Move: say in the guide that either can be told, or have the opening tell one of them everywhere, and hold the target
to it.

Bench: N/A

## HTTP-191 - The guide does not say from when `continue_timeout` runs

*Paths relative to the repository. Found by the fuzz target `http_pump`.*

The time runs from when the connection takes the request on (`Exchange::new` in `crates/straumr-http/src/session.rs`),
not from when the head is out. So if the head is not out within that time, the body is released behind it anyway, and
goes out without the server having had its chance to refuse the request. That takes a peer that leaves no room for the
head for that long. Nothing goes out in a wrong order. `docs/timeouts-and-errors.md` gives the time as the wait for
`100 Continue` and names no start.

Move: say it in the guide and in the rustdoc of `continue_timeout`, or let the time run from the flush of the head.

Bench: N/A
