# Hunt: `server-runtime`

Scope: how the web layer of `straumr-server` is executed (`crates/straumr-server/src/web`:
`runtime`, `drive`, `h2`, `park`, `outbox`, `sync`, `concurrency`, `blocking`, `blocks`, `local`,
`quiet`, `stage`, `ahead`, `chunks`, `producer`, and their tests).

Everything here comes from reading code. Nothing was built or run. Paths are relative to
`crates/straumr-server/src/web` unless they say otherwise. "Confirmed" means both sides were read
and the difference follows from the code. It does not mean that a test has shown it.

## The short version

1. **There are three places where two drivers or two protocols already give different answers**
   (section 1):
   - `OnDisconnect::EndReply` loses a pending handler's reply on HTTP/2 and delivers it on HTTP/1.1.
   - The Tokio server cleans up its Unix path before it tells connections of the stop. The blocking
     server does it the other way round.
   - The blocking executor counts every quick wake as "the socket lied about having room", because
     the reason for the wake is thrown away.
2. **The big structural problem is that a connection has no single type.** What a connection may do
   (its place, its phase, its stop, its end) is spread over seven traits, each driver implements
   most of them, and the defaults of the traits are permissive. Split it into byte I/O and a
   *station*, and let HTTP/1.1 and HTTP/2 both run over those two (section 4.1).
3. **The outcome of a read is signalled inside `io::Error`** and found again by downcasting.
   `time::of_stream` exists only because that signal can be forged by an error from another
   connection. Make it an enum (section 2.1).
4. **HTTP/1.1 uploads are implemented twice** (`drive::Upload` and `blocking::Upload`), and "is the
   client still there" twice in scope and a third time below it. Both should be sans-IO cores, as
   the crate does it elsewhere (sections 3.1, 3.2).
5. **Four files of 1,700 to 2,100 lines hold about 25 unrelated jobs**, and `blocking/` (below)
   imports `web/` (above), so the layering is a cycle (section 4).

---

## 1. Disagreements and defects found

### 1.1 `EndReply` means something else on HTTP/2 (confirmed)

`drive::OnDisconnect` documents `EndReply` as "drop the source of a streamed reply while it has
nothing to send", and a handler as something only `EndRequest` ends.

- **HTTP/1.1**, all three drivers: a handler at work is not watched under `EndReply`
  (`watches(WorkPhase::Handler)` is false), so a client that half-closes still gets its answer.
  `tests/suite/disconnect.rs::a_handler_goes_on_unless_it_is_to_end_as_well` asserts exactly that
  for Tokio, Threads and Stream.
- **HTTP/2**: `h2::Conn::end_of_input` asks `watches(WorkPhase::Source)` once for the whole
  connection. That is true under `EndReply`, so with any open stream it calls
  `finish(Err(gone()))`. Every open stream is abandoned, including those still in `Phase::Handler`.
  A handler whose request was complete goes on, but its reply goes nowhere.

`Stream::abandon` does ask per stream which `WorkPhase` applies, so the right question is asked one
level down, after the connection has already been given up. The tests of `h2` cover `Ignore` and
`EndRequest` for the end of input, and `EndReply` only for `Stream::abandon` directly
(`h2/tests/uploads.rs`), so nothing catches it.

Fix: decide per stream in `end_of_input`: end those in the source phase, leave those in the handler
phase open, and end the connection once none is left. Add an HTTP/2 row to the test above. If the
present behaviour is wanted instead, the documentation of `EndReply` has to say so.

### 1.2 The stop comes after path cleanup on Tokio, and before it on the blocking server (confirmed)

- `runtime::Server::run`: `door.close()`, then `retired.recv().await` for each `Local` listener,
  then `term.stop()`.
- `src/blocking/listener.rs`, `Ready::serve`: `door.close()`, then `term.stop()`, then
  `drop(behind)`, which is what removes the paths.

Retiring a path takes the path lock and waits up to `PATH_LOCK_PATIENCE` (one second) if another
process has it. During that time the Tokio server has stopped accepting, but no connection knows:
`ContextInfo::stop` is not set, idle connections stay, and requests on kept-alive connections are
still served. The drain clock starts late by the same amount.

The order of a shutdown is one decision and belongs in `admission::Term`, say
`Term::close(door, retire)`, so that a driver cannot order it.

### 1.3 The poller says why it wakes a connection, and nobody listens (confirmed)

`park::Reason` has `Ready`, `Expired`, `Notified`, `Stopping` and `Finished`. In production code
`blocking::Exec::resume` and `outbox::Pump::arm` compare it with `Finished` and drop the rest. Only
tests see the other four.

One consumer needs the information and guesses instead. `blocking::Crowd::waits` detects a socket
that claims to have room and takes nothing. It calls `vain.waited(true, elapsed)`, so `ready` is
always true, whatever ended the wait. An HTTP/2 connection that is blocked on output while its
handlers ring in quick succession (each `Mail::call` becomes `Poller::rouse`, then a poll that
moves nothing on the socket) reaches `VAIN_WAITS` (32) without the socket having said anything. The
executor then stops watching for room and looks again after `PACE` (10 ms), and does so again and
again for as long as the pattern lasts. The effect is delay, not loss.

`Reason::Ready` cannot be used as it is: `Poller::run_due` also gives it for a `look` that has
fallen due, which is time and not readiness.

Fix: pass the reason through `Exec::go`, split `Ready` from `Looked`, and let `Crowd` count only
`Ready`. If that is not wanted, make `Reason` a two-valued `Turn { Again, Last }`, and stop
claiming more.

### 1.4 "Does the connection have to go" includes eviction on one driver only

`Wire::stopping` is `stop.stopping()` on Tokio (`runtime::Socket`) and `Slot::woken()`, a stop *or*
an eviction, on the blocking server (`blocking::Direct`). `goodbye::Closes::is_stopping` differs in
the same way.

For HTTP/1.1 this makes no difference: a place is only evicted while it is idle or reading a head,
and `claim` settles that before anybody asks. For HTTP/2 it does. `h2::Conn::excused` asks
`link.wire().stopping()`, so an idle connection that was evicted, has not heard of it yet and has
its socket fail in the same turn is excused on the blocking server and told as failed on Tokio
(unless the error counts as a departure, which is excused anyway). The case is narrow, but it shows
that the name covers two questions. See 4.1 for the type that settles it.

### 1.5 A timer that stopped is told as a thread that could not be started

`concurrency::Turn::poll` turns `Outcome::Stopped` into
`NoPlace::NoThread(io::Error::other("timer stopped"))`. The public message is then "no thread could
be started for a wait with a timeout", and the diagnostic is `ServerRefusal::PlaceThread`. Neither
is what happened. `NoPlace` is `#[non_exhaustive]`, so give it a variant of its own.

### 1.6 Smaller things

- **Every HTTP/2 request clones the whole `Config`** (`h2::Conn::start`, `self.cfg.clone()`), and
  `Connection::prepare` clones `ContextInfo` and `Threads` as well. The Tokio server already has an
  `Arc<Config>` and gives up the sharing in `drive`, which does `cfg: cfg.clone()` for
  `h2::Start`. One `Arc` of what all requests of a connection share (app, config, info, threads)
  would remove this and four of the fields of `h2::Conn`.
- **Several full scans of all streams in one turn of HTTP/2**: `fill`, the loop in `settle`, the
  `open` checks in `settle`, `dismiss` and `parting`, and `phase`. `reset_by_peer` also locks the
  mail of every closed stream to sum what is kept. A count of open streams and a running total of
  kept bytes, held by the collection of streams, would do. Not measured.
- **`Held::wake` in `runtime`** is a clone of `seat.handle`, which is public on the same struct.
- **`Exec::run`, `resume`, `go` and `advance`** are four names for one function with a bool.
- **The comment in `blocks.rs` that names who keeps the last piece back** is accurate. All three
  (`Blocks`, `drive::Sink`, `sync::PipeWriter`) ask `Owed`, so this is one decision and no finding.

---

## 2. Axes that should be types

### 2.1 How a read ended (the most valuable of these)

`Wire::read`, `idle_read`, `Link::poll_read` and `Socket::try_read` return `io::Result<usize>`. The
drivers need to tell apart at least six outcomes: bytes, end of input, the time for this wait is up
(may be answered with 408), the server cut the wait short (`CutShort`, needs a goodbye), the
connection is over (`Cancelled`), and the stream has failed. Four of them are encoded as payloads of
`io::Error` and recovered by `time::is_expired`, `failure::cut_short`, `time::cancelled` and
`failure::stands`.

What this costs today:

- `time::of_stream` exists to neutralise an error of a stream that carries *another* connection's
  mark. The signal is in-band and forgeable, and safety depends on every stream error passing
  through that function (`Conn::blame`, `runtime::Inlet::poll_stream`).
- `runtime` has `type Input = io::Result<io::Result<usize>>`, whose meaning is which *layer* of the
  nesting an error is in.
- `failure::settle` and `runtime::Socket::settle` each rebuild "did the server end this" from the
  error and the state (section 3.6).

Make it an enum inside the crate, for example
`enum Ended { Eof, Late, CutShort, Over(Cancelled), Stream(io::Error) }` with
`Result<NonZeroUsize, Ended>`. Convert to `io::Error` only where an application gets it.
`Exchange::after_read` and `UploadPump::failed` then become exhaustive matches, and zero stops
meaning two things. This reaches below the web layer (`src/time.rs`, `src/failure.rs`,
`src/exchange/upload.rs`), and it is worth it there too.

### 2.2 Connection numbers, watch tokens and stream numbers

- **Connection id.** `straumr_diagnostics::ConnectionId` exists, and `straumr-http` and `straumr-ws`
  use it. This crate mints one in `events::next_connection_id` and at once turns it into `u64`.
  From there it is `Whose::id`, `ContextInfo::id`, `ListenerEvent`'s `id`, `Seat::id`, `Victim::id`,
  `park::Key::id`, `Notify::key`, `Call::key` and `Due::Parked(u64)`. It becomes a `ConnectionId`
  again through `ConnectionId::inherited(id)` in at least six places. Zero means "none", which no
  signature says. Carry `ConnectionId`, and `Option<ConnectionId>` where a caller's own connection
  may have none.
- **Watch tokens.** `park::Watches` maps a token (`u64`) to a key (`u64`). `Sys::add` and `delete`
  call the token `key`, `Sys::wait` fills `keys: &mut Vec<u64>` with tokens, and `Poller::ready`
  takes `token: u64`. Swapping the two compiles and would run the wrong connection. Add
  `WatchToken(u64)`, with the value reserved for the bell unrepresentable. `kqueue::narrow` and the
  `usize::MAX as u64` in `Poller::park` then become one constructor.
- **`(u64, usize)`** for "connection and listener" is a bare tuple in `Held::alone`, `Hall::enter`
  and `Seat::alone`, although `park::Key` is exactly that type. Listener numbers are `usize`
  everywhere, beside `Position`, which was made a type to keep it from being confused with them.
- **HTTP/2 streams.** `StreamId` comes from the engine and is turned into `u32` for
  `Conn::streams`, `Bell`, `Mail::stream`, `turns`, `Queue` and `Stream::next`. `Queue` uses zero as
  "none". `Option<StreamId>` costs little, and the linked list inside a map would be clearer as a
  small type of its own (section 4.3).

### 2.3 Two timelines in one `Instant`

The server's clock is the application's and may stand still. The system's is not. Both are
`Instant`, and which one a value belongs to is said in comments (`// real-time:`).

- `park::SystemInstant` is a type for it, but private to the poller and with a public field.
- `straumr_time::SystemWake` is another one, in the crate where it belongs. `Poller::watch`
  converts between the two.
- Everywhere else it is a bare `Instant`: `admission::door::Wait` has `until: Deadline` (server)
  beside `retry` and `now` (system), and `next_accept(&door, wait.now)` would accept `hall.now()`.
  So do `HostTime::host_time`, `drive::Socket::glance_at`, `Crowd::since`, `Poller::retry_at` and
  `admission::retry_at`.

One `SystemInstant` in `straumr-time`, with arithmetic, returned by the one function that may call
`Instant::now()`, and no conversion to `Deadline`. The `// real-time:` comments then become
unnecessary, because the type says it.

### 2.4 Bools that decide something

| Where | What it is | Better |
|---|---|---|
| `Wire::head(bool) -> bool`, `Slot::transition(bool)`, `Conn::reads_head(bool)` | "claim the request" or "begin a head", and whether the place is still ours | `Seat` below already has `claim()` and `begin_head()`. Keep those two all the way up, and return a `#[must_use]` `Claim { Kept, Lost }`. A dropped `false` here serves a request after a stop. |
| `Wire::idle -> bool` | the same | the same `Claim` |
| `h2::Over::close: Option<bool>` | whether to say goodbye, and whether input is unread | carry `Option<Goodbye>`, which exists |
| `h2::Stream::send -> Result<bool, Option<SendError>>` | "ends the stream"; an error without a cause "has been told" | `enum Sent { More, Ended, Broken(Option<SendError>) }` |
| `h2::Start::timed_sources`, `Job::timed_sources`, `Page::timed_sources` | whether `Patience` applies. `drive` computes it as `w.patience().is_some()` and drops the value; `Page` then builds the same `Patience` again from `Config` | pass the `Option<(Patience, Arc<dyn Clock>)>` itself through the three |
| `Blocks::new(.., follows: bool)`, `Settle::done(replied: bool)`, `Ask::{told, room, moved}` | positional or independent flags | small enums |
| `mail::Look::parks: Option<bool>` | the body is left alone, or no longer, or no news | `Option<Parking>` |

### 2.5 Numbers that can be swapped, or that mean two things

- `Concurrency::with_queue(parallel: usize, waiting: usize, timeout)` is public API with two
  adjacent `usize`. `with_queue(64, 4, ..)` compiles and is a different limit. Use a builder
  (`Concurrency::new(4).queue(64, timeout)`), which also removes the "no queue if either is zero"
  normalisation from the constructor.
- `Http2::reset_budget(burst, per_response)` and `control_budget(burst, per_work)` have the same
  problem and take it from the engine's `Config`.
- **`Config::upload_yield_every` has two units.** Its own documentation says parser events on the
  asynchronous path, and reads that find something on `blocking::Server`. HTTP/2 does not use it at
  all, which is not said. One setting, three meanings. Either count one thing (blocks delivered)
  everywhere, or drop the setting, since `h2` lives well with a constant (`ROUNDS`).
- **`BLOCK` is five decisions in one constant.** It is the unit of progress for deadlines (`Pace`),
  the size of a read, the most that `Ahead` keeps, the least that an `Outbox` holds, and the size
  of the pipe of a worker and of `runtime::sse`. `src/tuning.rs` states the opposite principle: "two
  values that are equal here have nothing to do with each other unless one is made from the other".
  Name each and derive them explicitly.

### 2.6 Failures that are only prose, or lose their reason

- **`HandoffRefused` is a unit struct for five different mistakes**: a 101 or a 2xx to `CONNECT`
  without anything to take the connection over; a takeover on a reply that does not switch; a
  takeover meant for another driver, such as `Reply::session` on Tokio; part of the request was
  not read; and HTTP/2, which has none. The client gets a 500, and the operator reads "nobody can
  take the connection over from this driver", which is wrong for three of them. `drive::answer` and
  `h2::job::answer` know which it was at the point where they build it. Give it a reason.
- **`local::bind`** reports a parent that is writable by others or has the wrong owner
  (`PermissionDenied`), a file in the way (`AlreadyExists`) and a live server (`AddrInUse`) as
  strings in an `io::Error`. The system's own `EACCES` has the same kind as the first. A deployment
  that wants to act on "somebody else is serving" as against "fix the directory" has to match text.
  Add a public `UnixBindError` as the payload.
- **Internal faults are typed only in part.** `DriverFault` exists for this, but
  `h2::Conn::digest` ("server received a response event"), `Exchange::poll` ("unexpected HTTP head
  state"), `runtime::Local::bind` ("Unix listener owner ended during bind") and
  `producer::broken_off` make strings.
- **`Cancelled::MailboxClosed` is a public variant for a private sentinel.** `h2::job::gone` says
  that it is "never told to anybody", and `Job::work` swallows it by asking `mail.is_over()`. It is
  there because `Runs::alive` must return a `Cancelled`. With a type of its own for "nobody wants
  this any more" in `Runs`, the public enum loses a variant that no caller can meet.

---

## 3. Decisions made in more than one place

### 3.1 How an HTTP/1.1 upload goes on

**Sites:** `drive::Upload` (Tokio, a caller's blocking stream, memory) and `blocking::Upload` with
`Lent`, `Lease`, `Fetching` and `Borrowed` (the blocking server).

Both answer on their own: how much of the body the peer still owes (`Upload::attend` and
`Upload::look`), how the bytes left are counted, what a full parser means, when `Continue` goes
out, when a wait counts against the client (`pump.waited`), what happens once nobody wants the
rest, and which phase a failure has. The *classification* of a failed read has one owner already,
`UploadPump::failed`, and that is the pattern to follow.

**Do they disagree?** I found no difference in what the peer sees. There are differences in form:
the first charges `waited` only after a good read, the second also after a failed one, and only the
first has an origin (`ReadOrigin::Gather`) for reads that did not wait. The second calls such a read
`Waited`.

**Owner:** a sans-IO `UploadCore` in `src/exchange/upload.rs` that has the pump, `left`, `broken`
and the `UploadState`, and says what is next: `Deliver(bytes)`, `Send(interim, deadline)`,
`Read(deadline)`, `End` or `Failed`. The two drivers keep what is really theirs. One feeds a
channel, the other lends the connection to whichever thread reads. That lending is justified: on
the blocking server a synchronous handler holds the only thread.

### 3.2 Whether the client is still there

**Sites:** `runtime::Inlet::poll_gone` and `drive::Socket::look`, and a third one below the web
layer, `src/blocking/transport.rs`, `Conn::probe`.

Each loops up to `PROBE_READS` times over a `DISCARD_BLOCK` buffer and decides about the end of
input, an interruption, a full buffer and an error. The first two agree on all but one point: an
interrupted read ends the look on Tokio, which comes back later, and is tried again at once by the
other. Only `Ahead::wants` and `departed` are shared.

**Owner:** `Ahead`, which holds the state already:
`fn look(&mut self, owes, read: impl FnMut(&mut [u8]) -> ..) -> Found`. `Found { Quiet, More, Full }`
exists in `drive` and is the right result.

### 3.3 Whether a source is late, and what comes first

**Sites:** `runtime::Socket::source`, `drive::Socket::pull`, `h2::job::Page::source`,
`quiet::Joining::poll`.

The rule is: the source's own error counts however late; then the end of the connection; then
silence. Three of the four implement that order by hand, around calls to `Quiet`. The comment "As
on the blocking driver" in the first is how they are kept in step. `Page` leaves the connection out,
because its answer to that is dropped elsewhere. `Joining` measures silence by a rule of its own
that has to match `Quiet::in_time`.

**Owner:** `Quiet::poll`, taking `alive` as `Joining::poll` does already. What is left in the
drivers is how to wait.

### 3.4 What `write_timeout` allows

One setting, four rules inside the web layer:

| Where | Rule |
|---|---|
| HTTP/1.1 (`drive::send`, `Sink::send`) | a whole budget for each piece of up to a block; progress inside of it does not count |
| HTTP/2 (`Conn::stall`, `Stream::stall`) | `Pace`: time spent waiting for each `BLOCK` bytes |
| a parked session (`Outbox`: `moved`, `date`, `Stall`) | begins anew with *any* byte that the peer takes |
| a session that took over (`Taken::write`) | a budget for each call |

`TransportConfig::write_timeout` documents the first two (and the callback server, which has a
fifth: one budget for the whole response). The session rules are described at `blocking::Stream`,
and the one of a parked session is on purpose.

They differ in what a slow peer can hold. A peer of a parked session that takes one byte just
before each timeout keeps the queue, up to `session_output` (32 MiB by default), for as long as
`connection_timeout` lets it. On HTTP/2 the same peer is cut off after one budget for each 16 KiB.

**Owner:** `Pace`, which has the right model. Use it in `Outbox` for the queue, and for HTTP/1.1.
If a session is to be more generous, say so in the setting and not in the mechanism.

### 3.5 When a connection is over

`time::budget` is the formula. Who applies it to what is decided many times over:

- `Life::budget` (blocking), the intended owner.
- `Outbox::cutoff` and `blocking::parked`'s `in_time`, which rebuild it from `total` and the stop.
- `Pump::arm`, which computes `min` of the stop's deadline and `total` by hand.
- `Exec::end`, a copy of `total` alone, and `Worker::run`, which passes `total` on as a number.
  `Worker::start` and `Conn::attached` each make a `Life` for the same connection.
- `runtime::connected` with `total`, passed as a bare `Deadline` through `Host`, `Socket`,
  `Ashore` and `timed`.

And *why* it ended is a second question with two answers: `drive::Cut` has `Life` for the blocking
server and `Task(Arc<runtime::Ends>)` for Tokio.

**Owner:** one `Life`, cloneable, over `Hall<D>`, with `end()`, `budget()` and `reason()`.
`runtime::Ends` is that type with a different name. `Cut` then has one variant beside `Dropped`, the
generic driver no longer knows either of its drivers, and `Outbox` takes a `Life` in place of
`stop`, `total` and `clock`.

### 3.6 Whether an ended connection has failed, and who is told

**Sites:** `runtime::Unfinished::failure`, `runtime::Running::drop`, the `match result` at the end
of the task in `runtime::Server::run`, the end of `runtime::serve_connection`,
`runtime::Socket::settle`, `blocking::Ending::drop`, `Slot::failure` (with
`handshake_interrupted`) and `failure::settle`.

All of them answer: was this the server's own doing (a stop, an eviction, a cut-off while it only
waited), or something to report? The two `Drop` guards show the drift: that of Tokio looks at
`Ending::Active`, so an HTTP/2 connection that has excused itself is silent; that of the blocking
server has no such thing, because `blocking::Line` never overrides `Link::disposition`, whose
default does nothing. I found no way for this to show there today, since a last run ends the
connection first. But nothing would tell if that changed. A handshake that the server interrupts is
judged by a `select!` on one side and by looking at the error on the other.

**Owner:** a `Verdict` beside `goodbye.rs`: from the phase, the reason, whether the server called
the connection back and whether it was excused, to `Silent` or `Report(Failed)`. Both guards and
both servers ask it.

### 3.7 How long a client may take for its next head

**Sites:** `Exchange` (`new`, `poll`, `finish`) for HTTP/1.1 and `h2::Conn::head_deadline` with
`track_head` for HTTP/2.

Both apply `HeadTimeouts { head, idle }`: the time for the first head from the start, `idle` between
requests if it is set, else `head` from the end of the last one, and a new `head` once one has begun
after an idle wait. They agree today, by reading. The two are written so differently (a stored
deadline against one computed on each call) that a change to one would not suggest the other.

**Owner:** `HeadTimeouts::end(served, idle_since, begun)`, used by both. The claim of the place for
a head has the same shape: `Exchange::decide` and `h2::Conn::{admit, busy, request}`.

### 3.8 Which answer a reply gets that cannot be sent

`drive::answer` and `h2::job::answer` share `furnish`, `Unsent::stand_in`, `Blocks` and `ended`, and
the comment at `drive::answer` says which parts are each protocol's own. That is well done. Two
decisions are still made on both sides: whether the reply is a refused handoff (see 2.6), and which
bodies may carry trailers. For the first, both have to ask the engine and then look at `ReplyBody`.

**Owner:** `stage::furnish` could take the outcome of one `Reply::handoff(kind)`.

### 3.9 Whether an app can run on a driver

`App::request_timeout` sets a bool, `has_deadline`, and `App::check_blocking` rejects it at run time
in `blocking::Server::validate` and `drive::serve_connection`. `App::call_blocking` and
`App::exchange` do not ask, and nothing stops them. `within` and `Alarm` need no Tokio at all.
They sit in `runtime.rs`, and that is the only reason for the `tokio` feature on them.

The reason given is that the thread that would hear of the end may be the one that waits for the
upload or runs a handler. That still holds for `drive::serve_connection`, whose reads block inside a
poll. On `blocking::Server` it looks weaker than it was: an asynchronous handler that waits has no
thread there, and `Borrowed` never blocks a poll. What is left is a synchronous handler, which Tokio
cannot interrupt either. I would move `request_timeout` to `app.rs` and see whether the blocking
server can allow it. Not tried.

---

## 4. Structure

### 4.1 One connection, seven traits

`drive::Runs`, `drive::Wire`, `h2::Stay`, `h2::Link`, `goodbye::Closes`, `runtime::Owner` and
`drive::Glance` describe one thing between them. The same question appears in several of them:

| Question | Asked through |
|---|---|
| is it over | `Runs::alive`, `Stay::alive`, `Closes::over` |
| is there a stop | `Wire::stopping`, `Stay::poll_stop`, `Closes::is_stopping` |
| what is it at | `Wire::phase`, `Stay::phase`, `Closes::enter` |
| does it keep its place | `Wire::{head, idle, resume}`, `Link::{poll_evicted, evicted}`, `Closes::leave_place` |
| read and write | `Wire::{read, idle_read, read_arrived, write}`, `Link::poll_{read,write,flush}`, `Closes::{finish, skip}` |

Consequences that can be seen in the code:

- `Link::wire()` hands out the `Wire` inside the link, so `h2::Conn` uses both faces of one object
  (`link.phase`, `link.wire().phase`).
- Each driver has a `Socket` or `Direct`, a `Line` and an `Ashore`, three types for three stages.
- The tests of `h2` have three wrappers (`Stuck`, `Quiet`, `Buffered`), each forwarding some eleven
  methods to change one or two.
- **The defaults are permissive.** `Wire::{head, idle}` default to "yes, serve it", `stopping` to
  no, `Runs::alive` to `Ok`. A driver that forgets one compiles and serves after a stop. Defaults
  here should not exist.

**Proposal, and it is a rewrite.** Split along the real seam:

- `Io`: `poll_read`, `poll_write`, `poll_flush`, `poll_finish`. A blocking stream is one whose polls
  never return `Pending`, as `transport::Closing` does it already.
- `Station`: a concrete struct, not a trait, over `Seat<D>`, `Life`, the stop and the phase, with
  `claim`, `begin_head`, `idle`, `resume`, `leave`, `alive` and `poll_stop`. A connection without a
  server has a station without a hall. `Held`, the head and stop fields of `transport::Conn`, and
  most of `Slot` go into it.
- `Wait`: how a driver waits when nothing moves (a Tokio alarm, or an `Ask` to the executor).

HTTP/1.1 and HTTP/2 then both take `(Io, Station, Wait)`. Deadlines around reads and writes, now in
`runtime::timed`, `Conn::attempt` and `h2`, are written once above `Io`. Releasing the socket while
work goes on is dropping the `Io` and keeping the `Station`, so `Stay` and both `Ashore` disappear.
Sections 1.4, 3.5 and 3.6 come out of this almost for free.

What makes it hard: in-place synchronous producers write through the connection with `block_on`
(`drive::Sink`), and the upload on the blocking server is lent to other threads. Both can be done
over an `Io` whose waits block, but they are the parts to design first.

### 4.2 The layers point both ways

`src/blocking/` is described as below the web layer, and is not:

- `blocking/transport.rs` has `Socket<S>`, a type for the web layer alone, with fields of the types
  `web::quiet::Patience`, `web::OnDisconnect` and `web::ahead::Ahead`. Half of its methods are in
  `web/drive.rs` and `web/blocking.rs`.
- `Transport::Queued` holds an `Arc<web::outbox::Outbox>`, and `tls/stream.rs` knows it too.
- `blocking/listener.rs` has `Entry::polite`, `on_stop` and `on_evict` for the sake of the poller.
- The generic `drive.rs` imports `blocking::transport::{Conn, Life, Socket}` and
  `runtime::Ends`, so it knows both of its drivers.
- `runtime.rs` calls `crate::blocking::endpoint::first`, which is only a re-export of
  `straumr_time::sockets::first`.

`park.rs` and `outbox.rs` contain nothing of HTTP or of the web layer. They are the poller and the
output queue of blocking connections. Move them, and `Exec` with `asks.rs`, down into
`src/blocking/`. Move `Socket<S>` up into `web/`. Let `Transport` take a small `Queue` trait that
the outbox implements. Then `web` depends on `blocking` and nothing goes back.

### 4.3 Files that do several jobs

**`h2.rs`** (2,059 lines): the public settings (`Http2`), what is kept of a cancelled upload
(`Retention`, which stands above the imports, between two `mod` lines), the traits, the shared read
block (`Input`, `READ_INTO`), one stream, the order of sending (`Queue`, `fill`, `join`), and the
connection. Split into `h2/{settings, link, input, stream, schedule, conn}.rs`. The schedule and
`Input` can be tested alone.

`h2::Conn` has 30-odd fields. About a dozen of them (`eof`, `draining`, `stopped`, `evicted`,
`served`, `resumed`, `dismissed`, `told`, `last`, `farewell`, `idle`, `buffered_reply`) are a state
machine written as independent flags. Comments and `debug_assert!`s say which combinations cannot
occur. At least the end is one enum:
`Open`, `Leaving { why, until }`, `Said { result, told }`. `excused`, `parting`, `heads`, `dismiss`
and `settle` would then match instead of combining six bools each.

`Stream` has the same in small: `open`, `complete`, `cut`, `expects`, `continue_due`.

**`blocking.rs`** (1,920 lines): the public server, the executor (`Exec`, `Call`, `Crowd`), the
session API (`Session`, `Event`, `Next`, `Notify`, `parked`), the HTTP/1.1 wire, the HTTP/2 line,
the lent upload, and the public `Stream`. Split into `server`, `exec`, `session`, `wire`, `upload`
and `stream`. Much of its import list then becomes local.

**`drive.rs`** (1,827 lines): public settings (`Config`, `OnDisconnect`, `Resources`), the driver of
a caller's blocking stream (`serve_connection` and the `impl`s for `&mut Socket<S>`), the traits,
the upload, the producer's sink, the buffers, and the HTTP/1.1 loop. The settings belong in
`web/config.rs`, the blocking stream beside the other drivers, and what is left is `web/h1/`, the
counterpart of `h2/`. `drive/memory.rs` is a third driver and public API (`App::exchange`), not a
part of the second.

**`runtime.rs`** (1,667 lines): `App::request_timeout`, the wire, the line, the server, the task
set, `sse()` and the Unix listener `Local`. The task that `Server::run` spawns is a hundred lines of
closure with five places to return from. Make it a type, `Session`, with setup, handshake, serving
and upgrade as its steps. The blocking `Worker::run` has the same steps and could be read beside it.

**`sync.rs`** (1,054 lines): permits and workers, leave to block, offloading, routes and their
documentation, and the pipe. The routes belong with `routes.rs`, the pipe in a file of its own.

**`concurrency.rs`** is a fair semaphore with a queue. Only the three conversions into `Reply` and
`io::Error` know of the web. The rest could be in a crate below. Its clock is a finding by itself:
`ManualQueueClock` is a second, public, hand-driven clock beside `straumr_time::Clock`, with a timer
queue of its own. It exists because the queue reads its clock with the line locked, and a foreign
clock must not run there. `Outbox` has solved the same problem ("each step is judged by a time that
was asked for before the lock was taken"). Do that here, take an `Arc<dyn Clock>`, and remove the
type.

**`local.rs`** is about sockets in the file system, with no web in it. It belongs beside the
listeners.

### 4.4 Three words for what a connection waits for

`blocking::asks::Ask` (what the connection says), `park::Interest` (what the poller takes) and
`park::Signals` (six bools that `Interest` expands into) describe one wait. `Exec::advance`
translates the first into the second, and there the meanings shift: `Ask::Input { room: true }`
becomes `Interest::Duplex`, which also hears calls, while `room: false` becomes `Interest::Input`,
which does not. `Duplex { input: false, room: false }` and `Called` differ only in whether a
notification counts, which neither name says.

One struct, `Wait { input, room, heeds: Calls | News | Both, times }`, made by the connection and
taken by the poller, removes two of the three and the translation. The outbox's `Room` and `Later`
are the one real special case (`pump`, `deferred`).

The loop that is repeated after each registration ("whoever came before the registration found
nobody to wake": twice in `Exec::advance`, once in `Pump::arm`) belongs in `Poller::park`, which
could take the check as an argument. Forgetting it is a lost wake-up, and that is hard to test.

### 4.5 Tests

- **The set of drivers is defined over and over.** `enum Driver` or `enum Kind` with its own
  start-up code is in `tests/conformance.rs`, `tests/tls.rs`, `tests/established.rs`,
  `tests/failures/deadlines.rs`, and `tests/suite/{disconnect, streams, http2, refusals,
  making_room}.rs`. Others loop over `for tokio in [false, true]`. They do not cover the same
  drivers, and HTTP/2 is a separate suite, so 1.1 fell between two of them. Put one matrix into
  `tests/support`: server (Tokio, threads, a stream of one's own on either, memory) by protocol
  (HTTP/1.1, HTTP/2) by transport. A test then says what it *cannot* run on, as `Needs` in
  `conformance.rs` does.
- **The layout follows how the binaries came about.** `tests/suite/http2.rs` includes
  `../http2/*.rs` by `#[path]`, `threads.rs` includes `../threads/sessions.rs`, `web.rs`
  `../web/*.rs`, and so on, so each subject lives in two directories.
- **Names mislead.** `tests/suite/cancellation.rs` and `tests/suite/blocking.rs` are about the
  callback server, while the blocking web server is in `threads.rs`. `tests/runtime/moved_bodies.rs`
  tests the blocking server for the most part. `tests/http2/cancellation.rs` has a test of HTTP/1.1
  (`whoever_reads_a_body_over_http1_hears_that_the_time_is_up`).
  `web/h2/job/flow_control.rs` is a test module without saying so.
- **Unit tests of `h2` reach into the fields** of `Conn` (`conn.input = ..`, `conn.turns[3] = 3`,
  `conn.buffered_reply = ..`). They pin the flags that 4.3 wants to replace. `Script` and
  `Conn::turn` are the better entry, and newer tests use them. Move the others over first, and the
  state machine can be changed afterwards.

---

## 5. What was looked at and is well owned

So that nobody has to look again:

- Admission, eviction and drain: `Door`, `Hall`, `Term`, one implementation for every driver
  (apart from the order in 1.2).
- The goodbye: `goodbye::close` over `Closes`.
- Which piece of a body completes it: `blocks::Owed`.
- Who runs a body and when a worker is reserved: `stage::furnish`. The permission to block as a type
  (`Runs::Inline`, with `Infallible` for those that may not) is the best use of types in this scope.
- Leave to block a thread: `sync::{Scope, Leave}`.
- What a disconnect policy covers: `OnDisconnect::watches` (its caller is wrong in 1.1, not it).
- Refusals and their status: `Reply::refused` and `Refusal`.
- What a failed read of an upload is: `UploadPump::failed`.
- The first failure of a producer: `producer::Outcome`.

I looked for lost wake-ups in `park`, `outbox`, `mail` and `Lent` and found none. The one ordering
that looks suspicious, an application's wait that is parked with `told: true` and so misses an
abort, is covered by the last run that `Poller::close` gives everybody.

## 6. Order of work

1. The three defects 1.1 to 1.3, each with a test. They are small and independent.
2. The driver matrix in `tests/support` (4.5), since everything below needs it to be safe.
3. Moves without a change of behaviour: 4.2 and 4.3.
4. The types 2.1 to 2.4.
5. `UploadCore`, `Ahead::look`, `Quiet::poll` with `alive`, one `Life`, one `Verdict` (section 3).
6. `Io` and `Station` (4.1), after which the state machine of `h2::Conn` can be written as one.
