# Foundation: `straumr-base`, `straumr-time`, `straumr-diagnostics`

A reading of the code only. Nothing was built, run or tested, so every claim about behaviour is
from the source. Where I followed a question into another crate I say which file. "Confirmed"
means that I read both sides. "Latent" means that the parts are there and I found no path on
which it bites today.

## The short version

1. **The crate boundaries follow a cycle that nobody wanted.** Timers need threads, threads need
   the event, so threads and process supervision sit in `straumr-diagnostics`, below
   `straumr-time`, and process supervision cannot use the time crate's clocks, deadlines or
   `Backoff`. Split the event crate from the host services (section 3.1).
2. **`straumr-diagnostics` owns domain types that steer the program**, not only words for a log:
   what an exit code of `nmcli` means, whether a server phase abandons work, whether a failed pipe
   ends an SFTP session (3.2).
3. **"May this call be made again?" is carried in an `io::ErrorKind` plus six hidden payload
   types, and is decoded separately in at least seven places.** They already disagree: the
   blocking proxy handshake ends for good on `straumr_time::deferred()`, which every other
   blocking driver treats as "call again" (2.1).
4. **Process supervision answers three questions twice**, and two of the answers differ: whether a
   child whose probe failed may be killed (2.2), and whether "all places are taken" is a thread
   that could not be started (1.1). The third pair is held in step by a test (2.3).
5. **A typed `Timeout` exists and is used by nobody outside its crate.** Everything travels as a
   `Duration` in which `MAX` means off, or as an `Option<Duration>` in which `None` means off,
   and in one place means "expired" (1.2).

If only one thing is done: the split in 3.1 together with a single `Verdict` type for I/O errors
(2.1). Those two are where the design works against itself.

---

## 1. Axes that should be types

### 1.1 `process::reaper()` hides "no place" in an `io::Error`, and both callers misreport it (bug, confirmed)

`straumr_diagnostics::process::reaper()` fails in two unlike ways, both as `io::Error`:

- `CHILDREN.reserve()` finds all 256 places taken: `ErrorKind::QuotaExceeded` with the prose
  `"all {used} places in use"`;
- the system refuses the thread: the system's error, after `REAPER.report_refusal`.

Both callers assume the second:

- `straumr-sftp/src/process.rs`, `reaper()` maps everything to
  `Error::WorkerSpawn { role: ThreadRole::Reaper }`, which prints "cannot start the reaper thread".
- `straumr-proxy/src/system/process.rs`, `supervise()` maps everything to
  `WorkerFailure::Start(error)`, although `WorkerFailure::Capacity` exists and is used a few
  lines earlier for its own `HELPERS` capacity. `resolver/news.rs` and `pac/script/names.rs`
  then tell the operator of a thread start failure (`ProxySettingsFailure::WorkerStart`,
  `ProxyPacShortage::NameThread`) rather than a capacity.

So 256 unreaped children, for example processes stuck on a dead file server, look like a host
out of threads. No event is sent for the quota either: `report_refusal` runs only on the other
branch, although the doc of `reaper()` says "A refusal is told".

Fix: `enum ReaperRefused { Full { limit: usize }, Thread(io::Error) }`, and `Capacity::reserve`
returning `Result<Lease, Full>`. Neither should mint an `io::Error`. The same primitive's result is
sniffed by kind elsewhere: `straumr-proxy/src/resolver/store.rs` turns any
`QuotaExceeded` into `Error::LookupCapacity` and everything else into `SettingsThread`. The disk quota
error of an operating system has that same kind.

### 1.2 A timeout is a `Duration` with a magic value

`straumr_time::Timeout { Off, After(Duration) }` is the right type, with `starting`, `share`,
`decode` and `encode`. No crate outside `straumr-time` uses it (`straumr-ws` has an unrelated private
`Timeout`). In its place:

- **Every public setting is `Duration` with `Duration::MAX` as off.** The decision is then decoded
  at each use: `straumr_time::limit` in `straumr-proxy` (`work.rs`, `resolver/store.rs`,
  `system/winhttp.rs`), `straumr-server` (`lib.rs`, `pace.rs`) and `straumr-ws` (`keepalive.rs`,
  `conn/timers.rs`, `client/request.rs`, `server/policy.rs`, `dial/blocking.rs`), or by hand as
  `every != Duration::MAX` in `straumr-server/src/web/quiet.rs`.
- **Arithmetic is legal and wrong.** `Deadline::left` and `Cutoff::left` return the encoded form,
  and their docs have to warn that a fraction of it is no longer off. `encode` also has to shave
  a nanosecond from a finite `MAX`. `Allowance { all, left }` in `straumr-proxy/src/work.rs` is a
  budget with the same sentinel and its own guarded subtraction.
- **`Option<Duration>` means opposite things.** `Deadline::step` returns `None` for "wait without
  limit". `TimerWait::left` returns `None` for "the time is up, do not wait". Both are the length
  of the next wait, in the same crate. `TimedSocket::set_read_timeout(None)` and `Some(MAX)`
  both mean off, and four comments saying `None means: no limit` mark where the reader has to be told.
- **`NonZeroDuration::MAX` is "off" too**, so `Interval::new(NonZeroDuration)` has to be a third
  wrapper to exclude it.

Fix: make `Timeout` the type of every setting and return value (`impl From<Duration>` treating
the value as finite, and a named `Timeout::Off`). Drop `limit`, `Deadline::left -> Duration` and
`encode` from the public API. The adapters to the system encode at the edge, as `Keepalive`
already does. Replace both `step` and `TimerWait::left` with one
`enum NextWait { Expired, For(Duration), Indefinite }`.

### 1.3 Instants do not say whose clock they are from

`Cutoff` carries its clock and `SystemWake` marks an instant of the system. That is the right
idea, applied halfway. `Deadline` wraps a bare `Instant`, and the ways out are open:
`Cutoff::from_engine(clock, end)`, `Alarm::set(end)`, `Timer::wait(end)`, `Sleeper::sleep(end, ..)`,
`Cutoff::share_at(reading, ..)`. The docs say that they "cannot verify the origin of an instant".
A `Deadline` from `TimedSocket` (always the system's) and one from a paused Tokio clock are
interchangeable to the compiler. `Watch::left` and `Until::end` depend on the caller knowing that
the end is "on the clock of the transport".

A sans-IO engine that is fed one timeline does not need a lifetime or a generic for this. It needs
two types: a `Reading` that only `Clock` can mint (through `straumr_time::now`), with an identity of the
clock's time base, and deadlines derived only from a `Reading`. Then `same_time` is a comparison of
identities, `from_engine` can check in every build, and `project` is the only way across.

### 1.4 `BlockingClock` proves nothing

`BlockingClock::independent(clock)` is a type for "this clock goes on while my thread blocks". The
constructor accepts any clock and all call sites wrap whatever they were given
(`straumr-server/src/{stop.rs, blocking/listener.rs, blocking/rest.rs, web/drive.rs,
web/outbox.rs, web/park.rs}`, `straumr-sftp/src/driver/blocking.rs`,
`straumr-proxy/src/system/process.rs`). `TokioClock` documents that it is unusable for that from
the thread that runs its runtime, and `Clocks::monotonic` accepts it. The result is a hang.

Let the clock say it. Add a required method on `Clock`, such as `fn progress(&self) -> Progress`
with `Independent` and `NeedsItsRuntime`, and make `BlockingClock::new` fallible, with
`BlockingClock::vouched_for` as the greppable exception. `TokioClock` knows the flavour of its
runtime already (`pausable`).

### 1.5 Identifiers and codes that have a type and do not use it

In `straumr-diagnostics/src/event.rs` and its neighbours:

| Place | Now | Exists or needed |
|---|---|---|
| `HttpGoAway::code` | `u32` | `H2ErrorCode`, used by `HttpRetiredProtocol::Http2` for the same number |
| `TlsCertificateRejected::index`, `TlsPathRejected::child_index`, `TlsCrlSkipped::child_index`, `TlsStapleSkipped::child_index`, `TlsSystemDetail::*::index` | `usize` | `ChainIndex`, used by `TlsPeerRefused` |
| `TlsStapleSkipped::index` | `usize` beside `child_index: usize` and `issuer: Option<usize>` | `OcspIndex`. These three swap silently |
| `issuer` in three TLS events | `usize` | an `IssuerIndex` of the search |
| `DiscoveryCause::Status` | `u16` | `HttpStatusCode`, used by `ProxyRouteFailure::HttpRefusal` |
| `ProxyRouteFailure::Socks4Refusal(u8)`, `Socks5Refusal(u8)` | bare codes | `Socks4Reply`, `Socks5Reply`, unreachable because they live in `straumr-time` (3.3) |
| `listener: usize` in all server events | `usize` beside other counts | `ListenerId` |
| `stream: Option<u32>` | `u32` | an HTTP/2 stream id |
| `generation` in `ProxyDiscovery` and in `ServerIdentityAges`, `binding`, `race`, `HelperInvocation::number` | `NonZeroU64` for five separate namespaces | `ids.rs` has the `numbers!` macro for exactly this. Four of these are minted by calling `allocate` on a private static in another crate (`straumr-http/src/socket/race.rs`, `straumr-proxy/src/pac/mod.rs`, `straumr-server/src/tls/aging.rs`, `web/local.rs`) |
| `ServerIdentityAges::{not_before, not_after}` | two `i128` seconds | a point in Unix time (1.6) |
| `KeyLog(usize)`, `TlsKeyLogFailed::sink` | `usize` | a `KeyLogId` |
| `HttpPortRejected::{attempt, port_attempt}`, `HttpAlternateAddress::attempt` | `usize`, one-based | a one-based `Attempt(NonZeroUsize)`. Other positions here are zero-based |

`ConnectionId` stops at the edge of the event crate. `straumr-ws/src/reports.rs` passes a
`connection: u64` in which zero means none, converts it back in `Report::event`, and holds the
one legal zero case with an `assert!` that can panic inside error reporting. The server's
`next_connection_id() -> u64` and the `id: u64` of every `ListenerEvent` do the same. Carry
`Option<ConnectionId>` from the accept on.

`ConnectionId::inherited(u64)` is also open to any caller, while `ClientConnection::id` promises
"No other connection of the process has it". An application that numbers its own connections from
one breaks that. The provenance is known at the constructor and then lost. Either take the id only
from `ConnectionId::next`, or keep "assigned here" and "given by the application" apart.

### 1.6 Unix time has no type

Wall time is `Option<Duration>` from `WallClock::unix`, `SystemTime` from the server's
`Clocks::time`, `u64` seconds for `HttpDate` and `calendar::LAST_FOUR_DIGIT_SECOND`, `i128` seconds
for `EpochDay::{at, split}` and `ServerIdentityAges`, a struct over seconds in
`straumr-tls/src/x509/time.rs`, and `u64` FILETIME ticks from `calendar::filetime`. The
`Duration` of `WallClock` is the dangerous one: it is the type of every timeout, so a date can be
handed to `Cutoff::after`. `straumr-base::calendar` should own `UnixTime`, and FILETIME should be a
newtype, since both `straumr-proxy/src/auth/ntlm.rs` and `straumr-tls/src/system/windows/decision.rs`
split and saturate it separately.

In the same module `CivilDate::fields() -> (i64, u8, u8)` and `TimeOfDay::fields() -> (u8, u8, u8)`
are tuples of siblings, and `CivilDate::new(year, month, day)` takes two adjacent `u8`. The
constructor catches only the swaps with a day over 12. Named fields and a `Month` would do.

### 1.7 Bare booleans at the seams of waiting

Each is fine alone. Together they are what makes the blocking stack hard to follow:

- `exchange(error, |last: bool| ..)`: "this is the last look, do not write". Use
  `enum Look { Both, LastReadOnly }`.
- `Watch::wait(..) -> io::Result<bool>` and `sockets::wait(..) -> io::Result<bool>`: true is "may
  be ready", false is "time passed, perhaps not all of it". `Vain::waited(ready: bool, took)` feeds
  on it. Use `enum Woke { MaybeReady, TimePassed }`.
- `complete(.., may_wait: bool)`, `write_by(.., given: bool)`, `Opportunity::at(now, end, bar, may_wait)`
  where `end` and `bar` are two adjacent `Deadline`s of opposite effect. `Until` has both already.
- `(Arc<()>, Way, Own)` appears as an anonymous tuple in `Mark`, `Active` and `Operation`. It is
  "what is left of a call", and wants the name `Continuation`. The `Arc<()>` is a transport's
  identity and wants `TransportId`.
- `HttpRootLoad { queued: bool, retry: bool, failure }` and
  `ProxyLookupFailure::Timeout { caller, shared_out, routes_known }` are three flags a reader has
  to decode from a log line.

### 1.8 Failures that are only prose

- `SystemClock::register` returns `io::Error::other("timer thread unavailable")`,
  `Operation::within` returns `io::Error::other("thread wait scope unavailable")`,
  `TokioClock::register` returns `"Tokio driver unavailable"`. Three permanent conditions of the
  environment that a caller can tell from a transport failure only by comparing text. Worst is
  `within`: its error means that the work was never begun, and `within_io` flattens it into the
  same `io::Result` as the work's own failure.
- `HandoffError<S>` is good. `Prepared::into_inner`, which does the same handoff, returns a bare
  `io::Error` and drops the socket on failure.
- `BadCount` is typed but its `Transfer` carries `SignerInput`, a rule of the TLS signer
  (zero offered must report `None`) in the base crate. `Transfer::check` should be about buffers,
  and the signer's rule should live in `straumr-tls/src/stream/signing.rs`.

---

## 2. Decisions made in more than one place

### 2.1 "What does this I/O error allow the caller to do?" (disagrees, confirmed)

The answer is spread over an `ErrorKind` and private payloads (`Over`, `Deferred`, `Recalled`, `NoRoom`,
`Nothing`, `News`), each with a free function to find it: `ended_by`, `is_deferred`, `is_recalled`,
`is_news_of_loss`, `Operation::cut`, `terminal_timeout`, `lasting`. Every driver picks the ones that
its author remembered:

| Site | Same call again | Final |
|---|---|---|
| `straumr-time/src/over.rs` `terminal_timeout`, `over`, `poll_stream` | `Interrupted` | `TimedOut`, `WouldBlock` become `ConnectionAborted` |
| `straumr-time/src/over.rs` `lasting` | | `WouldBlock`, `Interrupted` become `Other`, `TimedOut` stays |
| `straumr-tls/src/stream/blocking.rs` `Port::read` | `WouldBlock`, `TimedOut`, deferred | rest |
| same file, `Blocking::output` | `WouldBlock`, deferred | rest, `TimedOut` included |
| `straumr-proxy/src/drive.rs` `Plain::failed` | `WouldBlock`, `TimedOut` while reading | rest, **deferred included** |
| `straumr-ws/src/error.rs` `is_timeout` | `WouldBlock`, `TimedOut` | rest |
| `straumr-ws/src/blocking.rs` `read_interrupted`, `resume_output`, `shutdown` | recalled, deferred, chosen per site | |
| `straumr-ws/src/driver/mod.rs` | news, recalled handled first | |
| `straumr-server/src/time.rs` `for_application` | expired, recalled | `Cancelled`, then `over` |
| `straumr-server/src/tls/stream.rs` | `WouldBlock` in several arms, deferred in one | |
| `straumr-http/src/error.rs` `From<Error> for io::Error` | none | three kinds become `ConnectionAborted` |
| `straumr-http/src/socket/unix.rs` `unwatched` | none | `lasting` |

**The disagreement that bites.** `straumr_time::deferred()` has kind `Other`, and its contract is
"Return control to the caller. It can resume the operation on a later turn." `TimedSocket` returns
it after 64 interruptions past the deadline. `straumr_proxy::drive` tells callers to hand over a
`TimedSocket`. `Plain::failed` does not know the marker, so it returns `Error::Io`, and
`poll_drive` calls `handshake.fail()`: a handshake that could go on is over. `straumr-tls` and
`straumr-ws` treat the same error as resumable. `is_deferred` does not occur in `straumr-proxy`.

**The kind of a read timeout also differs by stream.** `TimedSocket` says `WouldBlock`. The dialled
`straumr_ws` stream and the server's taken-over `Stream` say `TimedOut`. Writes say `WouldBlock`
everywhere. That is why each consumer accepts both for reads and has to know the direction,
which `is_timeout` in `straumr-ws` does not ask.

Single owner: `straumr-time` (or the stream crate of 3.3), as

```rust
pub enum Verdict<'a> {
    AskAgainNow,                    // Interrupted
    NotNow(NotNow),                 // Bound, OwnTimeout, NoRoom, NothingCame
    LaterTurn,                      // Deferred
    Recalled,
    NewsOfLoss,
    Final { ended_by: Option<&'a io::Error> },
}
pub fn verdict(error: &io::Error, during: Way) -> Verdict<'_>;
```

matched without a wildcard. A new marker then fails to compile in every driver that has not
thought about it. The payload types stay private, and `ErrorKind` becomes what it is good for, the
rendering towards foreign code.

### 2.2 "May a child be signalled when the probe failed?" (disagrees, confirmed)

`straumr-diagnostics/src/process/observation.rs`:

- `Desk::stop`: `before @ (Probe::Running | Probe::Failed(_))` is killed.
- `observe_all`, for a child that was handed over with `pending_kill` because the first two probes
  were interrupted: it is killed only under `Probe::Running`. Under `Probe::Failed` it backs off and asks
  again.

If `try_wait` keeps failing with something other than `ECHILD`, `stop` would have killed the child and
the reaper never does. It is then never told as `ProcessOutlivesKill` either, since `outlives` is set
only in the `Running` arm, and it keeps one of the 256 places for good. On Unix `waitpid`
has few such errors, so this is narrow, and wider on Windows. One function should own it:
`fn may_signal(&Probe) -> bool`, or better a `Probe` with only `Ours(Option<io::Error>)`,
`Over`, `NotOurs(io::Error)` and `Unknown`.

### 2.3 "What failed, and in which order?" when stopping a process (held in step by a test)

`Stopped::first_failure` (`process.rs`) and the `errors` array at the end of `Desk::stop`
(`observation.rs`) both derive the sequence reap, kill, reap from the same `Stopped` value. The test helper
`stop` in `process.rs` asserts `ops.first() == stopped.first_failure()`. That is two copies and a
check that catches drift in the first element only. Give `Stopped` one
`failures(&self) -> impl Iterator<Item = (ProcessStopOp, &io::Error)>`. The events iterate it and
`first_failure` is its first item.

### 2.4 "How long, and how often, is an unfinished blocking call attempted?"

Three loops implement the same protocol: attempt until something happens, one last look after the
end, nothing after the bar, a pause when readiness leads nowhere, an end to interruptions:

- `complete` in `straumr-time/src/socket.rs`, over the trait `Steps`;
- `Taken::complete` in `straumr-server/src/blocking/taken.rs`;
- `wait` with `attempt` in `straumr-ws/src/dial/blocking.rs`.

`exchange` in `waits/exchange.rs` is a fourth relative. They share `Opportunity` and partly `Vain`,
and answer the rest separately:

| Question | time | server | ws dial |
|---|---|---|---|
| interruptions past the end | 64, then `deferred` | bounded below, in `at_once` | `TURN` = 64, its own constant |
| pause after vain readiness | `PACE`, 10 ms | `PAUSE`, 1 ms | none |
| the end passed, nothing found | `WouldBlock` | `None`, then `Expired` or `nothing_by` | `None`, then `TimedOut` or `nothing_by` |
| a poll of the system that fails | final at the first refusal (`poll_failure`) | `for_application` | not applicable |

`Steps` is already the abstraction, with a scripted test (`socket/traces.rs`) that none of the other
two has. It lacks a `look()` before each attempt (server) and "what to wait for" as a result of the
attempt (server, TLS). Make it public to the family, let the policy be a value
`{ pause, misses, cuts }`, and keep one loop. The constant 64 then exists once, not as
`tuning::ATTEMPTS` and `straumr-ws` `tuning::TURN`.

How often an *interrupted* call is repeated has yet more owners: without limit in
`uninterrupted` (`straumr-tls/src/stream/blocking.rs`) and in `straumr-proxy/src/drive.rs`, under a
budget of 32 reads (`READS`) in the asynchronous TLS driver, 16 (`READS`) in `straumr-http/src/socket/unix.rs`, zero in `poll_again`.

### 2.5 "What isolation does somebody else's code need?" (disagrees, confirmed)

Two crates answer:

- `straumr_base::{nothing_locked, panics::{discard, let_go}, wakers::*}`: no lock held, panic contained.
- `straumr_time::{foreign, repoll, discard_foreign, apart}`: that, and the marks of the surrounding
  poll (`put_off`, the loss listener) taken away for the call.

The second is the full answer. The base crate cannot give it, because the thread-local marks live
one crate up. So callers choose:

- `straumr-ws/src/tokio/split.rs` writes `foreign(|| wake_all(..))` six times, and
  `dial/tokio.rs` writes `apart(|| wake_all(..))`. `straumr-http`, `straumr-proxy`,
  `straumr-server` and `straumr-sftp` call `wake_all`, `handoff` and `discard` bare.
- Within `straumr-time` itself, `Timers::enter` drops the previous waker with `let_go(old)`, not
  isolated, during a poll. `Timers::leave`, one function below, uses `discard_foreign`.
- For the very same object, an `Interrupted` error about to be dropped, `poll_again` does
  `apart(|| drop(error))`: no lock check, and a panic goes on. The TLS, WebSocket and HTTP drivers
  do `discard_foreign(e)`: checked and contained.

The effect of a missed `apart` is that a task that a waker runs inline can mark the outer poll as "put
off", or register its loss as that of the outer connection. The doc in
`straumr-http/src/transport/stream.rs` warns connectors of just that. I did not find a concrete
sequence in the family that goes wrong, so treat the bare calls as latent.

Owner: `straumr-base`. Move the two thread-locals of `straumr-time/src/context.rs` there as an
opaque "ambient" slot with `take` and `restore`, and have `discard`, `let_go`, `wake`, `wake_all`,
`waker_of` and `Contained::drop` go through one `foreign`. Then there is no way to run foreign code
without isolation, and `straumr_time::{foreign, repoll, discard_foreign}` disappear.

### 2.6 "Which characters may not reach a log?" (disagrees, confirmed)

`straumr-base/src/line.rs` (`Line`, for event lines and `OperatorError`) escapes controls,
`U+2028`, `U+2029`, `U+202A..=U+202E` and `U+2066..=U+2069`. `straumr-sftp/src/text.rs`
(`breaks_or_turns`) escapes these and also `U+061C`, `U+200E` and `U+200F`, the three marks that
also turn the direction of text. The base crate has the weaker rule. Put `is_unsafe_in_line(char)` and
the escaping writer in `straumr-base`, with the full set, and let sftp keep only its elision. While
there: `Budget::write_str` sets `full` and returns an error, but a formatter that swallows that
error can go on writing shorter characters into what is left. Refuse once `full`.

### 2.7 "Whose `Debug` may be shown?" is chained by hand, and the foundation's own errors are left out

Each crate has a `known` that lists its types and then the crates below, choosing by `cfg` which of
them already visits which (`straumr-ws/src/error.rs` has four `cfg` branches with a comment to
explain them, `straumr-server/src/failure.rs` two, `straumr-tls/src/known.rs` a fixed chain,
`straumr-sftp/src/error.rs` another). A crate that forgets one only loses text, so nothing catches
it. What is missing today:

- `straumr_base::BadCount`, which becomes the payload of an `io::Error` by its own `From`, is in no list.
  Neither is `SaidByPeer`. The base crate has no `known` at all.
- `straumr_time::sockets::SetupError` is not in `straumr_time::known`. `Stage::check` wraps every
  socket setup failure in it to say which step failed, and then `Shown` prints
  `Custom { kind: .., .. }`. The stage is lost exactly where it was added to be seen.

Replace the recogniser functions by a trait that the type itself implements,
`trait QuotesNobody: Error`, and a mark that can be found through `dyn Error`. The `SaidByPeer` trick
in `peer.rs` (a `source()` that names the type) shows one way. `Error::provide` is another if it is
stable by now. Then there is no chain, `Shown::new` takes no recogniser, and a new error type
is vouched for where it is defined.

### 2.8 "Which step of setting up a socket failed?"

`straumr_time::sockets::{Stage, OptionName, SetupError}` and
`straumr_diagnostics::SocketOperation` with `straumr-http`'s `Step` are two vocabularies for one
question. They overlap in `Nonblocking`, `NoDelay`, `Keepalive`. Only the second reaches an
operator or a caller: `DialError::socket_failure()` is typed. `SetupError` is read by nobody outside
its own crate's tests, so an accepted connection whose option was refused is a bare `ErrorKind` in
`ServerFailed`.

There is a trap as well: `SetupError` hides `raw_os_error()`, and `tcp::exhausted` and
`tcp::no_family` go by that. An `ENOBUFS` from a wrapped setter is not "exhausted". `straumr-http`
classifies before it wraps, so this is latent. `straumr-http` had to write its own
`raw_os_error` that looks through `Step`. One `SocketFailure { operation, cause }` in the socket
crate, with `raw_os_error`, `is_exhausted` and `is_no_family` as methods that look through it.

### 2.9 "What is dropped when a queue of reports is full?"

Four bounded queues, four policies and four events:

- `gather::PendingEvents`: 256, later debug events go, the last warning is kept, `ReportsOmitted { count }`.
- `process::Mail`: 256, the oldest goes, whatever its level, `ProcessReportsDropped { .. }` with three counters.
- `straumr-ws` `reports::deferred`: `REPORTS_KEPT`, everything later goes, warnings included,
  `WsReportsOmitted { debug, warnings }`.
- the server's event channel: the newest goes, told at powers of two, `ServerEventsDropped { total }`.

An operator cannot conclude the same thing from "omitted" twice. The WebSocket one is a
second implementation of `gather` ("do not call the observer now, tell later"), and only `gather`'s
is composable with `carry`. One bounded event queue in the diagnostics crate, with one stated rule
(keep the first N, and the most severe of the rest) and one event with a `source` field.
`Mail::push` also has `unreachable!("only process observations enter the mailbox")`, because its
queue is of `Event`, where a private two-variant enum would make that true.

### 2.10 "Is there a place left?"

`diagnostics::process::Capacity` is a general try-only limit. It is used by `straumr-sftp` for its 1024
worker threads (`driver/blocking.rs`), which has nothing to do with processes, and by the proxy
for helpers. The proxy also has `Callers` in `work.rs`, two hand-written `try_update` counters with literal
limits 256 and 4096, `async_lock::Semaphore` for the readers with the same count as `HELPERS`, and
`Free`. Others are in `straumr-server/src/web/sync.rs` and `straumr-tls/src/stream/crew/workers.rs`.
The queueing limiters are truly different. The try-only ones are one thing: put `Capacity` into
`straumr-base` with the typed refusal of 1.1.

### 2.11 Smaller ones

- **Unique numbers.** `diagnostics::allocate`, `Identity::number` in `lock.rs`, `BodyIdentities`
  in `straumr-http-core/src/body.rs` and `Stamp` in `straumr-http/src/session/order.rs` each decide what happens when 64
  bits run out: panic, abort, panic, panic. `straumr-time` depends on the diagnostics crate for
  `allocate` in `Operation::within`, which is not a diagnostic. It belongs in `straumr-base`.
- **The spelling of certificate faults.** `CertificateFault::names` writes out
  `"EmptyAltName.Dns"` and all of `GeneralNameForm` and `SctField` again, although
  `GeneralNameForm::name` and `SctField::name` return the same strings a hundred lines up. Use
  `(None, form.name())`. `TextName` is spelled in three places.
- **How a poll cadence grows.** `Backoff` in `straumr-time` has three users. The process reaper has
  its own `Policy { first, growth, ceiling }` and doubling, since it cannot depend on that crate.

---

## 3. Structure

### 3.1 Break the cycle: events, host services, time

Today:

```
base <- diagnostics [events, gather, threads, processes] <- time [clock, waits, sockets, tcp, socks]
```

`process.rs` opens with the reason: "It is here since both crates that start some depend on this
one". `thread.rs`: "Every crate with threads depends on this one, which has the event." Both are
accidents of the graph. They cost:

- the reaper keeps time by hand (`now: fn() -> Instant`, `Policy`, `saturating_duration_since`, a raw
  `wait_timeout`, "real-time" comments), next to a crate that has `Deadline`, `Sleeper` and `Backoff`;
- the timer thread's owner has to depend on the crate with X.509, SFTP and proxy vocabulary to
  start one thread and send three events;
- features named `threads`, `process`, `observer` and `log` on one crate, of which only the last
  two are about diagnostics.

Proposed:

```
base      errors, panics, wakers, foreign code, locks, wiping, base64, calendar, ids, Capacity
events    the sink: observer, logger, gather/carry, Level, a small core vocabulary
host      NamedThread, SystemClock and its keeper, the reaper         (base, events)
time      Timeout, Deadline, Clock, Cutoff, Alarm, Timer, Sleeper     (base)
stream    ask, loss, bounds, exchange, verdicts                       (base, time)
socket    TimedSocket, Prepared, options, keepalive, Unix streams     (stream, host)
```

`time` becomes free of threads: `SystemClock::sleep_until` needs the keeper, so the *trait* stays in
`time` and `SystemClock` moves to `host`. The reaper then uses `Deadline` and `Backoff`. A facade
crate can keep the public names in one place if that is wanted.

### 3.2 `straumr-diagnostics` is the owner of domain decisions

The crate claims to hold words. Several "words" are the working types of other crates, by
re-export, and carry behaviour that the program branches on:

- `ProxyHelperQuery::exit(code) -> ProxyHelperExit`: the exit codes of `gsettings` and `nmcli`.
  `straumr-proxy/src/system/process.rs`, `posix.rs` and `posix/network_manager.rs` decide the proxy
  settings by it. Parsing the behaviour of a foreign program has no business in an event crate.
- `ServerPhase::waits()`: whether an interruption abandons work. `straumr-server`
  (`web/runtime.rs`, `web/blocking.rs`) decides by it whether a cancelled connection is a failure at
  all. The server's `Phase` *is* this type.
- `SftpPipeOp::is_transport()`: `straumr-sftp/src/error.rs` decides by it whether an error is
  wrapped as final. `SftpTimeout` and `ProcessStopOp` are public parts of sftp's error type.
- `HttpRetirement`, `ServerSecurity`, `ServerStreak`, `DrainReason`, `AdmissionRejection`: the domain
  types of the client pool and the server under another crate's name.

Others are mirrors with a hand-written projection: `TlsFailureLimit` for `TlsLimit`, `HttpLimit`
for `LimitKind`, and the whole of `certificate.rs`, 340 lines, repeated by
`straumr-tls/src/tls/pki/rule.rs`, whose macros exist only to copy names from one enum to its
twin. The matches are exhaustive, so they do not drift silently, except where open crypto errors
fall into `Other`. But each new certificate rule is written three times.

And `subject.rs` is a 280-line match in the bottom crate over the internals of all others, in which
the level and the subject of an event are decided far from its declaration in `event.rs`.
Adding one event to SFTP edits two central files of a crate that TLS and crypto depend on.

The right move is large: **each crate owns its events**. The core has

```rust
pub trait Report: Copy + Debug + 'static {
    const COMPONENT: &'static str;
    fn name(&self) -> &'static str;
    fn level(&self) -> Level;
    fn subject(&self) -> Option<EventSubject>;
    fn judgement(&self) -> Option<JudgementId> { None }
    fn handshake(&self) -> Option<TlsHandshake> { None }
}
```

and an observer gets a `&dyn` view with the common fields and `downcast_ref` to `TlsEvent`,
`HttpEvent`, `ServerEvent` and so on. The TLS event types carry `Fault` and `TlsLimit` themselves,
so the mirrors go. `TlsFailure` moves to `straumr-tls`, on which its users depend anyway. What is lost is one
exhaustive `enum Event`, which is `#[non_exhaustive]`, so that no application can match it
exhaustively now.

If that is too far, the smaller step still pays: level and subject go into the `events!`
declaration beside the variant, and the behaviour listed above moves home, with the enums passed
to the diagnostics as data only.

### 3.3 `straumr-time` is four crates behind feature flags

`stream`, `socket`, `tcp`, `tokio-socket` are the seams, and `lib.rs` interleaves
`#[cfg]` with a flat list of some sixty exports in which `Step`, `Way`, `Until`, `Watch`, `Cut`,
`Bound`, `Operation`, `Asked` and `Opportunity` stand beside `Clock` and `Deadline`. Particular misplacements:

- **`socks.rs`.** The reply codes of a SOCKS proxy, in the crate for time, behind the feature
  `stream`. Its users are `straumr-proxy` (which decodes them) and `straumr-http` (which holds one in an
  error). It is here because this is the lowest crate both have. So the diagnostics crate, being
  lower still, has to use `u8` (1.5). With 3.2 done they live in `straumr-proxy`, and `straumr-http`
  takes the typed cause through its own connector error.
- **`tcp.rs` `exhausted` and `no_family`** classify errors of any system call. The proxy asks
  them about `open` and process spawning. They belong beside the error helpers in `straumr-base` or
  `host`.
- **`UnixStream`** for Tokio lives here, while its twin for async-io, `AsyncIoUnixStream`, lives in
  `straumr-http/src/socket/unix.rs`. They share `Look` and the reason. Both belong in the socket crate.
- **`sockets.rs`** is a `#[doc(hidden)] pub mod` that "can change with every release", used by the
  server. That is a crate boundary drawn with a comment.
- **`waits.rs`** has 860 lines and at least five jobs: the busy-loop detector `Vain`, the
  thread-local scopes, the public vocabulary of bounds, `TransportWaits`, and four marker errors
  with their predicates. The files under `waits/` (`plan`, `scope`, `exchange`) are cut well. The
  marker errors belong with `over.rs` as one module `verdict` (2.1).
- **`tuning.rs`** gathers constants that are then re-declared as `pub const` in `lib.rs`,
  `sockets.rs`, `loss.rs` and `system.rs`, so each exists twice to have a doc comment. Declare
  each where it is explained.

Four thread-local mechanisms carry the state of a blocking call beside its result: `PUT_OFF`,
`SCOPE`, `SUSPENDED` and `BOUNDS`, with a fifth, `CHECKING`, in the sleeper. They are the price of passing through
foreign `Read` and `Write` implementations, and `context.rs` is right to try to be "one isolation boundary". It
covers two of the four. `foreign` leaves `SUSPENDED` and `BOUNDS` in force on purpose, so a logger or a
clock of the application that itself uses a `TimedSocket` inside of `Operation::within` inherits
the bound of a connection it knows nothing of. I would revisit that: a bound names the transports it is
for only through `Operation::saved`, so tie it to a `TransportId` or drop it in `foreign`.

A longer view: a driver over the family's own streams needs none of them if the blocking streams
had a native trait with `Outcome { Ready(T), Nothing, PutOff, Lost(io::Error) }` and an explicit
`Bounds` argument, with the thread-locals only in the adapter for foreign `Read + Write`. `Asked` is
most of that type already.

### 3.4 `straumr-base`

Coherent, small modules, well tested. Three remarks:

- `cf.rs`, bindings to Core Foundation, is in the crate that "every crate shares". Its users are the
  macOS parts of the TLS and proxy crates. It is the only reason why this crate would link a framework.
  It wants a `straumr-macos` crate, and there would also be the place to wrap the raw functions
  safely: `Retained<T>` takes any `T`, and nothing ties `T` to the type of the object but the
  caller's `unsafe` claim.
- `SaidByPeer` and `Transfer` are parts of the stream contract, not of a base. They go to `stream`.
- `Lock` and `Ranked` are both public to the family. `straumr-tls` (`tls/keylog.rs`,
  `connector/bridge.rs`) uses the unranked `Lock` outside of tests, so `nothing_locked` cannot see
  those locks. Make `Lock` private to the crate and tests, or have a `unranked!` declaration that states why.

### 3.5 A missing constructor

`Cutoff::after(clock, Duration::MAX).alarm()` is written at seven sites outside the crate to get an
alarm that is not armed (`straumr-http` `gate.rs` and `session.rs`, `straumr-proxy` `logins.rs`,
`straumr-server` `web/runtime.rs`, `straumr-sftp` `driver/tokio.rs`, `straumr-ws` `dial/blocking.rs`
twice) and once in `Timer::new`. The server and sftp have wrapped it. Add `Alarm::off(clock)`, and move the
server's `poll_until(alarm, cx, end)` onto `Alarm`.

`gather(work)` followed by `events.deliver()` is likewise written out in several places, and
`straumr-proxy/src/work.rs` has the name for it, `told_after`. It belongs beside `gather`, since
forgetting the second half loses events silently (`#[must_use]` on `PendingEvents` does not help
once it is in a tuple pattern).

### 3.6 Tests

- `straumr-time/src/socket/traces.rs`, `waits/plan.rs` and the scripted process tests are the
  model: policy as data, no sockets. The other two loops of 2.4 have no such test and are tested through real sockets.
- `Timers` and `Desk` carry `#[cfg(test)]` fields (`thread`, `stop`) and need a
  `static SERVICE` for each test, since `SystemSleep` holds `&'static Timers`. With an
  `Arc<Timers>` and a real `stop`, the tests would need neither, and the process could shut the keeper down.
- `settings_sampling` in `tuning.rs` and `settings_process_docs` in `process.rs` read
  `../../../docs/timeouts-and-errors.md` with `include_str!`. Outside of the repository, as from
  the published package, the unit tests of both crates do not compile. A documentation check belongs in
  `straumr-family-tests`.

---

## 4. Other things noticed

- **Stale workaround.** `lock.rs`, `Identity::number`, uses the deprecated `fetch_update`, with the
  comment that `try_update` "is newer than the minimum Rust version". The workspace says
  `rust-version = "1.95"` and `diagnostics::allocate`, `process::Capacity`, `straumr-http`,
  `straumr-proxy` and `straumr-server` all use `try_update`. Either that comment is stale, or these
  crates do not build on the promised version. `straumr-http-core/src/body.rs` has the same workaround.
- **Misplaced rustdoc.** In `sleeper.rs` the public `SleepOutcome` is documented with "What the
  wakers hold. A clock may keep one for longer than its sleep.", which is about the private `Wakes`.
- **`panics::retained_payloads`** counts payloads leaked on purpose. Nothing outside its tests reads it and no
  event tells of it, so a leak that repeats is invisible. Report it, or drop the counter.
- **Cost of a sleep.** `SystemSleep::poll` takes the lock of the one process-wide timer table twice
  (`start`, then `enter`), and clones and replaces the waker on every poll, also if it
  `will_wake` the same task. `enter` could look at the stored waker first, and `start` could be an
  atomic load in the running state. This is on the path of every connection with an armed alarm.
  I have not measured it.
- **Without a timer thread** each pending sleep blocks its executor's thread for up to a
  millisecond per poll. That is documented. With many connections on one runtime thread these add
  up one after the other, so the fallback degrades with the number of sleeps, not by a fixed amount.
- **`ServerRequestTimeout` has no server**, by its own doc because the layer does not know it, while
  its `listener` number is only unique within one server. With two servers in a process the
  event is ambiguous when there is no connection id.
- **`WithCauses` prints foreign text unescaped and without a bound**, as documented, and is
  re-exported at the root of nearly every crate as the way to log an error. `OperatorError`, which is bounded,
  escaped and vouched for, needs a `Recogniser` that is `#[doc(hidden)]`, so an application cannot
  build one. I found no use of it outside the base crate. After 2.7 it needs no recogniser and
  should be the type that the docs recommend for logs.

## 5. Looked at and left alone

- `Ranked`, `lock_classes!` and `Signal`: the order is checked at compile time by bit, violations end
  the process, and the wait on a foreign lock is caught in every build. A good design.
- `Base64`, `wipe` and the calendar arithmetic: I found nothing wrong in them.
- `TlsFailure::level` and `TlsFailure::class` look like one decision made twice. They are two, the
  doc says so, and both are exhaustive.
- The `Vain` detector takes its pace from the caller. Different paces for a bare socket and one
  under TLS are deliberate. Only the loops around it are duplicated.
- `Keepalive` and `Idle`: rounding, capping and the unsupported systems have one owner, used by the
  dialler and the listener. This is what 1.2 should look like everywhere.
- A failed poll for listeners is retried by the server (`retryable_wait`) and is final for a
  `TimedSocket` (`poll_failure`). The owners differ in what they lose, so I count this as two questions.
