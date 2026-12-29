# Defects from the design hunt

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

Defects that the hunters met while they read for structure, and decisions that are made
in several places and already give a wrong answer.

The hunters read the code and ran nothing, so an entry may be wrong. The text is theirs. An
entry with several accounts was reported from several scopes. `BUG`, `CON` and `STR` entries
are in `bugs.md`, `consolidations.md` and `structural.md`. The raw report of a scope is
`git show 8c91961c:notes/hunt-SCOPE.md`.

## BUG-046 - Whether a field is sensitive cannot be said on HTTP/1.1

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

`HeaderField` has `sensitive: bool`, `http::HeaderValue` has `is_sensitive`, and h2 passes both on to
`trace_credential(name, field.sensitive)`. `Request::header(name, value)` has no place for it, so
`Request::check_field` calls `trace_credential(name, false)`. The same request with a sensitive `x-ref` is refused as a
`TRACE` by the h2 engine and sent by the h1 engine. In the family `straumr-http/src/client/policy.rs` asks first, with
the mark, so nothing leaks there. Direct users of the core get two answers.

## BUG-057 - The server drops `:scheme` and compares it with nothing

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

**The scheme is dropped by the server.** `web/h2.rs` calls `ReceivedRequest::into_projection`, which
throws away `RequestForm`, and with it `:scheme`. Nothing compares `:scheme` with the transport, and the
application cannot see it: `http` over TLS is served silently. See STR-118.

## BUG-076 - The poller says why it wakes a connection, and nobody listens (confirmed)

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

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

## BUG-083 - Whether an app with a deadline can run on a driver is asked at setup, and not of inner apps

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`App::request_timeout` (`runtime.rs`) sets `has_deadline`, `App::check_blocking` (`drive.rs`) reads it, and
two servers call that before serving. An inner app reached with `App::call` or `call_blocking` is not asked,
and neither is `call_blocking` on the app itself. The layer then runs `within` on a thread where the
documentation says that the deadline cannot be kept. The flag records how an app was built, but the
constraint belongs to the place where the layer runs.

Better: `Next` knows whether its driver can interrupt it (it has the `Leave` and the clock already). The
timeout layer asks there and fails with a typed `InvalidSetting`. The check at setup stays as an early
warning.

The refusal of `request_timeout` on blocking servers looks only at the served app. An inner app with a deadline, reached through `call` or `call_blocking`, passes unnoticed.

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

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

## BUG-091 - `WsError` mixes a refused call, a failed connection and a failed value, and `close_code()` is wrong for some

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`error/engine.rs`. The documentation says: `close_code()` is `Some` for a connection that failed, `None` for a
call that was refused. That contract is a run-time property of a flat enum, and it does not hold:

| Value | What happened | `close_code()` |
|---|---|---|
| `AllocationFailed` from `Event::to_message`, `ControlPayload::new`, `OwnedCloseFrame::new`/`try_from` | A copy failed. No connection was touched, there may be none | `Some(1011)`: "the connection failed" |
| `AllocationFailed` from `WipedVec::append_head` | An opening buffer, or a caller over the limit | `Some(1011)` |
| `Refused(CallRefusal::AllocationFailed)` from `PreparedMessage::bounded` and sends (`unsent`) | The same event, spelled differently | `None` |
| `RandomUnavailable` from an opening | There is no connection to be refused by | `None`, so `Error` prints "the WebSocket refused the call" |
| `OutputFull` | A refused call | `None`, but not a `CallRefusal`, though everything else that is refused is |

`Error`'s `Display` (`error.rs`) and the public documentation both branch on this. Inside the engine,
`Writer::on_error` accepts any `WsError` and silently does *not* fail the connection when the value happens to
be a refusal. `unsent()` exists only to translate one variant into the other, and
`CloseTimeout`/`WriteTimeout` are patched into `close_code()` beside the function that is called "the exhaustive
disposition" (`engine_failure`).

Proposal, a clean break:

- `Failure` (or `ConnectionFailure`): protocol violations, budgets, timeouts, EOF, reply mask, buffer growth.
  Always has a `CloseCode` status, and is what `poll` and `on_time` return. `Writer::fail` takes only this.
- `SendRefusal`: what a send can say: closed, failed, fragment in progress, output full, no memory, no mask.
- `FrameError` for the raw codec in `frame.rs` (today `CallRefusal` carries `HeaderBufferShort`, `ReservedBits`,
  `InvalidLength`, `FragmentedControl`, which no connection call can return).
- `ControlTooLong`, close-frame construction and copies get their own small errors.
- `advance_output` is the one call that can do both. Return the count error separately (`straumr_base::BadCount`,
  which `commit` already uses; `advance_output` invents `CallRefusal::OutputCount` for the same fact), and let a
  failure to append the owed Pong surface from the next `poll`, as an input allocation failure already does.

`Error::refused` in `error/driver.rs`, a hand-written list of every `CallRefusal`, then becomes a two-arm match.

**`close_code()` claims a failed connection** for a failed copy of an event or a control payload (this entry). An application that follows the documentation would close a healthy connection.

## BUG-097 - A violation in the first byte of a frame is not always reported at once

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

**A violation in the first byte is not always reported at once.** `FrameHeader::decode` refuses a reserved opcode from two bytes, but `CheckedHeader` can judge the reserved bits and the masking direction only once the whole header is there, up to 14 bytes. The message timeout bounds it.
`Connection`'s documentation promises immediacy only for UTF-8, so this is a matter of consistency.

## BUG-106 - Unreadable settings are announced as direct

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`resolver/news.rs`, `News::read`, builds `Event::ProxySettingsRead` from
`auto_detect`, `pac` and `proxies`. It never looks at `SystemSettings::source_problem`.
Settings made by `SystemSettings::unreadable` (unknown GNOME mode, unknown KDE
`ProxyType`, unknown NetworkManager method, malformed macOS flags) have all three
unset. The event's contract in `crates/straumr-diagnostics/src/event.rs` says "With
none of them set, connections are direct". In fact every proxied target is refused.
The event is at `Debug`, so nothing above that level tells of it at read time either.

Fix: the event needs the state as a closed type
(`Absent | Direct | Unreadable(cause) | Configured{..}`), which follows from STR-258.

## BUG-107 - Windows: a notice for each lookup where the portable engine gives one

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`pac::Generation` exists so that a cached search reports once.
`system/winhttp.rs` (`failed`) and `system/native_pac.rs` (`judge`) return
`Pac::Unreachable(.., Default::default())`, a new generation for every evaluation. So
`load.tell(..)` in `Inner::system` fires at every lookup. With automatic detection on
and no WPAD on the network (`ERROR_WINHTTP_AUTODETECTION_FAILED`), the cause is
`DiscoveryCause::WinHttp`, which `crates/straumr-diagnostics/src/subject.rs` ranks
`Warn`. The portable engine calls the same situation `Empty`, at `Debug`, once.

Fix: native evaluation should distinguish "no script on this network" from "a named
script is unreachable" (it has the code), and the notice should belong to the settings
snapshot and stage, not to the value returned by an engine.

## BUG-117 - A broken login in a proxy URL is reported as a bad host

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

**Wrong reason.** `Proxy::parse_endpoint` reports a malformed percent escape in a
login, and an `@` behind the authority, as `InvalidInput::ProxyHost`. The operator
looks at the wrong part. It needs a `ProxyLogin` reason.

## BUG-118 - Messages for users print `Debug` text of proxy settings

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

**`Debug` text in user messages.** `Display` of `Error::InvalidSystemSettings` prints
the whole `SystemProblem` with `{:?}` (the binding is still called `origin`), and
`KdeSettings` prints `{root:?}`.

## BUG-119 - A lookup that only wants to join a read under way fails for want of a place

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

**A lookup that only wants to join fails too.** In `admit`, an `Apart` caller gets an
error at once if the process has no free place, even if it only waits for a read that
somebody else is already running and needs no place for it. The comment gives the
reason (nested readers), but the rule also hits callers who are not nested.

## BUG-123 - A SOCKS 4 proxy ends the search for an IPv6 target

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

**A SOCKS 4 proxy ends the search for an IPv6 target.** `Unsupported(Ipv6ThroughSocks4)` is not `unreachable()`, so `leaves_next` is false. With `socks4://p` before `DIRECT`, an IPv6 literal, or a name with only IPv6 addresses, fails without trying the direct route. Nothing was sent and the proxy was not even dialled. "Every local failure is final" protects against leaking around a proxy that refused, which is not the case here. It may be intended, but it deserves a decision: "this route cannot carry this target" is a third thing beside "failed" and "refused".

## BUG-124 - A SOCKS proxy takes header fields and ignores them

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

**A SOCKS proxy takes header fields and ignores them.** `Proxy::with_header` accepts any scheme. `has_custom_authorization` masks the value for SOCKS, and nothing reads `connect_headers` there. A caller who sets `Proxy-Authorization` on `socks5h://` gets a proxy without a login and no error. SOCKS credentials, in contrast, are checked when set.

## BUG-125 - Whose fault a proxy error is has eight classifications that disagree

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

**A deficiency of the proxy is reported as invalid input of the caller.** `UnsupportedFeature::NtlmWithoutUnicode` comes from parsing the proxy's challenge (`auth/ntlm.rs::parse_challenge`). `http::http_error` maps every `Unsupported` to `ErrorKind::Invalid`, documented as "the request, configuration or connector-provided route cannot be used". Every other malformed NTLM challenge is `Protocol` and becomes `ErrorKind::Proxy`.

**Exhausted places of ours are blamed on the proxy.** `LoginCapacity` and `LookupCapacity` become `ErrorKind::Proxy` ("the proxy failed in another way, or its settings did"). `io_kind` says `QuotaExceeded` for both.

Eight sites classify `Error` independently:

1. `Error::unreachable`: may another route be tried
2. `Error::failure`: layer
3. `Error::step`: step
4. `Error::io_kind`: `io::ErrorKind`
5. `http::http_error`: `straumr_http::ErrorKind`
6. `http::connector_error` with `stage`: phase and whose time
7. `report::route_failure_cause`: diagnostic for a route
8. `report::SelectionFailure::new`: diagnostic for a lookup

Each is exhaustive, so a new variant is noticed, but nothing holds the answers together. Disagreements found:

| Error | One site | Another |
|---|---|---|
| `LoginProvider` | event: `Authentication` | HTTP: `Proxy`, though the provider is on this side |
| `LoginCapacity`, `LookupCapacity` | `io_kind`: `QuotaExceeded` | HTTP: `Proxy` |
| `Unsupported(NtlmWithoutUnicode)` | event: `Unsupported` | HTTP: `Invalid`, the caller's fault |
| `ProxyTlsSetup`, `OriginTlsSetup` | `io_kind`: `Other` | HTTP's own `TlsSetup` gives `InvalidInput`. Event: `Invalid` |
| `DigestCountExhausted` | grouped with `DigestRenewalExhausted` in `io_kind` and `failure` | HTTP: `Proxy`, while renewal has a kind of its own |
| `Dial { Expired }` | `unreachable`: final | event and HTTP: timeout |

Owner: `error`. One table, `fn nature(&self) -> Nature { blame, step, next_route }` with `Blame::{Caller, Here, Proxy, Origin, Network, Time}`, from which the others are derived. With STR-275 the tables also get short.

## BUG-126 - Stray comments and formatting in the proxy crate

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

- `logins.rs`: the doc comment "Decided here, from memory." stands in front of `State`, which it does not describe. It is left over from something that moved.
- `locks.rs`: `Reached` has two doc lines, and the first ("When an attempt is given up.") belongs to a lock that is gone.

`tests/support/mod.rs`: `http_origin` and two neighbours are not formatted (`()->`).

## BUG-127 - A URL that makes no target does not reach the failure observer

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`HttpConnector` answers a URL that makes no `Target` without calling the `on_failure` observer (`open` and `Router::route`). `Forwarding::request` does report the same failure, under the target of the connection.

## BUG-128 - When has a session attempt begun? (disagrees)

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

Two drivers, two answers for a bad SSH setting given to `connect_with`:

- Blocking (`driver/blocking.rs`, `Sftp::connect_with`) runs `config.command(..)?` before
  `from_process`. No session number, no event, and `Error::session()` is `None`.
- Tokio (`driver/tokio.rs`) puts `config.command(..)` into the launch closure, which runs inside
  `prepare_process` after `Opening::new(session)`. The same mistake gets a session number through
  `in_session`, and the observer hears `SftpEnded { reason: Local }`.

The doc of `Error::session` says `None` for an error "that came before a transport setup attempt".
An operator who counts `SftpEnded` sees misconfigured hosts with one driver and not with the other.
The Tokio driver runs it there to keep file system checks off the runtime thread, which is right.
The boundary is what needs an owner: a shared `Attempt` in `driver/mod.rs` that owns the number,
the deadline and the end report, with resolution of settings as an explicit step before it.

## BUG-130 - Which characters are unsafe to print?

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

- `text::breaks_or_turns`: control characters, U+2028 to U+202E, U+2066 to U+2069, and also U+061C,
  U+200E and U+200F.
- `straumr_base::Line` (`crates/straumr-base/src/line.rs`): control characters, U+2028, U+2029,
  U+202A to U+202E, U+2066 to U+2069. It lacks the three direction marks.

One predicate belongs in `straumr-base`, and both formatters should use it. The set in `sftp` is the
better one. `ForeignText`, `Line` and `WholeLine` are not about SFTP at all and could move with it.

*Hunter `foundation`; paths relative to `crates/`.*

`straumr-base/src/line.rs` (`Line`, for event lines and `OperatorError`) escapes controls,
`U+2028`, `U+2029`, `U+202A..=U+202E` and `U+2066..=U+2069`. `straumr-sftp/src/text.rs`
(`breaks_or_turns`) escapes these and also `U+061C`, `U+200E` and `U+200F`, the three marks that
also turn the direction of text. The base crate has the weaker rule. Put `is_unsafe_in_line(char)` and
the escaping writer in `straumr-base`, with the full set, and let sftp keep only its elision. While
there: `Budget::write_str` sets `full` and returns an error, but a formatter that swallows that
error can go on writing shorter characters into what is left. Refuse once `full`.

## BUG-138 - `process::reaper()` hides "no place" in an `io::Error`, and both callers misreport it (bug, confirmed)

*Hunter `foundation`; paths relative to `crates/`.*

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

## BUG-139 - "What does this I/O error allow the caller to do?" (disagrees, confirmed)

*Hunter `foundation`; paths relative to `crates/`.*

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

Single owner: `straumr-time` (or the stream crate of STR-321), as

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

## BUG-140 - "May a child be signalled when the probe failed?" (disagrees, confirmed)

*Hunter `foundation`; paths relative to `crates/`.*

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

## BUG-141 - Errors that may be shown in full are listed by hand, and several are missing

*Hunter `foundation`; paths relative to `crates/`.*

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

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

`straumr-tls/src/known.rs` is a hand-kept list. An error not in it prints as `(not shown)` in
`Shown` and `OperatorError`. These public errors of the crate have harmless `Debug`s and are missing:
`ReferenceNameError`, `NotSigningKey`, `signature_registry::UnknownAlgorithm`, `KeyLogRefusal`,
`PemCrlsError`, `CrlRefreshError`, `x509::Unverified`.

- `ReferenceNameError` is the `source()` of `ConfigError::InvalidServerName`, so an operator line reads
  `InvalidServerName(..): (not shown)`.
- `NotSigningKey` was noticed by `straumr-server`, which lists it in its *own* recogniser
  (`straumr-server/src/failure.rs`). `straumr-http` and `straumr-ws` do not have it.

`straumr-crypto/src/known.rs` has a `reviewed!` macro whose test checks only the types that are listed,
so it cannot notice a missing one. The decision belongs beside the type: a trait such as
`QuotesNobody` that `Known::plain` requires, implemented where the error is defined, with the list generated from
those implementations or checked against `impl Error for` by the same kind of source check the repository
already uses for constants.

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

**`known.rs` lists by hand the errors that may be shown in full**, and `x509::Unverified` is not among them. Nor are
`PemCrlsError`, `CrlRefreshError`, `ReferenceNameError`, `UnknownAlgorithm`, `NotSigningKey` or `KeyLogRefusal`. If
that is deliberate, nothing says so, and a new error type is forgotten silently.

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

*Which errors quote nobody?* Answered by the list in `shown::known`, by `with_plain_source` at
each construction, and by the generated reasons. `Panicked`, `ImpossibleCount` and
`transport::InvalidOrigin` are safe and not listed. A trait implemented beside each type would
make the omission visible there.

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

Related: `error::known`, which lists the types whose `Debug` may be shown, vouches for
`InvalidConfig`, which this crate never puts into an `io::Error`, and not for `LocalFault`, which it
never puts anywhere else. So `Debug` of such an error prints `Custom { kind: InvalidData, .. }` and
hides numbers that are harmless and useful.

## BUG-142 - A workaround for an old Rust version, or a broken promise of the oldest one

*Hunter `foundation`; paths relative to `crates/`.*

**Stale workaround.** `lock.rs`, `Identity::number`, uses the deprecated `fetch_update`, with the
comment that `try_update` "is newer than the minimum Rust version". The workspace says
`rust-version = "1.95"` and `diagnostics::allocate`, `process::Capacity`, `straumr-http`,
`straumr-proxy` and `straumr-server` all use `try_update`. Either that comment is stale, or these
crates do not build on the promised version. `straumr-http-core/src/body.rs` has the same workaround.

## BUG-143 - `SleepOutcome` has the documentation of a private type

*Hunter `foundation`; paths relative to `crates/`.*

**Misplaced rustdoc.** In `sleeper.rs` the public `SleepOutcome` is documented with "What the
wakers hold. A clock may keep one for longer than its sleep.", which is about the private `Wakes`.

## BUG-144 - `ServerRequestTimeout` does not name its server

*Hunter `foundation`; paths relative to `crates/`.*

**`ServerRequestTimeout` has no server**, by its own doc because the layer does not know it, while
its `listener` number is only unique within one server. With two servers in a process the
event is ambiguous when there is no connection id.

## BUG-145 - Random streams of the tests give two seeds the same bytes

*Hunter `test-kit`; paths relative to `crates/`.*

`straumr-test-support/src/random.rs` has four generators (`splitmix64`, `xorshift`,
`xorshift64_star`, `lcg`) over `&mut u64`, plus `fill(seed, out)`.

**The bug.** `fill` starts with `let mut x = seed | 1`, so seeds `2k` and `2k + 1` give
identical bytes. Callers sweep over consecutive seeds:

- `straumr-crypto/src/cipher/aes/mod.rs`, `aes_round_hardware_matches_software`: `for seed in 0..256`
  with `fill(seed, &mut st)` and `fill(seed ^ 0x5555, &mut rk)`. Both inputs collapse in the same
  pairs, so 256 cases are 128 distinct ones.
- Same file, `software_round_matches_bytewise_reference`: `0..512`. The first 256 replace `st`, but
  their round keys pair up. The last 256 are 128 distinct cases.
- Weaker cases, where length differs but content is a shared prefix: `cipher/aes/x86.rs`
  (`fill(n as u64, ..)`) and `cipher/gcm/mod.rs` (`fill(len as u64, ..)`, `fill(n ^ lo, ..)`).

The hardware and software rounds are still compared on 128 inputs, so this is lost coverage, not a
wrong pass. Nothing would ever say so.

**The same question is answered elsewhere.** What to do with seed 0 for a xorshift:

- `fill`: `seed | 1`, which merges half of all seeds.
- `xorshift`: a comment, "The state must not be zero".
- `devtools/fuzz-engine/src/mutation.rs`, `Rng::from_seed`: maps only 0, to `u64::MAX`, and has a
  test that consecutive seeds differ.
- `straumr-http-core/src/grammar/corpus.rs`, `straumr-ws/tests/async_model.rs` and
  `tests/support/soak.rs` wrap their own `Rng(u64)` around it.

**Shape.** One `Stream`, made only by `Stream::seeded(u64)`, that passes the seed through
`splitmix64`. That is a bijection, so distinct seeds stay distinct, and zero is handled inside. Give
it `word`, `below(NonZero)`, `byte` and `fill`. Delete the four free functions. The fuzz engine's
`Rng` should be this type, or say why its stream has to stay fixed for saved seeds.

## BUG-146 - Panics of helper threads and tasks are lost in two test suites

*Hunter `test-kit`; paths relative to `crates/`.*

The owner exists: `straumr_test_wait::end_of` bounds the wait, includes thread-local destructors,
and passes the panic on. Other answers:

| Site | Bound | Panic |
|---|---|---|
| `end_of`, `joined`, `watched`, `Server` | yes | reaches the test |
| `straumr-server/tests/support/mod.rs`, `Running::ended` | polls `is_finished`, then an unbounded `join` | reaches the test |
| `straumr-sftp/tests/suite/common/peer.rs`, `Peer::drop` | on a channel that hangs up when the work ends, then an unbounded `join`, so a stuck thread-local destructor hangs | reaches the test |
| `thread::spawn` with a bare `join().unwrap()` in family, http and other suites | none | reaches the test |
| `straumr-proxy/tests/support/mod.rs`, `serve` | never joined | **lost** |
| `straumr-family-tests/tests/stuck_goodbye.rs`, `tokio::spawn(serve(..))` | never awaited | **lost** |

The last two are defects. The proxy's `serve` has more than forty call sites. It starts a detached accept
loop with a detached thread for each connection. Its handlers contain `unwrap`s
(`http/forwarding.rs`, `until_gone`), and a failed one can only show indirectly, as whatever the
client then sees. A test that expects the client to fail can pass because the server broke. The
listener and its thread also outlive the test. In the same file, `proxy()` already uses
`straumr_test_support::Server::concurrent` and collects peer failures, so the file has both answers.

Asynchronous peers have the same split: `Peers` in `interrupted.rs` and `on_tokio::Peers` in sftp's
`common/peer.rs` are two supervised task sets with different ends. One is an explicit `finish` that
is silently skipped if it is not called. The other settles by construction.

**Owner:** `test-wait`. `joined` for threads, and a `Supervised` task set in the form of sftp's
`with_peers(|peers| ..)`, which cannot be forgotten. Migrate the proxy's `serve` to
`Server::concurrent`, returning a handle instead of a `SocketAddr`.

## BUG-147 - A process without descriptors is made in two ways, and one can test nothing

*Hunter `test-kit`; paths relative to `crates/`.*

Owner: `limits::without_descriptors`. It lowers the limit to 3, fills any free slot below it, proves
that `EMFILE` is reached, and restores on unwind. The http, server and family tests use it, the
first and last inside `child::isolated`.

`straumr-proxy/tests/no_descriptors.rs` calls `getrlimit` and `setrlimit` itself. Differences today:

- It does not fill descriptors 0 to 2, so a harness that closed stdin leaves a slot free and the
  test is about nothing.
- It proves no exhaustion.
- It does not restore the limit if the lookup panics.
- It does not isolate the process.

It should be `isolated` plus `without_descriptors`, like its neighbours.

## BUG-148 - Peer stderr is private in one place and printed in another

*Hunter `test-kit`; paths relative to `crates/`.*

- `straumr-server/tests/tls/interop.rs`: never format either pipe, because "Even a failed key
  conversion can have written a PEM prefix to either pipe". It reports sizes only.
- `straumr_test_wait::child::checked`: "Never format its stdout", but it prints the first 1024 bytes
  of **stderr**. `HostProgram::checked` uses it for the OpenSSL ML-KEM and ML-DSA interop, which
  handles private keys, and puts all arguments into the label.
- `child::run` prints the whole `Output` with `{result:?}`. That is right for a re-run test.

These are two policies for one class of program, so one of them is wrong. Test keys are not
valuable, but this repository treats the rule as a rule. Make it a type: a peer's output comes as
`PeerOutput` with redacted `Debug`, and the caller asks for text explicitly.

## BUG-149 - Tests against hostile code are weaker for TLS, WebSocket and SFTP than for HTTP

*Hunter `test-kit`; paths relative to `crates/`.*

Wakers and payloads that panic are written anew in many places. The version in
`straumr-base/src/panics.rs` and `straumr-http/src/testing.rs` throws a payload that **panics again
when it is dropped**. That is the case production code has to survive, by
`straumr_base::panics::contain`. The `Worst` wakers in `straumr-tls/src/stream/reactorless.rs`,
`straumr-ws/src/tokio/split.rs`, `straumr-ws/tests/async_driver/panics.rs` and
`straumr-sftp/src/process.rs` throw plain strings. So tests of the same name ask less of TLS,
WebSocket and SFTP than of HTTP. A site there that caught the panic and simply dropped the payload
would pass.

Put `hostile::{Payload, waker()}` into `test-wait`, which every crate can use since it depends on
none, and let each crate test against the worst one. I would expect this to find something.

## BUG-150 - Damaged comments in the test kit, one of them a safety argument

*Hunter `test-kit`; paths relative to `crates/`.*

**Damaged comments.** In `freed.rs`, the SAFETY note in `dealloc` has lost the start of its second
sentence ("... before freeing markers. / the caller's to read until ..."). It is a safety argument,
so it should be whole. The first lines of `test-support/src/lib.rs` and the doc of `Freed` have
run together too.

## BUG-151 - `head_so_far` hides timeouts

*Hunter `test-kit`; paths relative to `crates/`.*

**`head_so_far` hides timeouts.** It returns the bytes and drops the error. A peer that ran into
its read limit is the same to the test as one whose client hung up. Callers that then assert on
the prefix report the wrong thing. Return `Head`, or accept only an end or a disconnect.

## BUG-154 - The seed of `h2_client` for a growing window can never be mutated

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`http2.rs`, seed "a window that grows", holds three DATA frames of 16,384 bytes, about 49 KB in all.
`mutation::edit` ends in `input.truncate(MAX_INPUT)`, which is 4096, and the target has no mutator of its
own. So every mutant of this seed is cut to its first 4 KB, and the `grown` path (adaptive window after
a measured round trip) is only ever run by the seed itself. The end of a run would show `grown 0`, but
nothing fails on that.

`Seed::new` and `check_targets` should refuse a seed longer than the limit of its target (CON-198). This one
should become a script with a repeat count, as `gzip.rs` does for the same reason.

## BUG-157 - Possible false alarm in the check for other threads

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`coverage.rs::quiescent` asserts that `/proc/self/task` has one entry right after the target returns.
On Linux a joined thread is released to its joiner before the kernel has removed it from
that directory, so a target that correctly joins a thread could trip the assertion now and then. It lies
outside `catch_unwind`, so it would be a worker death (BUG-152). I found no target that spawns threads
itself today, so this is a trap and not a live fault. Retry for a few milliseconds before failing.

## BUG-158 - A fuzz worker outlives its supervisor, without a watchdog and with the lock

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

If the supervisor alone is killed, the worker goes on without a watchdog, holds `corpus/.lock`, and
leaves `.worker-*` behind. A worker that hangs then hangs forever. A parent-death check in the worker,
or a pipe that closes, would do.

## BUG-159 - Seeds of `openings.rs` share names

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`openings.rs` gives many seeds the same name (about a dozen each for "connect", "dial" and "blocking dial").
`check_seeds` identifies a failing seed by name alone. `check_targets` should require unique names.

## BUG-160 - `mutate_scts` can exceed the longest input

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`mutate_scts` in `x509.rs` tests `list.len() < MAX_INPUT` and then adds two bytes by framing, so at
4095 bytes its result is over the limit and is silently replaced by a byte edit.

## BUG-161 - A fuzz artifact has no state between found and resolved

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`artifacts/` locally holds inputs for `hpack` and `server_connection` with no regression directory for
either. They may well be resolved, but nothing records that. An artifact has no state between "found"
and "somebody copied it".

## BUG-166 - The `ws-idle` script does not notice an allocations build that counted nothing

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

**The `ws-idle` script does not notice an allocations build that counted nothing.** `benches/http/ws-idle.lua` is
`function bench(params)` and calls `result.parse(r, {...})` without `keys`, so the check in `benches/lib/result.lua` for the
allocations recipe is skipped. It is the only script that does this, although the bench takes `build`.

## BUG-167 - TLS in the HTTP client and server benches leaves the P-256 issuer policy to the default

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

**TLS in the HTTP client and server load families leaves the P-256 issuer policy to the crate's default.**
`crypto.rs::client_config`, `crypto/negotiation.rs`, `tls_stream.rs` and `pki.rs` set `IssuerPolicy` explicitly, and all of
them say why: the fixture's issuer is P-256, the default will refuse that one day, and runs before and after must compare.
`http_client.rs::Bench::config` (`TlsPolicy::with_trust`) and `server/load/client.rs::target` (`ClientPolicy::public().tls13_only()`)
do not. On the day the default changes, every `--tls yes` run of `http-*` and `server-*` with the default identity
`ecdsa-p256` fails, while the other families carry on.

## BUG-168 - The type of a report value depends on the host

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

**The type of a report value depends on the host.** `Report::put` tags a value as number or string by trying to parse its
text. `serving.rs` puts `server_cpus`, `client_cpus` and `excluded_partial_cpus` that way: `0,12` is a string, but a side with
one CPU gives `3`, a number, and none gives an empty string. A label that spells `inf` or `nan` fails the whole report. See STR-360.

## BUG-169 - Options of a bench peer do not mean what they say

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

**Peer options that do not mean what they say.** `http_client/peer.rs::Script::from_args`: `--unsized` is read as
`optional("unsized")?.is_some()`, so `--unsized no` means yes. `--close ANYTHING` other than `behind` means `unanswered`.
Only the parent passes them today, so nothing goes wrong yet.

## BUG-170 - Benches allocate for themselves inside the window that they count

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

**Instruments that allocate for themselves inside the window they count.**
- `http_client/stats.rs::Latencies` is an unreserved `Vec` that grows during the window in `http-callers`, `http-burst`, `http-cancel`,
  `http-connect` and `http-stale`. Growth is in the timed wall, and in `reallocations_per_op` and `bytes_per_op`.
- `tls_stream/connect.rs`: `Slot::on_a_thread` and `on_a_task` create `Tally::new(self.count)` after the release, so each slot's
  latency buffer is allocated in the window. The neighbouring `entries` and `late` are allocated in setup.
- `sample_budget::<Duration>(args, count, 1)` there budgets one vector, but there are up to three of that length, and
  `Checks::new(count)` reserves a `HashSet<ThreadId>` for `count` entries (up to 2^24) though it holds a few thread ids, even if no
  verifier blocks. `http_client` appends all callers' vectors into another one, which can need twice the budget.

## BUG-171 - `sftp-decode --arm session` cannot see wrong data

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

**`sftp-decode --arm session` cannot see wrong data.** The sink (`sftp/session.rs::Counting`) only counts bytes. The contents
repeat every 1 MiB, a power of two and a multiple of every chunk size, which `sftp/server.rs` names as the thing to avoid
("a prime, so that data moved by any number of whole chunks is wrong"). `sftp-transfer` checks the ends of each piece at next to no
cost.

## BUG-172 - `http-send` and `http-idle` measure against a peer made of the code under test

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

**`http-send` and `http-idle` measure against a peer made of the code under test.** `http/peer.rs` is
`straumr_server::blocking::Server` for HTTP/1.1 and `straumr_http_core::h2::conn::ServerConn` for HTTP/2.
`http_client/peer.rs` explains at length why its origin is neither: "a change in the core would move both ends at once and nothing
could be told from the counts". `http-send` is a ranked wall over that same core, so a change to frames, HPACK or flow control
moves both ends. The independent origin already answers a two-byte body; it lacks `100 Continue`, a path that is never answered and
an exact connection hold.

## BUG-173 - Stale text in the benches

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

**Stale text.**
- `fixtures.rs`, module comment: "Each manifest is a flat JSON object of string values ... which is what the instruments parse". They are
  tagged serde documents with integers (`manifest.rs`).
- `benches-server.toml`, header: "The four benches here load ... servers". There are five, and `server-cancel` has no load, no peer
  and no CPU split.
- The version 2 changelog notes of `sftp-ops`, `sftp-list` and `sftp-release` speak of "synthetic names for memory transfers";
  these benches transfer nothing.
- The text in `http-body.lua` on when credit is returned describes the crate's current policy in prose, with a version number.

## BUG-174 - A prepared HPACK block of the load generator assumes short values

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

**Latent: a prepared HPACK block assumes short values.** `server/load/h2.rs::request_block` writes a value's length as one
byte, `u8::try_from(len).unwrap_or(0x7f)`. From 127 bytes on that is a wrong encoding, not a refusal. Today's longest value, the
multipart content type, is about 50 bytes.

## BUG-013 - The default certificate profile gives a CA no key usage and no key identifiers

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`default_extensions` in `x509/cert/build.rs` writes `basicConstraints` and the SAN only. A CA issued through
`issue_general` has no `keyUsage`, SKI or AKI, which RFC 5280 asks of conforming CAs. The identifier of the issuer has to
come from somewhere: the `Issuer` type of STR-060 would have it.

## BUG-035 - Trust settings that the chosen kind of trust cannot use are ignored without a word

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

`verification_time` in `config.rs` means nothing under unchecked trust without a verifier of the caller's own, nor on a
server that asks for no client certificates, and neither says so. `ServerConfig::clock` says it returns "the clock that
the certificates of clients are checked by", which is not true if a time is pinned. `ServerConfig::builder`'s
documentation says "asks for no client certificates", while the settings that need them can still be set and are refused
at `build`.

Too deep for a wave: `Common` holds `crls`, `verification_time` and `certificate_verifier` for both roles and every kind of
trust, and which of them mean anything is checked afterwards, by `PlatformConflict`, `ConfigError::ClientAuthRequired`
and `ConfigError::CrlsWithUncheckedTrust`. Proposal: `Trust::Builtin { roots, names, crls, time, extra }`,
`Trust::Platform { verifier, names }`, `Trust::Unchecked { extra }` and
`ClientAuth { roots, demand, limit, crls, time, extra }`, so that the conflicts cannot be expressed. `clock` and
`verification_time` are one axis as well: `enum JudgedAt { Clock(Arc<dyn WallClock>), Pinned(Time) }`. The acceptor's
certificate aging wants the wall clock and should ask for that by name.

## BUG-153 - Two fuzz regressions reach no mark, so nothing shows whether they still reach their case

*Hunter `fuzzers`; paths relative to `devtools/`.*

The replay compares the marks of every regression with `regressions.txt`. In `fuzz-ws`,
`blocking_losses/a-shutdown-that-is-put-off-for-a-turn` and `http_pump/more-of-a-stream-behind-its-idle-timeout` reach
none. If the byte format of their plans changes, they go on passing as another conversation. The targets need a mark for
each of the two cases.

## BUG-062 - The body pipeline carries typed errors through `io::Error`

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

Too deep for a wave. `body::Reader` is `Box<dyn AsyncRead>`, so every internal stage encodes its outcome as the payload of an
`io::Error`, and the next one digs it out: `body::Missed`, `body::Panicked`, `body::ImpossibleCount`, `body::ReaderRefusal`,
`decode::Failure`, and `io::Error::from(Error)` with `Error::from_body`. Wanted: an internal `trait BodySource` whose
`poll_read` gives a `BodyFault` on the way up, and `Hold`, `Bounded`, `Gzip` and `Zstd` returning `Result<usize, Error>` on
the way down. `io::Error` then appears only at the public edge (`impl AsyncRead for Response`) and around the codec that
forces it (`async_compression` for Brotli).

## BUG-121 - A forwarded request fails where a tunnel changes from Basic to Digest

*Hunter `proxy-connect`; paths relative to `crates/`.*

Too deep for a wave. A Basic head can be prepared, and another connection can then learn that the proxy wants Digest. A tunnel
builds its request again if no byte is out. A forwarded request fails with `AuthenticationRequired`, although a working
login is configured and nothing was sent. `ForwardExchange` in `straumr-http/src/transport/stream.rs` has no way to say
"prepare again": it needs an outcome that carries replacement fields, and `straumr-http/src/session/http1.rs` has to build
an untouched head again while it keeps the state of the upload and the accounting. The decision itself has one owner,
`Attempt::recheck` in `straumr-proxy/src/auth/attempt.rs`.

## BUG-176 - A TLS 1.2 client can present a certificate that the server is bound to refuse

*Met while letting ECDSA keys sign with every hash in TLS 1.2; paths relative to `crates/straumr-tls/src/tls/`.*

A client with a self-signed P-384 certificate now presents it to a server that lists only ECDSA with SHA-256, since the key
can sign with that. The signature of the certificate itself is not on the list of the server. Where client certificates are
optional and the server holds to its list for that signature too, the handshake fails. Before, the client sent none and the
handshake went on. The client is within the RFC, by one reading. `EngineIdentity::chain_is_listed` decides what is sent.
