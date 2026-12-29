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

## BUG-125 - Whose fault a proxy error is has eight classifications and no owner

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

Too deep for a wave. Eight sites classify `Error` independently: `Error::unreachable`, `Error::failure`, `Error::step`,
`Error::io_kind`, `http::http_error`, `http::connector_error` with `stage`, `report::route_failure_cause` and
`report::SelectionFailure::new`. Each is exhaustive, so a new variant is noticed, but nothing holds the answers together. The
disagreements that the hunt listed are settled one by one. Owner: `error`, with one table,
`fn nature(&self) -> Nature { blame, step, next_route }` and `Blame::{Caller, Here, Proxy, Origin, Network, Time}`, from which
the others are derived. With STR-275 the tables also get short.

## BUG-139 - What an I/O error allows the caller to do has no single owner

*Hunter `foundation`; paths relative to `crates/`.*

Too deep for a wave. The answer is spread over an `ErrorKind` and private payloads, each with a free function to find it:
`ended_by`, `is_deferred`, `is_recalled`, `is_news_of_loss`, `Operation::cut`, `terminal_timeout`, `lasting`. Every driver picks
the ones that its author remembered: `straumr-time/src/over.rs`, `straumr-tls/src/stream/blocking.rs`,
`straumr-proxy/src/drive.rs`, `straumr-ws/src/error.rs`, `blocking.rs` and `driver/mod.rs`, `straumr-server/src/time.rs` and
`tls/stream.rs`, `straumr-http/src/error.rs` and `socket/unix.rs`. The kind of a read timeout differs by stream as well:
`TimedSocket` says `WouldBlock`, the dialled WebSocket stream and the taken-over `Stream` of the server say `TimedOut`. The case
that ended a proxy handshake which could go on is fixed.

Owner: `straumr-time`, as `pub fn verdict(error: &io::Error, during: Way) -> Verdict<'_>` with `Verdict::{AskAgainNow,
NotNow(NotNow), LaterTurn, Recalled, NewsOfLoss, Final { ended_by }}`, matched without a wildcard, so that a new marker fails to
compile in every driver that has not thought about it.

## BUG-141 - Errors that may be shown in full are listed by hand

*Hunter `foundation`; paths relative to `crates/`.*

Too deep for a wave. Each crate has a `known` that lists its types and then the crates below, choosing by `cfg` which of them
already visits which. A type that is forgotten only loses text, so nothing catches it. The types that the hunt found missing are
listed now. Wanted: a trait that the type itself implements, `trait QuotesNobody: Error`, and a mark that can be found through
`dyn Error`, so that `Shown::new` takes no recogniser and a new error type is vouched for where it is defined.
