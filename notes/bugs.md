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

## BUG-125 - A proxy lookup that gets no thread is told to HTTP clients as a failure of the proxy

*Paths relative to `crates/`.*

`LookupError::SettingsThread`, `ScriptFailure::WorkerStart`, and `WorkerFailure::Start` and `Stopped` wherever they are nested are
failures of this host. `LookupError::cause` in `straumr-proxy/src/error/discovery.rs` gives them the cause of the step that they were in,
and so `map_error` in `straumr-proxy/src/http.rs` makes them `ErrorKind::Proxy`. `docs/proxy-discovery.md` says that a failure of this
side is `ErrorKind::Local`, and names these as the exception. No `LocalKind` fits. Wanted: one for work that got no thread or lost it, in
`straumr-dial/src/error.rs` and `straumr-http/src/error.rs`, a `ConnectReason` for it, a variant of `Says` that these return beside
`Says::Full`, and a cause of its own in `ProxyLookupFailure`. `Says::Here` as a whole must not become `Local`: a PAC server whose
name could not be looked up says that too.

## BUG-141 - Errors that may be shown in full are listed by hand

*Hunter `foundation`; paths relative to `crates/`.*

Too deep for a wave. Each crate has a `known` that lists its types and then the crates below, choosing by `cfg` which of them
already visits which. A type that is forgotten only loses text, so nothing catches it. The types that the hunt found missing are
listed now. Wanted: a trait that the type itself implements, `trait QuotesNobody: Error`, and a mark that can be found through
`dyn Error`, so that `Shown::new` takes no recogniser and a new error type is vouched for where it is defined.
