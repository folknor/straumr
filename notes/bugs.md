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

## BUG-403 - A probe test fails on a target without accelerated kernels

*Read, not run.*

`probe::at_level` (`crates/straumr-crypto/src/cpu/levels/probe.rs`) panics with "nothing was chosen by the CPU" if its
closure never asks the CPU detector. `a_level_ends_with_what_ran_under_it` in `crates/straumr-tls/tests/probe.rs` is
compiled for every target under `--cfg straumr_probe`, and passes it `suites_offered`. That asks `aes_gcm_accelerated`,
which on a target that is neither x86-64 nor aarch64 answers without a question to the detector, since there is no token
to ask for. Unless something else on the way asks, the test fails there although the order of the suites is right. The
probe lanes run on the host, so it takes a run of them on, say, riscv64. A fix is to compile the test only where there are
kernels.

## BUG-404 - A broken range in straumr-ws and straumr-server reads as no bytes

*Paths relative to `crates/`. Read, not run; nothing that a peer sends is known to cause it.*

`get(range)` with `unwrap_or(&[])` or `unwrap_or_default()` behind it stands in `straumr-ws/src/conn/recv.rs` (the input
carried into a new buffer, the carried UTF-8 sequence, and the payload of a frame, one of them the slice that is
unmasked), in `conn/send.rs` and `frame.rs` (the frame header), in `server/acceptor.rs` (what follows the head), and in
`straumr-server/src/streaming/body.rs` (what is left of a body). A cursor that is wrong through a bug of our own then
delivers a payload as empty or not unmasked, and nobody hears of it. `straumr-http-core` panics there instead. Wanted:
index the range, and give the text rule `http-core-no-range-fallback` in `brokkr.toml` the paths of these crates too,
under a more general name.
