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
entry with several accounts was reported from several scopes. `BUG` and `STR` entries
are in `bugs.md` and `structural.md`. The raw report of a scope is
`git show 8c91961c:notes/hunt-SCOPE.md`.

## BUG-403 - A probe test fails on a target without accelerated kernels

*Read, not run.*

`probe::at_level` (`crates/straumr-crypto/src/cpu/observed/probe.rs`) panics with "nothing was chosen by the CPU" if its
closure never asks the CPU detector. `a_level_ends_with_what_ran_under_it` in `crates/straumr-tls/tests/probe.rs` is
compiled for every target under `--cfg straumr_probe`, and passes it `suites_offered`. That asks `aes_gcm_accelerated`,
which on a target that is neither x86-64 nor aarch64 answers without a question to the detector, since there is no token
to ask for. Unless something else on the way asks, the test fails there although the order of the suites is right. The
probe lanes run on the host, so it takes a run of them on, say, riscv64. A fix is to compile the test only where there are
kernels.

## BUG-435 - Retained application I/O errors can panic on final drop

*Read, not run.*

A resolver or network supplied by the application can put a payload with a panicking destructor
in an `io::Error`. The variants of `LookupError` in `straumr-host/src/dns.rs` and `DialError` in
`straumr-dial/src/socket/failure.rs` hold it bare. In `straumr-proxy/src/error/connect.rs` the
last failure and the earlier routes can each hold one. If dropping the first unwinds through
the second, the process can abort even inside a catch around the whole connector error.

Review the same ownership in the proxy's I/O variants in `error.rs` and `error/connect.rs`,
`Terminal`, `Over` and `Concluded` in `straumr-host/src/stream/verdict.rs`, TLS `TransportError`
in `stream/failure.rs`, server `Kept` and `ConnectionError` in `failure.rs`, WebSocket
`IoFailure` and `TransportFailure` in `driver/error.rs` and `transport.rs`, and SFTP `IoCause`
in `cause.rs`. A reader or writer can supply its own payload too. Protect each retained cause
through every clone. Distinguish borrowing an original error from handing ownership back
through an I/O interface, preserving the concrete payload and the system code.
