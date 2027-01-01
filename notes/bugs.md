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

## BUG-403 - A probe test fails on a target without accelerated kernels

*Read, not run.*

`probe::at_level` (`crates/straumr-crypto/src/cpu/observed/probe.rs`) panics with "nothing was chosen by the CPU" if its
closure never asks the CPU detector. `a_level_ends_with_what_ran_under_it` in `crates/straumr-tls/tests/probe.rs` is
compiled for every target under `--cfg straumr_probe`, and passes it `suites_offered`. That asks `aes_gcm_accelerated`,
which on a target that is neither x86-64 nor aarch64 answers without a question to the detector, since there is no token
to ask for. Unless something else on the way asks, the test fails there although the order of the suites is right. The
probe lanes run on the host, so it takes a run of them on, say, riscv64. A fix is to compile the test only where there are
kernels.

## BUG-434 - A load of installed roots can succeed without the sources that a shortage kept from it

*Read, not run.*

In `crates/straumr-pki/src/roots/installed/load.rs` a usual place that cannot be opened, and a file of a directory that
cannot be read, are recorded as skips, whatever the error, a shortage of descriptors or memory included. With any usable
root the load succeeds (`Recorder::finish` in `report.rs`), and `crates/straumr-dial/src/tls/roots.rs` keeps that partial
store for the life of the policy. With no usable root, an earlier I/O error is the one reported and can hide the
shortage, so that `root_shortage` in `straumr-dial/src/tls.rs` does not see it. Let a proven shortage stop the load.
`straumr-pki` may not depend on `straumr-host`, where `exhausted` is, so the classifier has to move lower. An accessor on
`RootsError` for the I/O error that it chose would spare dial the reading of two shapes of sources.
