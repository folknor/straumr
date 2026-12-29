# Benches, fuzzers, shared test crates, the gate and CI

Work on what builds, measures, fuzzes and checks the crates: `devtools/`, `brokkr.toml` and `brokkr.d/`, the scripts, the workflows, and the unpublished crates of test tools. Defects of these tools are in `bugs.md`; older entries are in `hygiene-tooling.md`.

These are the readings of hunters from the hygiene hunt and the design hunt of
2026-12-29. Nobody has verified them, and they may be wrong. They come from reading
the source, not from builds or runs. Where several hunters reported one mechanism,
the entry holds every account, also where they disagree. Each account says which
hunt and scope it is from and what its paths are relative to. "This scope" in an
account is what that hunter was given to read. How the build could hold a change in
place is said in the hygiene accounts.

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

# Fuzzers

## KIT-032 - The time limit of an input is checked only after it returns

*Hygiene hunt, `tooling`; paths relative to `devtools/`.*

Every mode of the engine times the target in one place, in `fuzz-engine/src/execution.rs`, and judges `INPUT_LIMIT` there, but only when the target returns. A stuck target never returns to the check, and the wrapper blocks reading stdout. Seed checks precede the timed loop. Stored inputs now stream through it. A supervisor must run outside the instrumented process to avoid racing coverage counters, and must confine termination to its own worker after brokkr has granted the lock. Use an injectable clock, an external watchdog that can stop and reap a wedged worker, and preserve the current input before work that might never return. Test a hung worker, slow seeds and timeout during initial replay. Keep the existing requirement of at least one mutation.
