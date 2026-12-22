# Findings from the error model review

Two readers reviewed the error model of the whole workspace independently, at
`41aa0df` and `1c01bab`. Everything here comes from reading unless an entry says
otherwise; nothing was run. "Both" means that both readers found it.

1. An entry is removed entirely when completely resolved. No historical record
   stays here.
2. Stable IDs never change and are never reused; removal leaves a gap.
3. An entry adjudicated against, or verified incorrect, owes comments at the code
   sites it names before it is removed, so the finding is not hunted again.
4. Once all findings are resolved, the file gets deleted.
5. Finding IDs are never written into the code or other documents.

Paths are relative to the crate's `src/` unless they name the crate.

---

## Faults

Behaviour, or a promise in the documentation, that is wrong whatever shape the
error types get.

Nothing is open here.

---

## Decisions

Changes to the model itself. They break public types, which is free only before the
first release. Each carries the readers' proposal. **Not to be worked before the
user has ruled on them.**

**ERR-40 - One rule for messages.** Some errors print their source and also return it,
so a chain is printed twice. straumr-http, straumr-proxy and straumr-ws are done.
Proposal: a full sentence about this layer, the cause only in `source()`.

**ERR-41 - `#[non_exhaustive]` where a set will grow.** Every error type of
straumr-http, straumr-proxy and straumr-ws has it. `Dispatch` can stay closed. Both. A compile-time check that every public error is
`Send` and `Sync` belongs to the same change.
