# What an operator gets to see: events, levels, errors and Debug

Work on what the crates tell about themselves: which event is made and at which level, what it is about, what an error keeps of its cause, and what `Debug` shows of addresses, names and long lists. It touches every crate, and `straumr-diagnostics` above all. An error that says something untrue is in `bugs.md`.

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

# Levels

# What an event is about

## DIAG-007 - The numbers of connections, servers, sessions and judgements can be swapped

Judgement and search IDs, peer and staple positions, and configured CRL indices
are now distinct. Each trail owns its search context and attaches it to closed
detail variants before deduplicating. Session IDs now travel through both drivers and process ownership. Server and connection fields still
need distinct IDs in the event vocabulary.

## DIAG-026 - The model of events, their levels and their delivery are one module

*Design hunt, `shared`; paths are below `crates/`, with the prefix `straumr-` left out.*

**Make the event model a dependency leaf.** diagnostics/src/lib.rs mixes the family vocabulary, severity, global installation, feature selection and log adapter. Component files define payload fragments while subject.rs must know most of the event shapes again. Move events and their classification into component modules under a small model crate with no observer, logging, threads or child processes. Use a closed internal declaration per component and an open public boundary. Keep one outer Event for transport. Group TLS failure and judgement projections together. This also gives shared protocol values a home independent of the direction of logging dependencies. Today TLS derives an I/O error kind from a diagnostics type, and server reuses diagnostics types for its own listener API. Preserve those single decisions while removing the dependency on delivery machinery for pure classification.

# What an error keeps

# What Debug shows
