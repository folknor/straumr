# Proxies: discovery, routes, logins and tunnels

Work whose fix lands in `straumr-proxy`: which proxy a target gets from variables, desktops, systems and PAC scripts, and how a connection goes through it. Older entries are in `hygiene-edge.md`.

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

# Choosing a proxy

# What the desktop and the system say

# Scripts and search

## PXY-036 - The modules of discovery depend on each other in circles

*Design hunt, `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`.*

Move the POSIX projection beside the shared environment snapshot. Group native conversion separately from settings interpretation.

Group Board, admission, Flight and aside under work. Move network beside connector attempts. Separate tuning by the subsystem enforcing each limit, retaining compile-time cross-capacity assertions.

# Logins

# Connecting through a proxy

## PXY-065 - Errors know neither their stage nor their domain

*Design hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

`error.rs` houses the failures of settings helpers, files, PAC, dialing, handshakes and provider operations plus presentation. Split the payloads by producing domain. `connector/report.rs::selection_failure` can currently receive any Error and falls back to Internal. `route_failure` can return None for a long list of impossible stages. `http.rs::stage` defaults to Connector while `http_kind`, `http_error`, `Error::tls` and `Error::io_kind` project different parts of the same failure. Use stage-specific failure types feeding a public sum and a shared description of peer, step and cause. Keep distinct mappings to HTTP, I/O and diagnostics, which have different vocabularies. Preserve the opaque boundary for a provider's nested connection error and the explicit transport provenance from `proxy_tls::Wire`.
