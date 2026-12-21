# Bugs found during the hygiene hunt

```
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
```

Filed from the nine hygiene-hunt reports. Every hunter read code only; nothing
was built or run, so none of these is confirmed by execution. Hygiene findings
are in `notes/hygiene.md`.

---

## BUG-003 - Tokio lacks a rejection count

Tokio now emits structured accept retry, rejection, connection failure, and
connection panic diagnostics. The Tokio public API still exposes no rejected
count.

## BUG-012 - `Limits` rustdoc cites a project-specific origin for its defaults

Reported by: server (bugs 11).

The doc cites "LexerSketch Studio's localhost server" as the origin of the
defaults, in a published crate; it will go stale. Reword to state the budgets
on their own merits.

## BUG-013 - The Windows blocking accept loop polls every 5 ms

The shared blocking listener waits for readiness and has an explicit wake
socket on Unix. Windows still polls on the shutdown condition variable at
5 ms intervals. A Windows readiness wait needs a wake mechanism compatible
with Winsock and with admission-slot release.

## BUG-025 - WPAD search can reach public suffixes the hand-written list misses

Reported by: proxy (1.4).

`pac/wpad.rs` `REGISTRY` is a hand list of second-level labels used by
`domains()`; straumr-tls ships the ICANN PSL (`is_public_suffix`,
`pub(crate)`), and proxy's `public-suffix` feature only forwards to tls and http.
`pc.foo.k12.ca.us` passes (`ca` not listed) so `http://wpad.ca.us/wpad.dat` is
fetched though `ca.us` is a public suffix; `pc.city.kawasaki.jp` tries
`wpad.city.kawasaki.jp` though `*.kawasaki.jp` is a PSL wildcard. This is the
WPAD hijack the comment says it prevents: whoever registers the name supplies
the PAC script. Fix: tls exports `is_public_suffix` (or `registrable_domain`) and
`domains()` stops at the first public-suffix parent; without the feature keep
the fallback or refuse above two labels. Enforcement: wpad imports the tls
function, `REGISTRY` deleted, a test that the two cases yield no candidate.
