# Certificates and trust

Work on what makes a certificate believed: reading and issuing X.509, validating paths, names, policies and revocation, installed roots, and the verifiers of Windows and macOS. Nearly all of it lands in `straumr-tls` below `x509/`, `tls/pki/`, `system/` and `roots`. Older entries are in `hygiene-tls.md` and `structural.md`.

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

# Reading X.509

# Issuing

# Signatures, OCSP and SCTs

# Path validation

## CERT-043 - A certificate, its place in the presentation and its place on the path are one number

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

`pki/search.rs` gives `Candidate.index: usize` at least four jobs. Zero selects handshake key policy, leaf extension rules and the terminal transition. Other numbers identify intermediate candidates in cycle checks and caches. Some are also positions the user can look up. In `check_chosen`, a certificate the platform added gets the invented number `sent.len() + height`. `verify_chosen` erases such numbers by range on the way out. Meanwhile `Staple.entry` can legitimately be a different peer position for the very same DER. `SignatureWork::authenticate_staple` adds another optional integer for an embedded responder.

* Give the pool a local `CandidateId`, with `Origin::Presented(FirstEntry)` or `Origin::Platform(PathPosition)`. A presentation owns its ordered entries and the mapping from DER to the first entry and all associated staples. Use distinct `EntryIndex` and `EmbeddedIndex` types. Convert to integers at the public and diagnostics boundaries.
* Make a prepared leaf own its `LeafKind` and admitted handshake key. Only a prepared intermediate goes into `PathState::descend`. Split `step` into extending a prefix and closing it with the leaf. Today `Ok(None)` means success at the leaf and `Ok(Some(...))` means more work. A closed path should be the only input to `check_completed`.
* Replace `Fault`'s two independently writable optional positions with an origin such as path, certificate or staple on certificate. Project the first presentation position and actual staple entry from that origin. Keep both public accessors in `tls/refusal.rs`. The distinction they expose is valuable.
* Replace `refused_issuer -> Option<Option<usize>>` with an optional offending issuer, including an explicit anchor case. Replace `check_completed`'s optional pair plus fault with separate edge and whole-path failures. Only the edge variant can enter the refused-edge cache. An anchor-dependent policy decision must stay out of that cache.

The cache keys should state the evidence each verdict depends on. A certificate signature uses child identity and issuer key identity. A rejected staple edge uses child and issuer certificate identity. An authenticated responder uses the staple entry, direct or embedded signer and issuer key within a fixed verification context. Preserve these different equivalence relations. Give the caches methods taking an edge or a signer candidate instead of independent IDs and objects. In particular `check_crl` currently takes the key and its digest separately, although `IssuerKey` already binds them.

## CERT-051 - Search, preparation and evaluation of a path are one piece

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

**Separate preparation, traversal and evaluation.** Put the presentation index and prepared candidates together. Give discovery and traversal ownership of ordering, cycles and explanation. Give the evaluator the anchor-use decision, prefix state, edge checks and closure. It should consume the same transitions for search and supplied-path replay. A replay needs no dummy empty root store for discovery. Return a verified leaf with its key and SAN view, which is what `VerifiedChain` actually contains. Keep the key tied to that leaf. Require a completed name check before returning a named-server result.

**Separate resources from search.** Currently the CRL store imports a name key from constraint evaluation, the root store imports a key from search, revocation depends on search's signature work, and name constraints mutate the whole search's comparison counter. Put prepared keys and name comparison in small shared modules. Put the per-judgement budget, caches and diagnostic trail behind narrow methods. Keep one budget across branches. Move the public OCSP checking implementation beside the X.509 OCSP types, taking shared evidence and policy primitives. Keep TLS-specific responder distrust, CRL coverage and error projection in PKI. Move platform path extraction to the system adapter so PKI need not accept `system::Server` directly.

# Names

# Stores and roots

# Verifiers of Windows and macOS

# The public suffix list
