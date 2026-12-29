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

## CERT-001 - Which extension this is and what can be done with it is decided in many places

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

* `oid.rs` gives identifiers names. In `extension.rs` each builder chooses its identifier and constructs an untyped value. In `cert/parse.rs` the accessors pass an OID and a decoder independently to `read_extension`. Nothing in that signature relates them. In `cert/parse/checked.rs`, `Contents::extension` pairs them again and decides how to retain the result. `check_tbs_for_signing` repeats the basic constraints and usage pairings for empty subjects. `cert/build.rs::check_extensions`, `csr.rs::requested_alt_names` and the SAN accessors separately identify the SAN codec.
* The strict dispatch and `mod.rs::CaRole::recognizes_critical` each enumerate the ten kinds the path code can process, both with a catch-all. They agree on the repertoire today. The latter also decides the eligible roles. `profile_tests::critical_certificate_extensions_by_role` exercises the latter table in isolation. A new decoder can compile without any role having considered it. A new role can compile without a decision for several extensions because of `matches!` and unconditional arms.
* Recognizing the identifier, understanding this particular value, and being able to act on it in this role are three different facts. Keep all three. A policy qualifier or SAN entry can change the second. A responder's no-check extension needs the exact NULL value. A constraint on an unsupported form still has a path action. A leaf can recognize critical name constraints and separately fail `tls/pki/verify.rs::check_leaf_profile` over their presence. None of these differences is drift.

Give certificate extensions a closed set of known kinds plus an explicit unknown carrying the original OID. Generate the mapping both ways from one declaration and check uniqueness at compile time. Associate each codec with its OID and output type. Inspection should request a codec, never supply the pair. Have strict decoding match the known kinds exhaustively, including an explicit choice for inspection-only and opaque values. Return a typed interpretation together with any incomplete processing. Let a separate exhaustive role function in PKI decide eligibility for each processable kind. A new kind should force a choice even if every role refuses it. Keep the original extension bytes for emission and CT reconstruction. A CRL entry, a CRL, a request and the two OCSP extension positions share list framing, each with its own vocabulary and handling of critical values.

## CERT-010 - A certificate that was read strictly is read again

Strict parsing seeds structural success. It still discards the decoded key and fields. Consider a borrowed strict view with a private constructor for consumers that need both. Keep partial inspection lazy, keep trust separate and measure retained space before caching decoded fields.

## CERT-012 - Issuer, subject and key are slices that can be swapped

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

Current representation: `build_tbs_raw` takes adjacent byte slices for issuer and subject, then SPKI and algorithm. `CertFields` exposes raw DER, TBS, signature, issuer, subject, SPKI and an independent `self_issued` bool. `Certificate::is_self_issued` recomputes the same byte equality.

Proposed contract: A named TBS input record, typed borrowed Name and SPKI elements, and a name pair with one exact self-issuance predicate. Keep platform name equivalence separate. Distinguish a located TLV from a validated Name. `issuer_der` and `subject_der` only locate fields.

## CERT-013 - An extension is a bare identifier, a flag and bytes

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

Current representation: Public `Extension { oid, critical, value }` serves both typed creation and raw passthrough. `extended_key_usage` takes bare OIDs despite `KeyPurpose`. Present KU and EKU can be constructed empty.

Proposed contract: Typed extension values with explicit criticality and a visibly raw extension route. Pass key purposes through both directions and require nonempty present values. Preserve caller-controlled opaque issuance covered by `cert/build/tests.rs::an_unreadable_extension_hides_nothing`.

## CERT-014 - Policy mappings and counters are pairs that can be swapped

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

Current representation: `policy_mappings` takes same-type pairs, inspection returns tuples, strict `Policies` retains tuples. `policy_constraints` and its accessor use adjacent optional integers.

Proposed contract: `PolicyMapping { issuer, subject }` with checked construction, plus named explicit-policy and mapping counters in a nonempty value. Convert to the path's existing `PolicyLimits` once. Distinguish a saturating interpreted count from the original wire integer.

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

`x509/cert/parse/checked.rs` uses `Vec<(PolicyOid, PolicyOid)>` for directional mappings. `Row::map` removes issuers and adds subjects simultaneously. Give each mapping named issuer and subject fields at decode time, with construction excluding anyPolicy on either side. Maintain simultaneous application even when the subject of one mapping names another issuer.

The same `PolicyLimits` means presence flags at a trust anchor and numeric skip counts in a certificate. Convert to `AnchorPolicyFlags` at admission. In `PolicyState` use an unbounded or finite counter with operations for advancing and tightening, with distinct fields for explicit policy, mapping and anyPolicy. The final explicit-policy step, the self-issued intermediate exception and an intermediate's own limits should remain visible. Keep path length separate since exhausting it rejects a descent, while a policy counter reaching zero changes a rule. The current `u32::MAX` sentinels work with the depth bound. The design issue is that all these values can be interchanged.

## CERT-015 - Ranges into a document are not tied to the document

Certificate clones share one immutable owner including both caches. The offset producer in `x509/signed.rs` still assumes a subslice by pointer subtraction and the projection methods accept independent DER. Bind projections to their owner and derive offsets from a reader. Share the issuer, validity and subject progression across TBS, inspection and OCSP field reading while preserving partial inspection and refusal order.

## CERT-019 - A certificate, a CRL or a response has no budget for its size

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**Whole-object resource limits.** `crl::Frame::read` collects and sorts an index for every revoked entry. `ocsp::Basic::read` collects every embedded certificate and response row, copying issuer hashes, and `named` and `signers` construct successive candidate vectors. `CertificationRequest::from_der` retains DER and copies the requested extension values. These public readers have no independent application-level total budget. Their memory use is tied to the supplied input and DER representation. This is finite work per document, with no evidence of a growing process cache. TLS peer limits do not describe standalone file or service use. Offer a shared parsing budget for bytes and repeated records, checked before decoding PEM or allocating indexes, with explicit profiles for large local CRLs. Keep offsets into immutable bytes where possible. Enforce with boundary tests and allocation counts for the public entry points. A caller that already acquired a Vec must also bound acquisition at its own I/O boundary.

## CERT-020 - Reading and relying on a certificate share modules and limits

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**Separate wire interpretation from reliance.** `cert.rs` currently owns TLS chain purpose, role-specific KU and EKU rules and exact-leaf anchor permission. `mod.rs` adds critical processing. `limits.rs` combines parser bounds with path depth, closures, comparisons, expansions and signature work. Move chain purpose, anchor exceptions, role profiles and search budgets to PKI. Keep extension meanings, declared CA status and parse bounds in X.509. Give platform and native paths the same chain-size contract. Retain the compile-time relationships in `tls/limits.rs`. Group the role checks so callers can see that `CaStatus::permits` includes usage for issuers while leaves and responders require a separate usage check.

## CERT-021 - The two directions of an extension live apart

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**Give each extension family both directions.** Move policy, usage and SAN codecs out of `cert/parse.rs` and `extension.rs` into family modules beside their value types. Move `GeneralNameForm` out of the subtree module. The current dependency runs from the extension builder into strict certificate decoding for SAN checks and from the CSR into certificate building for list admission and host conversion. Both should depend on shared name and extension code. Keep `Name` as the lossless RDN representation and `DistinguishedName` as a construction convenience.

# Issuing

## CERT-026 - A serial number, a validity or a CRL number that cannot be issued has the type of one that can

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

Current representation: `SerialNumber` covers wide external values and zero as well as positive issuable values. `CrlNumber::successor` can exceed the issuance bound. `Validity::new` can be reversed and `Time::from_unix` admits clock readings beyond encodable years.

Proposed contract: Refine once to an issuable serial, CRL number and ordered encodable validity at the issuance boundary. Retain the wider inspection and clock types. Certificate reading counts magnitude, issuance counts the sign pad, and CRL lookup must preserve external serials.

## CERT-027 - The issuing functions take booleans and long lists of arguments

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

Current representation: `issue_general`, `prepare_general`, CSR issuance and RSA conveniences take `is_ca`. `basic_constraints` adds an independent path length. `names_from_strings` takes a wildcard bool.

Proposed contract: A declared role of end entity or CA with optional path limit, excluding read-only `LegacyUnstated`. A host input mode distinguishes concrete hosts from certificate patterns. Group issuer, subject, key, validity, serial and extension plan in an issuance request.

## CERT-028 - A signed request is not separated from the decision to grant it

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

Current representation: `VerifiedRequest` proves possession. `prepare_from_csr` independently reads all requested SANs again and copies them with the whole subject.

Proposed contract: Keep the possession proof. Offer an explicit authorization step over the exact subject, key, ordered SANs and proposed role. Have issuance consume that reviewed selection. Keep ignoring unrelated requested extensions in this convenience path. Avoid implying that a self-signature grants a CA role.

## CERT-029 - Name constraints to issue are two lists that can be swapped

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

Current representation: `extension::name_constraints` takes two interchangeable SAN slices. The reader already knows `DnsSubtree`, `EmailSubtree`, `HostSubtree` and `IpSubtree`. The writer emits only full-width host masks.

Proposed contract: An issuance constraint set with named permitted and excluded lists and encodable subtree values. Support prefixes using `IpSubtree`. A URI constraint names a host. Empty DNS has meaning here. Keep invalid and unsupported observations in the read model. The mapped-address asymmetry is exercised in `extension/tests.rs` and `cert/parse/tests/constraints.rs`.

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

## CERT-045 - Which keys are prohibited as issuers on a path is reconstructed three times

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

`pki/issuers.rs` owns the exemption set and curve predicate. `search_anchors` combines them separately for discovery, the permitted route, direct pins, longer routes and the explanatory pass. `refused_issuer` reconstructs the completed path rule. `system/path.rs::refused_path` reconstructs it again with an index test for the peer and a fresh anchor hash per applicable issuer. They agree for the common roles inspected. The platform additionally handles separate chains with their own anchors. Rechecking a completed path is appropriate. The duplication is in deriving which roles and keys the check covers.

Have `IssuerPolicy` classify a key once and bind a policy to each anchor. The bound policy should answer for a typed issuer or pin and return the offending role. Discovery needs a projection of that same classification for paths whose anchor is still unknown. Keep the two reachability sets and the separate explanation pass. Replace `Route.explains` with an explicit search phase whose completion rules prevent an explanatory route from returning an accepted path. Preserve the issuer tests for order, work, exemptions and revocation priority.

## CERT-046 - Whether a leaf is trusted as itself is decided in many places

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

`TrustAnchor::issues()`, `LeafKind::ExactAnchor`, `platform_leaf(supplied: bool)`, `start(exact: bool)` and `anchor_allows_path(issues, exact_leaf)` express different parts of one relationship. Model the possible uses as issuing for a child, an exact self-issued leaf, or an exact externally issued pin. Construct these cases from the anchor and checked candidate. An exact self-issued leaf still needs its signature checked. An external pin has no issuer for OCSP. Neither consumes an issuer-policy exception. An externally issued certificate capable of issuing is admitted as an authority only. Keep the distinction between self-issued and self-signed.

`search_anchors` decides eligibility through the direct and pins iterators, `try_anchor` recomputes exactness, `start` combines it with issuance and leaf kind, `check_chosen` infers it from path length, `check_completed` reconstructs lack of an issuer and `refused_issuer` exempts the same case. `platform_leaf` uses prior local supply. The Windows and macOS selectors in `system/windows/decision.rs` and `system/macos/decision.rs` share `anchor_allows_path`, which alone does not capture the external-pin rule.

I found no demonstrated conflict on reachable supplied roots. `system/mod.rs::parse_extra` rejects a non-self-issued extra before these selectors run, and `system/path.rs::leads_to` checks the endpoints and uniqueness before replay. Make the grant-use constructor above the owner. Pass a checked path with its endpoints bound through the platform boundary. Preserve both the preflight test for local supply and the final check of the selected path.

## CERT-051 - Search, preparation and evaluation of a path are one piece

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

**Separate preparation, traversal and evaluation.** Put the presentation index and prepared candidates together. Give discovery and traversal ownership of ordering, cycles and explanation. Give the evaluator the anchor-use decision, prefix state, edge checks and closure. It should consume the same transitions for search and supplied-path replay. A replay needs no dummy empty root store for discovery. Return a verified leaf with its key and SAN view, which is what `VerifiedChain` actually contains. Keep the key tied to that leaf. Require a completed name check before returning a named-server result.

**Separate resources from search.** Currently the CRL store imports a name key from constraint evaluation, the root store imports a key from search, revocation depends on search's signature work, and name constraints mutate the whole search's comparison counter. Put prepared keys and name comparison in small shared modules. Put the per-judgement budget, caches and diagnostic trail behind narrow methods. Keep one budget across branches. Move the public OCSP checking implementation beside the X.509 OCSP types, taking shared evidence and policy primitives. Keep TLS-specific responder distrust, CRL coverage and error projection in PKI. Move platform path extraction to the system adapter so PKI need not accept `system::Server` directly.

# Names

# Stores and roots

# Verifiers of Windows and macOS

## CERT-082 - macOS does not say why a decision was left to it

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`macos_decide::may_supply_anchor` makes a successful settings lookup and every unexpected query failure the same false value. `anchors` silently skips both. A service or permission failure can thus emerge as a refusal with no evidence that a caller-supplied anchor could not be considered. `macos::without_the_name` similarly folds an absent exception blob, unfamiliar plist, additional fault and failed `SecTrustSetExceptions` into `None`. The caller receives the original name mismatch. A change to the undocumented layout can make a configured exemption stop working with no indication why. `recorded` even discards `Names::new` errors when refining an unknown issuer.

Keep the conservative decisions. Return distinct typed outcomes for settings present, absent and query failure, with domain and status. Record a bounded judgement detail for skipped extras and unavailable exception evidence. Distinguish failed evaluation from optional refinement. Extend the existing injected domain and verdict tests to check the details and preserve refusals on unfamiliar data. Only native CI can establish whether a new OS still supplies the expected layout.

## CERT-083 - An error of macOS loses its domain

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`macos::evaluate` retains only `CFErrorGetCode` and assumes the domain in `macos_decide::verdict`. Operational codes outside the fixed list and a missing error follow the generic certificate refusal path. The missing-error behavior has a test. The proxy Core Foundation adapter already declares `CFErrorGetDomain`. Keep domain and code together and distinguish an unknown platform failure from a recognized refusal. Test identical numbers from different domains and missing evidence. Whether a new status belongs to the operational set needs review.

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

macOS `Owned` represents strings, data, policies, dates, certificates, arrays and trust objects identically. Use typed owning and borrowed handles, including a borrow tied to the object containing it. Restrict raw conversions to the binding module. `evaluate` retains only `CFErrorGetCode`, so the subsequent classifier has no domain evidence. Preserve an error domain alongside the number before interpreting it as a Security status. This is a representation issue. I did not establish that a different domain occurs at runtime.

## CERT-084 - An intermediate that cannot be read is left out without a word, and its response too

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`windows::check` silently skips a malformed non-leaf and consequently never attaches its response. macOS skips an unreadable intermediate but passes responses for all sent positions. The statement in `docs/tls-trust.md` that both receive all responses is too broad for Windows. A null macOS certificate also carries no independent cause. Give the shared judgement a bounded detail for omitted positions and whether a response was handed over. Test the adapter decisions with a fake importer and update the guide. Keep the ability to use another issuer. Built-in searches already have `TlsCertificateRejected` with a search number, which these imports lack.

## CERT-087 - Two crates declare the same parts of Core Foundation

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`system/macos/binding.rs` and `straumr-proxy/src/system/cfnetwork.rs` both declare Core Foundation handles, release, string creation, type and collection access and UTF-8 value `0x0800_0100`. Put the common declarations and ownership rules in one macOS-only lower layer. Enforce with a dependency rule and a ban on duplicate extern declarations. Keep framework-specific policy in each adapter.

## CERT-091 - An answer of the system, a usable path and a verdict are close to one type

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

`AcceptedPath` already distinguishes whose trust was used. Its machine payload is `Vec<Vec<Vec<u8>>>`, and the supplied payload is a freely paired vector and anchor reference. It is possible to construct an empty outer set, an empty simple chain or an unrelated anchor. The useful invariants are enforced later by `judge_machine` and `leads_to`. The macOS test for `accepted` even classifies an empty path as machine trust before that later check.

Use a raw platform result and private constructors for a bounded, nonempty set of nonempty simple chains beginning at the peer leaf, or a single supplied path with the matching anchor and no repeats. Preserve the different repeat rules. Expose leaf, anchor and child/issuer iteration directly. Have `supplied_path` consume the checked supplied type. It currently depends on a comment for the preconditions behind indexing in `check_chosen`. Distinguish an extra that matches the leaf from an extra on which the OS actually relied. `Machine::supplied` answers the former before the OS is called. Windows requires an actual root relaxation and macOS checks the last certificate against the anchors actually offered. Those are different facts.

## CERT-093 - The exceptions of macOS are read as counts and optional flags

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

`macos::faults` reduces the exception list to counts, optional bytes, an optional boolean and two flags. `only_the_name` knows the entry count implied by keys read elsewhere. Decode recognized entries and account explicitly for unknown or wrongly typed ones in one place. Produce a checked name-only exception tied to the original blob and leaf for the retry. Keep evidence of an untrusted anchor available independently for diagnosis. The existing malformed-shape tests in `macos_decide.rs` should exercise the conversion as well as the verdict.

# The public suffix list
