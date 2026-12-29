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

## CERT-002 - A list of extensions with two faults is refused for a different one when read and when built

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**Extensions.** In `cert/build.rs`, `check_extensions` collects distinct identifiers into a BTreeSet up to the first duplicate, then checks the length. Both issuance and CSR creation use it. In `extension.rs`, `Extensions::read_others` finishes each entry, checks for a duplicate and then charges the entry against the limit. The answers already differ. With 65 distinct entries and a repeat of the last one, creation reports Duplicate and reading stops at entry 65 with LimitExceeded. The case called `both` in `cert/build/tests.rs` explicitly requires the former. `structure_tests.rs` and `csr_requested_extensions_are_capped` agree through the first excess entry only. The builder also allocates a set proportional to the supplied list even though it will refuse any list above 64. The reader's early stop is valuable. Put admission of the next identifier in one bounded list type shared by the two paths. Decide explicitly whether the builder owes a search beyond the first excess entry. If retaining that diagnostic, keep the difference documented and tested separately. Test both paths at the limit, at one over and with a later duplicate. Keep the checks for malformed framing before duplicate detection.

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

Question: Does a duplicate extension take precedence over the count limit?

Sites and current answers: `cert/build.rs::check_extensions`, used by certificate and CSR creation, checks the whole slice for duplicates before checking length. `extension.rs::Extensions::read_others` checks duplicate then limit per entry. With 65 distinct OIDs followed by a repeat, issuance reports duplicate and reading stops at the 65th with the limit. The builder also grows a set beyond its stated limit.

Owner: One incremental extension list admission operation, checking duplicate then capacity on each insertion. Keep field-specific faults and the reader's cheap first entry.

## CERT-003 - A list of policies or mappings with two faults is refused for a different one when read and when built

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**Policies and mappings.** The other direction occurs in `extension::{certificate_policies,policy_mappings}` and `cert/parse.rs`. The builders check total length before inspecting entries. The parsers detect a duplicate policy or a forbidden mapping before checking the count of entries already read. With 257 entries and an initial duplicate policy, the builder reports the limit and the reader reports DuplicatePolicy. An initial mapping from anyPolicy gives the equivalent split. `check_mapping` already owns the content rule. Share ordered admission of policies and mappings too, including the precedence of count and content faults. Extend `../tls/pki/policy.rs::policy_extension_entry_caps` with mixed faults, keeping its independent DER construction. Neither discrepancy above changes the fact of refusal.

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

Question: Is a policy list too long or invalid?

Sites and current answers: `extension.rs::certificate_policies` checks length before duplicates. `cert/parse.rs::parse_certificate_policies` checks duplicates before capacity per item. A 257-entry list with a duplicate second item gets different errors. `policy_mappings` and `parse_policy_mappings` have the same split for an early mapping involving anyPolicy. The mapping rule itself already has one owner in `check_mapping`.

Owner: Checked policy collections with incremental admission and a nonempty finish. Preserve ordering and keep qualifier decoding separate. Use `ParseLimit::max` for the applicable collection.

## CERT-004 - Rules on basic constraints and policy constraints are written for each direction

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

Question: Can a path length accompany an end entity? Can both policy counters be missing?

Sites and current answers: `extension.rs::{basic_constraints,parse_ca_status}` repeat the first prohibition. `extension.rs::policy_constraints` and `cert/parse.rs::parse_policy_constraints` repeat the second. They agree.

Owner: Construct a declared basic constraint and a nonempty policy constraint value in both directions. Keep DER default and ordering checks in the reader.

## CERT-005 - The reader of key usage knows the defined bits separately

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

Question: Which usage bits exist?

Sites and current answers: `extension.rs::KeyUsageBit` assigns positions and `KeyUsageBits::from_bit` computes masks. `cert/parse.rs::parse_key_usage` separately knows two octets and exactly 0x80 in the second. They agree for the nine bits. Adding a named bit does not update the reader.

Owner: Derive the defined mask and maximum width from the bit declaration. Put canonical named-bit decoding beside encoding. Preserve distinct length, padding, empty and undefined-bit faults.

## CERT-006 - The limit on a list and the error for it are chosen separately

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**The cap and the error can be selected separately.** Both policy readers and both writers reach into `VERIFY_LIMITS.policy_entries` and separately name a ParseLimit. Extensions go through MAX_EXTENSIONS, SCTs through MAX_SCTS, and Display through `ParseLimit::max`. They agree today. Let the limit variant carry the comparison and produce its own error. A path rule can reserve direct reads of the underlying fields to limits and ParseLimit. Preserve independent tests for the advertised numbers.

## CERT-007 - The room reserved for extensions is a number in the decoder

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**A chosen allocation size.** `Extensions::read_others` reserves 16 additional entries as soon as a second is present. The first entry has separate storage. This sizing decision lives in a literal alongside decoding, outside the inventory in `limits.rs`. Put the reserve and its workload rationale there if retaining it, cap it by the remaining list allowance, and check literal capacity hints in the trust code with a narrow text rule. An allocation-count test can hold a chosen target. The best value needs measurement. I did not measure it.

## CERT-008 - Two dispatchers choose how to read a general name

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

`name_constraints.rs::GeneralNameForm` already gives tags a single definition. The next decision happens twice. `cert/parse.rs::parse_general_names` and `cert/parse/checked.rs::SubjectAltNames::add` both select the value parser for each form and classify the same four forms as unread. They agree. The CSR needs an ordered complete list and the path needs grouped borrowed values with a record of unprocessed forms. These outputs justify different consumers. They do not require two dispatchers. Signing also calls the directory parser again after `add` and allocates the grouped vectors to discard them.

Have `walk_general_names` yield a framed entry with a single fallible conversion to a borrowed decoded name, including a framed unsupported variant. Use separate collectors for CSR, path and signing. Keep selective inspection lazy. The five public form accessors validate the requested form, and `check_structure` deliberately asks only about DNS. Preserve the walk's deferred unsupported result so a later malformed entry is still reported. Keep subtree interpretation separate from SAN interpretation.

## CERT-009 - The last common name wins before anybody has decided that

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

`name.rs::read_subject` additionally chooses the last common name by overwriting an Option, while retaining every subject email. That choice is made before `tls/pki/name_constraints.rs` decides whether to consider a plausible legacy DNS common name on a leaf without SAN. A different attribute order can therefore change which value is considered. The public `Name::attributes` exposes all occurrences. This is a surprising projection, not a claim that TLS authenticates a common name. Retain the ordered occurrences and put the choice and a multiple-CN test at the fallback policy.

## CERT-010 - A certificate that was read strictly is read again

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**Repeated parsing despite a successful full read.** `Certificate::parse_der` discards the result of decode_checked and returns a new owned value with empty caches. A subsequent check_well_formed reads the structure again and field access starts inspection separately. The documented implication from a successful strict parse to a successful structural check allows seeding that success. Preserve distinct refusal order and partial inspection for other constructors. Enforce the implication with paired acceptance tests and a read counter. Measure retained space before keeping a full decoded view.

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

Current representation: `Certificate::from_der`, `parse_der`, `assembled` and `CertFields::into_certificate` all yield the same `Certificate`. Strict parsing drops its decoded key and fields. `check_well_formed` returns unit.

Proposed contract: Keep an owned inspection object. Expose borrowed structural and strictly decoded views with private constructors, retaining evidence and the decoded key where available. Keep verification and trust separate. Unsigned inspection, unsupported algorithms and lazy faults are useful.

## CERT-011 - The version of a certificate is a number with three meanings

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

Current representation: `Tbs`, inspection `Fields` and strict `Frame` carry human version numbers in a byte. `Tbs::read` translates wire integers, `split_at_extensions` compares 1 and 3, `CaStatus::unstated` compares 3 and `build_tbs_raw` writes 2.

Proposed contract: A certificate version enum owns wire spelling, unique-ID and extension eligibility and the unstated CA interpretation. These answers agree today. Keep the separate OCSP tolerance for explicitly written v1.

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

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**Cached ranges and their owner.** `signed::place` takes two unrelated slices, computes an offset by pointer subtraction and treats empty parts specially. KeptSignature::within and the inspection Fields methods then accept another slice. Correct pairing rests on call sites. `cert.rs` derives Clone over a Vec and a separately cached Arc of inspection data, so clones copy the bytes and may share offsets. Today equal immutable bytes make this work. The OnceLock initializers in `cert/parse/inspection.rs` go from extensions to subject to dates to issuer without an apparent reverse call, I/O or callback. Put immutable bytes and caches behind one shared owner and produce ranges through an offset-aware reader. Restrict projection to that owner. Test clones before and after inspection, cached failures and concurrent access. Tests alone cannot prove arbitrary slice provenance.

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**Share field interpretation across storage strategies.** Keep the cheap partial inspection index and borrowed strict path. Factor the common issuer, validity and subject progression used by `Tbs::validity`, `inspection::Fields` and `subject_and_key_bits` into operations over located elements. Today asking `Tbs` for validity also validates the issuer. Make prerequisites explicit and preserve error order. Keep subject extraction and ordering checks as extra strict work. Bind retained ranges to their backing document inside one private owner. `signed::place` assumes provenance by pointer subtraction, and `within` accepts a fresh unrelated slice. A typed range alone cannot prove the backing allocation. Share the immutable owned document and caches across clones as the CRL already shares `Listed`.

## CERT-016 - The widths of a serial number are written several times

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**Serial widths.** `cert/parse.rs::Tbs::serial` checks 20 magnitude bytes. `serial.rs` repeats 20 in storage, initialization and fits_integer. `fault.rs` spells out 20 octets and 159 bits. The sign pad makes the issuance rule deliberately different. Use a format constant for the INTEGER width, name the magnitude bound separately and derive the inline capacity. Check the two diagnostic strings against the values and preserve boundary fixtures with and without a sign pad, zero and wide external numbers. Keep protocol constants distinct from trust tuning.

## CERT-017 - Ranges of nonces and dates are stated in several places

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**Nonce lengths and time boundaries.** OCSP has one set of direction-specific nonce constants and derives RANDOM_NONCE_LEN from the request minimum. `fault.rs` and API prose repeat the ranges. `ocsp/tests/nonce.rs` provides independent boundary examples. Check the messages against the constants and keep external-format examples independent. In `time.rs` the 1950-2049 encoding window and the two-digit pivot in from_repr express inverse rules, while year 9999 appears in construction, encoding and LAST_UTC_SECOND. Keep the calendar conversion in straumr-base, derive the pivot from the window, and test first and last seconds on each side and agreement with LAST_UTC_SECOND. These are format constraints. The different inclusive certificate and CRL ends and exclusive OCSP nextUpdate are intentional and already use Window.

## CERT-018 - Time::utc panics on a date that is none

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**Panicking date convenience.** `Time::utc` is public and calls expect on `utc_checked`. Its panic is documented. A runtime date from configuration can therefore panic through a normal-looking constructor. I saw no DER path using that shortcut. Use one fallible public calendar constructor and keep an asserting helper for known fixture dates. A visibility rule and invalid-date tests enforce the boundary. The expects for already validated entries and names have different preconditions.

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

## CERT-022 - Every CRL begins with number 1

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**CRL numbering.** `CrlBuilder::new` starts every list at 1. Its documentation asks the caller to substitute the issuer's persisted counter. Rebuilding twice with defaults produces the same number, and `builder_emits_crl_number` pins that default. No builder can infer the previous number from the issuer's Name. Require a number at creation, or take a number allocated by an issuer-owned sequence. The signature can enforce explicit supply. Only the owner of durable issuer state can enforce monotonicity across restarts and concurrent issuers. Test that owner with a restart and concurrent allocations.

**Impossible builder states.** The only writes to `CrlBuilder.crl_number` are Some at construction and Some at replacement. The raw encoder's None input is exercised in `crl/tests.rs` for an algorithm mismatch. Similarly `next_update` becomes None only in the test-only `undated`. Make both production builder fields required and isolate deliberate omissions in test fixture construction. Preserve optional fields in the reader where absence is real. Types enforce this. The algorithm mismatch test's comment also says ECDSA inside, while the actual pair is SHA256_WITH_RSA inside and SHA1_WITH_RSA outside. Name the pair in the fixture or assert it by decoding both identifiers. Prose alone has no mechanical guarantee.

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

Current representation: `CrlBuilder` has optional next update and number, though public construction supplies both and starts every list at 1. `CrlReason` includes a value barred by `in_complete_crl`.

Proposed contract: Require an explicit starting or supplied number and a complete-list reason on the production builder. Retain optional and fallible number inspection on received lists. Put intentionally incomplete fixture construction in test support. A number type cannot ensure persistence across issuances.

## CERT-023 - A signed document is put together by hand in several places, and a CRL prepared twice

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**Two routes into CRL preparation.** `CrlBuilder::sign` and `prepare` each construct the algorithm identifier and independently pass the same six arguments to `encode_tbs_cert_list`. They agree now. Use `self.prepare(signer.algorithm())` from sign, as `OcspResponseBuilder::sign` does. Keep the one-step versus two-phase tests in `crl/tests.rs`. Restrict production calls to the raw encoder to prepare. More generally the signed sequence of TBS, algorithm and BIT STRING is assembled by hand in `PreparedCertificate::finish`, `PreparedCrl::finish`, `csr::sign` and `PreparedOcsp::assemble`. The reader already has `signed::Envelope`. Give it the matching writer for the common fields, leaving the optional certificates and OCSP wrapper outside. Enforce with a single writer and independent encoding fixtures.

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

`CrlBuilder::sign` and `prepare` independently select every input to `encode_tbs_cert_list`, currently identically. The encoder owns the actual encoding rules. Route local signing through preparation as `OcspResponseBuilder::sign` and `Certificate::issue_from_csr` do. Store the typed signing algorithm on all three prepared objects. A prepared object's local signing method can compare it to the signer before using the caller's RNG. Today `CertSigner::sign_with_rng` accepts any bytes and `finish` gets unrelated signature bytes. External assembly should remain explicit about what it proves. A nonempty signature is no evidence of the signer's identity.

## CERT-024 - Which randomness signs a document is chosen in many places

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**The RNG choice is spread across convenience APIs.** `CertSigner::sign` selects OsRng. Certificate issuance, CRL signing and OCSP signing reach it implicitly. An injected source is possible via prepare, sign_with_rng and finish. That route makes the caller keep the algorithm and signer paired, as the warning on sign_with_rng acknowledges. CSR creation already offers both routes. In `identity.rs` the P-384 path relies on ECDSA drawing nothing during signing, while the ML-DSA path manually carries the supplied RNG through preparation and signing. Give prepared documents a common local signing operation taking the signer and RNG, checking the prepared algorithm, with the system source selected only at the convenience boundary. Keep external finish available. Enforce with a caller-supplied failing source and a mismatched-algorithm test for each document kind. Preserve deterministic ECDSA's zero draws. An algorithm match alone cannot prove key identity.

## CERT-025 - What a signing key signs with is stated apart from what it does

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

`signer.rs::CertSigner::algorithm` advertises PKCS#1 with `HashId::Sha256` for RSA. `sign_with_rng` separately instantiates `sign_pkcs1v15_with_rng::<Sha256, _>`. They agree. The PSS case already carries its digest and ECDSA delegates to the same `CurveId::natural_hash` through crypto's `sign_natural`. Use one bound signing operation that can describe itself and execute with `with_digest!`. Retain the narrower set of algorithms available for issuance. The registry knows verification operations that have no local signer.

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

`CertSigner::algorithm` and `sign_with_rng` also separately choose SHA-256 for ordinary RSA. Bind the advertised algorithm to the implementation in one signing profile and keep independent signature verification tests. No disagreement observed today.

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

## CERT-030 - The loopback certificate spells its address twice

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**Loopback identity has two address spellings.** Both constructors derive the common name from Ipv4Addr::LOCALHOST. `loopback_extensions` starts its SAN inputs with the string `127.0.0.1`. They agree. Construct one loopback profile with the typed address and derive the textual name from it. Assert both the decoded CN and IP SAN for both algorithms, with and without extra names. Keep independent expected addresses in tests.

## CERT-031 - The list of names for a certificate is copied and scanned

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**Repeated host processing.** `cert/build.rs::names_from_strings` scans all previous normalized names for every new name. `identity.rs` first copies the slice of extra names into another vector to prepend loopback. Neither the extension count nor the number of certificates limits the number of names inside one SAN. Accept an iterator and use a membership index alongside the ordered output for large lists. Test normalized duplicates, order and wildcard handling. A caller assembling very large orders needs a total name or byte budget. A test can enforce that budget, while performance claims require measurement.

# Signatures, OCSP and SCTs

## CERT-032 - Admission by policy and verification of a signature are sequenced in several places, and one loses the stage

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

`pki/verify.rs::verify_cert_against_issuer` and `x509/signed.rs::Evidence::verify_with_policy` both gate then verify and distinguish refusal before verification from failed verification. They agree on that order and share the actual registry policy. The former preserves `SignatureRefusal` while the latter converts it to X.509 error. `revocation::check_revocation` performs the gate separately so it can skip lists before charging for signature work. Give signed evidence a typed policy admission result which can be verified later. Let each consumer map the error and choose when to charge.

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

`signed.rs::Evidence::verify_with_policy` and `tls/pki/verify.rs::verify_cert_against_issuer` both sequence policy admission then verification and classify the stage that failed. The second uses `CertFields::verify_signature_with` after the strict reader has unpacked the signature into three fields. CRL path processing splits the same sequence between `tls/pki/revocation.rs::check_revocation` and `tls/pki/search.rs` for accounting and memoization. The actual policy and cryptographic checks already have common owners. Keep the ability to charge only for the work performed.

The outcomes differ. PKI keeps `SignatureFault::Refused` distinct from `Invalid`. `Evidence` distinguishes `Unverified::Unchecked` and `Failed`, then `From<Unverified> for Error` erases the stage for certificate and CRL callers. The same `UnsupportedAlgorithm` can mean either stage. OCSP retains invalid signature separately but maps disallowed key and disallowed algorithm to one `SignaturePolicy`. Give evidence a policy admission operation producing an admitted verification with a typed refusal on failure. Execution can be charged or memoized by the caller and return a typed failure. Use that result for public policy-aware methods too. Most faults here already have structured causes. The loss happens in conversion.

## CERT-033 - The platform path and the registry disagree about SHAKE signatures with a PSS key

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

A real difference is recorded by `system/path.rs::shake_signatures_count_under_a_plain_rsa_key_alone`. `refused_signature` separately resolves, tests PSS parameters, obtains an operation and checks policy. It requires explicit parameters for a PSS-only key where the built-in policy in the test allows SHAKE with an unrestricted PSS key. It also treats a missing operation as unsupported, while `SignaturePolicy::check_chain_signature` can leave an incompatible namesake to actual verification. The platform relies on verification performed elsewhere. Give the registry explicit modes for local verification and assessing an already verified link. Keep the stricter platform behavior explicit and covered. Simply replacing the platform function with the local precheck would lose a distinction.

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`system/path.rs::Parts` walks the certificate fields independently of the full X.509 reader, including version, unique IDs, extensions and the two algorithm fields. That selective reading is deliberate. The OS can accept a certificate whose unrelated fields the full reader declines. `refused_signature` also reassembles policy from registry resolution, key restrictions, operation and check. The test `shake_signatures_count_under_a_plain_rsa_key_alone` records a concrete difference from `SignaturePolicy::check_chain_signature` under a deliberately extended test policy. This does not establish that the default profile reaches the difference. Give the registry an explicit mode for a platform-verified signature where no later signature operation will decide compatibility. Share field location with the X.509 reader without forcing full validation. Use paired fixtures to pin both common outcomes and the deliberate exceptions.

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

`src/system/path.rs::refused_signature` calls `resolve`, checks the restriction of an RSA-PSS key itself, derives an operation and calls the policy. Compare `src/signature_registry/resolve.rs::resolve`, `algorithm.rs`'s operation/key matching and `SignaturePolicy::check_chain_signature` in `mod.rs`. The local check requires explicit PSS parameters for every PSS-only key. The registry knows that the two SHAKE identifiers carry none and fit an unrestricted PSS key. Both sides check ordinary PSS parameters with the same restriction primitive.

They **disagree**. The test `shake_signatures_count_under_a_plain_rsa_key_alone` explicitly expects registry success and platform-path `UnsupportedAlgorithm` under a policy permitting SHAKE. This is a deliberate divergence pinned by a test. It is also a second definition of the relation. `ClientConfig`'s trust check requires `has_public_chains()`, which compares for equality with modern chain permissions, and modern excludes SHAKE. Thus the test's opt-in policy cannot reach this route through normal configuration. With the public profile the distinction is unsupported versus disallowed if such a pair reaches the check. I found no evidence of a successful handshake changing today.

Give the registry an operation to resolve a **definite** issuer and identifier, with an explicit failure for a mismatched key. Share resolution, parameter restrictions and policy classification. A blind substitution of `check_chain_signature` would lose a distinction. That function can leave a namesake with the wrong kind of key for subsequent mathematical verification. The machine-path code relies on the OS for that verification. If a stricter platform rule is intended, make it a named policy on the resolved operation and document its independent rationale in code. Keep the two SHAKE cases as tests of that decision.

## CERT-034 - Which OCSP signer may speak and when the search stops is decided in two loops

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

**OCSP has repeated plumbing and deliberately different verdicts.** `search::stapled_on` and `platform_staples::StapleChecks::of` both enumerate optional buffers, clone and parse them and retain the entry with its result. `revocation::check_pair` and `check_staple` share authentication but implement signer traversal, exhaustion and final status handling separately. The path version has memoization, distrust and responder CRLs, and preserves a responder refusal over later errors. The platform can report inconclusive evidence and defer to the OS. Put entry decoding and candidate iteration behind one API with explicit mode-specific decisions. Use a table of repeated entries, multiple signers, unreadable responses, unknown status and exhausted allowance to check both common and intentionally different results. `platform_staples::of_check` maps SignatureLimit to Algorithm even though its caller handles that case first and returns. That arm is unreachable through its present caller. Return a typed terminal-or-skipped outcome from the conversion and test that exhaustion cannot be labeled an algorithm failure.

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

`OcspResponse::check_pair` and `revocation::check_staple` each enumerate signers, check issuer usage, authenticate, stop on success or exhaustion, choose an error and then check status. They share cryptographic checks. They differ on names available, local distrust and responder CRLs, cache use and which error survives. The former retains the last ordinary failure, the latter preserves a responder refusal over a later generic failure. `check_for_cert_with_options`, `issuer_usage` and `system/path.rs::Parts::usage_for` independently know which issuer key family needs usage read. They agree today.

Put candidate iteration, charging, signer-role requirements and failure selection in one OCSP evaluator. Pass the available names and a local responder-policy hook that runs before accepting a candidate. Leave strict TLS status interpretation in PKI and the platform veto in `platform_staples.rs`. A machine-trusted path reports an unusable response as skipped, whereas a locally judged path requires a good response. Both reject authenticated revocation and stop on work exhaustion. Do not collapse these contracts. `check_with_allowance` and `SignatureWork::charge` can share a signature counter with different lifetimes.

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

`tls/pki/revocation.rs::OcspResponse::check_pair` and `check_staple` each run the candidate loop, select issuer usage by `Option::is_some`, stop on success or exhausted work, and retain a failure. Both use `signers`, `issuer_usage`, `authenticate` and `checked_status`. The path loop additionally prefers a local responder refusal over later failures. It applies distrust and CRL policy before accepting a candidate. Standalone and platform checks allow both name encodings and return the authenticated signer. The path has exact linking and a search memo. These differences have reasons.

Put traversal and termination in one OCSP verifier. Pass a named candidate enum for issuer or embedded delegate, a source of acceptable names, a work provider and a post-authentication judgement that can continue the search. Model terminal exhaustion separately from candidate refusal. Keep issuer usage outside the key memo and local checks inside candidate selection. Applying those checks only to the first authenticated responder would change the answer. Leave platform handling of inconclusive status and the path's requirement for good status with their respective callers.

## CERT-035 - What identifies the target of an OCSP response is put together in several places

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

The same selection is made by `ocsp.rs::CertId::new` for both builders, `find_response_for` for inspection, and the inputs to `checked_status` from `tls/pki/revocation.rs::{check_pair,check_staple}`. `CertId::to_der` and `rows_about` independently hash and pair the inputs. They agree on the leaf's issuer Name TLV, the issuer's original public key bits and the leaf serial. The comments on `Pair::spki` and `IssuerView::spki` say the CertID hashes the encoded SPKI. The code extracts the bits first. CT really does hash the whole SPKI. Keep the issuer's own subject separately for responder identification because the two name encodings can differ.

Introduce a borrowed OCSP target with named, distinct byte types and one operation deriving a hashed identifier. Let a builder own a copy when needed. Reuse the derivation in the per-hash lookup cache. Keep unknown algorithms inspectable without making them eligible for matching. Preserve `ocsp/tests.rs::issuer_name_hash_is_over_full_name_tlv` and `the_certificate_says_what_its_issuer_is_called` as independent checks.

## CERT-036 - The issuer for OCSP is a set of fields that can be changed one by one

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

`revocation::Pair` exposes two name slices, an SPKI slice, a key, usage and serial as writable siblings. The name on the child and the subject on the issuer can differ in encoding. `check_pair` supplies both to signer selection, the subject to delegation checks and the child's issuer to status matching. `IssuerView` is a second arrangement of much of this evidence. Make a borrowed target with serial and encoded issuer name, and a signing authority with subject, encoded SPKI, admitted key and usage evidence. Derive both from an edge, a platform projection or the explicit public issuer-info constructor.

`Pair::of` uses `KeyUsage::Absent` both when the caller has undertaken the check and when a certificate really lacks an extension. The full-certificate overload later patches the field for ML-DSA. Express caller-established usage separately from usage read from a certificate. Give direct signing and delegation named variants instead of passing `candidate.is_some()` as a role. Keep the public issuer-info contract explicit about who establishes the issuer relationship.

## CERT-037 - The rows, nonces and ages of OCSP are loose values

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

Current representation: OCSP row hashes are two vectors beside an OID. `responder_id_by_key` is a bool. Request, response and expected nonces are slices. `max_age` is optional seconds.

Proposed contract: A wire CertID, a responder naming enum, request and response nonce types with respective 32-128 and 1-128 byte ranges, and an explicit missing-next-update age policy. Let a request supply the binding directly. Preserve the exclusive stated end and inclusive fallback ceiling in `check_current`.

## CERT-038 - A checked OCSP answer can be changed, and the first of several rows is not what was checked

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

Current representation: `VerifiedStaple` has public writable fields. `OcspCertStatus` also describes unverified rows. `find_response_for` returns the first match while `checked_status` reduces all matches.

Proposed contract: Private authenticated outcome with accessors for status and signer. Expose matching rows as an iterator for inspection. Preserve all-row evaluation for verification. Equal-weight failures or differing revocation details currently keep the first even though the outcome class is order independent. Specify that distinction.

## CERT-039 - Reading, building and judging OCSP share a module

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**Separate OCSP wire data, construction and judgement.** `ocsp.rs` currently spans DER, mutable builders, freshness, matching, nonce binding, signer discovery and error classification. Public checking methods are implemented in `tls/pki/revocation.rs` alongside path-specific work. Move the reusable verifier with its public methods, candidate selection and authenticated outcome into an OCSP verification module. Leave trust-store checks, path work and platform reporting in adapters. Keep CRL framing and entry indexing together but separate issuance. Preserve the serial index's lexicographic order. `SortedSerial` sorts by a padded head then magnitude while `lists` searches by magnitude alone. They agree because the prefix ordering is monotonic. Encapsulate construction and lookup in one index with that invariant.

## CERT-040 - An SCT consists of plain numbers and bytes

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

Current representation: `Sct` carries milliseconds as u64, hash and signature bytes independently, log identity as a 32-byte array. `signed_data` uses optional SPKI to select the meaning of another slice.

Proposed contract: Log ID, millisecond timestamp and a CT signature scheme retaining unknown wire pairs. Use an entry enum for complete certificate or precertificate with issuer SPKI and TBS. Distinguish a TLS list from the OCTET STRING around it.

## CERT-041 - A list of SCTs loses its bound when it leaves the parser

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**Standalone SCT collection.** `parse_sct_list` and `serialize_sct_list` enforce MAX_SCTS. `verify_standalone_scts` takes any slice of ListedSct and its documentation relies on the parser's bound. Callers can combine parsed lists. `check_all` reserves one result per supplied item and scans prior successful log IDs, and verification searches the supplied trusted logs. Make a bounded parsed list the input for single-list verification, or require an explicit aggregate allowance for multiple lists. Preserve the separate operation of uniting successful log IDs across sources. Test a combined collection above the per-list cap and duplicate logs across lists.

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

Current representation: `parse_sct_list` yields a vector, `verify_standalone_scts` accepts any slice, and `CheckedScts` has two independently mutable vectors.

Proposed contract: A bounded list with checked construction and borrowed iteration. Keep successful distinct log IDs private and tied to results. The parser's count guarantee currently ends at the vector boundary. Preserve the rule that only a valid result reserves a log ID.

## CERT-042 - An algorithm identifier can lack the parameters that it needs

*Design hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

And `SignatureAlgorithmIdentifier::from_oid` can represent bare PSS while DER reading requires parameters and `resolve` declines the bare form. Separate a raw algorithm name from a parameter-checked signature identifier. Store a checked PSS variant carrying its parameters instead of rejoining an arbitrary OID and `SignatureParams` through `from_parts`. Keep the raw OID available even when interpretation fails.

# Path validation

## CERT-043 - A certificate, its place in the presentation and its place on the path are one number

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

`pki/search.rs` gives `Candidate.index: usize` at least four jobs. Zero selects handshake key policy, leaf extension rules and the terminal transition. Other numbers identify intermediate candidates in cycle checks and caches. Some are also positions the user can look up. In `check_chosen`, a certificate the platform added gets the invented number `sent.len() + height`. `verify_chosen` erases such numbers by range on the way out. Meanwhile `Staple.entry` can legitimately be a different peer position for the very same DER. `SignatureWork::authenticate_staple` adds another optional integer for an embedded responder.

* Give the pool a local `CandidateId`, with `Origin::Presented(FirstEntry)` or `Origin::Platform(PathPosition)`. A presentation owns its ordered entries and the mapping from DER to the first entry and all associated staples. Use distinct `EntryIndex` and `EmbeddedIndex` types. Convert to integers at the public and diagnostics boundaries.
* Make a prepared leaf own its `LeafKind` and admitted handshake key. Only a prepared intermediate goes into `PathState::descend`. Split `step` into extending a prefix and closing it with the leaf. Today `Ok(None)` means success at the leaf and `Ok(Some(...))` means more work. A closed path should be the only input to `check_completed`.
* Replace `Fault`'s two independently writable optional positions with an origin such as path, certificate or staple on certificate. Project the first presentation position and actual staple entry from that origin. Keep both public accessors in `tls/refusal.rs`. The distinction they expose is valuable.
* Replace `refused_issuer -> Option<Option<usize>>` with an optional offending issuer, including an explicit anchor case. Replace `check_completed`'s optional pair plus fault with separate edge and whole-path failures. Only the edge variant can enter the refused-edge cache. An anchor-dependent policy decision must stay out of that cache.

The cache keys should state the evidence each verdict depends on. A certificate signature uses child identity and issuer key identity. A rejected staple edge uses child and issuer certificate identity. An authenticated responder uses the staple entry, direct or embedded signer and issuer key within a fixed verification context. Preserve these different equivalence relations. Give the caches methods taking an edge or a signer candidate instead of independent IDs and objects. In particular `check_crl` currently takes the key and its digest separately, although `IssuerKey` already binds them.

## CERT-044 - Which presented entries count as evidence is worked out in several places

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

`build_path` deduplicates admitted certificates, `stapled_on` rescans the presentation for every candidate, `check_chosen` searches for the first occurrence, and `system/staples.rs::position` and `judge` independently find the first and all equal entries. `StapleChecks::of` parses by entry while `stapled_on` parses by matching DER. They agree on first position and retaining later staples. The presentation index proposed above should own both queries. Make it impossible to attach an unrelated slice via `Verifier::with_staples`. Today length is only debug-asserted in the search path and zip silently takes the shorter side. Preserve sparse evidence and lazy parsing where possible.

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

* `src/system/staples.rs::position` finds the first identical DER for `path::about`, Windows `Path::position` and `staples::judge`. The latter then finds every occurrence for its OCSP responses.
* `src/tls/pki/search.rs::check_chosen` independently finds the first occurrence and manufactures a local number for certificates the peer omitted. `build_path` retains the first copy when building candidates. `stapled_on` zips the original entries with their staples and selects every equal DER. `src/tls/pki/platform_staples.rs::StapleChecks::of/check` instead builds a sparse list and looks up each entry again.

The first-occurrence and all-responses rules agree. One shared view of the presented chain should provide `first_sent` and `occurrences` with each entry's optional staple. Keep the first certificate position distinct from the particular response position all the way to `Fault::stapled`. Leave response evaluation separate. Machine trust has a revocation veto and reports inconclusive evidence, while supplied trust requires the built-in checks. The tests in `system/tests/stapling.rs` and `supplied_roots.rs` exercise that distinction. A view would also avoid preparing a pair and decoding its issuer key for every sent child when the only response belongs to another child.

## CERT-045 - Which keys are prohibited as issuers on a path is reconstructed three times

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

`pki/issuers.rs` owns the exemption set and curve predicate. `search_anchors` combines them separately for discovery, the permitted route, direct pins, longer routes and the explanatory pass. `refused_issuer` reconstructs the completed path rule. `system/path.rs::refused_path` reconstructs it again with an index test for the peer and a fresh anchor hash per applicable issuer. They agree for the common roles inspected. The platform additionally handles separate chains with their own anchors. Rechecking a completed path is appropriate. The duplication is in deriving which roles and keys the check covers.

Have `IssuerPolicy` classify a key once and bind a policy to each anchor. The bound policy should answer for a typed issuer or pin and return the offending role. Discovery needs a projection of that same classification for paths whose anchor is still unknown. Keep the two reachability sets and the separate explanation pass. Replace `Route.explains` with an explicit search phase whose completion rules prevent an explanatory route from returning an accepted path. Preserve the issuer tests for order, work, exemptions and revocation priority.

## CERT-046 - Whether a leaf is trusted as itself is decided in many places

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

`TrustAnchor::issues()`, `LeafKind::ExactAnchor`, `platform_leaf(supplied: bool)`, `start(exact: bool)` and `anchor_allows_path(issues, exact_leaf)` express different parts of one relationship. Model the possible uses as issuing for a child, an exact self-issued leaf, or an exact externally issued pin. Construct these cases from the anchor and checked candidate. An exact self-issued leaf still needs its signature checked. An external pin has no issuer for OCSP. Neither consumes an issuer-policy exception. An externally issued certificate capable of issuing is admitted as an authority only. Keep the distinction between self-issued and self-signed.

`search_anchors` decides eligibility through the direct and pins iterators, `try_anchor` recomputes exactness, `start` combines it with issuance and leaf kind, `check_chosen` infers it from path length, `check_completed` reconstructs lack of an issuer and `refused_issuer` exempts the same case. `platform_leaf` uses prior local supply. The Windows and macOS selectors in `system/decide.rs` and `system/macos_decide.rs` share `anchor_allows_path`, which alone does not capture the external-pin rule.

I found no demonstrated conflict on reachable supplied roots. `system/mod.rs::parse_extra` rejects a non-self-issued extra before these selectors run, and `system/path.rs::leads_to` checks the endpoints and uniqueness before replay. Make the grant-use constructor above the owner. Pass a checked path with its endpoints bound through the platform boundary. Preserve both the preflight test for local supply and the final check of the selected path.

## CERT-047 - The limits on a collection of certificates are applied in several ways, and by the platforms after copying

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

`pki/mod.rs::check_chain_size`, `system/path.rs::check_path_size` and the streaming entry loop in `tls/codec/certificate.rs` share constants but implement the count boundary separately. The system loop repeats the individual and total byte checks. They agree on inclusive maxima. They differ in failure precedence when an early oversized entry and excess count coexist. The slice checks count first, the loops encounter the entry first. Platform paths include the anchor in the outer check and replay checks the portion below it again. The codec also has wire framing and its own message cap.

Give `VerifyLimits` a collection meter with typed causes and an explicit precedence contract. Leave nonemptiness, wire framing, choice of collection and position attribution at each boundary. Preserve checks before copying and before platform work. Similarly express path depth once as space for intermediates plus the reserved leaf. `walk` tests prospective intermediate count and `check_chosen` tests final length. They agree today.

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

`src/tls/pki/mod.rs::check_chain_size/check_certificate_size` and `src/system/path.rs::check_path_size` implement count, individual length and aggregate length with the same limits. They differ in precedence. The former checks total count first. The latter interleaves count and size, so an oversized first element in an over-count collection wins there. This is a difference in fault selection, with different possible position evidence. It does not imply the same collection should be used everywhere.

Put the check and precedence in a PKI limits function over an exact count and an iterator with a way to attach position evidence. Keep the input choices explicit. `Server::of` bounds the peer pool, machine paths include every simple chain together, supplied paths include the anchor, and `check_chosen` checks the portion below it or the exact pin. These are legitimate separate checks. Preserve `system_counts_all_simple_chains_together`. Both native adapters currently copy all selected DER before the local path limit runs. A bounded collector at `macos::evaluated` and Windows `Path::certificates` could check borrowed lengths before copying, while retaining the intended error precedence.

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`system/windows.rs::Path::certificates` materializes all simple chains and copies each DER. `report` copies the last certificate even before the verdict and `position` copies another to locate a refusal. `system/macos.rs::evaluated` collects every certificate before returning. Only then does `system/path.rs::check_path_size` enforce count, per-certificate and aggregate limits. The earlier `Server::of` bounds the peer's input only. The OS can add certificates. The current limits therefore bound what gets judged, with no corresponding bound on the Rust copies made to get there.

Use a shared checked path collector that charges counts and lengths before reserving or copying, across all simple chains. Compare borrowed encodings where only identity or position is needed. Share the numerical checks with `tls/pki/mod.rs::check_chain_size`, keeping separate allowances, position mapping and error precedence. The peer count is checked up front while the platform loop can return a size error before reaching the count limit. Feed a mock collector oversized lengths and multiple chains and assert which copies were attempted. The existing `system_counts_all_simple_chains_together` checks the finished path.

## CERT-048 - Severity, probing and the choice of the final error restate one ranking

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

`CertificateReason::severity`, `is_path_fault` and the explicit list before the self-signature probe in `search_anchors` encode the same ranking boundary. The list currently equals the reasons ranked below SelfSigned. `Work::refuse`, the explanatory-pass guard and `check_staples` apply additional rules about limits and revocation. `Fault::remember` keeps the first tie. Give a search failure accumulator an exhaustive rank and operations for ordinary, explanatory and final diagnostic evidence. Derive probe eligibility from rank. Keep stopping separate from ranking. In particular an explanatory limit can end work without replacing an existing path fault. Replace wildcard defaults in severity, certificate attribution and the built-in alert map in `tls/refusal.rs` with exhaustive projections so new reasons demand an answer. Platform alert overrides remain independent.

## CERT-049 - How a policy row advances is decided twice

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

`policy::Row::advance` and `Row::survives` independently decide the effect of an effective anyPolicy and otherwise use `matched`. They agree. Return one transition view, unchanged or matching iterator, which an intermediate materializes and a leaf probes for nonemptiness. Keep the independent tree implementation in tests as an oracle.

## CERT-050 - Verification for an offline caller goes through the handshake

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

**Move verification inward.** `pki/verify.rs` imports `tls::conn::peer::{Trust, verify_client}`, `search.rs` imports the handshake's trust view, and the handshake imports the search engine. Standalone client verification therefore goes out to the handshake and straight back into PKI. Standalone server verification uses a local closure while handshake server verification owns CRL parsing, path checking, name checking and deferred CRL refusal. Move the borrowed trust view and both verification entry points into PKI. Represent the request as client, server path only, or server with a reference identity and explicit name requirement. Adapt `PeerCertificates` at the boundary instead of carrying `peer_is_server`, optional name and `name_exempt` independently. Keep clock sampling, callbacks, proof of possession and final role-specific diagnostics in the handshake. Preserve the order of path, name and unreadable-stapled-CRL failures.

## CERT-051 - Search, preparation and evaluation of a path are one piece

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

**Separate preparation, traversal and evaluation.** Put the presentation index and prepared candidates together. Give discovery and traversal ownership of ordering, cycles and explanation. Give the evaluator the anchor-use decision, prefix state, edge checks and closure. It should consume the same transitions for search and supplied-path replay. A replay needs no dummy empty root store for discovery. Return a verified leaf with its key and SAN view, which is what `VerifiedChain` actually contains. Keep the key tied to that leaf. Require a completed name check before returning a named-server result.

**Separate resources from search.** Currently the CRL store imports a name key from constraint evaluation, the root store imports a key from search, revocation depends on search's signature work, and name constraints mutate the whole search's comparison counter. Put prepared keys and name comparison in small shared modules. Put the per-judgement budget, caches and diagnostic trail behind narrow methods. Keep one budget across branches. Move the public OCSP checking implementation beside the X.509 OCSP types, taking shared evidence and policy primitives. Keep TLS-specific responder distrust, CRL coverage and error projection in PKI. Move platform path extraction to the system adapter so PKI need not accept `system::Server` directly.

## CERT-052 - The search has settings that can have only one value

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

**The search carries a partial settings object with only one possible value.** In `search.rs`, the only initialization of `Work::limits` is `&VERIFY_LIMITS` in `Work::new`. There is no other assignment, including in tests. Expansion, closure, comparison and depth checks go through that field. `SignatureWork::new`, `mod.rs` and the standalone OCSP allowance go straight to the constant. They agree today. Changing the reference would tune only part of a verification. Remove the field and read the one fixed policy consistently. Put the operations that spend work on the budget type, including the comparison arithmetic now in `name_constraints::check_names`. Keep the counters private and have the build reject a second settings field. Use real boundary tests for the shipped policy. There is no need for an application override to test these counters.

## CERT-053 - Signature allowances are counted twice

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

**Two signature counters.** `revocation::check_with_allowance` and `search::SignatureWork::charge` each implement initial allowance, checked subtraction and exhaustion. `platform_staples::StapleChecks::check` maps every charge error to SignatureLimit on the assumption that it is the only one possible. Standalone and path checks need different lifetimes for the allowance. They can own the same small counter type with a single exhaustion error. Require it at the charge boundary and test the last allowed and first refused charges in all three modes. Keep the path's shared allowance across kinds of signature.

## CERT-054 - The offline and the live policy treat contradictory settings differently

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

**Offline and live policy construction disagree about contradictory settings.** `verify::CertificatePolicy::new` selects modern signatures and the default issuer rule. Its two setters replace fields independently and always succeed. In `src/tls/policy.rs`, `Requested::resolved_issuers` derives a refusal rule when chain signatures exclude P-256 and rejects an explicit incompatible issuer rule. The offline API can represent that combination without warning. This is a difference in configuration feedback, not evidence that a signature check is skipped. Move resolution into a shared constructor for the pair, preserve the distinction between default and explicit, and require the resolved pair in `Trust`. Table-test both setter orders and both entry points, including an empty private set. Keep the ability to ask an offline policy about an empty store, which the integration tests use.

## CERT-055 - Two empty issuer policies are not equal

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

**Equivalent issuer policies have different identities.** `issuers.rs` collects an empty private list as `P256::Private(empty)`. It and `Refused` agree in `restricts`, `refuses_p256_always` and `permits_p256_below`, but derived equality and Debug distinguish them. Canonicalize the empty set at construction and assert equality and decisions. The default change mentioned in the type documentation and `docs/tls-trust.md` is a maintenance decision, with the date repeated in both. Neither is a clock switch. Keep the timetable in one guide and test effective defaults across profiles. `search::Verifier::new` for tests explicitly pins acceptance even in tests described as unrelated to issuer policy. Use the default there or name acceptance in fixtures that depend on it. A test comparing the ordinary fixture with production defaults can hold that distinction.

## CERT-056 - The empty name has an owner that one check does not use

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

**A format constant already has an owner.** `name_constraints::enforce_constraints_on_cert` compares the subject with `[0x30, 0]`. `src/x509/name.rs` defines `EMPTY_NAME`, visible through `crate::x509` and used by strict decoding. They agree. Use that constant or a subject method and flag literal empty-name comparisons in production. The numeric declaration lint cannot see this expression.

## CERT-057 - An expired certificate and one that is not valid yet are the same answer

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

`CertificateReason::Expired` covers both ends of validity. A caller deciding whether to renew or investigate the clock cannot distinguish them. Expose a validity verdict at the validity owner, with an unspecified time failure for platforms lacking detail. Keep alert selection separate.

## CERT-058 - Undetermined revocation loses why each list was skipped

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

`RevocationUndetermined` loses the reasons each list was skipped unless a diagnostics observer was enabled. Retain a bounded typed summary of the reasons when no list vouches. `From<SignatureRefusal> for CrlRejection` also merges a disallowed key into a disallowed algorithm. Make the loss explicit or retain both. Preserve the separate result for no coverage requested.

## CERT-059 - A stapled CRL carries the errors of a root store

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

`CertificateReason::StapledCrl(StoreError)` can contain an anchor error although `StapledCrl::from_der` produces only the CRL variant. Carry `CrlError` directly and map into the store error at store boundaries. `rule::named` is a useful redacted diagnostic projection, but its string fields should never become the API for branching on a malformed certificate. The nested X.509 errors already serve that purpose.

# Names

## CERT-060 - A server name that cannot be used is refused without a reason

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

`ReferenceName::parse` returns `Option` and `tls/config.rs` reports `InvalidServerName`. Give parsing a small error enum distinguishing conversion or DNS validation failure, empty name where detectable and ambiguous address spelling. Preserve opaque `DnsName` and the strict IP branch. Do not echo identity strings in errors.

## CERT-061 - The alphabet and the root dot of a host are written in several ways

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

**Name preparation is distributed.** `src/ident.rs` encodes the ASCII alphabet negatively in `DENIED` and positively in `is_plain_host`. The exhaustive ASCII test checks the reference parser against another positive spelling. `strip_trailing_dot` preserves the bare root, while `looks_like_ip_literal` and `has_empty_dns_label` use a direct strip. The parser already strips before calling the numeric classifier. The predicates have distinct contracts, including different treatment of edge hyphens and label lengths. Name the common alphabet and root-dot operation, expose separately typed normalized references and comparable ASCII labels, and extend the exhaustive test across the shared alphabet with explicit exceptions for grammar and the root. Keep the original input checks for empty labels.

## CERT-062 - Accounting and evaluation of name constraints choose the names separately

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

**Constraint accounting and evaluation independently choose the names.** `check_names` counts the subject allowance, SANs and fallback mail addresses. `enforce_constraints_on_cert` independently selects fallback mail, CN and directory names. It calls the server-leaf flag `is_leaf`, though client leaves do not get this rule. `cn_is_plausible_dns_name` calls this "CN fallback" even though authentication only uses SANs. Give both operations one prepared view with an explicit role and a documented conservative cost. Test charged counts and selected forms for server and client leaves with and without SAN and subject mail. Preserve the conservative charge. In `uri_names_host`, `uri_in_subtree` and `uri_excluded_hit` the two interpretations of an authority are independently enumerated and reparsed per subtree. Prepare the pair once and express the required all/any decisions over that pair. Existing ambiguous-authority cases can enforce both decisions.

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

`check_names` manually lists five subtree vectors and repeats the subject-email fallback from `enforce_constraints_on_cert`. The latter separately lists each form in excluded and permitted evaluation. `x509/name_constraints.rs` owns the form set and subtree decoding, and `SubjectAltNames::add` owns SAN projection. The five supported forms agree today. The charge is deliberately coarse, including a subject allowance. Give the projected names and subtree collections their own cost methods and require an exhaustive decision per `GeneralNameForm` for supported comparison or unsupported-form intersection. Preserve per-CA permitted sets, excluded precedence and the conservative accounting contract.

`uri_names_host`, `uri_in_subtree` and `uri_excluded_hit` independently request both readings of a backslash and reparse per base. They agree on the readings. Construct a checked pair of hosts once when URI constraints apply. Require both for permission and either for exclusion. Likewise parse a constrained mailbox once. The preflight splits at the first at-sign and rules out another, while `email_in_subtree` splits at the last. They agree after preflight. The constraint grammar in `EmailSubtree::from` is a different input language.

## CERT-063 - A leading wildcard is recognised in two places

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

`identity::dns_names_match` and the excluded-DNS closure recognize a leading wildcard separately. They agree on its spelling. Put the split and single root-dot normalization on a borrowed presented DNS pattern. Keep the one-label and public-suffix rules in service matching, conservative overlap in exclusion, and the SAN-less CN fallback solely in constraints. `permitted_cn_does_not_authenticate_a_host` captures the distinction.

## CERT-064 - A directory name is walked by two pieces of code

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

**Directory names are walked twice by different code.** `src/x509/name.rs::walk` and `name_constraints::dn_rdns` both traverse the sequence, sets and attribute pairs. The latter returns Option, retains raw encodings for unknown values, and feeds both directory comparison and the CRL issuer key. The two jobs need different treatment of unknowns. Share a borrowed framing iterator retaining raw attribute bytes and typed read errors. Keep strict validation, normalization, and the distinct permitted/excluded outcomes at their respective consumers. Test agreement on framing, unknown values and multi-valued RDNs. Keep the raw DER linking of path subjects separate from CRL name preparation.

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

`x509/name.rs::walk` and `name_constraints::dn_rdns` both walk a sequence of sets of attributes. The former uses `read_set_of` and validates attribute values. The latter reads SET TLVs directly and can represent undecodable values. These are different strengths of decoding. Share a borrowed structural iterator behind `Name::rdns` and expose checked `NameAttribute` views where available. Retain indeterminate comparison for failed preparation and oversized RDNs. Replace the easily inverted `fail_closed` boolean with a three-way relation of definitely within, outside or indeterminate, interpreted by permitted or excluded use. Keep exact DER issuer linkage, normalized CRL lookup and directory prefix matching distinct.

# Stores and roots

## CERT-065 - A CRL that can never be used is taken without a word

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

**CRL admission and usability have separate answers even for facts already known.** `crls.rs` admits a parsed list. `src/x509/crl.rs` retains a fallible number and provides a fallible algorithm accessor. `revocation::check_revocation` only reports an absent or invalid number or unreadable algorithm when a matching issuer is checked. `src/tls/identity.rs::ServerIdentity::stapled_crl` checks size, parsing and next update, so a dated list missing its number can be configured and later skipped. The API documents deferred checks. Give operators a checked configuration path that reports these static facts at load with list ordinal and typed reason. Keep issuer key, policy and time checks at verification. Preserve the existing coverage and revocation semantics, including undated lists that can revoke. Never quietly drop an unusable list on import. Share a classification type between import, the staple builder and verification. Test each static condition through all three, including stores containing a usable companion.

*Hygiene hunt, `x509`; paths relative to `crates/straumr-tls/src/x509/`.*

**Delayed CRL number error.** The type comment on CertificateRevocationList promises all of it is checked when made. `read_crl_extensions` deliberately stores a bad number as an inner Result. Construction can succeed and `crl_number()` fail later. Explain the distinction on the type and constructor, and expose a checked admission operation for callers that need a usable numbered list at configuration time. Test malformed, missing and valid numbers through inspection and store admission separately. Preserve the inspection use case. OCSP's noncritical nonce has a similar deferred result, explicitly documented at its reader.

## CERT-066 - A question whether a certificate is distrusted cannot fail

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

**A distrust query loses whether it could answer.** `store::RootCertStore::is_distrusted` documents and tests false for malformed input. With an empty list it does no decoding, otherwise `is_ok_and` discards the decoder error. A caller inspecting a collection cannot distinguish unreadable from checked and unlisted. Take an already decoded object or return a fallible answer with consistent decoding regardless of store contents. Test malformed input in both states. The verifier itself uses the fallible decoding path.

## CERT-067 - Hashes of certificates, keys and encodings are one type, and a root is admitted by convention

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

`roots.rs` already defines ordered, copyable `CertSha256` and `SpkiSha256`. `IssuerPolicy::only_private_p256` and both public distrust setters immediately discard those types. `TrustAnchor.cert_sha256`, both distrust sets, `Anchors.by_fingerprint`, the imposed-constraints callback, `P256::Private`, `Candidate.fingerprint`, `IssuerId::Anchor` and the signature caches accept interchangeable arrays. The alias `Fingerprint` changes none of that.

Carry the two public types through the stores and policy. Add a private `KeyId` computed only by `IssuerKey::new` from the re-encoded public key. A certificate hash identifies the grant. A hash of the received SPKI identifies an encoding. A key ID allows sharing signature work. The distinction is visible in `check_distrust_spki`, which checks both EC point encodings, and in `distrust_ec_key_in_either_point_encoding`. Keep the original SPKI for OCSP. Bind the certificate hash to the bytes at admission so `TrustAnchor::new` never has to take a caller's word for the pairing under a debug assertion. Preserve the store's pre-decode duplicate lookup.

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

The existing `CertSha256` and `SpkiSha256` end too soon. `tls/pki/store.rs` immediately unwraps them into two sets of identical arrays. `TrustAnchor::new` takes the parsed cert and a separately supplied array with a debug assertion. `imposed_names`, `system/path.rs` and the issuer exemption lookup all take raw hashes. Keep the two types through storage and lookup, and bind the once-computed certificate fingerprint to its DER before the fast duplicate lookup. Preserve the optimization of skipping key decoding on a hit.

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

**Root admission and indexing rely on conventions.** `TrustAnchor::new` takes a parsed certificate and an independent digest, checking agreement only in a debug assertion. `admit` probes `grant_again` and then `add_anchor` probes again on a miss. `grant_again` receives one bit about imposed constraints and relies on limited grants for a fingerprint all meaning the same thing. Today's bundle lookup is by fingerprint. Encode that single mapping at the owner, carry bytes and fingerprint together from lookup through decode, and separate vacant insertion from merging. Check permutations of duplicate, limited and unrestricted grants, retaining the existing strict-read count test. `add_der` explicitly suppresses a lint to take ownership solely to mirror the CRL API, though only CRLs keep the buffer. A borrowed root input would also remove caller copies. The signature enforces that change.

## CERT-068 - What a grant of a root allows is a boolean, and each way in decides on limits itself

*Design hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/`, with `pki/` for `tls/pki/`.*

A related issue in `store.rs` is `grant_again(fingerprint, limited: bool)`. An unrestricted grant removes an imposed restriction, a limited grant never narrows an unrestricted grant, and a second limited grant leaves the first in place without comparing the two. The boolean loses what was granted. Represent the grant as unrestricted or carrying the imposed constraints. If limited grants are unique per fingerprint by construction, encode their source and verify that invariant. Otherwise define the result of two different limited grants explicitly. There is no evidence here that today's root inputs supply conflicting sets. Preserve the separate constraints in the certificate itself and the copy-on-write behavior tested in `an_imposed_constraint_holds_until_the_root_is_granted_without`.

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

`roots.rs::add_bundle` and `roots/native.rs::add_file` explicitly pass `imposed_names` to `RootCertStore::admit`. Manual DER and PEM admission in `tls/pki/store.rs` pass a closure returning none. `roots.rs::add_all_pem` goes through manual DER. `system/mod.rs::parse_extra` constructs an anchor directly and the built-in backend inserts it with `add_anchor`. The choices agree by source today. The fingerprint rule itself already has one owner. The scattered decision is which admissions invoke it. The tests for an installed constrained root and for adding one by hand demonstrate why this matters. A second grant can remove a limit without increasing the store's length.

Require a grant origin at admission, with one exhaustive projection to imposed constraints. Keep the extra root's self-issued check and retain the store's single merge rule in `grant_again`. An admission result such as `Inserted`, `AlreadyGranted` or `Relaxed` would let reports distinguish a change of authority from a duplicate. Today a caller inspecting only `loaded` cannot tell. The closure API also admits hypothetical different nonempty constraints for one fingerprint while the merge only distinguishes presence. The actual single table avoids this ambiguity today.

## CERT-069 - The indexes of the stores keep to different rules

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

**Indexes have different consistency conventions.** `store.rs` groups anchors and both indexes under one Arc, but `anchors_with_subject` silently drops an invalid index via `filter_map`. `crls.rs` has two independently copy-on-write Arcs, with `push` updating the issuer index before appending the record. `retain` already builds a replacement before swapping. No concurrent writer or observed broken index was found. Group the CRL records and index under one private owner and give both stores one insertion operation each. Check index completeness, membership and order against a linear model after clone, add, duplicate and retain. Do not turn an internal lookup inconsistency into an ordinary unknown issuer without any diagnostic.

## CERT-070 - A CRL store that is refreshed grows without a bound

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

**Refresh has no retention policy of its own.** `CrlStore` explicitly has no cap. Same DER is deduplicated, successive versions of a list accumulate until the application calls `retain`. Every lookup considers the configured lists for that issuer. The signature budget does not limit stored bytes or the number of entries considered before a signature is attempted. Root additions, distrust sets and private anchor sets likewise grow with distinct application inputs. These are application-owned collections. A peer's single CRL is a separate borrowed overlay. For refreshers provide a checked snapshot replacement with submitted count and byte limits, explicit coverage review and retention of the previous snapshot on failure. Test repeated refresh, refusal and clone isolation. The library cannot infer safe retirement from age or a supplied CRL number alone.

## CERT-071 - The public report of installed roots hides whether the load worked

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

In `roots.rs`, `NativeRoots::usable` is private, `outcome` is private and `into_result` is crate-only. Both reporting methods return the report even on failure. A consumer of `add_native_roots_from`, the explicit path API recommended to privileged programs, cannot ask whether the load met the same rule as `native()`. A file containing only an already installed certificate and an empty default directory can both yield zero additions, no skips and no source error. The former succeeds and the latter fails. A nonempty old store proves nothing about this load. The tests for an already installed root and an empty directory can tell because they have private access.

Give callers a checked result carrying the report on both branches and the accepted count including duplicates, as `PemRoots` already does. Make ignoring the result conspicuous with `must_use`. Have all entry points use the same decision. Exercise duplicate-only, empty, mixed and rolled-back loads in an external API test. On rollback clear the accepted state or keep it explicitly separate from committed results. Today `fail` resets `loaded` and leaves `usable` set when an earlier file worked. Only the ordering in `outcome` keeps the error dominant.

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

`NativeRoots` exposes mutable loaded count, sources, skips and optional source error, while `usable` and `outcome` are private. A successful duplicate-only load and an unusable load can both report zero new roots. For example, take the same file with one good certificate and one broken block, then replace the good certificate with unrelated text after that broken block. With the good certificate already in the store, the same path, loaded count, skipped block and source error can be observed in both cases. Only the private usability bit differs. Also, the rollback closure clears loaded and can leave usable set, relying on error precedence.

Return a public typed outcome with the report. Distinguish a committed load with accepted and inserted counts, no usable entries, and a named-source rollback. Keep attempted paths and skips on failure, separate from the path-free error. Let `SystemTrust::built_in` move out skips on success instead of cloning the entire list before consuming the report. Retain the distinction between optional discovery in `configured` and explicitly requested native trust. The rollback and duplicate tests in `roots/native/tests.rs` are good starting cases for the public view.

## CERT-072 - A load of roots does not say which source failed

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`roots/native.rs::load_sources` knows the path, the source setting and often a block number. On failure `RootsError::Unreadable` keeps only the setting and I/O error. With three explicit directories the caller cannot tell which one failed. `NativeRoots::outcome` chooses one reason, preferring I/O, and drops even the setting for `Unusable`. `SkipReason::TooLarge` names neither the applicable limit nor the observed size. `SystemTrust::built_in` clones the whole skip list before checking success and discards it on error. The ordinary constructors and `configured()` leave no way to inspect the original load afterward. Repeating a load can read different files.

Keep a structured source identifier, directory ordinal, block position, limit and the report on errors. Make the decision borrow the report so success can move the skips into `SystemTrust`. Test a failure in the second directory after a successful bundle, and both size limits. Preserve the original I/O cause and assert that ordinary formatting identifies the source without quoting private path components.

## CERT-073 - Counts alone hide a partial load and a rollback

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`native::load` reports the same `TlsInstalledRootsSkipped { count }` for a completed load with one bad block and a load aborted by one missing file. The count excludes otherwise usable entries discarded on rollback. The tests in `roots/native/tests.rs::aborted_load_reports_all_skips_once` pin that meaning. A readable but unusable explicitly chosen file can be masked by one good default directory. The first readable default bundle ends the file search even when it contributes nothing. These are actual selection rules. A caller asking only for `configured()` may see success and one warning with no indication of which source contributed trust.

Give each load a bounded summary with outcome, source class, usable count and skip categories. Allow an explicit source to be required to supply a usable certificate. Keep the present aggregate rule available by name. Test a malformed explicit file with a usable directory and two readable default bundles where only the second has a usable certificate. Check event contents with `straumr_test_support::observed`.

## CERT-074 - Refused bundled roots are told once and then forgotten

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`RootCertStore::mozilla` records the skipped count only in the thread initializing its `OnceLock`. If nobody listens then, later calls cannot recover it from the cache. `add_webpki_roots` returns details but emits no such event. The first-call rule is documented and the current expected refusal list is empty. Cache the immutable report with the store, expose it separately and keep the warning once per initialization. Test with the existing synthetic bad bundle. Include `TlsBundledRootsSkipped` and `TlsKeyLogFailed` in the process diagnostics guide alongside the installed-root and key-log enablement events. A documentation check can compare event names with the guide.

## CERT-075 - When and from where roots are read depends on who asks

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`Sources::resolve` correctly owns both variables, independent fallback, empty values and separator-only directory lists. `Sources::from_env` reads them afresh on each load. Relative paths remain relative through metadata, open, directory enumeration and later child opens. `RootCertStore::configured` also depends on the unified feature set. `straumr-http/src/tls.rs` defaults to loading on the first TLS request, shares a success across clones and retries a failure on the next connection. Its `check()` skips files. `TlsPolicy::configured()` and `preload()` already provide eager alternatives. `straumr-proxy/src/connector.rs::shared_system` keeps the first successful file-based system trust for the process.

An installation error can first surface long after construction. Different clients can use different snapshots of the same deployment. The docs explicitly warn that even programs with raised privileges honor the two variables. Make a resolved source plan a public startup input with explicit choices for defaults, disabled sources and supplied paths. Currently `None` selects defaults and only directories have an explicit off setting, so a directories-only load cannot disable Unix bundle search through the public override API. Resolve relative paths against one supplied base or require absolute paths. Make refresh and lazy retry explicit. Share a single in-flight result where process-wide sharing is promised. Restrict environment reads to the adapter with textlint, test with injected lookups and a synthetic base, and use synchronized loaders to check concurrent success and failure. Whether the parent environment is trusted needs a deployment decision.

## CERT-076 - The places of installed roots are flags that can contradict each other

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`roots/native.rs` equates all Unix targets with the same ten bundle paths and four directories. Missing defaults disappear silently. A Unix image with a different layout gets `NotInstalled` if none exist, including when native roots are required alongside compiled roots. A machine with only an unrelated readable default may instead get a partial set. On non-Unix with no overrides `add_if_expected` skips the source, whereas an explicit native load fails. On macOS file loading ignores keychain changes. These differences are documented in part. The directory name filter also ignores ordinary PEM names, non-UTF-8 names and CRL names. Only explicitly selected directories get a no-hash warning.

Represent search order, source origin and whether a source is required together. Today `first_file_only` also decides whether a file error aborts, `explicit_dirs` controls both failure and reporting, and one `env` bit describes both lists even if only one was overridden. Replace the independent booleans with source variants. Expose a dry inspection of the plan. Test the actual ordered defaults as a reviewed fixture, as well as absence, unreadable candidates, empty directories and non-Unix behavior. The current known-location test checks emptiness only. Real installation coverage still needs representative host images.

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

`roots/native.rs::Sources` combines two vectors with `first_file_only`, `explicit_dirs` and `env`. The first flag determines both when to stop and whether read failure aborts. The environment bit is set even when all paths are defaults. A file choice of usual candidates or one named file, and a directory choice of usual locations or a named list, each carrying its origin, would make the invalid combinations disappear. Derive `RootSetting` from that choice. Preserve the distinction between no override and an explicitly empty directory list. The first **readable** usual file ends the search even when it contains no usable certificate.

## CERT-077 - The limits on root files do not bound a load

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`load_sources` collects every directory entry into a full path before filtering and sorting. It retains every skip, copies the path for each failed PEM block and accumulates distinct anchors across every file. Repeated directories repeat all work and reporting. The 16 MiB and 1 MiB caps bound individual reads only. Even one bundle with many refused blocks repeats a long path many times. `SystemTrust::built_in` additionally clones those skips. The comment rejecting a directory cap explains why silently dropping excess roots would be wrong.

Filter while enumerating, still propagating every iteration error. Share source paths, count all failures and retain bounded samples. Give the whole transaction limits for entries examined, bytes, roots and retained detail in `x509/limits.rs`. Reject and roll back on exhaustion. Test at and beyond each limit with small injected budgets, including irrelevant names, repeated directories and a listing that fails midway. Extend the existing trust limits lint and evidence table.

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

The installed-root reader bounds bytes per file but collects every directory entry into a vector before filtering hash names. Filter successful entries as they arrive, preserving enumeration errors and sorting the retained names. This reduces memory for unrelated entries without changing which files are tried or how a named-directory error rolls back the load.

## CERT-078 - A root file can be exchanged for one that blocks

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`read_root_file` checks metadata before opening and again on the handle. Its comment acknowledges that a FIFO substituted between the two can still block open indefinitely. A stalled filesystem can also hold up the entire load. The key-log opener already uses nonblocking open on Unix. Use a root-specific open adapter that preserves legitimate hashed symlinks, checks the handle and can be substituted in tests. Exercise a changed file type with a bounded test harness. A byte limit cannot enforce host filesystem latency. Bound outstanding blocking work at the driver.

## CERT-079 - Two loops read the certificates of a PEM text

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`roots.rs::add_all_pem` and `roots/native.rs::add_file` both find certificate blocks, number only those blocks, decode them and record each refusal. The first retains the first other-label error when there is no certificate and converts decode errors to store errors. The second filters other labels up front, distinguishes lossy text and reports PEM errors directly. Explicit additions and installed grants also have deliberately different name constraints. Extract one indexed certificate iterator with an explicit no-certificate summary. Leave grant policy and reporting at the boundary. Run the same mixed, cut, trusted, duplicate and unrelated-block fixtures through both, checking common positions and intentional differences.

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

`roots.rs::add_all_pem` and `roots/native.rs::add_file` independently select certificate blocks, count only those, advance the index even on decode failure and continue after a refusal. They agree. Both use the crypto PEM parser. Factor the certificate-only numbered results out once, retaining the first other-block explanation for manual input. Native input still needs path attribution, binary detection, lossy text recovery and a distinct PEM cause. Manual input still grants manual trust. Share the enumeration without routing installed certificates through the manual API.

## CERT-080 - Selection, decoding and granting of roots are one piece

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

Split root discovery, input decoding and store grants. Put the transaction and report finalization together. Keep `roots.rs` focused on source selection and public entry points. Split the Unix private-file opener out of `tls/keylog.rs` alongside Windows. Keep record rendering, writer recovery and filesystem policy independently testable.

# Verifiers of Windows and macOS

## CERT-081 - Extra roots are kept and converted differently by each backend

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`system/mod.rs::built_in` parses each extra and `RootCertStore::add_anchor` deduplicates it. `platform_extras` collects every occurrence in a vector. `Machine::supplied` scans it and both platform adapters rebuild native certificates on each handshake. macOS can repeat three settings queries per duplicate. No total count or byte budget applies to this caller-supplied iterator.

Build one bounded, indexed, deduplicated collection for all backends. Continue to evaluate changing OS trust settings per handshake. Test repeated roots, a failing native conversion and resource limits through injectable conversions. Keep independent native ownership per call wherever the platform requires it.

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

## CERT-085 - Every backend spells out the alerts again

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`system/decide.rs::refusal` and `macos_decide.rs::refusal` restate many default reason-to-alert choices from `tls/refusal.rs`. Windows wrong purpose deliberately uses UnsupportedCertificate where the built-in default is BadCertificate. Other exceptions include Windows validity nesting and macOS generic not-trusted. Use the common default for ordinary mappings and require a named override for exceptions. Retain independent wire-number assertions in `system/tests/verdicts.rs` and a table for each override.

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

`src/tls/refusal.rs::From<Fault>`, `system/decide.rs::refusal` and `system/macos_decide.rs::refusal` all spell out the usual expired, revoked and unknown-issuer alerts. They agree on those. There are intentional exceptions. Windows wrong purpose gives `UnsupportedCertificate` where the built-in default is `BadCertificate`. Windows validity nesting, unknown Windows codes and macOS generic not-trusted need alerts that say more than the coarse reason alone. Let the platform code translate a native status into a reason plus only an exceptional alert override. Use `CertificateError::new` for the rest. Keep the native code for retry eligibility and diagnostics. Two reasons mapping to the same alert do not authorize the same retry.

## CERT-086 - Codes of Windows are copied for tests, and one is written inline

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

Windows status codes, flags and trust bits in `system/decide.rs` are copied so decisions can run on every test host. `windows.rs` compares them at compile time to windows-sys. The upper ASN.1 range endpoint is still inline in `malformed`. Name it and test both sides of both endpoints and the two operational exclusions. Keep Windows CI for the binding comparisons.

## CERT-087 - Two crates declare the same parts of Core Foundation

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`system/macos.rs` and `straumr-proxy/src/system/cfnetwork.rs` both declare Core Foundation handles, release, string creation, type and collection access and UTF-8 value `0x0800_0100`. Put the common declarations and ownership rules in one macOS-only lower layer. Enforce with a dependency rule and a ban on duplicate extern declarations. Keep framework-specific policy in each adapter.

## CERT-088 - The conversion of Windows file times is in two crates

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

`system/decide.rs::filetime` and `straumr-proxy/src/auth/ntlm.rs::filetime` repeat the 11,644,473,600-second offset and 10,000,000 ticks per second. Their input precision and overflow policies differ. Share the epoch and conversion in the base calendar, retaining checked whole seconds and saturating subsecond callers. Preserve the independent Windows word vectors and add cross-caller equality at whole seconds.

*Hygiene hunt, `proxy-connect`; paths relative to `crates/straumr-proxy/src/`.*

**Windows time conversion is duplicated.** `auth/ntlm.rs::filetime` and `straumr-tls/src/system/decide.rs::filetime` independently know the 11,644,473,600 second epoch offset and 10,000,000 ticks per second. The TLS version has checked whole seconds and splits words. NTLM keeps subsecond ticks, saturates and substitutes 1970 for missing wall time. The missing-time policy is documented but gives no local indication if a peer subsequently refuses. Put checked tick conversion in the shared calendar layer, leave policies at the boundaries and test the epoch, fractional truncation and range ends. Test a missing wall clock with and without a supplied timestamp. Emit a diagnostic only if the substitute time is used.

## CERT-089 - On systems without a verifier the code for one is unreachable

*Hygiene hunt, `tls-system`; paths relative to `crates/straumr-tls/src/`.*

On a non-Windows, non-macOS production build `SystemTrust::with_extra_roots` can construct only `BuiltIn`. The private `Backend::Platform`, `Machine::new`, native conversions and path machinery still participate in type checking through unreachable variants. The targeted `expect(dead_code)` annotations in `system/mod.rs` and `machine.rs` explain why. Keep the portable decision tests and both native implementations. Gate the entire native backend, including its trust and translation arms, on native targets or tests if the aim is to remove the unreachable production branch. Enforce with the platform feature matrix and deny unexpected dead code. I found no evidence for deleting a verifier globally.

## CERT-090 - Whether a system's verifier can block is answered twice

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

`SystemTrust::blocks` in `system/mod.rs` equates the platform backend with blocking. `Platform::blocks` in `tls/connection/translate.rs` separately answers true for every system machine. The answers agree. `Connection` snapshots the latter for its driver. Put this capability on `Machine` and forward both queries to it. The installed-store backend does its file work during construction. A caller-supplied verifier still answers for itself.

## CERT-091 - An answer of the system, a usable path and a verdict are close to one type

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

`AcceptedPath` already distinguishes whose trust was used. Its machine payload is `Vec<Vec<Vec<u8>>>`, and the supplied payload is a freely paired vector and anchor reference. It is possible to construct an empty outer set, an empty simple chain or an unrelated anchor. The useful invariants are enforced later by `judge_machine` and `leads_to`. The macOS test for `accepted` even classifies an empty path as machine trust before that later check.

Use a raw platform result and private constructors for a bounded, nonempty set of nonempty simple chains beginning at the peer leaf, or a single supplied path with the matching anchor and no repeats. Preserve the different repeat rules. Expose leaf, anchor and child/issuer iteration directly. Have `supplied_path` consume the checked supplied type. It currently depends on a comment for the preconditions behind indexing in `check_chosen`. Distinguish an extra that matches the leaf from an extra on which the OS actually relied. `Machine::supplied` answers the former before the OS is called. Windows requires an actual root relaxation and macOS checks the last certificate against the anchors actually offered. Those are different facts.

## CERT-092 - The answers of CryptoAPI are untyped numbers

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

Windows `Answer` has an untyped policy code and optional pair of equally typed indices. `Report` adds a status bitmask of the same integer type as the policy code. Use distinct policy status, trust bits, simple-chain index and element index. Decode acceptance separately from a nonzero refusal. Replace the nested result with optional extra in `decide::verdict` by a verdict enum for machine, supplied and refused, inside the existing operational result. Preserve the one-retry-per-fault rule and the exact raw codes.

## CERT-093 - The exceptions of macOS are read as counts and optional flags

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

`macos::faults` reduces the exception list to counts, optional bytes, an optional boolean and two flags. `only_the_name` knows the entry count implied by keys read elsewhere. Decode recognized entries and account explicitly for unknown or wrongly typed ones in one place. Produce a checked name-only exception tied to the original blob and leaf for the retry. Keep evidence of an untrusted anchor available independently for diagnosis. The existing malformed-shape tests in `macos_decide.rs` should exercise the conversion as well as the verdict.

## CERT-094 - Codes of different origin are one optional number

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

`PlatformError` preserves an operation but flattens Windows last errors, macOS statuses and evaluation codes into `Option<i64>`. Distinguish their origins at capture. Likewise, the wide name and Windows keylog path are both plain UTF-16 vectors passed to APIs expecting termination. Use separate private checked types at the respective boundaries.

## CERT-095 - The caller has to finish the judgement of the system's verifier

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

Move the entire system branch of `tls/connection/translate.rs::Platform::verify` behind `Machine::verify`. Keep the order of request preparation, leaf policy, OS evaluation and path judgement. Preserve the narrow scope of self-signed explanation around OS refusal alone. The caller currently has access to both the intermediate acceptance and the separate function needed to finish it. Make it impossible for a caller to mistake the former for success. Keep the opaque verifier route separate.

## CERT-096 - The system's verifier and the path validation depend on each other

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

Break the dependency in both directions between system and PKI. `system/staples.rs` builds PKI pairs while `tls/pki/platform_staples.rs` imports `system::Server`, as does `pki/verify.rs::supplied_path`. Put the presented-chain view and verification inputs in PKI. Pass time, staples, judgement and policies through those inputs. Keep platform path extraction and provenance in system. Move `path::Parts` beside X.509 field reading as a deliberately partial view with fallible accessors. Preserve the ability to read only what an OS-accepted pair needs. Requiring full built-in decoding here would change the behavior tested by `a_revocation_counts_below_an_issuer_that_only_the_platform_reads`.

## CERT-097 - The bindings and the decisions of the systems are not grouped

*Design hunt, `tls-system`; paths relative to `crates/straumr-tls/`.*

Group each OS binding with its pure decision module, using symmetric names for Windows and macOS. Keep the pure parts buildable on every test host. Split `system/mod.rs` into backend selection, extra-root admission and native failures. Keep fake-machine tests of path shape, verdict precedence and supplied trust independent of OS integration tests. The tests directly constructing raw paths should remain at the raw-to-checked boundary.

# The public suffix list

## CERT-098 - Two records say where the suffix data came from

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

**Suffix data has two provenance records by design.** `public_suffix_list.py` writes the Rust header and the crate NOTICE for different audiences. `public_suffix.rs::provenance_agrees_with_notice` hashes normalized table data and checks revision/date and digest in separate substring searches. The generator's external `--check` compares both files byte for byte, requires the original unvendored input and trusts the recorded revision/date. The release guide calls for that check. Match a single NOTICE record and validate the hash syntax. Have the update job verify the input against the requested revision. A local digest alone cannot prove origin.

## CERT-099 - Regenerating the suffix data depends on line endings and the host

*Hygiene hunt, `tls-pki`; paths relative to `crates/straumr-tls/src/tls/pki/`.*

**Suffix regeneration has host assumptions.** The Rust test normalizes CRLF, while the generator's NOTICE regex requires LF in raw decoded bytes and its comparison is byte exact. A CRLF checkout can therefore pass the Rust normalization and fail regeneration. Enforce LF for both generated targets in attributes or normalize consistently. Python lowercase plus per-label punycode and runtime UTS 46 in `src/ident.rs` are separate transformations. No mismatch in the recorded list was established. Check generated labels against the Rust parser in the update job and test both line endings. The 1,000 exact-rule plausibility threshold is local to the script. Name it with the input policy and check section order and all three table counts against reviewed update metadata. The two writes are sequential after validation, so an I/O error on NOTICE can leave only the table updated. Stage both in the updater's own checkout beside their destinations, handle replacement failure explicitly and verify the pair afterward. No build-time fetch is needed.
