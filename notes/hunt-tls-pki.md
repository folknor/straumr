# Hunt: tls-pki (structural reading)

Scope: `crates/straumr-tls/src/{x509,der,tls/pki,system}/`, `roots.rs`, `signature_registry.rs`.
I read the code only. Nothing was built or run. Unless a section says otherwise, file paths are relative to `crates/straumr-tls/src/`.

Summary: the scope's central weakness is that `Certificate` is a lazy byte view. Every caller re-parses
extensions through accessors that return primitives: `Option<u16>` for keyUsage, `(bool, Option<u32>)` for
basicConstraints, `Vec<Vec<u64>>` for EKU and policies, `(.., bool)` tuples for criticality. As a result each
verifier stage decides for itself what those primitives mean: "may issue", "self-issued", "purpose satisfied",
"is current", "same serial". Several of these decisions already disagree. The right move is a big one: a
parse-once, typed `CertView`/`ParsedCert` built by `decode_checked`, plus a small set of policy predicates that
own the decisions. The stages then consume those predicates.

---

## 1. Axes that should be types

### 1.1 keyUsage as `Option<u16>` (high)
- `Certificate::key_usage() -> Result<Option<u16>>` (x509/cert.rs:1311), `TrustAnchor::key_usage: Option<u16>`
  (tls/pki/store.rs), `LeafIssuer::key_usage: Option<u16>` (verify.rs:56), and the `check_revocation(..,
  issuer_key_usage: Option<u16>, ..)` parameter.
- `KeyUsageBits(pub u16)` already exists (x509/extension.rs:94), but no parser returns it. Every consumer
  writes `mask & KeyUsageBits::X.0 == 0` by hand, at about ten sites in verify.rs, search.rs, store.rs,
  x509/ocsp.rs and system/mod.rs.
- The bit layout is confusing. The store doc says "wire order, bit 0 = MSB", yet `DECIPHER_ONLY = 0x8000`
  sits in the *high* byte while bits 0-7 sit in the low byte (little-endian bytes, MSB-first bits). A bare
  `u16` makes a caller-built mask easy to get wrong.
- The type: `Option<KeyUsage>` where `KeyUsage` has `allows(KeyUsageBit) -> bool`. Absent and present-but-empty
  must stay distinct. A tri-state `KeyUsage::{Absent, Present(bits)}` with `permits(bit)` would encode the
  RFC rule "absent means everything" once, instead of at every `is_some_and` / `is_none_or` site.

### 1.2 basicConstraints as `Option<(bool, Option<u32>)>` (high)
- x509/cert.rs:1041. Consumers write `.is_some_and(|(ca, _)| ca)`, `bc.0`, `bc.1` and
  `Some((true, _))` (x509/ocsp.rs:687).
- `TrustAnchor::is_ca: Option<bool>` is a tri-state that means "legacy pre-v3, no BC" / CA / not CA. The
  meaning lives only in `anchor_ca`'s comment.
- The type: `enum CaStatus { EndEntity, Ca { path_len: Option<u32> }, LegacyUnstated }`. It would be produced
  once with the version taken into account. `anchor_may_issue`, `check_leaf_profile`, `Search::candidate`,
  `enforce_constraints` and `Extra::parse` would all match on it.

### 1.3 OIDs as `Vec<u64>` / `&[u64]` (medium)
- `extended_key_usages() -> Vec<Vec<u64>>`, `TrustAnchor::extended_key_usages: Vec<Vec<u64>>`, and
  `policy.rs` with `type Oid = Vec<u64>` (a local alias, not a type). `certificate_policies() ->
  Option<(Vec<Vec<u64>>, bool)>`, `policy_mappings() -> Option<(Vec<(Vec<u64>, Vec<u64>)>, bool)>`,
  `policy_constraints() -> Option<(Option<u32>, Option<u32>, bool)>`, `inhibit_any_policy() ->
  Option<(u32, bool)>`. The trailing `bool` is criticality, and every consumer discards it with `_crit`.
- An EKU set and a policy set are different domains that share one primitive, so a policy OID can be
  checked against an EKU set without complaint. Each list deserves its own type:
  `ExtendedKeyUsage { Absent, Present(Vec<KeyPurpose>) }` with `permits(purpose, any_eku_ok)`, and
  `PolicyOid`. Use a borrowed or interned `ObjectIdentifier` instead of allocating `Vec<u64>` on every
  accessor call.
- `ANY_EXTENDED_KEY_USAGE` is a local const in verify.rs:512 and not in `oid`.

### 1.4 Signature algorithm ids as `&'static str` (medium)
- `SignaturePolicy::modern()` lists ids as string literals. `permits_certificate` special-cases
  `algo.id() == "rsa-pkcs1-sha512"`, `advertises` special-cases the scheme `0x0601` and the same string,
  and `algo_eq` compares the strings. A typo in `modern()` drops an algorithm silently: `find_by_id`
  returns `None` and the loop skips it.
- The type: a closed `enum SigAlgId` (or one associated const per registry ZST). `modern()` would list
  variants, and `permit(&str)` would stay only as the config-string entry point. TLS `SignatureScheme` is
  likewise a bare `u16` here.

### 1.5 Time windows and "no time" as `Option<&Time>` (high)
- `now: Option<&Time>` is threaded through `Search::time`, `check_revocation`, `check_stapled_ocsp_for_issuer`
  and `OcspCheckOptions::with_time`. `None` silently skips validity, CRL currency, OCSP freshness and
  responder validity. Comments say `None` is "test only" or "verify_certificates = false". The public x509
  API `OcspResponse::check_for_cert(.., now: Option<&Time>)` exposes it to every caller.
- The type: `enum CheckTime { At(Time), Unchecked(Reason) }`, or simply require `&Time` in the live path
  and give tests their own constructor. A "skip every time check" mode should not travel as a `None` that
  looks like "missing optional".
- `Time` itself carries a possibly-unparsable body (`components() -> Option`, `to_unix()` coerces garbage
  to 0, while `to_unix_checked` does not). A `Time` that cannot be dated should not be constructible past
  the parser, and then the `to_unix_checked().ok_or(Malformed)` dance in x509/ocsp.rs:726-737 disappears.

### 1.6 Serial numbers as `&[u8]` (medium)
- `serial_bytes()`, `CrlEntry::serial` and the OCSP `r.serial` are all raw slices. Equality is "magnitude
  after stripping one sign-pad zero", implemented twice (`strip_leading_sign_zero` in x509/crl.rs:799 and
  x509/ocsp.rs:1042). The "serial must be positive" rule is a third, separate byte test in search.rs:105
  (`== [0]`). `SerialNumber` with `Eq` and `is_positive()` would own all three.

### 1.7 Reference name as `&str` / `String` (high)
- `reference_name()` normalises (IDNA, IP canonicalisation, trailing-dot strip) and returns a `String`.
  Callers then pass `&str` around: `conn/client.rs:3208 reference_name(&self) -> &str`, `PeerCertificates
  .server_name`, `platform_leaf(der, name: &str)`. `verify_hostname(cert, host: &str)` re-runs
  `reference_name` defensively, and `dns_name_matches` strips trailing dots again. The Windows driver
  *assumes* normalisation ("It arrives normalised, so a final dot ... is a mistake", system/decide.rs `wide`).
- The type: `ReferenceName` (DNS or IP enum), mintable only through normalisation. `verify_hostname`,
  platform verifiers, SNI and session keys would take it. That ends the double normalisation and makes the
  platform verifiers' assumption a type fact.
- The IP side decides "is this an IP" three ways: `reference_name` uses `parse::<IpAddr>`, `is_ip_literal`
  uses `parse || (!contains(':') && looks_like_ip)`, and `verify_hostname` re-parses `name.parse::<IpAddr>()`.
  A `ReferenceName::Ip(IpAddr)` variant collapses them.

### 1.8 Name-constraint subtrees and general-name tags (medium)
- `NameSubtrees.ip` is a `Vec<(Vec<u8>, Vec<u8>)>` tuple (address, mask). The DNS, email and URI entries are
  `String`s whose leading-dot meaning is re-derived in `dns_in_subtree` and `host_in_subtree`, and the two
  re-derive it *differently* (dNSName "example.com" covers subdomains, host-form "example.com" does not).
  That difference is correct per RFC, but only the function you happen to call encodes it. Typed
  `DnsSubtree` / `HostSubtree` would make the difference unmissable.
- GeneralName context tags travel as raw `u8`: `*tag == 0x81` (verify.rs:735), `0x81 | 0x82 | 0x86 | 0x87 |
  0xa4` (x509/cert.rs:488), and `subject_alt_name_forms()` / `unsupported_forms()` as `u16` bitmasks. A
  `GeneralNameForm` enum plus `EnumSet` would replace them.
- `type Atv<'a> = (&[u8], u8, &[u8])` (verify.rs:1136) is a bare tuple accessed as `.0 .1 .2`.

### 1.9 Distrust identities as `(u8, &[u8;32])` (low)
- `RootCertStore::distrust_identities` yields tag `0` = key, `1` = cert. Session-ticket binding hashes the
  tag. Use an enum `DistrustEntry::{Spki, Cert}` with a stable `tag()` owned beside it.

### 1.10 Failures that reach callers only as prose or a catch-all (high)
- Nearly every verifier refusal is `tls::Error::BadCertificate`: CA lacking BC, keyCertSign missing, EKU
  mismatch, pathLen exceeded, name-constraint violation, distrusted key, CRL undetermined, policy failure,
  serial zero, unsupported critical extension. `search.rs::rejection` then collapses it into
  `CertificateRejection::Invalid`. An operator cannot tell "your intermediate lacks serverAuth" from
  "distrusted key", and a machine caller cannot branch on it.
  - The fix: an internal `PathError` enum (`NotCa`, `KeyUsage(KeyUsageBit)`, `Purpose`, `PathLen`,
    `NameConstraint(form)`, `Distrusted`, `RevocationUndetermined`, `Policy`, `UnsupportedCritical(oid)`,
    `Expired`, `Revoked`, `UnknownIssuer`, `Limit(kind)`). It maps to the alert and the public `Error` at
    one boundary, and diagnostics get the precise cause.
  - `remember()` (search.rs:348) ranks failures by comparing `Error` variants
    (UnknownIssuer < BadCertificate < Expired < Revoked). That ranking is a domain decision, and it is
    expressible only because the errors are coarse. With typed causes it becomes `PathError::severity()`.
- `check_signature_policy` returns `straumr_diagnostics::CrlRejection` even when it gates *certificate*
  signatures (verify.rs:494). It is a CRL-diagnostic type used as a general policy verdict, and the cert
  path then erases it with `map_err(|_| BadCertificate)`.
- x509 OCSP returns `Error::Malformed` for "stale staple", "future thisUpdate", "no row for leaf" and
  "max-age exceeded", and `Error::Verification` for nonce mismatch, responder EKU or responder validity
  (x509/ocsp.rs:596-598 says so). The TLS layer folds all of it into `OcspResponseInvalid`. An application
  using `OcspResponse` directly (the public API) cannot tell "stale, refetch" from "forged".
- `CrlStore::add_der` and `RootCertStore::add_der` report `x509::Error`, so a root refused for a malformed
  nameConstraints and a root refused for an unrecognised critical extension both read as `Verification` /
  `Malformed`.
- macOS maps `CFErrorGetCode` integers inline (system/macos.rs:205-210, `-67818 | -67819`, etc.) while
  Windows has a named `code` table and `decide::alert`. The macOS table is untested magic numbers and has
  no counterpart to Windows' `decide.rs`.

---

## 2. Decisions made in more than one place

### 2.1 "May this certificate issue certificates?" (high, partly disagreeing)
Sites:
1. `store::anchor_ca` and `anchor_may_issue` (store.rs, bottom), used for anchors.
2. `system/mod.rs::Extra::parse`, the `cfg(any(windows, test))` branch, which calls (1).
3. `system/mod.rs::Extra::parse`, the `cfg(all(target_os = "macos", not(test)))` branch, which
   **re-implements** (1) inline. It agrees with (1) today, but it is compiled only on macOS non-test
   builds, so no test anywhere exercises it: the test build takes branch (2). This is the textbook drift
   case.
4. `Search::candidate` for non-leaf candidates (search.rs:121-129): `ca && keyCertSign-if-present`.
   v1/v2 is treated as non-CA here, but as may-issue at (1).
5. `enforce_constraints` (verify.rs:551-567), which re-checks the same CA and keyCertSign rule on the
   closed path. This one is a deliberate re-check of (4).
6. `check_leaf_profile` (verify.rs:1321): "not CA but has keyCertSign" is refused for leaves.
7. `x509/ocsp.rs:662-689`: the delegated responder must have no keyCertSign and must not be `CA:TRUE`.

Owner: one `CaStatus` / `IssuingAuthority` predicate on the parsed cert (see 1.2), with a role parameter
(anchor, in-path CA, leaf, OCSP responder). Delete branch (3) and call the shared function on every
platform.

### 2.2 "Is this certificate self-issued, and does it count?" (high, already disagreeing)
Sites:
1. `enforce_constraints` closure `is_self_issued` (verify.rs:542). A parse error counts as *not*
   self-issued, so it consumes a pathLen slot.
2. `enforce_anchor_constraints` (verify.rs:635) uses its own closure, where a parse error counts as
   *non*-self-issued (`_ => true`). It agrees with (1) by inversion.
3. `enforce_name_constraints` (verify.rs:723). A parse error is a hard `BadCertificate`.
4. `policy.rs::prepare_for_next` (verify.rs:456-462 comment) *ignores* self-issued entirely and
   decrements the counters for every cert. The comment calls this "strict-but-safe".
5. `is_self_signed` (verify.rs:1311) and `search.rs` `pinned = child.subject != child.issuer`, which use the
   same name-equality notion for different questions.

These disagree on purpose in (4) and by accident in their error handling (1)-(3). RFC 5280 §6.1.4(h) and
(l) defines a single notion. Owner: `ParsedCert::is_self_issued() -> bool`, computed once at decode, since
`decode_checked` already validates both names. Policy processing should use it too. Today a CA re-keying
itself under its own name trips `requireExplicitPolicy` one level early, which is not what RFC 5280 or
OpenSSL do (an interop rejection).

### 2.3 "Does this certificate permit purpose P?" (EKU) (medium)
Sites: `enforce_constraints` CA branch (accepts anyEKU), leaf branch (does not accept anyEKU),
`enforce_anchor_constraints` (accepts anyEKU), and x509/ocsp.rs:677 (OCSPSigning, no anyEKU). The
`ChainPurpose -> OID` mapping is written out twice (verify.rs:534 and :645).
They agree today. Accepting anyEKU on CAs but not leaves is a deliberate policy that lives in nobody's
type. Owner: `ChainPurpose::required_eku()` plus `ExtendedKeyUsage::permits(purpose, Role)`.

### 2.4 "pathLenConstraint satisfied?" (medium)
Sites: `enforce_constraints` (verify.rs:587, in-path CAs) and `enforce_anchor_constraints` (verify.rs:632,
anchor), with separately written counting loops. This is one rule (§6.1.4(m)) and should be one function
over the path with a "constraint source" parameter. In general, anchor constraints should be *seeded into
the same state machine* the in-path CAs feed, which is how name constraints are already done
(`in_scope.push(anchor nc)`). Then RFC 5937 handling is uniform. Today the anchor honours pathLen, EKU,
NC and keyUsage but *not* policy constraints or inhibitAnyPolicy, and nothing documents why.

### 2.5 "Is a dated object current at `now`?" (high, already disagreeing)
Sites:
1. `Validity::accepts` (x509/time.rs:353): `nb <= now <= na`, inclusive on both ends, compared by components.
2. `check_revocation` CRL currency (verify.rs:445-457) reuses (1) via the hack
   `Validity::new(this_update, n.clone())` when nextUpdate is absent, so it is inclusive at `nextUpdate`.
3. x509 OCSP freshness (x509/ocsp.rs:720-756): `thisUpdate <= now < nextUpdate`, **exclusive** at
   nextUpdate, compared in unix seconds through `to_unix_checked`, with an optional `max_age`.
4. The OCSP responder cert validity uses (1).
5. macOS leaf-as-anchor validity uses (1) (system/macos.rs:184). Windows defers to CryptoAPI.
6. `decode_checked` "notBefore <= notAfter" via `valid.accepts(&valid.not_before)` (x509/cert.rs:466).

A CRL and an OCSP response with the same `nextUpdate` disagree at that exact second, and CRLs have no
max-age at all. Owner: one `Freshness`/`Window` type in `x509::time`
(`Window::{closed(a, b), open_end(a), until(a, max_age)}` with a single `contains(now)`). The CRL and OCSP
paths then state which window they use.

### 2.6 "Which RSA key sizes are acceptable, and parsed under what bounds?" (high, disagreeing)
Sites:
1. `RsaPolicy::DEFAULT` / `LEGACY` (rsa/), the parse bounds.
2. `decode_checked` always parses the subject key under `LEGACY` (x509/cert.rs:496). This is used by search
   candidates, store anchors and OCSP responders.
3. `verify.rs::rsa_parse_policy` chooses `DEFAULT` or `LEGACY` from `policy.min_rsa_bits`. It is used by
   `cert_key` / `spki_key` but **not** by the search, which goes through (2).
4. `verify.rs::check_key`: `min_rsa_bits ..= 8192`. The 8192 upper bound is hard-coded here and nowhere in
   `SignaturePolicy`.
5. `SignaturePolicy::permits`: `rsa_modulus_bits(spki) >= min_rsa_bits`, which re-parses the SPKI from bytes
   on every signature.
6. `permits_certificate` repeats the floor for its sha512 special case.
7. `x509/ocsp.rs:648` and `tls/pki/ocsp.rs:108` parse the issuer key with `AnyPublicKey::from_spki_der`,
   meaning `DEFAULT`. Under a lowered `min_rsa_bits` (for example a 1024-bit legacy anchor) the chain
   verifies, but **every staple for it fails** with `OcspResponseInvalid`. That fails closed, but the two
   halves of one verification disagree about whether the issuer key exists.
8. `x509/identity.rs::Ps256Signer::checked` uses `DEFAULT_MIN_RSA_BITS` for signing.

ECDSA has the same split: `check_key` maps curve to bits by hand (verify.rs:118-126) and
`SignatureAlgorithm::ec_curve_bits` does it again in the registry. `supported_key` is yet another "which
curves" list.
Owner: `SignaturePolicy` should own a `KeyPolicy` (`rsa: RangeInclusive<u32>`, `ec_min_bits`,
`curves: set`, and a derived `rsa_parse: RsaPolicy`), with one `KeyPolicy::admit(&AnyPublicKey) ->
Result<KeyStrength>`. Key parsing everywhere, OCSP included, should take the policy.

### 2.7 "Is the OCSP response signed by the issuer or by a delegated responder?" (medium)
Sites: `x509/ocsp.rs::check_for_cert_with_issuer_info` decides it (try the issuer key, else the responder),
and returns only the status. `tls/pki/ocsp.rs:111` **re-decides** it by verifying the response signature
under the issuer key a second time, purely to learn which branch was taken, so that it can then apply
distrust and revocation to the responder.
That costs a duplicate public-key verification per staple, and two independent copies of the "which signer"
decision. Owner: the x509 check returns `VerifiedStaple { status, signer: Signer::Issuer |
Signer::Delegated(Certificate) }`. The TLS layer then matches on `signer`. Also, the responder revocation
check gets a fresh `Work::default()` (tls/pki/ocsp.rs:131), a second, separate budget outside the
verification's own.

### 2.8 "Same serial number?" (low)
`strip_leading_sign_zero` in x509/crl.rs and in x509/ocsp.rs, plus the positivity check in search.rs. See 1.6.

### 2.9 Path and chain limits (medium)
- `PathBudget::default()` (tls/pki/mod.rs): signatures 64, expansions 512, closures 32, depth 10,
  policy_nodes 1000.
- `check_chain_size`: entries 64 (`MAX_CERTIFICATE_ENTRIES`), 128 KiB per certificate, 512 KiB per chain.
  The constants are function-local.
- The name-constraint comparisons cap is a literal `100_000` inline in `enforce_name_constraints`
  (verify.rs:750), not in `PathBudget`, even though it lives on `Work`.
- `MAX_RDN_ATTRS = 8` (verify.rs:1203), policy-extension entry caps in x509, and the CrlStore doc's "64 KiB
  extension / 128 KiB handshake message" prose that justifies not capping.
- Windows and macOS call `check_chain_size` themselves (system/decide.rs, system/macos.rs:125).

Commit 81fc0c9 consolidated peer limits. These verifier limits are the remaining scatter. Owner: one
`VerifyLimits` struct (all fields, including comparisons and RDN attrs) that `Work` carries and the
platform verifiers read.

### 2.10 Which signature-policy question, CertificateVerify vs chain (low)
`permits` vs `permits_certificate` vs `advertises(scheme, certificate)`: the sha512-PKCS#1 exception is
coded three times (the `chain_sha512_rsa` flag, the id string, the `0x0601` code point).
`SignaturePolicy::is_modern` re-derives "equals modern()" by an order-sensitive field compare. Any new
field added to the struct but forgotten there is a silent false. Owner: a `Use::{Handshake, Chain}`
parameter on a single `permits`, and `#[derive(PartialEq)]` over a canonical (sorted) permitted set.

### 2.11 Leaf profile (medium)
`check_leaf_profile` runs in `Search::candidate` for the leaf and again via `platform_leaf` for platform
verifiers. That part is fine, since it is one function. But `close()` re-decides the CA-leaf rule
(search.rs:300-309: "pinned or leaf is CA, so it must be the exact anchor"), which `check_leaf_profile(..,
allow_exact_ca_anchor = true)` defers to it. The bool parameter is the seam where one decision was split in
two. Make the decision once, at closure, with a typed `LeafKind::{EndEntity, ExactAnchor}`.

### 2.12 Revocation applicability (low)
`check_revocation` decides "issuer lacks cRLSign, so undetermined". The x509 CRL parser separately refuses
delta and IDP CRLs at add time, and the store doc restates the opt-in rule. That is acceptable, but
`CrlStore` should expose `coverage(issuer) -> Coverage::{NotRequested, Lists(..)}` so the rule lives with
the store rather than in verify.rs prose.

---

## 3. Structure

### 3.1 Make `Certificate` parse once (the big rewrite, high payoff)
`Certificate` stores DER and every accessor re-walks the TBS or the extensions: `walk_extensions` per call,
plus fresh `Vec<String>` / `Vec<Vec<u64>>` allocations. `decode_checked` already calls *every* accessor once
to validate and then throws the results away. The verifier then calls `key_usage()` up to five times per
cert (candidate, enforce_constraints, check_leaf_profile, LeafIssuer::from_cert, check_revocation via
issuer), `subject_der`/`issuer_der` many times, and `basic_constraints` four times.
Recommendation: `decode_checked` returns `ParsedCert { der, tbs ranges, subject, issuer, serial: SerialNumber,
validity: Window, spki, key, ca: CaStatus, key_usage, eku, san: SubjectAltNames, name_constraints,
policies: PolicyInfo, self_issued: bool, critical: CriticalSet }`. The lazy `Certificate` stays as the
public tolerant view. This is the PKI analogue of `ed029df` (one record layer, typestate): one parse and
typed state, with the decisions in section 2 becoming methods. It also removes the
`map_err(|_| Error::BadCertificate)` noise (around 60 sites in verify.rs alone), because a `ParsedCert`
cannot fail those accessors.

### 3.2 Split `verify.rs` (6360 lines, about 1500 of code) by job
Today it holds: verification entry points (six near-identical wrappers: `verify_chain`, `_with_crls`,
`_with_crls_verified`, `_for_purpose`, `_with_policy`, `verify_client_chain`), key admission (`check_key`,
`cert_key`, `spki_key`, `rsa_parse_policy`), revocation (`check_revocation`), signature gating, per-position
constraints, anchor constraints, the name-constraint engine (DNS, IP, email, URI and DN matching with RFC 4518
normalisation), hostname verification (`reference_name`, `dns_name_matches`, PSL use), and public `impl Config`
/ `impl RootCertStore` methods. Proposed split:
- `pki/name_constraints.rs`: the subtree matchers and `enforce_name_constraints`. A natural fuzz and
  differential target.
- `pki/identity.rs`: `ReferenceName`, `verify_hostname`, wildcard and PSL. It also explains why
  `x509/identity.rs` reaches up into `tls::pki::reference_name` (see 3.4).
- `pki/revocation.rs`: CRL and OCSP evaluation together (today `check_revocation` lives in verify.rs and
  stapling in ocsp.rs, with responder revocation crossing between them).
- `pki/keys.rs`: the `KeyPolicy` from 2.6.
- Collapse the entry points into one `Verifier { roots, crls, time: CheckTime, policy, purpose, limits }`
  with `.verify(chain) -> VerifiedChain`. `Search` already *is* this struct, and the wrappers are just
  argument shuffling. `PolicyOptions` is only ever `none()` outside tests (`require` is `cfg(test)`), so
  either expose it as a real configuration knob or make the test-only entry point the only way in. Today
  the production path threads a parameter that can never be anything but default.
- Tests: verify.rs has about 4800 lines of tests in one module. Split them along the same seams, with the
  name-constraint tests next to the name-constraint engine.

### 3.3 `search.rs` and `verify.rs` state split
`Search::close` runs `enforce_constraints`, `enforce_anchor_constraints`, `enforce_name_constraints` and
`check_policies` over a freshly cloned `Vec<Certificate>` (search.rs:326: one clone of every cert per
closure attempt, up to 32 closures). The constraint state (pathLen remaining, NC in scope, policy tree,
EKU scope) is rebuilt from scratch at every closure instead of being carried incrementally down the DFS. An
RFC 5280 §6.1-shaped `PathState` that `walk` pushes and pops per edge would:
(a) merge sections 2.2 and 2.4 into one state machine seeded by the anchor,
(b) prune dead branches early instead of at closure, and
(c) drop the cert clones.
This is the "state split from the behaviour that acts on it" smell: `Work` holds budgets and signature
memos, while constraint state is implicit and recomputed.

`Work::check_crl` identifies a CRL by `core::ptr::from_ref(crl).addr()`. It is sound because the store
outlives `Work`, but `merged_with` builds a *new* store per handshake (configured plus stapled CRLs), so the
identity is only per verification, which is fine. Still, an index into the store would say the same thing
without pointer arithmetic.

### 3.4 Dependency edges pointing the wrong way
- `x509/identity.rs:60` calls `crate::tls::pki::reference_name`: the x509 layer depends on TLS PKI.
  Hostname normalisation belongs in a leaf module (`x509::name` or a new `ident` module) that both use.
- `x509/cert.rs` exports `looks_like_ip_literal` and `has_empty_dns_label` as `pub(crate)` helpers that
  verify.rs reaches into via `crate::x509::cert::...`. These belong in the same hostname module.
- `x509/ocsp.rs` depends on `signature_registry::SignaturePolicy` and implements delegated-responder
  *policy* (EKU, keyUsage, CA:FALSE, validity, CertProfile). That is path-validation policy inside the
  parser crate area, while distrust and revocation for the same responder live in `tls/pki/ocsp.rs`. Either
  move the whole responder decision into `tls/pki` (x509 parses and verifies a signature under a given key;
  pki decides who may sign), or move all of it into x509. The current split is what forces finding 2.7.
- `CertProfile` (x509/mod.rs) encodes role-specific critical-extension recognition, which is a PKI policy,
  in x509. It is fine as a primitive, but it is a third "role" enum next to `ChainPurpose` and the implicit
  leaf/CA/anchor/responder roles. One `Role` enum in pki should drive critical-extension recognition, EKU
  and keyUsage requirements, and CA status together.
- `x509/identity.rs` holds `Ps256Signer`, a JOSE signer. It is not X.509 and belongs with the signing
  primitives or a `jose` module.
- `check_signature_policy` returns `straumr_diagnostics::CrlRejection` (2.x above). The diagnostics crate's
  type is doing domain-verdict duty.

### 3.5 `x509/cert.rs` (4116 lines) does four jobs
Building and issuing (`issue*`, `self_signed*`, `prepare`, `build_tbs*`, `legacy_extensions`), parsing and
accessors, name-constraint *parsing* (`NameConstraints`, `NameSubtrees`, CIDR mask checks), and hostname
lexing (`looks_like_ip_literal`, `parse_ipv4`). Split it into `cert/build.rs`, `cert/parse.rs`
(→ `ParsedCert`), `name_constraints.rs` (types plus parser, shared with the pki matcher), and the hostname
module. The issuance builders are test-CA tooling. Consider moving them behind a feature, since they widen
the audit surface of the accept path.

### 3.6 `system/`
- `decide.rs` is the right pattern (pure decisions, testable on any host), but only Windows uses it. macOS's
  verdict logic (which extras become anchors, `may_supply_anchor`, the leaf-anchor validity check, the
  OSStatus→alert table) is inline in `macos.rs`'s `unsafe` block and untested on CI hosts. Give macOS a pure
  `decide` half too, with the alert table under named constants.
- The anchor-or-pin rule now exists three times (RootCertStore, Windows `verdict`'s
  `e.issues || report.length == 1`, and macOS's `!extra.issues && !leaf_anchor`). `Extra.issues` should be
  computed by the shared predicate (2.1) and the pin semantics stated once.
- `SystemTrust` is a cfg-matrix of fields (`macos_verifier`, `verifier`, `roots`, `skipped`), and every
  method repeats the cfg ladder (`system_trust`, `with_system_trust`, `blocks`, `skipped`). An internal
  `enum Backend { Platform(Arc<dyn CertificateVerifier>), BuiltIn { roots, skipped } }` would remove the
  ladders: Windows and macOS construct `Platform`, others `BuiltIn`. `with_system_trust` and `system_trust`
  then match on it once.

### 3.7 `der/`
It is small and fine. The OID representation is the issue (see 1.3): `der::Reader::read_oid` returns body
bytes, `parse_oid` allocates `Vec<u64>`, and every comparison is against `&[u64]` consts. Comparing encoded
OID bytes against `const` encoded bodies would remove the allocation and the arc-vector type at once.

---

## 4. Other things noticed (bugs, performance, smells)

- **CRL lookup cost**: `CertificateRevocationList::is_revoked` re-parses `entries()` on every call
  (x509/crl.rs:786), which is O(entries) parsing per certificate per handshake. A 100k-entry CRL configured
  on a busy listener re-decodes every entry per path edge. Pre-index the serials (a sorted
  `Vec<SerialNumber>`) at `CrlStore::add_der`, which already calls `entries()` once and discards the result.
- **Duplicate OCSP signature verification** per staple (2.7).
- **`permits()` re-parses the SPKI** (`rsa_modulus_bits(spki)`) and `check_signature_policy` re-encodes the
  key via `key.to_spki_der()` for every chain signature. `Work::signature` also hashes `key.to_spki_der()`
  per call. The parsed key already knows its size and SPKI.
- **Policy counters ignore self-issued certs** (2.2.4). This deviates from RFC 5280 and from OpenSSL: it
  can refuse a valid re-keyed CA chain under `requireExplicitPolicy`.
- **OCSP under a lowered RSA floor** fails for small-key issuers (2.6.7).
- **Anchor policyConstraints / inhibitAnyPolicy are not honoured**, while pathLen, EKU and NC on anchors are
  (2.4).
- `verify_server_chain` / `RootCertStore::verify_server` parse `chain[0]` a second time via
  `Certificate::from_der(chain[0].clone())` after verification. `VerifiedChain` should carry the parsed leaf,
  so hostname checking runs against the exact object that was verified.
- `blame_self_signed` (search.rs:184) can rewrite `BadCertificate` from *any* failure into
  `SelfSignedCertificate` when the leaf happens to be self-signed. That is a classification heuristic over a
  catch-all, and goes away with typed causes (1.10).
- The `rejected` list in `Search::verify` keeps a refused intermediate's subject only if a lenient
  `from_der` succeeds. Its error then becomes the reported failure for any child naming that subject,
  which is diagnostic only.
- `TrustAnchor` stores `pinned: Option<Vec<u8>>` (the whole cert DER) alongside `cert_sha256`, and pin
  matching compares DER, while `close()` compares `cert_sha256` with `top.cert.sha256_thumbprint()`, which
  hashes again. That is two identity notions for one question ("is this exactly the anchor cert?"). Pick
  the fingerprint and drop the DER copy.
- `public_suffix.rs` (142 lines plus a generated table) is used only for the wildcard rule. It is fine where
  it is, but it belongs with the hostname module from 3.2.
- In `roots.rs`, the native loader reads `SSL_CERT_FILE`/`SSL_CERT_DIR`-style sources (`Sources::from_env`).
  I did not review that further; it is outside the decision surface above.

## 5. Suggested order
1. `ParsedCert` with typed `CaStatus`, `KeyUsage`, `ExtendedKeyUsage`, `SerialNumber`, `Window`, and
   `is_self_issued` (3.1). Most of sections 1 and 2 fall out of it.
2. A single `PathState` seeded by the anchor and carried through the DFS (3.3). This fixes 2.2, 2.4 and the
   anchor-policy gap.
3. `KeyPolicy` inside `SignaturePolicy`, threaded into every key parse, OCSP included (2.6).
4. Typed `PathError` / OCSP outcome, mapped to alerts at one boundary (1.10, 2.7).
5. `ReferenceName` and the hostname module, fixing the x509 → tls dependency (1.7, 3.4).
6. `system/` backend enum plus a pure macOS decide half, deleting the macOS copy of the anchor rule (2.1, 3.6).
