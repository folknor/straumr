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

## BUG-001 - The AArch64 GHASH call has mismatched types

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

- `cipher/gcm/ghash/mod.rs`, `Ghash::blocks(&self, acc, blocks: &[[u8; 16]])` has the arm
  `Engine::Pmull { isa, table } => hw::ghash_blocks(*isa, x, table, blocks)`.
- `cipher/gcm/ghash/pmull_arm.rs` declares
  `fn ghash_blocks(x: u128, hpow: &HTable, blocks: &[u8]) -> u128`.

There is no coercion from `&[[u8; 16]]` to `&[u8]`. The x86 arm beside it calls
`blocks.as_flattened()`, and this one does not. So the crate should fail to compile on every AArch64
target, macOS included.

Why nothing local shows it: the `aarch64`, `macos` and `macos-all` sweeps in `brokkr.toml` are
`when = "off"`, and the macOS workflow is started by hand.

To confirm: `brokkr clippy --sweep aarch64`. The best repair is not `.as_flattened()` at the call but
STR-001: give `ghash_blocks` and its kernel the parameter `&[[u8; 16]]`. The kernel's first act is to
rebuild exactly that with `as_chunks::<16>()`.

Worth deciding separately: whether a type check of the `aarch64` sweep should be part of the gate for
changes under `cipher/`, `hash/` and `cpu/`. The Arm kernels are compiled nowhere else.

## BUG-002 - Shipped PKCS#7 unpadding is not under the Wycheproof vectors

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

`wycheproof/mac_kdf.rs` defines its own `pkcs7_unpad` and `pkcs7_pad`. `cbc_case` (the
`aes_cbc_pkcs5` vectors, whose invalid cases are largely about padding) and `pbes2_case` call those.
The constant-time `cipher::pkcs7_unpad`, which `keys::pbes2` ships, is reached only by
`pbes2_pkcs8_check`, and that one asserts success for every case it is given.

So a wrong accept in the shipped function would leave the invalid vectors green: they test the test.
The unit test in `cipher/cbc/pkcs7.rs` is thorough, which lowers the risk but not the point.

Do: call `crate::cipher::pkcs7_unpad` in both. If an independent oracle is wanted, assert that the two
agree.

## BUG-003 - The label `keccak_x4` names one width and reports others

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**The label `keccak_x4` reports `avx512-8way`.** `hash::selected_kernels` pairs that name with
`batches::widest()`. The name dates from one width. The bench scripts read `kernel_keccak_x4`, so
both ends need the change.

## BUG-004 - The mask of the GCM tag and the GHASH key leave copies that nobody wipes

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**The tag mask is wiped in one place only.** The comment on `Gcm::tag_mask` says that the mask gives an
equation in `H` and is wiped like keystream. The byte buffer is. The `Mask(u128)` returned is `Copy`
and nobody wipes it. The same holds for `h` in `Ghash::new`. Either wipe them or limit the claim.

## BUG-005 - The IFMA ladder wipes two of its three locals

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

**`ladder_kernel` in `bignum/ifma.rs` wipes `n` and `rr` and not `k0`.** `k0` is `−p⁻¹ mod 2^52` and
gives the low 52 bits of an RSA prime. In `IfmaModulus` it is in a `Zeroizing`. The copy
`[u64; K]` on the stack is not wiped. The comment on `Zv` says that not every temporary is, but this
is a named local beside two that are. The effect is small.

## BUG-006 - Stale and misplaced comments in straumr-crypto and the signature registry

*Hunter `crypto-symmetric`; paths relative to `crates/straumr-crypto/src/`.*

**Stale comments.** `try_encrypt_decrypt_roundtrip` in `cipher/chacha20poly1305.rs` says it agrees
"with the panicking API", which is gone, and it compares `try_encrypt` with itself. The header of
`hash/legacy.rs` says that its functions come from straumr-proxy, which now calls this crate.
`ghash_serial_ref` and its test refer to `Ghash::update` and `Gcm::encrypt`, which do not exist.

*Hunter `crypto-public-key`; paths relative to `crates/straumr-crypto/src/`, and `tls:` is `crates/straumr-tls/src/`.*

**Misplaced documentation.** In `ec/p256_field.rs` the description of `mask_from_bit` is attached to
a `use`. In `rsa/key.rs` the documentation of `validate_private_components` has a stray `///` in
the middle of a line.

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

- `straumr-crypto/src/der/pkcs8/` is an empty, untracked directory. Remove it.
- Stale or contradictory comments:
  - `AlgorithmId::verify_with_params` says it checks that the trailer field is 1, and
    `SignatureParams::RsaPss` that it holds the trailer field. `PssParams` has no trailer. `resolve`'s doc
    describes the same case, which can no longer reach it.
  - `Certificate::verify_signature_with_policy` describes `modern()` as "EC of at least 256-bit order".
    Curves are permitted by name.
  - The head of `x509/limits.rs` says key sizes "are up to the signature policy", and the file then defines
    `DEFAULT_MIN_RSA_BITS` and `MAX_RSA_BITS`.
  - A comment in the tests of `signature_registry/rsa.rs` explains the ordering of an `ALGORITHMS` slice
    that no longer exists.

## BUG-007 - The kind of a wrong key decides how grave the refusal is

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

`signature_registry/resolve.rs::resolve` returns `Option<AlgorithmId>`. For a key that cannot have made
the signature it sometimes returns an entry and sometimes `None`:

| Signature OID | Key | `resolve` | `check_chain_signature` (modern) | Result in `pki/search.rs::check_edge` |
|---|---|---|---|---|
| `sha256WithRSAEncryption` | ECDSA | `Some(Pkcs1Sha256)` | `Ok` | `InvalidSignature` |
| `ecdsa-with-SHA256` | RSA | `Some(..AnyCurve)` | `Ok` | `InvalidSignature` |
| `sha256WithRSAEncryption` | `id-RSASSA-PSS` | `None` | `UnsupportedAlgorithm` | `UnsupportedAlgorithm` |
| any RSA or ECDSA | ML-DSA | `None` | `UnsupportedAlgorithm` | `UnsupportedAlgorithm` |
| ML-DSA | anything else | `None` | `UnsupportedAlgorithm` | `UnsupportedAlgorithm` |

All five rows are the same fact: a namesake of the issuer has a key of another kind. The intended
answer is written in `check_chain_signature` ("That the signature is not by it is for the verification to
say") and in the test `a_key_of_another_kind_is_refused_by_the_verification`, which only tries
RSA against ECDSA and X25519.

It matters because `CertificateReason::severity` (`tls/pki/error.rs`) gives `InvalidSignature` 1 and
`UnsupportedAlgorithm` 3. Consequences, by reading:

- `can_explain_as_self_signed` is `severity < 2`. A self-issued, untrusted leaf is reported as
  `SelfSigned` (alert `unknown_ca`) if the store has an ECDSA namesake, and as `UnsupportedAlgorithm`
  (alert `bad_certificate`) if the namesake is PSS-only or ML-DSA. The default policy is enough for the
  PSS case.
- `Fault::remember` keeps the graver one, so a namesake that says nothing displaces a more useful
  `InvalidSignature`, `ExactAnchorRequired` or `RejectedIssuerCandidate`.
- `is_path_fault` becomes true, which changes `remember_search`.
- A CRL is skipped as `UnsupportedAlgorithm` in one case and `InvalidSignature` in the other.

ML-DSA migration, with old and new authorities under one name, is exactly where this will be
seen. The doc of `CertificateReason::UnsupportedAlgorithm` already apologises for it ("A key of another
kind can also be `InvalidSignature`"). No wrong accept follows: every row is refused.

Fix: separate the two answers. "Nobody here knows this algorithm" is about the identifier alone.
"This key does not go with it" is a mismatch, whatever the kinds. A PSS key whose *restriction* forbids the
parameters may deserve a third outcome. Two existing tests in `pki/verify/tests/signatures.rs` pin
`UnsupportedAlgorithm` for the PSS cases and have to be decided on deliberately.

## BUG-008 - A P-384 or P-521 identity cannot sign TLS 1.2 for a peer that lists only another hash

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

In TLS 1.2 an ECDSA scheme names a hash and goes with any curve. The verifier, the offer
(`plan.rs::safe_in_tls12`) and the policy all implement that: `modern()` permits `EcdsaP384Sha256` in
handshakes, and `scheme.rs` notes that wolfSSL signs that way. The signing side does not:
`SigningKey::preferences` (`tls/crypto/sign.rs`) returns exactly one scheme, that of
`natural_hash()`, for both versions, and `sign` calls `sign_natural`. A TLS 1.2 client with P-384 among its
groups that offers `ecdsa` with SHA-256 only is refused with `NothingInCommon`, although both
policies permit the signature. It is an interoperability gap, not a security one. `sign::<D>` exists already.

## BUG-009 - A private key for RSA-PSS cannot be read

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

**A PSS private key cannot be read.** `PrivateCodec` calls `id-RSASSA-PSS` "public-only". It is not: RFC 4055
allows it in PKCS#8 and `openssl genpkey -algorithm RSA-PSS` writes it. The crate verifies, certifies and
serves such leaves, so the one missing step sends people to convert the file. `AnyPrivateKey` has nowhere to
keep the restriction, which is why `SigningKeyRef`'s doc says restrictions are "supplied separately".

## BUG-010 - Large CRLs can be read, but not issued or loaded into a store from bytes

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`x509/limits.rs` has `ParseBudget::STANDARD` (16 MiB, 262,144 records) and `ParseBudget::LARGE_CRL` (256 MiB,
4,194,304 records). `LARGE_CRL` is used nowhere else in the workspace.

- **Issuing.** `PreparedCrl::finish` (`x509/crl/build.rs`) reads its own output back with
  `CertificateRevocationList::from_der`, which is `STANDARD`. A `CrlBuilder` with more than 262,144 entries passes
  `revoke` and `prepare`, is signed, and only then fails with `Error::DocumentLimit`. With an HSM the signature has
  been spent, and the CRL number with it. There is no `finish_with_budget`.
- **Loading.** `CrlStore::refresh` (`tls/pki/crls.rs`) takes `CrlLimits { lists, bytes }` from the caller and then
  also calls `from_der`. A caller who allows 100 MiB is refused at 16 MiB by a limit that the signature does not
  mention. `add_der`, `add_pem` and `add_all_pem` have the same ceiling. Only `from_der_with_budget` followed by
  `add` gets round it, and `refresh` has no such way.

Fix: a document of our own making is re-read without a budget (or the budget is checked in `prepare`), and
`CrlLimits` carries a `ParseBudget`.

## BUG-011 - An excluded IPv4-mapped `nameConstraints` subtree is accepted and excludes nothing

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

- The writer refuses it: `encode_subtrees` in `x509/extension.rs` gives `ConstraintRule::MappedAddress`. The comment
  on `a_mapped_address_is_no_constraint` in `x509/extension/tests.rs` says why: such a constraint "would leave the
  IPv4 host free that it looks like".
- The reader accepts it: `IpSubtree::read` in `x509/name_constraints.rs`. The test
  `a_broken_subtree_says_in_which_list_it_is` pins that ("A reader takes it, and nobody here writes it").
- `IpSubtree::contains` compares only within a family, and mapped SAN addresses are always refused. So
  `excluded: ::ffff:10.0.0.0/104` can never match, and a leaf for `10.0.0.1` passes.

For every textual form the crate decided the other way: a base it cannot make sense of is `DnsSubtree::Invalid` or
`HostSubtree::Invalid`, which permits nothing and excludes everything. An excluded mapped network should fail closed
the same way, or be malformed. The permitted direction is already closed, since a non-empty permitted list refuses
the IPv4 name. This is a constraint that a CA wrote and that we silently do not enforce, so I would treat it as a
potential wrong accept.

## BUG-012 - Certificates are signed that this crate's verifier always refuses

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

- **ML-DSA key usage.** RFC 9881 forbids several usages for ML-DSA keys. `KeyUsage::forbidden_for`
  (`x509/extension.rs`) knows the rule, and issuance never asks it: neither `PreparedCertificate::new` nor
  `check_tbs_for_signing`. The test `a_signature_bit_cannot_excuse_a_forbidden_bit` (`x509/mldsa_tests.rs`) issues
  such certificates through the public API and shows that the store and the verifier both refuse them.
- **Extension contents.** `Certificate::issue_with_extensions` signs a certificate whose extended key usage, policies
  or name constraints `parse_der` calls malformed. That is documented ("the caller's own affair"), but it contradicts
  the comment on `PreparedCertificate::new`, "Nobody gets to sign what this crate and other strict readers refuse".
  `basicConstraints` and `keyUsage` are decoded only if the subject is empty.
- **Critical flags.** Nothing stops a critical `subjectKeyIdentifier` or `authorityKeyIdentifier`, which
  `CaRole::recognizes_critical` refuses in every role.

Everything needed is there: `CertFields` decoding plus `forbidden_for` on the assembled bytes. If an unreadable
extension must stay possible, make it explicit (`Extension::opaque`) and not the default.

## BUG-013 - The CRL builder writes no `authorityKeyIdentifier`, and offers no way to add one

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

RFC 5280 section 5.2.1 requires it in every CRL of a conforming issuer. `encode_tbs_cert_list` writes `cRLNumber`
and nothing else, and `CrlBuilder` has no extension argument. Likewise the default certificate profile
(`default_extensions` in `x509/cert/build.rs`) writes `basicConstraints` and the SAN only: a CA issued through
`issue_general` has no `keyUsage`, SKI or AKI, which the RFC asks of conforming CAs. The `Issuer` type of STR-060
would have the data to do this by default.

## BUG-014 - Too many extensions is reported by a variant that the documentation does not name

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

`admit_extension` (`x509/extension.rs`) turns `LimitExceeded(ParseLimit::Extensions)` into
`Error::ExtensionLimit(field, index)`. So `LimitExceeded(Extensions)` is never produced, yet these say it is:
`issue_with_extensions` ("`Error::LimitExceeded` for too many extensions"), `create_with_extensions` in `csr.rs`,
`check_well_formed` in `cert/parse.rs`, and `CertificateReason::Malformed` in `tls/pki/error.rs`. A caller who
follows them matches a variant that never comes, and takes our own limit for a defect in the certificate. A test in
`tls/pki/rule.rs` feeds the impossible value too. There are three limit variants (`LimitExceeded`, `DocumentLimit`,
`ExtensionLimit`) for one fact.

## BUG-015 - OCSP reads and writes `removeFromCRL` as a reason for a revocation, and two spellings of none

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

- **OCSP builds and reads `removeFromCRL` as a revocation reason.** `CrlReason::in_complete_crl` guards CRLs in both
  directions. `OcspResponseBuilder::revoked` and `read_single_response` skip it. Reading still ends in `Revoked`, so
  it fails closed; writing signs nonsense.
- **`CrlReason::Unspecified` is written by OCSP and dropped by CRLs.** `encode_revoked` leaves it out,
  `build_tbs_response_data` writes reason 0. `None` and `Some(Unspecified)` are two spellings of one fact.

`CrlReason` holds the ten wire codes, of which `RemoveFromCRL` is never a reason for a revocation in anything this
crate reads or writes, and `Unspecified` means "none given". A `RevocationReason` with the other eight, read as
`Option<RevocationReason>`, makes the check in `in_complete_crl`, `Fault::RemoveFromCrl` on the writing side and both
OCSP differences of 1.6 of the `tls-x509` report disappear. The wire enum stays private to the reader.

## BUG-016 - SCTs in an OCSP response cannot be reached

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

**`parse_sct_list` says it handles SCTs "in an OCSP response"**, but `OcspSingleResponse` does not surface
`singleExtensions`, so a caller cannot get at them.

## BUG-017 - `Subtree::from_names` takes a URL where a host is wanted

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

**`Subtree::from_names` turns `GeneralName::Uri` into a URI host.** A real URL gives a base that is refused later as
`InvalidBase`. The type of the input promises a URL.

## BUG-018 - A dead condition in `encode_subtrees`, and `OcspCheckError` is not re-exported

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

- **`encode_subtrees` checks `s != "."` for DNS.** `strip_trailing_dot(".")` keeps the dot and `is_domain(".")` is
  false, so it is `DnsSubtree::Invalid` already. The extra condition is dead.
- **`OcspCheckError` is missing from the re-exports in `x509/mod.rs`** although its siblings are there. It is
  reachable only as `x509::ocsp::OcspCheckError`.

## BUG-019 - The signature of a CSR on itself is checked without a policy

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

**CSR self-signatures have no policy variant.** Certificates, CRLs and OCSP responses have
`verify_signature_with_policy`. `CertificationRequest` has only `verify_self_signed`, which takes RSA with SHA-1,
and `RequestReview` does not show the algorithm. A CA has to know to look.

## BUG-020 - Adding a root can make a pinned server fail

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

A store with only a pin (a server certificate that another CA issued) does not request OCSP
(`requests_ocsp` → `has_issuer()` is false), and the server is accepted. Add any issuing CA to the same store, also
one that has nothing to do with this server. Now the client sends `status_request`. If the server staples, the path
over the pin is refused in `check_completed` with `OcspRefusal::NoIssuer`, and there is no other path. The server
that was trusted is refused, *because more was trusted*.

A pin for an internal server beside `RootCertStore::mozilla()` is the ordinary way to get there. The tests
(`a_staple_on_a_pinned_leaf_needs_its_ca`, and the table before it) cover the pin alone and the pin with *its own*
CA, not the pin with a stranger's.

RFC 6066 is the reason given: a response that was asked for has to satisfy. But the client asked for a sake that
does not concern this path. Options:

- Let an exact external pin stand on its own: a response nobody can judge is told in the diagnostics and does not
  refuse. A readable response that says revoked needs a decision.
- Or do not request OCSP if the store has any external pin.

I prefer the first. Trust grants should add up.

`ClientCommon::requests_ocsp` decides by the *store* (`RootCertStore::has_issuer`). `check_completed` decides by
the *path* (`Grant::ExternalPin`). This is where this entry comes from.

## BUG-021 - A shown revocation is lost to the work limit

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

`check_staples` remembers a revocation before it returns `Limit` ("What an earlier response has shown is known all
the same"). `Work::refuse` then calls `remember_search(limit, explains)`, which protects the earlier fault only if
`explains` is true. In the ordinary phase `remember` compares severities, and `Limit` (7) beats `Revoked` (6). The
peer is refused either way, but with `Limit(Signatures)` and `bad_certificate` in place of `Revoked` and
`certificate_revoked`.

The test `a_revocation_outlives_the_allowance` passes because it uses `refuse_p256`, where the path is walked in the
explaining phase. With the default policy the same chain takes the other branch. Found by reading, so confirm it
with that test under `IssuerPolicy::accept_p256()`.

The platform path does better: `StapleChecks::check` returns on the first revocation. I would put `Revoked` above
`Limit`: running out of work cannot make a proven revocation less true.

## BUG-022 - "Not yet valid" is told as `Expired`

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

`CertificateReason::diagnostic` maps `Expired`, `NotYetValid` and `OutsideValidity` to
`CertificateRejection::Expired`, which has no other variant. A wrong clock on the client is the common cause of
`NotYetValid`, and the event sends the operator to the server's certificate. `UnsupportedCritical` loses its OID and
`RejectedIssuer` its nested reason in the same way.

## BUG-023 - Which CRLs may enter a store depends on the method that adds them

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

- Through `add_der` or `add_all_pem` a list without a number is accepted without a word. It can never count
  (`check_revocation` skips it), but it *names its issuer*, so from then on every certificate of that issuer is
  `RevocationUndetermined`. `refresh` refuses the same list up front. An operator should learn it when adding the
  list, not from failed handshakes.
- A numberless list that is signed and current and names the certificate is passed over, and if another usable list
  of the issuer does not name it, the certificate is accepted. For undated lists the opposite was chosen, with the
  argument that refusing them "would forget what they do revoke". The test `a_crl_counts_by_its_number` shows that
  the case of a single list is deliberate. The one with a second, usable list deserves the same thought. If
  admission requires a number (this entry), the question disappears.

`CrlStore::refresh` requires `check_admission` (a readable algorithm and a number). `add_der`, `add_pem`,
`add_all_pem` and `add` do not. `StapledCrl::from_der` says that it is "what admits a staple", but its other caller,
`ServerIdentity::stapled_crl`, adds `check_admission` and `is_dated` on top.

So the answers disagree today. See this entry for the effect. *Owner:* an `AdmittedList` type that is the only thing a
`CrlStore` holds, made by one function that states what is required. The undated case is then a property of the
value and not a second check.

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

- `check_admission`: algorithm readable, number present.
- `check_revocation` in `tls/pki/revocation.rs`: admission by key and policy, number, dates, signature, and that without
  `nextUpdate` it only revokes.
- `ServerIdentity::stapled_crl`: `check_admission` and `is_dated`.
- `StapledCrl::from_der` when a client judges: readable only.
- `CrlStore::add_der`, `add_pem`, `add`: readable only. `CrlStore::refresh`: `check_admission` as well.

So `add_der` takes a list without a number that `refresh` refuses. In the store it requests coverage and can never
satisfy it, so unless another list of that issuer is usable, all its certificates fail. That is closed, but the operator learns it from failing
handshakes and not from the call that caused it. The documentation of `add` does not mention it. With `AdmissibleCrl` as
what a store holds, the difference is gone. The stapled one from a peer needs the lenient reader, which can stay.

**`CertificateRevocationList::check_admission`.** `Listed::number` is a `Result<Option<CrlNumber>, Error>`, and
whether a list can count is asked by `check_admission`, `required_number`, `StapledCrl::check_admission` and
`StapledCrl::is_dated`. An `AdmissibleCrl` with a `CrlNumber` and a readable algorithm, plus
`Expiry::{Until(Time), RevokesOnly}` for `nextUpdate`, turns the questions into construction. See this entry.

## BUG-024 - `SystemTrust::skipped` gives a sample and does not say so

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

`SystemTrust::skipped()` returns `report.skipped`, which is only a sample of at most 64, and the total count is
dropped with the report. The accessor does not say so.

## BUG-025 - A root whose limits were lifted is reported by one method alone

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

`RootCertStore::add_all_pem` lifts Mozilla's limits from a root that a bundle has added before. That is
documented and reported (`relaxed`), but only here: `add_der` and `add_pem` discard the `Admission`.

## BUG-026 - The error for a CA certificate as a server's leaf depends on where it is found

*Hunter `tls-trust`; paths relative to `crates/straumr-tls/src/`, and `tests/` is that of the crate.*

`check_leaf_profile` reports a leaf with `keyCertSign` and no CA status as `ForbiddenKeyUsage(KeyCertSign)`, and a
leaf that is a CA as `ExactAnchorRequired` later. The error for the most common mistake ("I pointed the server at
a CA certificate") therefore depends on where it was found.

## BUG-027 - The TLS 1.3 handshake secret stays in freed heap

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

`ServerKeys` (`conn/client.rs`) and `FlightKeys` (`conn/server.rs`) are boxed. Their comments say why: "Kept in a box and used where it is, since a secret that is moved away stays behind as well."

`KeySchedule::application(mut self, …)` in `crypto/schedule.rs` takes the schedule by value. The callers are:

- `on_finished` in `conn/client.rs`: `keys.schedule.application(&transcript.current_hash())`, with `keys: Box<ServerKeys>`
- `Signing::finish` in `conn/server.rs`: `keys.schedule.application(…)`, with `keys: Box<FlightKeys>`

That is a partial move out of a `Box`. The callee's copy is wiped. The heap slot counts as moved from, so the `Zeroizing` in it never runs, and the box is freed with the bytes in place. An optimiser might pass the slot itself, but nothing guarantees that.

What stays is the Handshake Secret. With the transcript hash it gives the master secret, and so generation 0 of both application traffic secrets and the exporter secret. The comment on `ServerKeys` names exactly that as what must not happen, because it undoes key updates.

Fix: let `application` take `&self`, derive the master stage into a new `Chain`, and let the box drop with its contents in place.

## BUG-028 - ML-KEM key seeds stay in freed heap

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

`Reserved::share` in `crypto/kex/tls13.rs` calls `MlKem768DecapsKey::from_seeds(*seed)` and `MlKem1024DecapsKey::from_seeds(*seed)`, with `seed: Box<KeySeeds>`. `KeySeeds` (`crates/straumr-crypto/src/mlkem/mod.rs`) holds its 64 bytes inline in a `Zeroizing`. Moving it out of the box leaves `d` and `z` in the freed block, and those regenerate the whole decapsulation key. It happens for every hybrid share that a client sends, which is the default offer. The comment above `Material` ("Move only handles between vectors") shows that the authors meant to prevent this.

Fix: `from_seeds(&KeySeeds)`, or have it take the `Box`.

**A test that would find both.** `straumr-test-support` has `freed::{Freed, search}`. The proxy, WebSocket and family tests use it. I found no use in `straumr-tls`. A binary that runs a handshake for each version and role, with the traffic secrets and scripted seeds as markers, belongs there. A key log supplies most of the markers. The handshake secret and the seeds need a scripted entropy source or a recomputation.

## BUG-029 - `reply_required` can never be true for TLS 1.3

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

`ConnectionCore::reply_required` in `conn/record13.rs` is `received_close_notify && alerts == Unversioned`. `received_close_notify` is only set for `AlertAction::Close`, and `InboundAlertPolicy::Unversioned.classify` returns only `Continue` or `Fatal` (`codec/alert.rs`). `settle_version` never goes back to `Unversioned`. So the method is constantly `false`, and so is its use in `send_application_data`.

The doc comments have slipped too. "True once the peer's `close_notify` has been processed" stands on `reply_required` and not on `received_close_notify`. In the `RecordLayer` trait (`conn/engine.rs`) the first line above `reply_required` belongs to another rule. Say "closing is mutual" as a fact of TLS 1.2 instead.

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

**`ConnectionCore::reply_required` is always false** (`conn/record13.rs`, outside of my scope). It
needs `received_close_notify` while the alert policy is still `Unversioned`, but `Unversioned` never
classifies an alert as `Close`, and the policy never goes back. The right value for TLS 1.3 is
`false`; say that. The comments on this method there and in the `RecordLayer` trait are those of its
neighbours.

## BUG-030 - Broken invariants are reported as the caller's or the peer's fault

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

`Error::InappropriateState` means API misuse, and `Error::diagnostic` maps it to `TlsFailure::Misuse`. It is also what the engines return when their own invariants fail. For example:

- `on_finished` in `conn/client.rs`, for a missing `PreparedSigner`
- `Ephemerals::choose` and three places in `on_server_hello_done` (`conn/client12.rs`)
- `Advertisement::retry` (`conn/hello.rs`), for a hello without `key_share`
- `Shares::new` and `ClientExchange::new` (`crypto/kex/tls13.rs`)
- `Engine::step`, for a complete handshake without a suite
- many transitions in `conn/record13.rs` and `conn/record12.rs`

An operator then reads "misuse" for an engine bug.

`InternalFault` exists for this, but `Error::alert` in `error.rs` gives its cases alerts that blame the peer: `KeyExchangeCurve`, `SchemeWithoutVerifier` and `MissingTrafficSecrets` say `illegal_parameter`, `RecordSeal` and `RecordLength` say `record_overflow`, and `MissingRecordSizeLimit` says `unsupported_extension`. All of them are `internal_error`.

STR-081, STR-090 and CON-051 make most of these states impossible. The rest should be `InternalFault`, and `InappropriateState` should be left to calls that a user makes.

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

Three tables answer "whose fault is this":

- `Error::alert` and `TlsLimit::alert` (`error.rs`)
- `TlsFailure::class`, `TlsFailure::level` and `TlsFailureLimit::class` in
  `straumr-diagnostics/src/tls.rs`
- `Session::signing` (`connection/session.rs`), which sends `internal_error` for every failure of a
  signing step and does not ask the error

They disagree today:

- `InternalFault` is `Internal`/`Local` to the diagnostics ("a bug in straumr"), while `Error::alert`
  tells the peer `illegal_parameter` for `MissingTrafficSecrets`, `KeyExchangeCurve` and
  `SchemeWithoutVerifier`, `unexpected_message` for `MissingApplicationEpoch`, `unsupported_extension`
  for `MissingRecordSizeLimit`, `record_overflow` for `RecordLength` and `RecordSeal`, and
  `handshake_failure` for the rest. Those alerts blame the peer for our bug. `internal_error` is the
  alert for all of them. The test `local_failures_keep_their_alerts` pins the present table, so it was
  carried along, not chosen for each case.
- The local signer pair in STR-094: `handshake_failure` or `internal_error` for one failure.

The owner of class and alert should be the failure type in the TLS crate, with one table.

**Internal faults are reported to the peer as its own.** See this entry.

## BUG-031 - The same mistake in the choice of suite has two alerts

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

A server that selects a suite of the other version gets:

- TLS 1.3 chosen with a 1.2 suite: `ProtocolFault::SuiteOfTls12`, `handshake_failure`
- TLS 1.2 chosen with a 1.3 suite: `ProtocolFault::UnofferedSuite12`, `illegal_parameter`

A spanning client offered both suites in one list, so the two cases mirror each other. I see no reason in the code for the difference. `illegal_parameter` fits both.

## BUG-032 - A TLS 1.3 client ignores `signature_algorithms_cert` for its own chain

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

`parse_certificate_request_13` parses `signature_algorithms_cert` and drops it. The TLS 1.2 client holds its chain to the server's list (`EngineIdentity::chain_is_listed`), and the 1.3 client sends whatever chain it has. A test comment in `tests/refusals.rs` says that this is on purpose ("leaves it to the server"). My recollection of RFC 8446 §4.4.2.3 is that a client's certificates must be signed with an acceptable algorithm. Check the text, then either enforce it or say in the parser why not.

## BUG-033 - A TLS 1.2 ServerHello that echoes `supported_groups` is refused

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

`on_server_hello` in `conn/client12.rs` refuses any extension outside its list as `NotOfTls12`, `supported_groups` included. From memory, some deployed servers echo that one in TLS 1.2 and other stacks tolerate it. I have no evidence from this repository. Worth an interop probe.

## BUG-034 - Misplaced comments in the TLS key schedule and the TLS 1.2 client

*Hunter `tls-protocol`; paths relative to `crates/straumr-tls/src/tls/`.*

- The module docs of `crypto/prf.rs` and `crypto/schedule.rs` end with the same paragraph about the DRBG personalisation of the client signer. It belongs to `crypto/sign.rs` alone.
- The comment above `suites_for_tls12` (`conn/client12.rs`) speaks of "a fresh offer and a handoff". A handoff does not use the function.

## BUG-035 - Trust settings that the chosen kind of trust cannot use are refused, or ignored without a word

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

`Common` (`config.rs`) holds `crls`, `verification_time` and `certificate_verifier` for both roles and
every kind of trust. Which of them mean anything depends on a value held elsewhere, so it is checked
afterwards:

- `PlatformConflict::{AdditionalVerifier, Crls, VerificationTime}` refuses them beside a platform
  verifier.
- `ConfigError::ClientAuthRequired` refuses verifier and CRLs on a server that asks for no
  certificates. `without_client_auth` has to clear two fields of another struct to stay valid.
- **`ServerAuth::Dangerous` is not asked at all.** `ClientSettings::check_trust` returns `Ok` for
  everything but `Platform` once the private profile is dealt with. CRLs configured beside
  `Trust::dangerously_accept_invalid_certificates` are never read: `server_verdict` takes the
  `leaf_key` path. The same question, "is this setting inert under this trust", gets an error for one
  kind of trust and silence for the other. The documentation of the dangerous constructor does say that
  revocation is not checked, but a caller who sets both gets no sign of it.

Proposal: `Trust::Builtin { roots, names, crls, time, extra }`, `Trust::Platform { verifier, names }`,
`Trust::Unchecked { extra }`, and `ClientAuth { roots, demand, limit, crls, time, extra }`. The three
conflicts, `ClientAuthRequired` and the special case in `without_client_auth` cannot be expressed then.
`ServerAuth` and `VerificationPlan` already have almost this shape and become one type.

`clock` and `verification_time: Option<Time>` are also one axis, "what time certificates are judged
at". `ServerConfig::clock` says it returns "the clock that the certificates of clients are checked by",
which is not true if a time is pinned. An `enum JudgedAt { Clock(Arc<dyn WallClock>), Pinned(Time) }`
says it. The acceptor's certificate aging wants the wall clock and should ask for that by name.

**CRLs beside unchecked trust are ignored without a word.** See this entry.

`ServerConfig::builder`'s documentation says "asks for no client certificates", while the settings
that need them can still be set and are refused at `build` (this entry).

## BUG-036 - A key log whose writer panics stops for good without an event, and says "failed" in optional fields

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

`KeyLogStatus` and `Event::TlsKeyLogFailed` describe one outcome as `write: Option<ErrorKind>`, `flush:
Option<ErrorKind>` and `exhausted: bool`, with impossible combinations. `KeyLogStatus::stopped` does
not say why: allowance spent, or the writer panicked. In the second case `Batch::drop` stops the sink
and **no event is reported**, so a key log that stops for good after a panic is only visible to who
polls `status()`. Use `enum KeyLogEnd { Exhausted, Unwound }` and an outcome for write and flush, and
report both ends. The `sink: usize` number deserves a newtype like the other ids in
`straumr-diagnostics`. On systems other than Unix and Windows, `open_private` fails with prose in place
of a `KeyLogRefusal`.

**A key log whose writer panics stops for good without an event.** See this entry.

## BUG-037 - A key log is reported again for each variant of a configuration

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

`with_alpn` on the server exists, in part, so that "a key log is not reported again". The client has no
such path. `TlsConnector::new` rebuilds the configuration to set ALPN and reports `TlsKeyLogEnabled` a
second time. `TlsPolicy::config` in straumr-http rebuilds a factory's configuration on every connection
if any override is set, so each connection reports it twice: once in the factory and once in the
rebuild. The question is "is this a new configuration or a variant", and only the server answers it.
With ALPN and name out of the compiled part (STR-095, STR-100) a variant needs no `build`.

The same rebuild has a cost: for its own sources `TlsPolicy::config` calls `build` on every dial and so
compiles policy, offer and engines each time, though only name and ALPN differ.

**`TlsKeyLogEnabled` is repeated** by `TlsConnector::new` and, on every connection, by a
straumr-http factory with overrides. See this entry.

## BUG-038 - May HTTP/2 run over TLS 1.2? Client, server and documentation disagree

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

- `lib.rs`, on `ALPN_H2`: "This stack negotiates it only with TLS 1.3."
- Server: `select_alpn` (`conn/common.rs`) never selects `h2` in TLS 1.2.
- Client: `ClientSettings::resolve` permits `h2` with TLS 1.2 if P-256 and
  `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` are offered (`Http2Baseline`). `check_alpn` in the TLS 1.2
  client accepts `h2` as an answer. `Protocol::negotiated` in
  `straumr-http/src/transport/negotiation.rs` looks at the protocol name alone and goes on with HTTP/2.

So the documentation is wrong for clients, and nothing ties the three together. Decide it once, as a
method on the protocol type of STR-098, for example `AlpnProtocol::permitted_in(TlsVersion)`, used by
selection, by the check of the answer and by the configuration. If the answer is "TLS 1.3 only",
`Http2Baseline` goes and the client must refuse `h2` in a TLS 1.2 ServerHello. If it is "yes under RFC
9113", correct the documentation and state why the server is stricter.

**The documentation of `ALPN_H2` is wrong for clients.** See this entry.

## BUG-039 - The two record layers check a write in opposite order

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

**The two record layers check a write in opposite order** (outside of my scope). TLS 1.2 asks the
queue and then the key, TLS 1.3 the key and then the queue. A comment in a test of `record12.rs`
notes it. With both exhausted, a TLS 1.2 caller is told to drain and try again, which then fails
for good. The key should come first in both.

## BUG-040 - A panic of the engine takes back that the handshake was complete

*Hunter `tls-surface`; paths relative to `crates/straumr-tls/src/tls/`.*

`Session::advance` drops a panicking engine and keeps empty `Remains`. After that
`is_handshake_complete` is false for a connection that was complete before. It is the safe
direction, but `Connection::is_handshake_complete` promises that completion "stays true across a
later failure" only in a comment on the field, and a panic is the exception.

## BUG-041 - The caps on certificate checks and on worker threads are both 1024 and count different things

*Hunter `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

`tls/limits.rs`, module `scheduling`, has `VERIFIER_THREADS = 1024` and `CREW_THREADS = 1024`.

- `Checks` in `stream/crew.rs` counts certificate checks and refuses with `VerifierLimit::AtOnce`,
  a diagnostic event and a counter in `VerifierStats`.
- `Crew` in `stream/crew/workers.rs` counts live threads: verifier jobs, waits for a signer's
  descriptor (`wait_ready`), jobs still inside their wake, and idle threads. It refuses with
  `io::Error::other("TLS worker capacity exhausted")`.

As soon as one signer wait holds a thread, 1024 checks no longer fit. `Reserved::under` then takes
the check's place successfully and fails in `CREW.reserve()`. The consequences:

- The error is `VerifierUnavailable` with an anonymous `io::Error` as its source. The documentation of
  `VerifierLimit` and of `new_async` promises a `VerifierLimit` as the source.
- No `TlsVerifierLimitReached` event is reported, and `VerifierStats::refused_at_once` does not move.
  An operator sees `taken` below `at_once_limit` and no refusals, while handshakes fail.
- Signer waits can starve verification of the whole process, and the reverse. A server with a slow
  descriptor-based HSM holds one thread for each waiting handshake. At 1024 of them no blocking
  verifier gets a thread. The reservation of signer waits has no share, no typed limit, no counter.
- A signer wait that finds no thread goes through `signer_lost` and becomes `Error::SignerFailed`,
  shown as "the handshake signer did not sign". The signer did nothing wrong.

There is a narrower form without any signer: `Promise::keep` frees the check's place before the wake,
but the thread returns to the idle list only after the wake (`Crew::serve`). At exactly the cap a new
check can get a place and no thread.

`limits.rs` asserts `ABANDONED_VERIFIER_THREADS < VERIFIER_THREADS`, but nothing relates
`VERIFIER_THREADS` to `CREW_THREADS`.

**Move.** One owner for admission. A `Crew` that admits by a typed purpose, `Purpose::{Check, SignerWait}`,
with a share for each, one lock, and one typed refusal:

```rust
enum WorkerRefusal { ChecksAbandoned, ChecksAtOnce, SignerWaits, Threads, Start(io::Error) }
```

The event, the statistics and the error all derive from that value. Better still, make descriptor
waits need no threads (see the check that the engine hands out, in `todo.md`, and CON-072), and only one kind of work remains.

The numbers 64 and 1024 are also written in prose in `crew.rs`, in `tokio_io.rs` and elsewhere, and held
in step by tests that `include_str!` source files (`a_limit_has_the_numbers_it_says`, and
`published_limits_match_the_engines` in `tls/limits.rs`). `VerifierStats` already publishes both limits.
Refer to its fields and delete the prose copies and those assertions.

## BUG-042 - Failures of the worker are reported as the transport's

*Hunter `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

`Awaited::wait` in `stream/reactorless.rs` returns `io::Error::other("TLS worker ended without a result")`
and `"TLS worker result already taken"`. `take_in_async` passes that on with `?`, so an async
constructor returns a bare `io::Error`. `StreamFailure::of` classifies by exclusion: whatever is not
TLS, `Closed` or `Panicked` is `Transport`. So:

- `failure_cause` says `TlsCause::Transport(Other)`, and so `straumr_http::error::TlsFailure::new`
  reports a transport cause for an internal fault of this process.
- `straumr-proxy` had to work around it. `Heard` in `connector/proxy_tls.rs` wraps every socket error
  in its own marker `Wire`, and its comment gives the reason: the TLS driver has work of its own that
  can fail, "a worker thread, the engine". Its test treats an unmarked "failed to spawn a thread" error as
  `ProxyTlsFault::Handshake`. The same value is `Transport` to `StreamFailure::of`. That is an
  existing disagreement about the same error.

It is rare (the job has to be lost before it publishes), but it is exactly the case where a retry
policy must not conclude that a route is down.

Also reported as prose: `"missing signer deadline"` in `wait_for_signer`, for a state that
`Deadline::at` rules out. An API of `straumr_time::Arm` that takes an `Instant` would remove the branch.

**Move.** A typed `WorkerFailure` in the TLS error, class `Local`. With typed failures (CON-068) the constructor cannot leak a bare
error at all.

## BUG-043 - Whether a TLS stream may be handed over is answered in two ways, and fields are copied by hand

*Hunter `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

- `try_map_transport` builds a new stream with `start` and then copies `plain`, `offset`, `quiet`, `goodbye`,
  `read_phase`, `search` and `answer` by hand. A field added later is silently reset. With the struct of
  STR-105 this is a move of `core`.
- "May this transport be handed over" is answered twice and differently. `try_map_transport` refuses once
  `ending != Open`, because the async shutdown of the transport has begun. `into_parts` checks only
  `transferable()` and hands out a transport that is half closed, or whose close is pending, without
  saying so. Tests pin the first rule (`handoff_refuses_pending_and_completed_transport_shutdown`) and
  none the second. Put the check into `transferable`, or return the state with the parts.
- If `convert` fails, the session, the unread plaintext and the transport are all gone. Return them
  in the error where the conversion gives the transport back.
- `Tunnel::leave` in `straumr-proxy/src/connector/tunnel.rs` uses `into_parts`, closes the session by hand and
  writes the alert itself, only to avoid waking a task. This is a missing operation:
  `TlsStream::into_goodbye(self) -> Option<(S, Vec<u8>)>`, which owns the rule that nothing follows a partial
  record.

## BUG-044 - Decrypted plaintext is freed and not wiped

*Hunter `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

**Plaintext is freed and not wiped.** `hand_out` drops `plain` with `Vec::new()`, and `RecordBuffers::app_in`
and `inbuf`, in which records are decrypted in place, are dropped the same way. I found no wiping in
`conn/records.rs` or the drivers. If application data counts as secret, this is a gap: it can hold
passwords and tokens. If it is deliberately outside the promise, the code should say so there.

## BUG-045 - A quote in `Connection` hides the elements behind it

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

`list_elements` respects quoted strings, for every field. `Connection` holds only tokens, so a quote there is malformed.
The effect: `Connection: "a, close` has one element, and `close` is not seen. The reference parser has the same rule and
`prop_reference.rs` asserts it (two requests on that connection). For `HopByHop::new` it means that
`Connection: "x, X-Secret` names one odd field, and `X-Secret` is forwarded. A neighbour that splits at every comma closes
the connection, or strips the field.

The choice errs towards the permissive side in both cases. For `Connection` I would split at every comma, or treat a
member that is no token as `close`. `straumr-ws` already fails closed. This is a question of its own ("list grammar per
field") that nobody owns.

## BUG-046 - Whether a field is sensitive cannot be said on HTTP/1.1

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

`HeaderField` has `sensitive: bool`, `http::HeaderValue` has `is_sensitive`, and h2 passes both on to
`trace_credential(name, field.sensitive)`. `Request::header(name, value)` has no place for it, so
`Request::check_field` calls `trace_credential(name, false)`. The same request with a sensitive `x-ref` is refused as a
`TRACE` by the h2 engine and sent by the h1 engine. In the family `straumr-http/src/client/policy.rs` asks first, with
the mark, so nothing leaks there. Direct users of the core get two answers.

## BUG-047 - The HTTP/1.1 client does not tell its buffer that a body is coming

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

**Only the server tells the buffer that a body is coming.** `Buffer`'s module comment says that a parser waiting for body
bytes calls `await_body`, to get a window worth a read. `ServerConn::poll_body` does. `ClientConn::poll_body` calls
`need_input`, which is `await_input`, so a driver of `ClientConn::read_buf` stays at the smallest buffer for a large
download. `straumr-http` uses `feed`, which grows the buffer, so the family does not notice. `Decoder::receive` is shared
by both and is the place to say it.

## BUG-048 - An idle HTTP/1.1 client connection keeps its grown input buffer

*Hunter `http1-core`; paths relative to `crates/straumr-http-core/src/`.*

**Client buffers of idle connections.** `straumr-http` never calls `shrink_idle` on `ClientConn`. A pooled HTTP/1.1
connection keeps whatever its input buffer grew to, up to `buffer_capacity()`. The server shrinks its own. A lead, not
measured.

## BUG-049 - A legal client configuration ends in "invariant" for HTTP/2

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

- `ClientLimits::request_field_bytes` is a plain `usize`. `client/config.rs`, `derive`, destructures it as
  `request_field_bytes: _`, so no upper bound is checked. The same goes for `request_fields`. `url_bytes`
  has only a minimum.
- `Connection::write_section` (`conn/mod.rs`) has a fixed limit, `tuning::OUTPUT` (256 KiB), on the
  decoded size of a section, and returns `SendError::SectionTooLarge { limit }`.
- `H2Engine::begin_prepared` (`session/http2.rs`) maps `Busy`, `GoingAway`, `Closed` and `Field(_)`. The
  rest falls to `_ => return Error::invariant_from(e)`.

So a client configured with, say, `request_field_bytes = 1 << 20` that sends 300 KiB of headers to an
HTTP/2 origin is told that straumr broke an invariant of its own. The defaults (64 KiB of fields and 64 KiB
of URL) stay below the limit, so this only happens after configuration. Either the setting is
validated against the core's limit, or `SectionTooLarge` maps to the request field limit. Better: the
limit becomes a real setting of the engine (see CON-090), and both layers read it.

The server has the same shape with a different wrong label. In `web/h2.rs`, `Conn::send` turns any
`SendError` into `Failed::internal`, so an application that makes a response head over 256 KiB is
reported as an internal fault of the server. `FailureCause::Application` is documented as covering "a
reply that cannot be sent".

## BUG-050 - `SendError::OutputFull` has no wake-up

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

`write_section` refuses a head or trailers with `OutputFull` once 256 KiB are queued, and says "drain
output before attempting another". `Event::Writable` is only ever produced for a stream whose
`wants_write` is set, and only `send_data` sets that. A driver whose head was refused gets no event.

It gets worse with `Config::try_max_output`. `DATA` is bounded by `config.max_output`, but sections are
bounded by the constant. With `max_output` above 256 KiB, one large body can keep the output above the
section limit, and every other stream's head is refused for as long as that lasts.

Neither production driver reaches this: the client stops at 16 KiB, the server at 64 KiB. It is reachable
for anybody else who drives the published crate. Set `wants_write` (or an equivalent) in
`write_section`, and derive both bounds from one setting.

## BUG-051 - The peer's `GOAWAY` debug data is dropped

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

`conn/mod.rs`, `Frame::GoAway { code, last_stream, .. }`: the debug bytes are discarded, and
`PeerGoAway` has only `code` and `last_stream`. This side does send debug text (`close_with`,
`RESETS_SPENT`), so it knows how useful it is. An operator whose connections are closed by a peer
with `ENHANCE_YOUR_CALM` and `too_many_pings` sees the code alone. Keep a bounded copy (`tuning::MAX_DEBUG`
is there), shown as untrusted peer text or by length only in `Debug`, and behind an accessor.

## BUG-052 - Nobody enforces a SETTINGS acknowledgment

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

`Connection::settings_acked` says a driver that wants `SETTINGS_TIMEOUT` can use it. The only callers are
tests and a fuzz target. Neither the client session nor the server driver reads it. RFC 9113 makes the
timeout optional, so this is not a violation, but the API reads as if somebody did it. Decide: enforce
it in the drivers, or say in the engine that nobody does.

## BUG-053 - A `SETTINGS` ACK is accepted before the `SETTINGS` has left

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

`Probes::confirm` takes an ACK for a `PING` only when the probe has been handed to the transport
(`*end <= consumed`). The `SETTINGS` ACK path checks only `settings_unacked == 0`. A peer that acknowledges
blind is refused credit for a ping and believed for settings. The effect is small (the decoder's table
maximum changes early, which only the lying peer notices), but it is the same question, "can the peer
have read this yet?", answered two ways a few lines apart.

## BUG-054 - The first flight is charged before the client can know the cap

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

`request_block` refuses streams over `max_concurrent_streams` and charges each to the reset budget
(`refuse` calls `pay_for_reset`). Until a client has read this side's `SETTINGS` it may assume no
limit. With the defaults (cap 100, burst 200), a client that opens more than 300 requests in its first
flight has the connection cut off with `ResetsSpent`, having broken no rule. The engine knows when this is
the case: `settings_unacked` is still above zero. Such refusals could be free, or bounded by an account of
their own.

## BUG-055 - An HTTP/2 204 with `content-length` is taken, a 1xx with one is malformed

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

**A 204 with `content-length` is taken, a 1xx with one is malformed.** `check_response` in
`conn/fields.rs` refuses only the informational case. RFC 9110 section 8.6 forbids both alike.
HTTP/1.1 tolerates both, and says why in `parse/interpret.rs`. If HTTP/2 is to be strict, 204 belongs in.

## BUG-056 - During a drain, `HEADERS` on an even stream is swallowed

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

**`Identity::Excluded` is tested before "even stream".** During a drain, `HEADERS` on an even stream above
the cut-off is swallowed as a control frame, while the same frame is a connection error at any other
time. Harmless, but the order is accidental.

## BUG-057 - The server drops `:scheme` and compares it with nothing

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

**The scheme is dropped by the server.** `web/h2.rs` calls `ReceivedRequest::into_projection`, which
throws away `RequestForm`, and with it `:scheme`. Nothing compares `:scheme` with the transport, and the
application cannot see it: `http` over TLS is served silently. See STR-118.

## BUG-058 - A comment stands on `ResetOutcome` that belongs to `Queued`

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

**A doc comment sits on the wrong item.** "An event that owns all it reports, so it can wait" is
attached to `enum ResetOutcome` and belongs to `enum Queued` below it (`conn/mod.rs`).

## BUG-059 - The acknowledgment of the adaptive ping is not counted as evidence

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

**The adaptive ping's ACK proves nothing.** It shows that the peer has read everything ahead of it, but
only `Probes::confirm` raises `acknowledged`, and the `BDP_PING` path does not go through it. A server
can then send an extra ping to learn what it had been told.

## BUG-060 - `finish_trailers` has a dead parameter

*Hunter `http2-core`; paths relative to `crates/straumr-http-core/src/`, and `conn/` is `h2/conn/`.*

**`finish_trailers` has a dead parameter.** `received: u64` is `0` at both production call sites. Only a
test passes something else.

## BUG-061 - A redirect to another origin strips `If-Match` and still repeats the request

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

Three sites decide whether sending a request again is safe:

- `policy.rs::repeats`, for a lost connection: idempotent method, or known unprocessed.
- `RedirectPolicy::next`: the redirect kind and whether a body can be replayed.
- `policy.rs::can_forward_cross_origin`: which fields go along.

Nobody asks whether the request still *means* the same. On a 307 or 308 to another origin,
`RedirectPolicy::next` refuses only if there is a body that is not empty
(`RedirectRefusal::CrossOriginBody`). A bodyless `DELETE`, `PUT` or `POST` is followed.
`headers.retain(can_forward_cross_origin)` then leaves `Accept`, `Accept-Language`,
`Accept-Encoding` and `User-Agent`, and drops `If-Match`, `If-Unmodified-Since` and
`If-None-Match` with the rest.

So `DELETE /doc` with `If-Match: "v1"`, answered `307` to another host, goes out as an
unconditional `DELETE`. The caller sees a success and nothing in `Response` tells. The same holds
for an idempotency key on an empty `POST`. It needs `Redirect::Follow`, which is not the default.
I found no test that names a precondition in this crate.

For a `GET`, `Range` is dropped in the same way. The caller asked for a part and gets a 200 with
the whole. That is legal and visible in the status, but it is a surprise on the common path from
an API to a storage host.

**Wanted:** one owner, `client/repeat.rs`, that answers "may this be sent again, there, in this
form" for both causes. If stripping would remove a precondition from a method that is not safe,
refuse with a new `RedirectRefusal::CrossOriginPrecondition`. Decide explicitly whether unsafe
methods without a body should cross origins at all.

`repeats` also lists the idempotent methods itself, where `straumr-http-core/src/client.rs` uses
`http::Method::is_idempotent` for pipelining. The two agree with the `http` versions I looked at
(1.5 and 1.6 include `QUERY`). The comment "New methods recognized by http require a replay
policy decision" suggests that the copy is deliberate. If so, a test over all known methods should
compare the two, so that the decision is actually asked for.

## BUG-062 - The body pipeline carries typed errors through `io::Error`, and our refusal is blamed on the application

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

`body::Reader` is `Box<dyn AsyncRead>`, so every internal stage has to encode its outcome as an
`io::Error` payload and the next has to dig it out:

| Fact | Encoded by | Recovered by |
|---|---|---|
| declared length missed | `body::Missed` | `Error::request_body`, by downcast |
| reader panicked | `body::Panicked`, in `session.rs` | `Error::body_failure`, by type test at query time |
| impossible read count | `body::ImpossibleCount` | same |
| codec, input or local failure | `decode::Failure` | `decode::classify` |
| any response failure | `io::Error::from(Error)` | `Error::from_body` |

Consequences that can be observed or are close to it:

- **Our refusal is blamed on the application.** `Body::reader` and `Body::reader_on` take a
  place from `ReaderService`. When its queue is full, `Places::take_reporting` gives a bare
  `QuotaExceeded`, and when the thread does not start, `Pipe::start` gives the OS error. Both
  become `ErrorKind::RequestBody`, and `Error::body_failure()` answers
  `RequestBodyFailure::Reader(io)`, documented as "The reader's error". The reader was never
  called. For connections the crate says `Local(LocalKind::Thread)` in the same situation. The
  default service is process-wide with 64 running and 1,024 waiting, so one busy component can
  cause this in another.
- **An operator does not see the panic.** `Panicked` and `ImpossibleCount` are not in the list
  of `shown::known`, so `Debug` and `OperatorError` print only the `io::ErrorKind`.

**Wanted:** an internal `trait BodySource { fn poll_read(..) -> Poll<Result<usize, BodyFault>> }`
with `BodyFault { Panicked, ImpossibleCount, Length(BodyMismatch), NoReaderPlace,
ReaderNotStarted(io::Error), Reader(io::Error) }` on the way up. On the way down, `Hold`,
`Bounded`, `Gzip` and `Zstd` return `Result<usize, Error>` directly. `io::Error` then appears
only at the public edge (`impl AsyncRead for Response`) and around the one codec that forces it
(`async_compression` for Brotli). `Input`, `Failure::Input`, `from_body` and most of `recover`
go away.

## BUG-063 - `HttpsOrLoopback` passes over a Unix connector

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

**`HttpsOrLoopback` ignores the configured connector for loopback.** `Client::acquire` uses `Tcp`
for `Route::Localhost` and `Route::Loopback`. The policy's rustdoc says "direct loopback HTTP", and
`driver_loopback_is_direct_and_cannot_be_overridden_off_host` holds it. But with the `Unix`
connector, whose usual URL is `http://localhost/...`, choosing the stricter policy sends the request
to TCP port 80 instead of the socket. Either `Config::validate` should refuse the pair, or a
connector should be able to say that it is local by itself.

## BUG-064 - Nobody checks that the transport of a connector fits the origin and the route that was asked for

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

`transport/stream.rs` has the right private type: `Security::{Hop(Hop), Origin(Option<HandshakeInfo>)}`. `Transport::into_parts` splits it into three loosely related public fields: `tls_peer: Option<TlsPeer>`, `origin_handshake: Option<HandshakeInfo>`, `plain: bool`. `session::spawn` then rebuilds a fourth, `opaque = !plain && tls_peer.is_none()`, and `Session::input_ended` tests `opaque || tls_peer.is_some()`, which is just `!plain` again.

Two consequences:

- **Unchecked contract.** `Target::connect` (`transport.rs`) is the one place every connection passes, and it only reports the handshake. Nothing in it, in `DialTicket::connected`, `session::spawn`, `H1Engine::begin_prepared` or `straumr-ws`'s `Dialer::establish` compares `target.origin.scheme()` with the security of what came back. For an `https` origin, `Hop::Plain` and `Hop::ProxyTls` are both wrong: neither authenticates the origin. The only visible trace is `Response::handshake == None`. Connectors are the application's own trusted code, so this is a missing guard and not an attack by a peer. But it is the one place where a wrapper's slip silently turns `https` into clear text.
- **Route rules are checked by whoever remembers.** `RouteRequirement::Tunnel` is honoured in `straumr-proxy/src/forward.rs` (`Mode::for_request`). `Target::connect` does not enforce it. `straumr-ws/src/dial.rs` checks the route itself after the fact. The HTTP client finds "forwarding route for an `https` origin" only in `H1Engine::begin_prepared`, once the connection is already pooled. All of them end in `InvalidRequest::Route`.

Proposal: keep `Security` whole and public, for example `Plain | ProxyTls | OriginTls(Option<HandshakeInfo>) | Opaque`. Have `Target::connect` return a transport already checked against the target: the security suits the scheme, forwarding only where the requirement and scheme allow it, and the protocol allowed by the caller (WebSocket needs HTTP/1.1). `Opaque` stays the explicit way for a connector to say "I do my own TLS". The check in `H1Engine` and the one in `straumr-ws` then go.

Of the test and fuzz connectors that I searched, I found none that gives a plain stream to an `https` origin. I did not check every one.

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

Only `Dialer::establish` checks, by matching `TransportRoute::Origin(Protocol::Http1)`. `Target::connect` is where the caller's requirement and the connector's answer meet, and it does not compare them. Check there, and return a type without a forwarding variant when a tunnel was asked for.

## BUG-065 - Is an end of input on an idle connection a clean close? (they disagree)

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

- `H1Engine::feed` with `idle` and no bytes returns `Ok(0)`. `Session::ended` then drains with `Retirement::PeerClosed` and the connection ends as `Retired`.
- `H2Engine::feed` with no bytes always returns `Err(Truncated)`, whatever `idle` says (it ignores the argument). An idle HTTP/2 connection that a server closes without `GOAWAY` ends as `Failed { Truncated }`.

So `PeerClosed` can never be reported for HTTP/2, and an ordinary idle close looks like a cut-off message in the diagnostics. The session knows that nothing is active, so it should decide this itself and ask the engine only about a message under way.

## BUG-066 - Documentation of `DialContext` names a parameter that does not exist

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

**Stale parameter names in public documentation.** `DialContext::dial` and `DialContext::resolve` describe what "`waits`" hears. The parameter is called `observer`.

## BUG-067 - A full queue for loading TLS roots is not reported

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

**A quiet failure path in `tls/roots.rs`.** If a load finds the queue for a place full, the caller gets `QuotaExceeded` and no `HttpRootLoad` event is sent, though a thread that cannot start is reported.

## BUG-068 - The recovery of a handler wait can be told before its failure

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

`EventSink::sampling` and `EventSink::handler_recovered` (`events.rs`) keep the streak in
`Counts::sampling`, an `AtomicBool`, and emit after the swap:

- Handler thread A: `sampling.swap(true)` returns false. It has not emitted yet.
- Handler thread B, whose wait went well, drops its `Borrowed` bell: `sampling.swap(false)` returns
  true, and it emits `HandlerRecovered`.
- A emits `HandlerSampling`.

The last word is then "sampling", for good if nothing else fails, while the state says recovered.
Every blocked handler of a server shares this flag, so two threads there are the normal case.

`Failing` (same file) says in its doc comment that "the end is never told before the beginning"
because only the maker of the attempts has it. `Threads::start` has several makers and does it
properly: the streak is behind `RefusingLock`, and `WeakSink::defer` sends to the local channel under
that lock and runs the diagnostics afterwards. `sampling` uses neither. The unit test in
`blocking/rest.rs` is single-threaded and cannot show it.

`web/park.rs` has the same shape for `PollRegistrationFailed`: the streak changes under the table
lock, both the failure and the `Recovered` are emitted after `drop(table)`, and `park` runs on many
threads.

Fix with the owner in this entry.

| Site | State | Serialised? |
|---|---|---|
| `Door::accepted`, `Starter::accept` | `Failing`, one owner | yes, by ownership |
| `Threads::start` | `Failing` in `RefusingLock`, `WeakSink::defer` | yes |
| `EventSink::{sampling, handler_recovered}` | `AtomicBool` in `Counts` | no, see this entry |
| `web/park.rs` registration | `Failing` in the table, emitted after unlock | no |

They also disagree in vocabulary: four streaks end in `Recovered { from: Streak }`, and the handler
streak has a `HandlerRecovered` of its own without `since_first_failure`.

Owner: a `Streak` cell in `events.rs` that has the state, the lock and the deferred report, with
`failed(event)` and `succeeded()`. Single-owner users pay an uncontended lock on a path that is rare.
`HandlerSampling` becomes `Streak::HandlerWait`, and `HandlerRecovered` goes.

## BUG-069 - A server that never starts leaves its stop unmarked on some paths

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

`Listen::ready_with` (`blocking/listener.rs`) calls `self.events.stop.shutdown()` when preparing the
listeners or opening the bell fails, so whoever holds a token hears that there is no server. These
paths return an error, or simply end, without it:

- `web::blocking::Server::serve`: `Poller::start(..)?` comes after `.ready()?` has succeeded. The
  `Ready` is dropped, and neither `Ready` nor `Listen` has a `Drop`.
- `web::blocking::Server::serve`: `self.validate()?` at the top.
- `blocking::Server::serve`: `validate_for(Mode::SimpleListener)?`.
- Any `Server` that is dropped without being served.

`StopSource` sits in the `Hall`, which a `ShutdownHandle` keeps alive. So a thread or task that waits
on `handle.token().stopped()` waits for ever as long as somebody holds a handle. If all handles are
gone the end is `Abandoned`, and `Stopped` stays pending then as well.

The question "a server that will not serve has stopped" should have one owner: a guard made with the
`Events` or `Hall`, which marks the stop when dropped before a `Term` takes over. `Term` already does
the equivalent for everything after `Listening`.

## BUG-070 - One peer's accept error pauses the listener

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

`retryable_accept` (`admission/door.rs`) has two classes: broken listener, and everything else. Its
comment says that unknown errors "can concern a single peer (including firewall refusals) or transient
resource pressure", and both then get the same treatment: `listener.retry.fail(now, accept_retry)`,
25 ms by default, and an `AcceptRetry` event. Resource pressure deserves that. A connection that was
aborted before it was accepted does not: the next one in the backlog is fine, and a remote side that
can provoke such errors can slow the listener down. `straumr_time::tcp::exhausted` already
classifies shortages, and `straumr-http` and `straumr-proxy` use it. The server does not.

Make it a type, `enum AcceptFailure { Listener, Host, Peer }`, from one function, and pause for `Host`
only. An unrecognised error should stay with `Host`, which keeps the protection against spinning.
Count or tell `Peer` without a pause.

## BUG-071 - A listener failure throws the drain report away

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

`Ready::serve` and `web::runtime::Server::run` both end in `result.map(|()| report)`. If the last
listener failed, the caller gets the `ListenerError` and loses the `DrainReport`, survivors included,
though the drain did take place. The channel has `Drained`, but it is best effort. The stub hit the
same problem and has its own answer, `stub::Finished { listener, verification }`. Serving should
return one outcome that holds both: how the listening ended and how the drain ended.

## BUG-072 - Two clock samples decide what a malformed body is

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

`Exchange::poll` says "What is malformed is that however late it is found", and there is a test for
heads. `Driver::collect` (`blocking.rs`) does the opposite for bodies: after `pump.poll(conn, now)` it
samples the clock again, and if the total has passed it returns `Timeout(Total)` before it looks at
the `Err` of the step. The upload loops in `web/drive.rs` and `web/blocking.rs` keep the parse error.
The window is small, between two samples, but the same bytes give 408 on one driver and 400 on the
others. Matching on `step` first and testing the time only for `Data` and `End` fixes it.

## BUG-073 - Stale or misleading text in the server's core

*Hunter `server-core`; paths relative to `crates/straumr-server/src/`.*

- `tuning.rs` says of `DEFAULT_WORKER_IDLE_TIMEOUT` that "The callback server has it without a
  setting". `blocking::Config::worker_idle_timeout` is that setting. The doc of `blocking::Server`
  still says a thread "ends after ten idle seconds", and the test `settings_callback_docs` pins that
  sentence, so the test now protects the stale claim.
- `examples/blocking_server.rs` does not use `blocking::Server` or `web::blocking::Server`. It is an
  accept loop that serves one connection at a time, ends the process on the first accept or
  `Socket::new` error through `?`, and leaves the connection id at zero. As the example of that name it teaches
  the wrong thing. `examples/tls_server.rs` is what a reader would expect of it.
- `DrainReason` in `straumr-diagnostics/src/server.rs` is documented as "How admission ended".

## BUG-074 - `EndReply` means something else on HTTP/2 (confirmed)

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`drive::OnDisconnect` documents `EndReply` as "drop the source of a streamed reply while it has
nothing to send", and a handler as something only `EndRequest` ends.

- **HTTP/1.1**, all three drivers: a handler at work is not watched under `EndReply`
  (`watches(WorkPhase::Handler)` is false), so a client that half-closes still gets its answer.
  `tests/suite/disconnect.rs::a_handler_goes_on_unless_it_is_to_end_as_well` asserts exactly that
  for Tokio, Threads and Stream.
- **HTTP/2**: `h2::Conn::end_of_input` asks `watches(WorkPhase::Source)` once for the whole
  connection. That is true under `EndReply`, so with any open stream it calls
  `finish(Err(gone()))`. Every open stream is abandoned, including those still in `Phase::Handler`.
  A handler whose request was complete goes on, but its reply goes nowhere.

`Stream::abandon` does ask per stream which `WorkPhase` applies, so the right question is asked one
level down, after the connection has already been given up. The tests of `h2` cover `Ignore` and
`EndRequest` for the end of input, and `EndReply` only for `Stream::abandon` directly
(`h2/tests/uploads.rs`), so nothing catches it.

Fix: decide per stream in `end_of_input`: end those in the source phase, leave those in the handler
phase open, and end the connection once none is left. Add an HTTP/2 row to the test above. If the
present behaviour is wanted instead, the documentation of `EndReply` has to say so.

## BUG-075 - The stop comes after path cleanup on Tokio, and before it on the blocking server (confirmed)

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

- `runtime::Server::run`: `door.close()`, then `retired.recv().await` for each `Local` listener,
  then `term.stop()`.
- `src/blocking/listener.rs`, `Ready::serve`: `door.close()`, then `term.stop()`, then
  `drop(behind)`, which is what removes the paths.

Retiring a path takes the path lock and waits up to `PATH_LOCK_PATIENCE` (one second) if another
process has it. During that time the Tokio server has stopped accepting, but no connection knows:
`ContextInfo::stop` is not set, idle connections stay, and requests on kept-alive connections are
still served. The drain clock starts late by the same amount.

The order of a shutdown is one decision and belongs in `admission::Term`, say
`Term::close(door, retire)`, so that a driver cannot order it.

## BUG-076 - The poller says why it wakes a connection, and nobody listens (confirmed)

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`park::Reason` has `Ready`, `Expired`, `Notified`, `Stopping` and `Finished`. In production code
`blocking::Exec::resume` and `outbox::Pump::arm` compare it with `Finished` and drop the rest. Only
tests see the other four.

One consumer needs the information and guesses instead. `blocking::Crowd::waits` detects a socket
that claims to have room and takes nothing. It calls `vain.waited(true, elapsed)`, so `ready` is
always true, whatever ended the wait. An HTTP/2 connection that is blocked on output while its
handlers ring in quick succession (each `Mail::call` becomes `Poller::rouse`, then a poll that
moves nothing on the socket) reaches `VAIN_WAITS` (32) without the socket having said anything. The
executor then stops watching for room and looks again after `PACE` (10 ms), and does so again and
again for as long as the pattern lasts. The effect is delay, not loss.

`Reason::Ready` cannot be used as it is: `Poller::run_due` also gives it for a `look` that has
fallen due, which is time and not readiness.

Fix: pass the reason through `Exec::go`, split `Ready` from `Looked`, and let `Crowd` count only
`Ready`. If that is not wanted, make `Reason` a two-valued `Turn { Again, Last }`, and stop
claiming more.

## BUG-077 - "Does the connection have to go" includes eviction on one driver only

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`Wire::stopping` is `stop.stopping()` on Tokio (`runtime::Socket`) and `Slot::woken()`, a stop *or*
an eviction, on the blocking server (`blocking::Direct`). `goodbye::Closes::is_stopping` differs in
the same way.

For HTTP/1.1 this makes no difference: a place is only evicted while it is idle or reading a head,
and `claim` settles that before anybody asks. For HTTP/2 it does. `h2::Conn::excused` asks
`link.wire().stopping()`, so an idle connection that was evicted, has not heard of it yet and has
its socket fail in the same turn is excused on the blocking server and told as failed on Tokio
(unless the error counts as a departure, which is excused anyway). The case is narrow, but it shows
that the name covers two questions. See STR-205 for the type that settles it.

## BUG-078 - A timer that stopped is told as a thread that could not be started

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`concurrency::Turn::poll` turns `Outcome::Stopped` into
`NoPlace::NoThread(io::Error::other("timer stopped"))`. The public message is then "no thread could
be started for a wait with a timeout", and the diagnostic is `ServerRefusal::PlaceThread`. Neither
is what happened. `NoPlace` is `#[non_exhaustive]`, so give it a variant of its own.

## BUG-079 - A handler that answers `HEAD` with a promised length gets a 500

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

A handler that answers `HEAD` with `Response::new(OK).content_length(n)`, as the documentation of `Response::new` in http-core advises, gets a 500 (`InvalidReply::MissingProducer`), because `From<Response> for Reply` refuses any response without body bytes. (In: `reply.rs`, `crates/straumr-http-core/src/out/response.rs`)

## BUG-080 - Streaming replies drop a body that the response already has

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`Reply::stream`, `reader`, `writer`, `chunks` and `tokio` take a `Response` and silently drop a body it already has. (In: `Reply::body` in `reply.rs`)

## BUG-081 - "There was no room for this request" has two answers

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

The question is which failures are a lack of capacity, which status they get, and who is told.

| Site | Answer |
|---|---|
| `failure::NO_CAPACITY` | 503. Its comment says that the web layer says so with `Reply::refused` alone, which keeps the reason |
| `Reply::refused` | 503 with a `Refusal` |
| `From<NoWorker>`, `From<NoPlace>` for `Reply` | call `refused` |
| `From<io::Error> for Reply` | downcasts to `NoWorker` and `NoPlace`, not to `Refusal` |
| `BodyError::status` for `NoThread` | 503, **without** a `Refusal` |
| `BodyError::cause` for `NoThread` | `FailureCause::Internal` |
| `Reply::compress_for` | builds `capacity_response()` and sets `trouble().refusal` by hand |
| `drive::Unsent::stand_in` | makes a refusal, reports it, takes only its response |
| `dispatch::Next::run`, `App::serve` | report a refusal found on a reply |

**They disagree already.** "The system gave no thread" is a refusal with a `Refused` event if a worker or a
queue timer needed it, and an `error()` with a `Failure` event if the upload needed it. The documentation
of `ListenerEvent::Refused` states that exception, so it is known, but the comment at `NO_CAPACITY`
contradicts it. A layer that alerts on `reply.refusal()` misses it, and `Refusal` as an `io::Error` is a
500 (this entry).

Reporting is also duplicated: three sites must remember to call `whose.refused`, and
`UploadState::claim_refusal` exists to remove the repeats.

Owner: `refusal.rs`. Give `Refusal` a variant for uploads, `Refusal::of(&io::Error)` as the only
recogniser, `From<Refusal> for Reply` as the only constructor, and let `BodyError::NoThread` turn into that.

`Refusal` is public, `Clone` and an `Error`, but `From<io::Error> for Reply` recognises only `NoWorker` and `NoPlace` inside. A `Refusal` passed on in an `io::Error` becomes a 500, and there is no `From<Refusal> for Reply`. (In: `reply.rs`, `refusal.rs`)

`BodyError::NoThread` gives a 503 that `Reply::refusal` does not know of.

## BUG-082 - No download from a `Directory` can be resumed, though ranges are advertised

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

- `Embedded::new` insists on a strong tag.
- `Publication::tag` always writes a weak one: for a SHA-256 of all the bytes, and for a release that is
  documented as immutable.
- `conditional::plan` accepts only strong tags for `If-Range` and `If-Match`.
- `crates/straumr-http/src/resume.rs` refuses to build a resumed download without a strong tag.

Together these mean that no download from a `Directory` can be resumed with `If-Range`, that
`accept-ranges: bytes` is advertised all the same, and that `resume::download` cannot be used against our
own server at all. Each piece is defensible: the file could change in place between the hash and the read.
Nobody decided the sum.

Options for `Directory`: a strong tag for `Release`, whose contract is immutability. For `Local`, a strong
tag as well, since the documentation already demands atomic replacement and the handle that was hashed is
the one that is sent. A file edited in place would break that, which is a contract the documentation can
state. If weak is really wanted, do not send `accept-ranges`.

`Directory` sends only weak tags, so `If-Range` can never match and `If-Match` with a tag always gives 412.

## BUG-083 - Whether an app with a deadline can run on a driver is asked at setup, and not of inner apps

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`App::request_timeout` (`runtime.rs`) sets `has_deadline`, `App::check_blocking` (`drive.rs`) reads it, and
two servers call that before serving. An inner app reached with `App::call` or `call_blocking` is not asked,
and neither is `call_blocking` on the app itself. The layer then runs `within` on a thread where the
documentation says that the deadline cannot be kept. The flag records how an app was built, but the
constraint belongs to the place where the layer runs.

Better: `Next` knows whether its driver can interrupt it (it has the `Leave` and the clock already). The
timeout layer asks there and fails with a typed `InvalidSetting`. The check at setup stays as an early
warning.

The refusal of `request_timeout` on blocking servers looks only at the served app. An inner app with a deadline, reached through `call` or `call_blocking`, passes unnoticed.

*Hunter `server-runtime`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`App::request_timeout` sets a bool, `has_deadline`, and `App::check_blocking` rejects it at run time
in `blocking::Server::validate` and `drive::serve_connection`. `App::call_blocking` and
`App::exchange` do not ask, and nothing stops them. `within` and `Alarm` need no Tokio at all.
They sit in `runtime.rs`, and that is the only reason for the `tokio` feature on them.

The reason given is that the thread that would hear of the end may be the one that waits for the
upload or runs a handler. That still holds for `drive::serve_connection`, whose reads block inside a
poll. On `blocking::Server` it looks weaker than it was: an asynchronous handler that waits has no
thread there, and `Borrowed` never blocks a poll. What is left is a synchronous handler, which Tokio
cannot interrupt either. I would move `request_timeout` to `app.rs` and see whether the blocking
server can allow it. Not tried.

## BUG-084 - Credentials are plain strings: compared in variable time in our examples, and not wiped

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`headers::bearer` returns `&str`, and `Basic` has `pub user: String` and `pub password: String` with a
derived `PartialEq`. Consequences:

- The examples in `routes.rs` (two), `reply.rs` and `sync.rs` check
  `headers::bearer(..) != Ok(Some(key))`, or match on `Some("secret")`. That is a variable-time comparison
  of a secret, and applications will copy it.
- `basic()` decodes into a `Vec`, moves that into a `String` and copies out two more. None is wiped. The
  comment notes that the head keeps the login in Base64, but that is no reason to leave three more copies.
  `straumr_base::wipe::string` exists, and `straumr-proxy` keeps the same data in `Zeroizing`
  (`crates/straumr-proxy/src/auth/credentials.rs`). So **the client side wipes a password that the server
  side does not**.

Proposal: `Bearer<'a>` and `Basic` with private contents, an opaque `Debug`, no `PartialEq`, and
`matches(&self, expected: &[u8]) -> bool` in constant time. An explicit `expose()` serves lookups.
Constant-time equality is in `straumr-crypto`, which this crate has only with `tls` or `files`. Either move
the plain byte comparison to `straumr-base`, or make the dependency unconditional for `web`.

Related: `FieldError` has no conversion into `Reply`, so each application decides what a malformed or
repeated `Authorization` means. Our examples already differ. `reply.rs` answers 401, while the examples in
`values.rs` and `extract.rs` use `.ok().flatten()`, and the latter goes on with the user `"nobody"`. An
`authorization` outcome with the variants `Absent`, `Refused(FieldError)` and `Given(..)` would make that
visible.

The bearer examples compare secrets with `!=`, and two of them turn a malformed or repeated `Authorization` into "no credentials".

## BUG-085 - `Directory::serve` does not validate the media type

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`Directory::serve` does not validate `mime`, while `Embedded::new` does. A bad value is a 500 for every request instead of an error at setup. (In: `files.rs`, `files/disk.rs`)

## BUG-086 - Weak tags rule out compression

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`compress_for` leaves any reply with an `etag` alone, because the tag describes the bytes. That holds for a
strong tag. A weak one says that two representations are equivalent, and nothing here ever accepts a weak tag
for a range or `If-Match`. A JSON API that adds weak tags to save traffic therefore loses compression. Ask
`EntityTag` for its strength. (`last-modified` deserves the same thought: `conditional::plan` never accepts
a date in `If-Range`, though other servers and caches do.)

Any reply with a weak `etag` is excluded from compression.

## BUG-087 - `Vary: Origin` on a constant answer

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`App::decorate` adds `Vary: Origin` to every reply, although `permissive_origin` sends
`access-control-allow-origin: *` whatever the `Origin` was. The answer does not vary, and shared caches keep
one copy per origin for nothing. If this was meant for a policy that echoes the origin, it belongs to that
policy (STR-222).

## BUG-088 - `FileError::tail_bytes` is shown and is private

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`FileError::tail_bytes` is shown by `Debug` and `Display` but is private, while its siblings are public.

## BUG-089 - An idle encoder keeps the last reply, and its comment says otherwise

*Hunter `server-web`; paths relative to `crates/straumr-server/src/web/`, and `src/` and `tests/` are those of the crate.*

`EncoderPool` reuses `Deflater`s without clearing `buf` and `lits`, so up to about 160 KiB of the last reply
stays in memory for as long as the encoder is idle. Nothing can read it out through the encoder (`valid`
bounds every match), but the comment on `Idle` says that the next start removes what is left, and `reset`
clears only the hash table. Correct the comment, or wipe if replies count as secrets.

## BUG-090 - Which HTTP status answers a bad opening? Already disagrees

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

- `PeerError::status` and `OverLimit::status` in `crates/straumr-http-core` own this for HTTP.
- `RequestRefusal::status` (`error/opening.rs`) with `request_error`, `too_large` and `exceeds_budget` (`head.rs`) answer it again.

| Request | http-core | straumr-ws |
|---|---|---|
| `HTTP/2.0` version, HTTP/2 preface | 505 | 400 (`HttpHead(_)`) |
| `Transfer-Encoding: gzip, chunked` | 501 | 400 (`UnexpectedBody`) |
| start line over its limit | 414 | 431 (`HeadTooLarge`) |

So the same bytes get a different answer from `straumr_ws::accept` and from straumr-server in front of `AcceptPolicy::upgrade`.
Owner: http-core. `HttpHead(e) => e.status()` and `HeadTooLarge(l) => l.status()`. Where WebSocket deliberately differs, let that be an explicit
arm with its reason. Better still, drop `HeadTooLarge` and the reclassification of framing errors into `UnexpectedBody`: keep `HttpHead(PeerError)` and
offer predicates.

A related split: `AllocationFailed` is 503 through `status()`/`response()`, while `ServerOpening::reply` and `driver/opening.rs::accept` send nothing and
return an `OutOfMemory` I/O error.

**Wrong status for unsupported HTTP versions and codings** on the raw server path (this entry).

## BUG-091 - `WsError` mixes a refused call, a failed connection and a failed value, and `close_code()` is wrong for some

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`error/engine.rs`. The documentation says: `close_code()` is `Some` for a connection that failed, `None` for a
call that was refused. That contract is a run-time property of a flat enum, and it does not hold:

| Value | What happened | `close_code()` |
|---|---|---|
| `AllocationFailed` from `Event::to_message`, `ControlPayload::new`, `OwnedCloseFrame::new`/`try_from` | A copy failed. No connection was touched, there may be none | `Some(1011)`: "the connection failed" |
| `AllocationFailed` from `WipedVec::append_head` | An opening buffer, or a caller over the limit | `Some(1011)` |
| `Refused(CallRefusal::AllocationFailed)` from `PreparedMessage::bounded` and sends (`unsent`) | The same event, spelled differently | `None` |
| `RandomUnavailable` from an opening | There is no connection to be refused by | `None`, so `Error` prints "the WebSocket refused the call" |
| `OutputFull` | A refused call | `None`, but not a `CallRefusal`, though everything else that is refused is |

`Error`'s `Display` (`error.rs`) and the public documentation both branch on this. Inside the engine,
`Writer::on_error` accepts any `WsError` and silently does *not* fail the connection when the value happens to
be a refusal. `unsent()` exists only to translate one variant into the other, and
`CloseTimeout`/`WriteTimeout` are patched into `close_code()` beside the function that is called "the exhaustive
disposition" (`engine_failure`).

Proposal, a clean break:

- `Failure` (or `ConnectionFailure`): protocol violations, budgets, timeouts, EOF, reply mask, buffer growth.
  Always has a `CloseCode` status, and is what `poll` and `on_time` return. `Writer::fail` takes only this.
- `SendRefusal`: what a send can say: closed, failed, fragment in progress, output full, no memory, no mask.
- `FrameError` for the raw codec in `frame.rs` (today `CallRefusal` carries `HeaderBufferShort`, `ReservedBits`,
  `InvalidLength`, `FragmentedControl`, which no connection call can return).
- `ControlTooLong`, close-frame construction and copies get their own small errors.
- `advance_output` is the one call that can do both. Return the count error separately (`straumr_base::BadCount`,
  which `commit` already uses; `advance_output` invents `CallRefusal::OutputCount` for the same fact), and let a
  failure to append the owed Pong surface from the next `poll`, as an input allocation failure already does.

`Error::refused` in `error/driver.rs`, a hand-written list of every `CallRefusal`, then becomes a two-arm match.

**`close_code()` claims a failed connection** for a failed copy of an event or a control payload (this entry). An application that follows the documentation would close a healthy connection.

## BUG-092 - The headroom that is documented for keepalive Pings is not given

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

**The documented headroom for keepalive Pings is not given** (CON-133). Either `queue_ping` or the documentation of `Limits::with_max_output` is wrong. With a full queue the peer gets no Ping, which is probably intended.

## BUG-093 - What does an empty configured list mean? Three answers

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

`with_hosts(&[])` is an error, `with_required_protocols(&[])` is another error, and `OriginPolicy::allow(&[])` succeeds and refuses every browser, while still letting through requests without an `Origin`. The last one is the most
security-relevant and the quietest.

**`OriginPolicy::allow(&[])`** is accepted silently (this entry).

## BUG-094 - How is a time rounded? Already disagrees

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

The stated rule is on `Clock::start_ending`: round a start up and an observation down, so that a fraction cannot shorten a wait.

- Followed by: `start_ending`, `output_stalled`, `Clock::write_end`, and the driver's `unanswered`.
- Not followed by: `record_input` (start of the idle timeout and of the Ping interval), `before_read` and `check_progress` (start of the message timeout), and `set_keepalive`
  through `tokio/split.rs` and `blocking.rs`, all of which use `Millis::from_duration`, that is, floor.

Input at 1.9 ms with an idle timeout of 10 ms is judged idle at 11.0 ms, after 9.1 ms. Harmless in size, but it is a rule applied by memory. STR-232 removes the question.

**Idle, Ping and message timers can fire up to a millisecond early** (this entry).

## BUG-095 - `Report::event` asserts in release builds

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

**`Report::event` asserts in release builds** (STR-185).

## BUG-096 - `Debug` of a frame header prints the masking key

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

**`FrameHeader`'s `Debug` prints the masking key** (STR-234). It protects against a peer's prediction and is no encryption, but the crate is careful about this everywhere else.

## BUG-097 - A violation in the first byte of a frame is not always reported at once

*Hunter `ws-protocol`; paths relative to `crates/straumr-ws/src/`.*

**A violation in the first byte is not always reported at once.** `FrameHeader::decode` refuses a reserved opcode from two bytes, but `CheckedHeader` can judge the reserved bits and the masking direction only once the whole header is there, up to 14 bytes. The message timeout bounds it.
`Connection`'s documentation promises immediacy only for UTF-8, so this is a matter of consistency.

## BUG-098 - A deferral during a blocking opening is taken for a dead stream

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

`straumr_time::deferred()` ("all attempts were interrupted, resume later") has kind `Other`. The pump of an open connection knows it: `heard` and `resume_output` in `blocking.rs` test `is_deferred`. The opening does not:

- `By::call` (`blocking/handshake.rs`) passes it through unchanged.
- `receive` (`driver/opening.rs`) turns it into `Cut::Failed`.
- In `drive_client`, a deferred *write* fails the `is_timeout` guard and so counts as a **lost** output. The client then spends up to `LAST_ANSWER_TIME` looking for the server's explanation.

`TimedSocket` produces a deferral after 64 interruptions of the final look, which is made *after* the deadline (`socket.rs`, `complete`). So under a signal storm an expired `accept_until` or `connect_until` can return an `Error::Io` of kind `Other`, for which `is_timeout()` is false and `interruption()` is `None`. The documentation promises a timeout. `accept_by` and `by` do not correct this, because both return the error before they reach `in_time()`.

## BUG-099 - How many interrupted attempts are made before control goes back, and where there is no limit

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

`Operations::interruptions` in `blocking.rs` counts reads only. For a write or flush, `Driver::write_error` treats `Interrupted` as `no_room` and returns, and `pump_to_the_end` asks again at once. With no write timeout and no close deadline running, a stream that always says `Interrupted` holds the thread at full CPU. `send` and `receive` in `driver/opening.rs` do the same when `allowance()` is `None`, which is the blocking case, until the deadline, or for ever with `Deadline::NEVER` in `connect_over`.

`both_ways` has a variant. It computes `moved` as "not `WouldBlock`", so an interrupted write counts as progress and yields `Next::Again`. That resets both safeguards of `exchange` (`interruptions = 0`, `vain.moved()`). `Next::Interrupted` exists for exactly this case.

`TimedSocket` and `TlsStream` retry interruptions themselves, so this needs a caller's own stream. The same input is bounded for reads, for Tokio and for the dialled stream. See this entry.

| Site | Limit |
|---|---|
| Blocking reads, `unless_due` | `tuning::TURN` |
| Blocking writes, flushes, end of output | none (this entry) |
| Blocking opening | none until the deadline (this entry) |
| Tokio, `Turn::spend` | `TURN`, all operations |
| Polled opening, `permit` | `TURN` |
| Dialled blocking stream, `attempt` | `TURN` |
| Same stream, `wait` | none until the deadline |
| `TimedSocket`, `at_once`, `exchange` | `straumr_time::tuning::ATTEMPTS` |

Both constants are 64 and nothing ties them. Owner: a `Budget` in `straumr-time` that yields `deferred()` for a blocking caller and `come_again` for a polled one.

## BUG-100 - Foreign code needs isolation that callers have to remember

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

`straumr_time::foreign`/`apart` exist so that a waker which runs an executor inline cannot write "put off" or "output lost" into the poll around it. `dial/tokio.rs` (`Slot::wake_by_ref`) does this and has a test, `a_dial_wake_keeps_other_io_and_panics_out_of_the_read`. `tokio/split.rs` does it at all six of its wake sites, and `straumr-tls` in `Task::notify`. These do not:

- `Wakers::fire` in `tokio/wakers.rs`, which is what the *transport* calls through `Wake for Wakers`
- `Wakes::wake_by_ref` in `dial/blocking.rs`

`straumr_base::wakers::wake_all` contains panics but does not isolate that context. If stream A, inside a watched read, wakes a WebSocket on stream B, and B's executor polls inline, a loss said by B can be booked on A. `Bell` in `straumr-http/src/client/dial.rs` also calls bare `wake_all`. I did not trace that one.

Isolation should be a property of `CallerWaker::wake`, not of each call site. `straumr-base` is below `straumr-time`, so either the ambient context moves down or the waker type moves up.

*Hunter `foundation`; paths relative to `crates/`.*

Two crates answer:

- `straumr_base::{nothing_locked, panics::{discard, let_go}, wakers::*}`: no lock held, panic contained.
- `straumr_time::{foreign, repoll, discard_foreign, apart}`: that, and the marks of the surrounding
  poll (`put_off`, the loss listener) taken away for the call.

The second is the full answer. The base crate cannot give it, because the thread-local marks live
one crate up. So callers choose:

- `straumr-ws/src/tokio/split.rs` writes `foreign(|| wake_all(..))` six times, and
  `dial/tokio.rs` writes `apart(|| wake_all(..))`. `straumr-http`, `straumr-proxy`,
  `straumr-server` and `straumr-sftp` call `wake_all`, `handoff` and `discard` bare.
- Within `straumr-time` itself, `Timers::enter` drops the previous waker with `let_go(old)`, not
  isolated, during a poll. `Timers::leave`, one function below, uses `discard_foreign`.
- For the very same object, an `Interrupted` error about to be dropped, `poll_again` does
  `apart(|| drop(error))`: no lock check, and a panic goes on. The TLS, WebSocket and HTTP drivers
  do `discard_foreign(e)`: checked and contained.

The effect of a missed `apart` is that a task that a waker runs inline can mark the outer poll as "put
off", or register its loss as that of the outer connection. The doc in
`straumr-http/src/transport/stream.rs` warns connectors of just that. I did not find a concrete
sequence in the family that goes wrong, so treat the bare calls as latent.

Owner: `straumr-base`. Move the two thread-locals of `straumr-time/src/context.rs` there as an
opaque "ambient" slot with `take` and `restore`, and have `discard`, `let_go`, `wake`, `wake_all`,
`waker_of` and `Contained::drop` go through one `foreign`. Then there is no way to run foreign code
without isolation, and `straumr_time::{foreign, repoll, discard_foreign}` disappear.

## BUG-101 - An impossible byte count is reported in several ways

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

`straumr_base::Transfer::check` returns a typed `BadCount` that converts to `InvalidInput` with the payload.

| Site | Result |
|---|---|
| `Driver::wrote`, `take_in`, the discard read | `InvalidInput` with `BadCount` |
| `receive` and `send` in `driver/opening.rs` | bare `InvalidData`, `BadCount` thrown away |
| `checked_count` in `dial.rs` (guard and both dialled streams) | bare `InvalidData`, `BadCount` thrown away |

Delete `checked_count` and the two `map_err`s and use `Transfer::count`. Also check once: a dialled stream is checked at the adapter and again by the driver, with different answers. If `InvalidData` is the better kind, change it in `BadCount`.

*Hunter `tls-streams`; paths relative to `crates/straumr-tls/src/`.*

**Counts.** `Transfer::check` guards every count from a transport, which is good. Its error kind is
`InvalidInput`, and it reaches the caller as something the transport said, by way of `Failure::terminal`. A
transport that breaks its contract is a fault of its own kind.

*Hunter `http-transport`; paths relative to `crates/straumr-http/src/`.*

**Impossible byte counts.** `straumr_base::Transfer::count` gives `InvalidInput`. `straumr-ws/src/dial.rs::checked_count` uses the same `Transfer` and gives `InvalidData`.

## BUG-102 - A bound that is over by the stream's clock alone is asked again without a pause

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

A bound can elapse on the stream's clock before it has on the driver's. The pump handles that with `too_early`, `Operations::early` and `paced`. `By::call` loops on the same condition (`Cut::BoundElapsed`) with no pause, so a stream whose clock runs ahead makes it spin until the system clock catches up. Low severity with real clocks. See this entry.

Answered by `too_early`, `early` and `paced` in the pump, ignored in `By::call` (this entry), and treated as a generic readiness lie by `Vain`. `Operation` holds the `Bound`, which holds the `Cutoff` with the driver's clock. It can see this itself, pace, and go on. Then `Operations::timer`, `Operations::early`, `paced`, its unit test and the loop in `By::call` all disappear.

## BUG-103 - `Debug` and `Display` of the dialler say what is not so

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

- `Dialer::with_direct_tls` goes through `with_connector`, so `Debug` prints `custom_connector: true` for a direct route. The bool is derived state. Make the route an enum: `Direct(TlsPolicy)` or `Custom(Arc<dyn Connector>)`.
- `DialError::Io` puts `{operation:?}` into its `Display` text ("broke during upgrade Read"), while `Error` has proper wording for each operation.

## BUG-104 - `flush` means something else on each WebSocket driver

*Hunter `ws-drivers`; paths relative to `crates/straumr-ws/src/`.*

`blocking::WebSocket::flush` always flushes the stream (`Call::ExplicitFlush`). `flush` of the Tokio driver uses an ordinary drain and does not touch the stream if the driver thinks it is clean. Same name, different contract.

## BUG-105 - Process saturation is mistyped where a PAC script is loaded

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`Allowance::admit` in `work.rs` reports "no place" as
`io::Error` with `ErrorKind::QuotaExceeded`. `Flight::join_then` returns that in the
same `io::Result` as a refused thread. Callers then decide what it means:

- `resolver/store.rs`, `settings_with`: checks for `QuotaExceeded`, gives
  `Error::LookupCapacity`.
- `pac/mod.rs`, `Engine::evaluate` (WinHTTP, CFNetwork), and `pac/script.rs`,
  `Shared::find_on`: map every `admit` error to `LookupCapacity`.
- `pac/script/cache.rs`, `Cache::evaluate`: maps every `join` error to
  `PacFailureCause::Evaluate(ScriptFailure::WorkerStart(error))`.

So the same saturation is `LookupCapacity` everywhere except while a script is being
loaded. There the caller sees `PacLookup { WorkerStart }`, the text "there was no
thread for the script", `ProxyLookupFailure::PacEvaluation` instead of `Capacity`, and
io kind `Other` instead of `QuotaExceeded`. A caller that backs off on capacity does not.

Fix: `admit` and `join_then` return an enum
`NotRun { NoPlace, Thread(io::Error) }`, with one conversion. Then no caller looks at
an `ErrorKind`.

## BUG-106 - Unreadable settings are announced as direct

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`resolver/news.rs`, `News::read`, builds `Event::ProxySettingsRead` from
`auto_detect`, `pac` and `proxies`. It never looks at `SystemSettings::source_problem`.
Settings made by `SystemSettings::unreadable` (unknown GNOME mode, unknown KDE
`ProxyType`, unknown NetworkManager method, malformed macOS flags) have all three
unset. The event's contract in `crates/straumr-diagnostics/src/event.rs` says "With
none of them set, connections are direct". In fact every proxied target is refused.
The event is at `Debug`, so nothing above that level tells of it at read time either.

Fix: the event needs the state as a closed type
(`Absent | Direct | Unreadable(cause) | Configured{..}`), which follows from STR-258.

## BUG-107 - Windows: a notice for each lookup where the portable engine gives one

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`pac::Generation` exists so that a cached search reports once.
`system/winhttp.rs` (`failed`) and `system/native_pac.rs` (`judge`) return
`Pac::Unreachable(.., Default::default())`, a new generation for every evaluation. So
`load.tell(..)` in `Inner::system` fires at every lookup. With automatic detection on
and no WPAD on the network (`ERROR_WINHTTP_AUTODETECTION_FAILED`), the cause is
`DiscoveryCause::WinHttp`, which `crates/straumr-diagnostics/src/subject.rs` ranks
`Warn`. The portable engine calls the same situation `Empty`, at `Debug`, once.

Fix: native evaluation should distinguish "no script on this network" from "a named
script is unreachable" (it has the code), and the notice should belong to the settings
snapshot and stage, not to the value returned by an engine.

## BUG-108 - Wildcards with non-ASCII letters are silently dead

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`bypass.rs`, `parse_place`: names go through `HostPattern`, which normalises by IDNA,
and an entry that cannot match is reported in `skipped`. Entries with `*` or `?` inside
become `Rule::Glob` or `Rule::NameGlob` with the written text. Targets are always
punycode. `pc?.blå.office` or `a*.bücher.example` therefore never matches and is not in
`skipped`. For an ordinary list that sends traffic to the proxy. For
`Dialect::KdeReversed` it is the dangerous way round: an entry that never matches makes
the host go direct, past the proxy it was listed for, and the guard
(`self.skipped.is_empty()`) does not trip.

Fix: normalise each label that has no wildcard, and skip (thus report) an entry whose
wildcard label contains non-ASCII. The constructor should be on `HostPattern`, whose
own comment already promises that no pattern can be one that never matches.

## BUG-109 - Windows decoding failures lose their origin

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`system/wininet.rs`, `decoded`, returns
`Error::InvalidSystemSettings { origin: Windows, cause: Encoding }` out of a read.
`resolver/news.rs`, `failure`, has no arm for it and answers
`(Application, Other)`: "an error that a reader of the application made up". The
right words exist (`Origin::Windows`, `ProxySettingsFailure::Unreadable`).

The public `Error::settings_summary` uses the same function, so it also gives
`(Application, Other)` for `Error::SettingsThread` and `Error::LookupCapacity`, though
`WorkerStart(kind)` and `ReaderCapacity` exist in the target enum. The wildcard arm is
what hides all three.

## BUG-110 - Transient errors from a nested resolver are cached

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`resolver/store.rs`, `cache_settings_error`, ends in `_ => Retention::Keep`. The docs of
`SettingsSource::reader` invite a reader to call another resolver. If that inner
resolver returns `LookupCapacity` or `SettingsThread`, or a `PacLookup` whose cause
`says()` `Here`, the outer one keeps the failure for `settings_failure_ttl` (30 seconds)
although `Error::SettingsThread` is documented as "the next lookup tries again".

Fix: `Error::says(&self) -> Says` as a total match in `error/`. `Error::unreachable`
already shows the style: every variant is listed.

## BUG-111 - Native PAC locations with a login depend on a Cargo feature

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`pac/mod.rs`, `location`: for native backends a login in the URL is explicitly allowed
(`!native && ..username..`). The next statement, compiled with `http-connector`, calls
`straumr_http::OriginHost::from_url(url.clone()).ok()?`, and that refuses any URL with
credentials (`crates/straumr-http/src/transport/endpoint.rs`, `sanitize`). With the
default features `http://u:p@pac/x` is refused on Windows and macOS. Without
`http-connector` it is accepted. The guard is dead in the default build, and the
meaning of a setting changes with a feature another crate can turn on.

## BUG-112 - The string that is checked is not the string that is used

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`location` parses a URL leniently (the parser drops surrounding blanks and inner tabs
and newlines), then `Named::location` stores the raw text. WinHTTP and CFNetwork
receive the raw text. The comment there knows the problem but handles NUL only.
`pac/wpad.rs`, `fetchable`, knows it too and refuses whitespace and control characters.
Same hazard, two answers. `ResolverBuilder::pac_url` trims, while
`PacSource::Location` from an application does not.

## BUG-113 - `<-loopback>` in the system's own list has two meanings

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`SystemSettings::manual` (public) evaluates the bypass as `Context::Standalone`, so
`<-loopback>` in a Windows `ProxyOverride` sends localhost to the proxy. A `Resolver`
over the same settings answers "direct": `NO_PROXY` is applied first with implicit
loopback, then the system list with `Context::AlreadyApplied`, where `remove_loopback`
is not read. The docs of `Resolver` say only `NO_PROXY` can lift it, so this may be
wanted, but then a readable system entry is dropped without appearing in `skipped`
or `validate`, and the public method disagrees with the resolver.

## BUG-114 - A guessed host that answers 404: three platforms, two outcomes

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

- Portable (`pac/script/load/discovery.rs`, `load_guessed`): 404, 410 and 421 are
  `Absent`, and the lookup goes on.
- WinHTTP (`system/winhttp.rs`, `failed`): 12167 covers 404 and is `Unreachable`, so
  the lookup goes on, also for a script that was named.
- CFNetwork (`system/native_pac.rs`, `judge`): discovery is judged as a named location
  is. The test `a_status_that_refuses_is_an_error` expects a hard error for a 404. So a
  Mac with automatic discovery on, in a network where `http://wpad/` is some web server,
  fails every lookup.

Differences between native engines are partly unavoidable. That a guess is judged like
a named script on macOS alone looks unintended: `judge` receives the `Source` and could
tell them apart.

## BUG-115 - Settings given to the builder and then ignored without a word

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`ResolverBuilder::pac_url` and `pac_script` discard `environment` and `source`.
`Resolver::validate` reports `Ignored(..)` for refresh, failure TTL and others, but in
the `Kind::Pac` arm it does not report `Ignored(ConfigOption::Settings)`, as the
`Kind::Table` arm does, and `ConfigOption` has no variant for the environment.

Likewise `PacScript::with_runtime` accepts a `PacScriptTuning` whose `PacInputs` may
have `hostname` and `fetch_resolver`. A `PacScript` neither searches nor fetches, so
both do nothing.

## BUG-116 - The position of a skipped bypass or a bad setting has no single definition

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

**Positions mean different things.** `system/wininet.rs`, `settings`, enumerates
within one assignment, so in `http=a;http=b:bad` the bad proxy has index 0. In
`bypass.rs`, `from_entries` removes blanks before counting (all text lists and GNOME),
while the macOS list goes to `native` and counts them. `SkippedBypass::index` and
`SystemProblem::index` thus have no single definition.

## BUG-117 - A broken login in a proxy URL is reported as a bad host

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

**Wrong reason.** `Proxy::parse_endpoint` reports a malformed percent escape in a
login, and an `@` behind the authority, as `InvalidInput::ProxyHost`. The operator
looks at the wrong part. It needs a `ProxyLogin` reason.

## BUG-118 - Messages for users print `Debug` text of proxy settings

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

**`Debug` text in user messages.** `Display` of `Error::InvalidSystemSettings` prints
the whole `SystemProblem` with `{:?}` (the binding is still called `origin`), and
`KdeSettings` prints `{root:?}`.

## BUG-119 - A lookup that only wants to join a read under way fails for want of a place

*Hunter `proxy-discovery`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

**A lookup that only wants to join fails too.** In `admit`, an `Apart` caller gets an
error at once if the process has no free place, even if it only waits for a read that
somebody else is already running and needs no place for it. The comment gives the
reason (nested readers), but the rule also hits callers who are not nested.

## BUG-120 - Whether two proxies or origins are the same has two answers, so a refused password can go out again

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

**A refused password can go out again under the other spelling of the same address.** `logins.rs` keys on `ProxyAddress`, whose derived `Eq` compares `url::Host` as parsed. `host::parse_host` does not canonicalise an IPv4-mapped IPv6 address. So `http://u:p@10.0.0.1` and `http://u:p@[::ffff:10.0.0.1]` have separate refusals, turns, backoff and nonces, although `host::ip` says in a comment that they are the same peer. Two sources (environment and PAC, say) can spell it both ways. The down memory, the check for "already asking this proxy" in `Search::begin` and default logins split in the same way. See this entry.

| Site | Answer for `10.0.0.1` and `[::ffff:10.0.0.1]` |
|---|---|
| `proxy::ProxyAddress` (derived `Eq`, `Hash`): `Logins`, `DownList`, `Search::begin`, `ConfiguredLogins` | different |
| `down::place` (the origin of a tunnel) | different |
| `host::HostPattern::matches`: `LoginPolicy`, bypass | same |
| `host::ip`, `Target::ip`: SOCKS wire form | same |
| `connector/destinations.rs::family` | same, by a `to_canonical` of its own |
| `handshake/connect.rs`: CONNECT authority | sent as written |

**They already disagree**, with the consequence in this entry. The comment on `family` ("As the handshake sends it") shows the coupling: it is held in step by hand.

Owner: `host.rs`. Give the crate its own `HostName` type, canonical once parsed, in place of `url::Host<String>`, and use it in `ProxyAddress` and `Target`. If the original spelling matters for a CONNECT authority or a certificate name, keep it beside the identity and not as it. Address family is then a method on it.

## BUG-121 - May Basic go out to this proxy now? A forwarded request fails where a tunnel recovers

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

**A forwarded request fails where a tunnel recovers.** A Basic head can be prepared, and another connection can then learn that the proxy wants Digest. In a tunnel `Connect::before_write` rebuilds the request with Digest, if no byte is out. In `Forwarded::before_write` the same event is `Error::AuthenticationRequired`, so the caller hears "the proxy requires authentication" although a working login is configured and nothing was sent. It is rare, since it needs a login already proven by Basic. The `ForwardExchange` contract has no way to say "prepare again". It should.

`Plan::carry_out` (`allow_basic`), `Connect::before_write` (`matches!(login, Basic)` and `wants_digest`), `Forwarded::before_write` (`matches!(used, Basic)` and `allow_basic`) and `Attempt::initial` (a known nonce comes first). They read one fact in `Nonces`, but what follows is decided per site, and two disagree (this entry). Owner: a prepared request that knows its scheme and has `recheck(&nonces, untouched) -> Go | Rebuild | TooLate`.

Beside it, `Permit::check` is called at admission, before a login step and before each write. That is one answer confirmed again, and fine.

## BUG-122 - Digest with a user that is not UTF-8 is reported differently by forwarding and tunnel

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

**Digest with a user that is not UTF-8 is reported differently by the two paths.** `Forwarded::response` checks whether Basic could be encoded for `Plan::Basic`, but answers `AuthenticationRequired` for `Plan::Digest`. A tunnel gives `Invalid(DigestCredentials)` at once, from `Session::write_user`. The forwarding caller gets that only on the next request. It looks like an oversight from adding the check for one scheme.

## BUG-123 - A SOCKS 4 proxy ends the search for an IPv6 target

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

**A SOCKS 4 proxy ends the search for an IPv6 target.** `Unsupported(Ipv6ThroughSocks4)` is not `unreachable()`, so `leaves_next` is false. With `socks4://p` before `DIRECT`, an IPv6 literal, or a name with only IPv6 addresses, fails without trying the direct route. Nothing was sent and the proxy was not even dialled. "Every local failure is final" protects against leaking around a proxy that refused, which is not the case here. It may be intended, but it deserves a decision: "this route cannot carry this target" is a third thing beside "failed" and "refused".

## BUG-124 - A SOCKS proxy takes header fields and ignores them

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

**A SOCKS proxy takes header fields and ignores them.** `Proxy::with_header` accepts any scheme. `has_custom_authorization` masks the value for SOCKS, and nothing reads `connect_headers` there. A caller who sets `Proxy-Authorization` on `socks5h://` gets a proxy without a login and no error. SOCKS credentials, in contrast, are checked when set.

## BUG-125 - Whose fault a proxy error is has eight classifications that disagree

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

**A deficiency of the proxy is reported as invalid input of the caller.** `UnsupportedFeature::NtlmWithoutUnicode` comes from parsing the proxy's challenge (`auth/ntlm.rs::parse_challenge`). `http::http_error` maps every `Unsupported` to `ErrorKind::Invalid`, documented as "the request, configuration or connector-provided route cannot be used". Every other malformed NTLM challenge is `Protocol` and becomes `ErrorKind::Proxy`.

**Exhausted places of ours are blamed on the proxy.** `LoginCapacity` and `LookupCapacity` become `ErrorKind::Proxy` ("the proxy failed in another way, or its settings did"). `io_kind` says `QuotaExceeded` for both.

Eight sites classify `Error` independently:

1. `Error::unreachable`: may another route be tried
2. `Error::failure`: layer
3. `Error::step`: step
4. `Error::io_kind`: `io::ErrorKind`
5. `http::http_error`: `straumr_http::ErrorKind`
6. `http::connector_error` with `stage`: phase and whose time
7. `report::route_failure_cause`: diagnostic for a route
8. `report::SelectionFailure::new`: diagnostic for a lookup

Each is exhaustive, so a new variant is noticed, but nothing holds the answers together. Disagreements found:

| Error | One site | Another |
|---|---|---|
| `LoginProvider` | event: `Authentication` | HTTP: `Proxy`, though the provider is on this side |
| `LoginCapacity`, `LookupCapacity` | `io_kind`: `QuotaExceeded` | HTTP: `Proxy` |
| `Unsupported(NtlmWithoutUnicode)` | event: `Unsupported` | HTTP: `Invalid`, the caller's fault |
| `ProxyTlsSetup`, `OriginTlsSetup` | `io_kind`: `Other` | HTTP's own `TlsSetup` gives `InvalidInput`. Event: `Invalid` |
| `DigestCountExhausted` | grouped with `DigestRenewalExhausted` in `io_kind` and `failure` | HTTP: `Proxy`, while renewal has a kind of its own |
| `Dial { Expired }` | `unreachable`: final | event and HTTP: timeout |

Owner: `error`. One table, `fn nature(&self) -> Nature { blame, step, next_route }` with `Blame::{Caller, Here, Proxy, Origin, Network, Time}`, from which the others are derived. With STR-275 the tables also get short.

## BUG-126 - Stray comments and formatting in the proxy crate

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

- `logins.rs`: the doc comment "Decided here, from memory." stands in front of `State`, which it does not describe. It is left over from something that moved.
- `locks.rs`: `Reached` has two doc lines, and the first ("When an attempt is given up.") belongs to a lock that is gone.

`tests/support/mod.rs`: `http_origin` and two neighbours are not formatted (`()->`).

## BUG-127 - A URL that makes no target does not reach the failure observer

*Hunter `proxy-connect`; paths relative to `crates/straumr-proxy/src/`, and `tests/` is that of the crate.*

`HttpConnector` answers a URL that makes no `Target` without calling the `on_failure` observer (`open` and `Router::route`). `Forwarding::request` does report the same failure, under the target of the connection.

## BUG-128 - When has a session attempt begun? (disagrees)

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

Two drivers, two answers for a bad SSH setting given to `connect_with`:

- Blocking (`driver/blocking.rs`, `Sftp::connect_with`) runs `config.command(..)?` before
  `from_process`. No session number, no event, and `Error::session()` is `None`.
- Tokio (`driver/tokio.rs`) puts `config.command(..)` into the launch closure, which runs inside
  `prepare_process` after `Opening::new(session)`. The same mistake gets a session number through
  `in_session`, and the observer hears `SftpEnded { reason: Local }`.

The doc of `Error::session` says `None` for an error "that came before a transport setup attempt".
An operator who counts `SftpEnded` sees misconfigured hosts with one driver and not with the other.
The Tokio driver runs it there to keep file system checks off the runtime thread, which is right.
The boundary is what needs an owner: a shared `Attempt` in `driver/mod.rs` that owns the number,
the deadline and the end report, with resolution of settings as an explicit step before it.

## BUG-129 - Is the connection known to have ended? (disagrees)

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`Transport::is_broken` is specified as "one of the two ways is known to have ended", `take_end`
likewise.

- Blocking: `write_failed || read_ended`. Its reader thread runs ahead, so a server that hangs up
  between two calls is noticed. `is_usable()` turns false and the next call fails with
  `Error::Closed` before anything is sent.
- Tokio: only `Writer::Stopped` (and `Finished`). Nothing reads between calls, and `take_end` does
  not look. `is_usable()` stays true.

The consequence is not only timing. If the server closed its output but still accepts input, as a
half-closed socket or a proxy can, Tokio sends the next change, then reads the end, and reports
`Error::Unconfirmed`. The blocking driver reports `Closed` with nothing sent. The test
`an_end_between_two_calls_is_told_before_a_local_mistake` covers the blocking driver alone. Let
`Client::begin`, or the first poll of `settle`, do one read without waiting on both drivers.

## BUG-130 - Which characters are unsafe to print?

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

- `text::breaks_or_turns`: control characters, U+2028 to U+202E, U+2066 to U+2069, and also U+061C,
  U+200E and U+200F.
- `straumr_base::Line` (`crates/straumr-base/src/line.rs`): control characters, U+2028, U+2029,
  U+202A to U+202E, U+2066 to U+2069. It lacks the three direction marks.

One predicate belongs in `straumr-base`, and both formatters should use it. The set in `sftp` is the
better one. `ForeignText`, `Line` and `WholeLine` are not about SFTP at all and could move with it.

*Hunter `foundation`; paths relative to `crates/`.*

`straumr-base/src/line.rs` (`Line`, for event lines and `OperatorError`) escapes controls,
`U+2028`, `U+2029`, `U+202A..=U+202E` and `U+2066..=U+2069`. `straumr-sftp/src/text.rs`
(`breaks_or_turns`) escapes these and also `U+061C`, `U+200E` and `U+200F`, the three marks that
also turn the direction of text. The base crate has the weaker rule. Put `is_unsafe_in_line(char)` and
the escaping writer in `straumr-base`, with the full set, and let sftp keep only its elision. While
there: `Budget::write_str` sets `full` and returns an error, but a formatter that swallows that
error can go on writing shorter characters into what is left. Refuse once `full`.

## BUG-131 - When is an upload checkpoint bound? (disagrees)

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

`Client::upload` calls `checkpoint.bind(..)` and then `check_sync`. `Client::upload_file` calls
`check_binding`, then `check_sync`, and leaves binding to `upload`. So `fsync: true` against a
server without the extension leaves the checkpoint bound to path and policy after `upload_with`, and
unbound after `upload_file`. A caller who then retries with another policy gets
`CheckpointMismatch` from one and not from the other. Do all preflight checks first, in one
function that returns the bound plan, and have both use it.

## BUG-132 - `Sftp::messages()` forgets everything once the session has ended

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

**`Sftp::messages()` forgets everything once the session has ended.** In both drivers it reads
`transport.process`, which `stop` takes. A caller who gets `Error::Closed`, keeps the session and
asks for the stderr collected so far gets empty text. The doc says "collected so far". Keep the
shared state after the child is gone.

## BUG-133 - A third dot entry in a listing is reported as the caller's limit

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

**A third dot entry is reported as the caller's limit.** `read_dir_inner` allows two of `.` and
`..`, and then fails with `Limit::MaxEntries { limit: self.options.max_entries }`: "too many
entries (limit 1000000)" for a listing that may have had three. It is a server fault and needs a
name of its own.

## BUG-134 - `create_dir_all` borrows limits that mean something else

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

**`create_dir_all` borrows constants that mean something else.** Its depth limit is
`limits::MOST_KEPT` ("how many ended changes are kept") and its byte budget is
`limits::HISTORY_BYTES`. Tuning the history changes how deep a directory may be made.

## BUG-135 - `AttrPatch::from(Attrs)` copies the size, so copying attributes can truncate a file

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

**`AttrPatch::from(Attrs)` copies the size.** `set_attrs(b, &stat(a)?.into())`, the obvious way to
copy permissions and times, truncates or extends `b`. A test insists on it
(`a_receipt_keeps_only_settable_attributes`). Leave size out of the conversion, or drop the
conversion and offer `metadata_only()`.

## BUG-136 - A refused `symlink` does not show its target

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

**A refused `symlink` does not show its target**, see CON-165.

## BUG-137 - A comment for `Client::begin` stands on `Client::file_evidence`

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

**The doc comment "A public call begins." stands on `Client::file_evidence`**, and
`Client::begin`, for which it was written, has none.

## BUG-138 - `process::reaper()` hides "no place" in an `io::Error`, and both callers misreport it (bug, confirmed)

*Hunter `foundation`; paths relative to `crates/`.*

`straumr_diagnostics::process::reaper()` fails in two unlike ways, both as `io::Error`:

- `CHILDREN.reserve()` finds all 256 places taken: `ErrorKind::QuotaExceeded` with the prose
  `"all {used} places in use"`;
- the system refuses the thread: the system's error, after `REAPER.report_refusal`.

Both callers assume the second:

- `straumr-sftp/src/process.rs`, `reaper()` maps everything to
  `Error::WorkerSpawn { role: ThreadRole::Reaper }`, which prints "cannot start the reaper thread".
- `straumr-proxy/src/system/process.rs`, `supervise()` maps everything to
  `WorkerFailure::Start(error)`, although `WorkerFailure::Capacity` exists and is used a few
  lines earlier for its own `HELPERS` capacity. `resolver/news.rs` and `pac/script/names.rs`
  then tell the operator of a thread start failure (`ProxySettingsFailure::WorkerStart`,
  `ProxyPacShortage::NameThread`) rather than a capacity.

So 256 unreaped children, for example processes stuck on a dead file server, look like a host
out of threads. No event is sent for the quota either: `report_refusal` runs only on the other
branch, although the doc of `reaper()` says "A refusal is told".

Fix: `enum ReaperRefused { Full { limit: usize }, Thread(io::Error) }`, and `Capacity::reserve`
returning `Result<Lease, Full>`. Neither should mint an `io::Error`. The same primitive's result is
sniffed by kind elsewhere: `straumr-proxy/src/resolver/store.rs` turns any
`QuotaExceeded` into `Error::LookupCapacity` and everything else into `SettingsThread`. The disk quota
error of an operating system has that same kind.

## BUG-139 - "What does this I/O error allow the caller to do?" (disagrees, confirmed)

*Hunter `foundation`; paths relative to `crates/`.*

The answer is spread over an `ErrorKind` and private payloads (`Over`, `Deferred`, `Recalled`, `NoRoom`,
`Nothing`, `News`), each with a free function to find it: `ended_by`, `is_deferred`, `is_recalled`,
`is_news_of_loss`, `Operation::cut`, `terminal_timeout`, `lasting`. Every driver picks the ones that
its author remembered:

| Site | Same call again | Final |
|---|---|---|
| `straumr-time/src/over.rs` `terminal_timeout`, `over`, `poll_stream` | `Interrupted` | `TimedOut`, `WouldBlock` become `ConnectionAborted` |
| `straumr-time/src/over.rs` `lasting` | | `WouldBlock`, `Interrupted` become `Other`, `TimedOut` stays |
| `straumr-tls/src/stream/blocking.rs` `Port::read` | `WouldBlock`, `TimedOut`, deferred | rest |
| same file, `Blocking::output` | `WouldBlock`, deferred | rest, `TimedOut` included |
| `straumr-proxy/src/drive.rs` `Plain::failed` | `WouldBlock`, `TimedOut` while reading | rest, **deferred included** |
| `straumr-ws/src/error.rs` `is_timeout` | `WouldBlock`, `TimedOut` | rest |
| `straumr-ws/src/blocking.rs` `read_interrupted`, `resume_output`, `shutdown` | recalled, deferred, chosen per site | |
| `straumr-ws/src/driver/mod.rs` | news, recalled handled first | |
| `straumr-server/src/time.rs` `for_application` | expired, recalled | `Cancelled`, then `over` |
| `straumr-server/src/tls/stream.rs` | `WouldBlock` in several arms, deferred in one | |
| `straumr-http/src/error.rs` `From<Error> for io::Error` | none | three kinds become `ConnectionAborted` |
| `straumr-http/src/socket/unix.rs` `unwatched` | none | `lasting` |

**The disagreement that bites.** `straumr_time::deferred()` has kind `Other`, and its contract is
"Return control to the caller. It can resume the operation on a later turn." `TimedSocket` returns
it after 64 interruptions past the deadline. `straumr_proxy::drive` tells callers to hand over a
`TimedSocket`. `Plain::failed` does not know the marker, so it returns `Error::Io`, and
`poll_drive` calls `handshake.fail()`: a handshake that could go on is over. `straumr-tls` and
`straumr-ws` treat the same error as resumable. `is_deferred` does not occur in `straumr-proxy`.

**The kind of a read timeout also differs by stream.** `TimedSocket` says `WouldBlock`. The dialled
`straumr_ws` stream and the server's taken-over `Stream` say `TimedOut`. Writes say `WouldBlock`
everywhere. That is why each consumer accepts both for reads and has to know the direction,
which `is_timeout` in `straumr-ws` does not ask.

Single owner: `straumr-time` (or the stream crate of STR-321), as

```rust
pub enum Verdict<'a> {
    AskAgainNow,                    // Interrupted
    NotNow(NotNow),                 // Bound, OwnTimeout, NoRoom, NothingCame
    LaterTurn,                      // Deferred
    Recalled,
    NewsOfLoss,
    Final { ended_by: Option<&'a io::Error> },
}
pub fn verdict(error: &io::Error, during: Way) -> Verdict<'_>;
```

matched without a wildcard. A new marker then fails to compile in every driver that has not
thought about it. The payload types stay private, and `ErrorKind` becomes what it is good for, the
rendering towards foreign code.

## BUG-140 - "May a child be signalled when the probe failed?" (disagrees, confirmed)

*Hunter `foundation`; paths relative to `crates/`.*

`straumr-diagnostics/src/process/observation.rs`:

- `Desk::stop`: `before @ (Probe::Running | Probe::Failed(_))` is killed.
- `observe_all`, for a child that was handed over with `pending_kill` because the first two probes
  were interrupted: it is killed only under `Probe::Running`. Under `Probe::Failed` it backs off and asks
  again.

If `try_wait` keeps failing with something other than `ECHILD`, `stop` would have killed the child and
the reaper never does. It is then never told as `ProcessOutlivesKill` either, since `outlives` is set
only in the `Running` arm, and it keeps one of the 256 places for good. On Unix `waitpid`
has few such errors, so this is narrow, and wider on Windows. One function should own it:
`fn may_signal(&Probe) -> bool`, or better a `Probe` with only `Ours(Option<io::Error>)`,
`Over`, `NotOurs(io::Error)` and `Unknown`.

## BUG-141 - Errors that may be shown in full are listed by hand, and several are missing

*Hunter `foundation`; paths relative to `crates/`.*

Each crate has a `known` that lists its types and then the crates below, choosing by `cfg` which of
them already visits which (`straumr-ws/src/error.rs` has four `cfg` branches with a comment to
explain them, `straumr-server/src/failure.rs` two, `straumr-tls/src/known.rs` a fixed chain,
`straumr-sftp/src/error.rs` another). A crate that forgets one only loses text, so nothing catches
it. What is missing today:

- `straumr_base::BadCount`, which becomes the payload of an `io::Error` by its own `From`, is in no list.
  Neither is `SaidByPeer`. The base crate has no `known` at all.
- `straumr_time::sockets::SetupError` is not in `straumr_time::known`. `Stage::check` wraps every
  socket setup failure in it to say which step failed, and then `Shown` prints
  `Custom { kind: .., .. }`. The stage is lost exactly where it was added to be seen.

Replace the recogniser functions by a trait that the type itself implements,
`trait QuotesNobody: Error`, and a mark that can be found through `dyn Error`. The `SaidByPeer` trick
in `peer.rs` (a `source()` that names the type) shows one way. `Error::provide` is another if it is
stable by now. Then there is no chain, `Shown::new` takes no recogniser, and a new error type
is vouched for where it is defined.

*Hunter `crypto-keys`; paths relative to `crates/`, or the crate's `src/` where no crate is named.*

`straumr-tls/src/known.rs` is a hand-kept list. An error not in it prints as `(not shown)` in
`Shown` and `OperatorError`. These public errors of the crate have harmless `Debug`s and are missing:
`ReferenceNameError`, `NotSigningKey`, `signature_registry::UnknownAlgorithm`, `KeyLogRefusal`,
`PemCrlsError`, `CrlRefreshError`, `x509::Unverified`.

- `ReferenceNameError` is the `source()` of `ConfigError::InvalidServerName`, so an operator line reads
  `InvalidServerName(..): (not shown)`.
- `NotSigningKey` was noticed by `straumr-server`, which lists it in its *own* recogniser
  (`straumr-server/src/failure.rs`). `straumr-http` and `straumr-ws` do not have it.

`straumr-crypto/src/known.rs` has a `reviewed!` macro whose test checks only the types that are listed,
so it cannot notice a missing one. The decision belongs beside the type: a trait such as
`QuotesNobody` that `Known::plain` requires, implemented where the error is defined, with the list generated from
those implementations or checked against `impl Error for` by the same kind of source check the repository
already uses for constants.

*Hunter `tls-x509`; paths relative to `crates/straumr-tls/src/`.*

**`known.rs` lists by hand the errors that may be shown in full**, and `x509::Unverified` is not among them. Nor are
`PemCrlsError`, `CrlRefreshError`, `ReferenceNameError`, `UnknownAlgorithm`, `NotSigningKey` or `KeyLogRefusal`. If
that is deliberate, nothing says so, and a new error type is forgotten silently.

*Hunter `http-client`; paths relative to `crates/straumr-http/src/`.*

*Which errors quote nobody?* Answered by the list in `shown::known`, by `with_plain_source` at
each construction, and by the generated reasons. `Panicked`, `ImpossibleCount` and
`transport::InvalidOrigin` are safe and not listed. A trait implemented beside each type would
make the omission visible there.

*Hunter `sftp`; paths relative to `crates/straumr-sftp/src/`.*

Related: `error::known`, which lists the types whose `Debug` may be shown, vouches for
`InvalidConfig`, which this crate never puts into an `io::Error`, and not for `LocalFault`, which it
never puts anywhere else. So `Debug` of such an error prints `Custom { kind: InvalidData, .. }` and
hides numbers that are harmless and useful.

## BUG-142 - A workaround for an old Rust version, or a broken promise of the oldest one

*Hunter `foundation`; paths relative to `crates/`.*

**Stale workaround.** `lock.rs`, `Identity::number`, uses the deprecated `fetch_update`, with the
comment that `try_update` "is newer than the minimum Rust version". The workspace says
`rust-version = "1.95"` and `diagnostics::allocate`, `process::Capacity`, `straumr-http`,
`straumr-proxy` and `straumr-server` all use `try_update`. Either that comment is stale, or these
crates do not build on the promised version. `straumr-http-core/src/body.rs` has the same workaround.

## BUG-143 - `SleepOutcome` has the documentation of a private type

*Hunter `foundation`; paths relative to `crates/`.*

**Misplaced rustdoc.** In `sleeper.rs` the public `SleepOutcome` is documented with "What the
wakers hold. A clock may keep one for longer than its sleep.", which is about the private `Wakes`.

## BUG-144 - `ServerRequestTimeout` does not name its server

*Hunter `foundation`; paths relative to `crates/`.*

**`ServerRequestTimeout` has no server**, by its own doc because the layer does not know it, while
its `listener` number is only unique within one server. With two servers in a process the
event is ambiguous when there is no connection id.

## BUG-145 - Random streams of the tests give two seeds the same bytes

*Hunter `test-kit`; paths relative to `crates/`.*

`straumr-test-support/src/random.rs` has four generators (`splitmix64`, `xorshift`,
`xorshift64_star`, `lcg`) over `&mut u64`, plus `fill(seed, out)`.

**The bug.** `fill` starts with `let mut x = seed | 1`, so seeds `2k` and `2k + 1` give
identical bytes. Callers sweep over consecutive seeds:

- `straumr-crypto/src/cipher/aes/mod.rs`, `aes_round_hardware_matches_software`: `for seed in 0..256`
  with `fill(seed, &mut st)` and `fill(seed ^ 0x5555, &mut rk)`. Both inputs collapse in the same
  pairs, so 256 cases are 128 distinct ones.
- Same file, `software_round_matches_bytewise_reference`: `0..512`. The first 256 replace `st`, but
  their round keys pair up. The last 256 are 128 distinct cases.
- Weaker cases, where length differs but content is a shared prefix: `cipher/aes/x86.rs`
  (`fill(n as u64, ..)`) and `cipher/gcm/mod.rs` (`fill(len as u64, ..)`, `fill(n ^ lo, ..)`).

The hardware and software rounds are still compared on 128 inputs, so this is lost coverage, not a
wrong pass. Nothing would ever say so.

**The same question is answered elsewhere.** What to do with seed 0 for a xorshift:

- `fill`: `seed | 1`, which merges half of all seeds.
- `xorshift`: a comment, "The state must not be zero".
- `devtools/fuzz-engine/src/mutation.rs`, `Rng::from_seed`: maps only 0, to `u64::MAX`, and has a
  test that consecutive seeds differ.
- `straumr-http-core/src/grammar/corpus.rs`, `straumr-ws/tests/async_model.rs` and
  `tests/support/soak.rs` wrap their own `Rng(u64)` around it.

**Shape.** One `Stream`, made only by `Stream::seeded(u64)`, that passes the seed through
`splitmix64`. That is a bijection, so distinct seeds stay distinct, and zero is handled inside. Give
it `word`, `below(NonZero)`, `byte` and `fill`. Delete the four free functions. The fuzz engine's
`Rng` should be this type, or say why its stream has to stay fixed for saved seeds.

## BUG-146 - Panics of helper threads and tasks are lost in two test suites

*Hunter `test-kit`; paths relative to `crates/`.*

The owner exists: `straumr_test_wait::end_of` bounds the wait, includes thread-local destructors,
and passes the panic on. Other answers:

| Site | Bound | Panic |
|---|---|---|
| `end_of`, `joined`, `watched`, `Server` | yes | reaches the test |
| `straumr-server/tests/support/mod.rs`, `Running::ended` | polls `is_finished`, then an unbounded `join` | reaches the test |
| `straumr-sftp/tests/suite/common/peer.rs`, `Peer::drop` | on a channel that hangs up when the work ends, then an unbounded `join`, so a stuck thread-local destructor hangs | reaches the test |
| `thread::spawn` with a bare `join().unwrap()` in family, http and other suites | none | reaches the test |
| `straumr-proxy/tests/support/mod.rs`, `serve` | never joined | **lost** |
| `straumr-family-tests/tests/stuck_goodbye.rs`, `tokio::spawn(serve(..))` | never awaited | **lost** |

The last two are defects. The proxy's `serve` has more than forty call sites. It starts a detached accept
loop with a detached thread for each connection. Its handlers contain `unwrap`s
(`http/forwarding.rs`, `until_gone`), and a failed one can only show indirectly, as whatever the
client then sees. A test that expects the client to fail can pass because the server broke. The
listener and its thread also outlive the test. In the same file, `proxy()` already uses
`straumr_test_support::Server::concurrent` and collects peer failures, so the file has both answers.

Asynchronous peers have the same split: `Peers` in `interrupted.rs` and `on_tokio::Peers` in sftp's
`common/peer.rs` are two supervised task sets with different ends. One is an explicit `finish` that
is silently skipped if it is not called. The other settles by construction.

**Owner:** `test-wait`. `joined` for threads, and a `Supervised` task set in the form of sftp's
`with_peers(|peers| ..)`, which cannot be forgotten. Migrate the proxy's `serve` to
`Server::concurrent`, returning a handle instead of a `SocketAddr`.

## BUG-147 - A process without descriptors is made in two ways, and one can test nothing

*Hunter `test-kit`; paths relative to `crates/`.*

Owner: `limits::without_descriptors`. It lowers the limit to 3, fills any free slot below it, proves
that `EMFILE` is reached, and restores on unwind. The http, server and family tests use it, the
first and last inside `child::isolated`.

`straumr-proxy/tests/no_descriptors.rs` calls `getrlimit` and `setrlimit` itself. Differences today:

- It does not fill descriptors 0 to 2, so a harness that closed stdin leaves a slot free and the
  test is about nothing.
- It proves no exhaustion.
- It does not restore the limit if the lookup panics.
- It does not isolate the process.

It should be `isolated` plus `without_descriptors`, like its neighbours.

## BUG-148 - Peer stderr is private in one place and printed in another

*Hunter `test-kit`; paths relative to `crates/`.*

- `straumr-server/tests/tls/interop.rs`: never format either pipe, because "Even a failed key
  conversion can have written a PEM prefix to either pipe". It reports sizes only.
- `straumr_test_wait::child::checked`: "Never format its stdout", but it prints the first 1024 bytes
  of **stderr**. `HostProgram::checked` uses it for the OpenSSL ML-KEM and ML-DSA interop, which
  handles private keys, and puts all arguments into the label.
- `child::run` prints the whole `Output` with `{result:?}`. That is right for a re-run test.

These are two policies for one class of program, so one of them is wrong. Test keys are not
valuable, but this repository treats the rule as a rule. Make it a type: a peer's output comes as
`PeerOutput` with redacted `Debug`, and the caller asks for text explicitly.

## BUG-149 - Tests against hostile code are weaker for TLS, WebSocket and SFTP than for HTTP

*Hunter `test-kit`; paths relative to `crates/`.*

Wakers and payloads that panic are written anew in many places. The version in
`straumr-base/src/panics.rs` and `straumr-http/src/testing.rs` throws a payload that **panics again
when it is dropped**. That is the case production code has to survive, by
`straumr_base::panics::contain`. The `Worst` wakers in `straumr-tls/src/stream/reactorless.rs`,
`straumr-ws/src/tokio/split.rs`, `straumr-ws/tests/async_driver/panics.rs` and
`straumr-sftp/src/process.rs` throw plain strings. So tests of the same name ask less of TLS,
WebSocket and SFTP than of HTTP. A site there that caught the panic and simply dropped the payload
would pass.

Put `hostile::{Payload, waker()}` into `test-wait`, which every crate can use since it depends on
none, and let each crate test against the worst one. I would expect this to find something.

## BUG-150 - Damaged comments in the test kit, one of them a safety argument

*Hunter `test-kit`; paths relative to `crates/`.*

**Damaged comments.** In `freed.rs`, the SAFETY note in `dealloc` has lost the start of its second
sentence ("... before freeing markers. / the caller's to read until ..."). It is a safety argument,
so it should be whole. The first lines of `test-support/src/lib.rs` and the doc of `Freed` have
run together too.

## BUG-151 - `head_so_far` hides timeouts

*Hunter `test-kit`; paths relative to `crates/`.*

**`head_so_far` hides timeouts.** It returns the bytes and drops the error. A peer that ran into
its read limit is the same to the test as one whose client hung up. Callers that then assert on
the prefix report the wrong thing. Return `Head`, or accept only an end or a disconnect.

## BUG-152 - A worker that dies takes its reproducer with it

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`fuzz-engine/src/watchdog.rs`. `Watch::input` writes each input to the checkpoint file before the
target runs. `monitor` uses that only for a **timeout**. If the child ends by itself without success
(`try_wait` gives a status), it returns `"worker stopped ({status})"`, and `launch` then deletes the
checkpoint file unread.

Ordinary panics are caught in the worker and saved there. What is lost is everything
`catch_unwind` cannot stop:

- a stack overflow in a recursive parser;
- a panic in a `Drop` during unwinding, which aborts;
- an allocation failure;
- the OOM killer.

These are among the most valuable things a fuzzer finds. The sequence word already tells whether the
worker was inside an input: nonzero, and not `u64::MAX`.

The runner makes it worse. No terminal record was printed, so `fuzz_runner.fuzz` logs `no result`,
`missing record`, **without the seed**. A crash of the code under test is filed as an infrastructure
problem. The seed appears only on the console.

Fix: on an unsuccessful exit with a live sequence number, take the path of `timeout`: save the input
and emit `failed` (or `seeds`) with the seed. This falls out if the checkpoint gets a type (STR-346).

## BUG-153 - Regressions are raw bytes whose meaning can move, and their marks are ignored

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`run.rs::replay` replays `regressions/TARGET/*` and discards what they reached
(`let _ran = replay_input(...)`). For most targets a regression is not a wire capture but a program in
a private byte format:

- `tls_handshake`: a scenario **index**, a cut, a seed, then 8-byte changes that name items by index;
- `losses`, `openings`, `pump`: a plan byte, ten fault bytes, then parts;
- `bodies`: nine setting bytes.

Insert a scenario in `scenarios.rs`, reorder `Conduct::of`, or change a modulus, and
`regressions/tls13_client/two-requests-for-new-keys-before-its-own-data` still replays and still
passes, but as another conversation. Seeds are protected from this, since their marks have to match
exactly. Regressions, the inputs with proven value, are not.

Fix: a regression states its marks as a seed does, in a sidecar or a manifest per target, and `replay`
compares them. Better still, author regressions through the typed scripts of STR-343, so a change of format
either rewrites them or fails to compile.

## BUG-154 - The seed of `h2_client` for a growing window can never be mutated

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`http2.rs`, seed "a window that grows", holds three DATA frames of 16,384 bytes, about 49 KB in all.
`mutation::edit` ends in `input.truncate(MAX_INPUT)`, which is 4096, and the target has no mutator of its
own. So every mutant of this seed is cut to its first 4 KB, and the `grown` path (adaptive window after
a measured round trip) is only ever run by the seed itself. The end of a run would show `grown 0`, but
nothing fails on that.

`Seed::new` and `check_targets` should refuse a seed longer than the limit of its target (CON-198). This one
should become a script with a repeat count, as `gzip.rs` does for the same reason.

## BUG-155 - A proxy handshake without an end passes

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`proxy.rs::proxy_reply` runs `for _ in 0..10_000` and falls out of the loop without a word. A handshake
that alternates forever between two steps is a pass. Every comparable loop in the scope panics there.
One line fixes it. CON-197 has the general form.

## BUG-156 - A checkpoint I/O error is reported as a bad seed

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`run.rs::fuzz` maps **every** error of `check_seeds` to `io::ErrorKind::InvalidData`, and `cli::finish`
turns that kind into the tag `seeds`. But `check_seeds` also passes on errors of writing the checkpoint
(`watch.input(...)?`), so a full disk is logged as `seeds`. The comment on `measured` says that a
checkpoint error is distinct from a target failure. It is, until here. See STR-345.

## BUG-157 - Possible false alarm in the check for other threads

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`coverage.rs::quiescent` asserts that `/proc/self/task` has one entry right after the target returns.
On Linux a joined thread is released to its joiner before the kernel has removed it from
that directory, so a target that correctly joins a thread could trip the assertion now and then. It lies
outside `catch_unwind`, so it would be a worker death (BUG-152). I found no target that spawns threads
itself today, so this is a trap and not a live fault. Retry for a few milliseconds before failing.

## BUG-158 - A fuzz worker outlives its supervisor, without a watchdog and with the lock

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

If the supervisor alone is killed, the worker goes on without a watchdog, holds `corpus/.lock`, and
leaves `.worker-*` behind. A worker that hangs then hangs forever. A parent-death check in the worker,
or a pipe that closes, would do.

## BUG-159 - Seeds of `openings.rs` share names

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`openings.rs` gives many seeds the same name (about a dozen each for "connect", "dial" and "blocking dial").
`check_seeds` identifies a failing seed by name alone. `check_targets` should require unique names.

## BUG-160 - `mutate_scts` can exceed the longest input

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`mutate_scts` in `x509.rs` tests `list.len() < MAX_INPUT` and then adds two bytes by framing, so at
4095 bytes its result is over the limit and is silently replaced by a byte edit.

## BUG-161 - A fuzz artifact has no state between found and resolved

*Hunter `fuzzers`; paths relative to `devtools/`, or `devtools/fuzz/src/` for a bare file name.*

`artifacts/` locally holds inputs for `hpack` and `server_connection` with no regression directory for
either. They may well be resolved, but nothing records that. An artifact has no state between "found"
and "somebody copied it".

## BUG-162 - `proxy-settings` starts its phases before it re-executes itself

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

**`proxy-settings` starts its phases before it re-executes itself.** `proxy/settings.rs::run` calls
`Phases::start(markers)` and then `isolate::enter(..)`, which `exec`s. So `SETUP_START` goes to the marker FIFO from the
process that is about to be replaced, and a second one comes from the new process, whose marker clock starts over. All other
isolated workloads (`down`, `http`, `open`, `pac`, `tunnel`, and everything using `network::own`) do it the other way round, and
`proxy/isolate.rs` states that no phase includes the namespace start. It also opens the FIFO before the exec, which
`Markers::open` ("delay opening until the first marker, after any namespace re-exec") is written to avoid. Fix: swap the two
lines. Real fix: STR-370.

## BUG-163 - A server load window longer than 12 patiences fails

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

**A server load window longer than 12 patiences (120 s by default) fails.** `server/load/serving.rs`:
`Generator::hear("done")` goes through `Generator::line`, which waits `patience() * 12`. The generator says nothing between `go`
and `done`, so the hang guard for one control message is also a cap on the measured window of `server-reply`,
`server-upload` and `server-connect`. The defaults (5 to 30 s) stay below it. A larger `--requests` ends in "timed out waiting for
load generator" after the work was done. The generator's own watchdog (`client.rs::watch_dog`) already detects a stall
properly, by progress. The wait for `done` should have no fixed limit, or one derived from the work.

## BUG-164 - `tls-idle` reports usage errors as runtime failures

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

**`tls-idle` reports usage errors as runtime failures.** `tls_stream/idle.rs::run` moves the raw words into a second, nested
`Args` and calls `Shared::take(&mut Args::parse(..)?)`. A bad `--side`, `--connections`, `--history` and so on sets
`usage` on the temporary `Args`, which is dropped, so `main` asks the outer one and exits 1 instead of 2.

## BUG-165 - More usage errors of the benches exit with 1

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

**More usage errors that exit 1.** Exit status 2 depends on whoever wrote the check remembering `args.reject`. Plain `Err` for a
refused command line: `crypto.rs::whole_units` and `to_usize` (`tls-bulk`, `digest`, `chacha20poly1305`),
`crypto/negotiation.rs` ("a refusal needs the default groups", next to a check that does use `reject`), `crypto/signature.rs`
(`--pem is required`), `ws/handshake.rs::Plan::parse` (more than 1024 entries or 64 offers), `server/load/reply.rs` (more callers
than workers), `http/compress.rs` (`--bytes` beyond the file), `proxy/tunnel.rs` (no work or too much; blocking in memory),
`proxy/isolate.rs::isolated_root`, `common.rs::Iteration::create`. See STR-362 for the cause.

## BUG-166 - The `ws-idle` script does not notice an allocations build that counted nothing

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

**The `ws-idle` script does not notice an allocations build that counted nothing.** `benches/http/ws-idle.lua` is
`function bench(params)` and calls `result.parse(r, {...})` without `keys`, so the check in `benches/lib/result.lua` for the
allocations recipe is skipped. It is the only script that does this, although the bench takes `build`.

## BUG-167 - TLS in the HTTP client and server benches leaves the P-256 issuer policy to the default

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

**TLS in the HTTP client and server load families leaves the P-256 issuer policy to the crate's default.**
`crypto.rs::client_config`, `crypto/negotiation.rs`, `tls_stream.rs` and `pki.rs` set `IssuerPolicy` explicitly, and all of
them say why: the fixture's issuer is P-256, the default will refuse that one day, and runs before and after must compare.
`http_client.rs::Bench::config` (`TlsPolicy::with_trust`) and `server/load/client.rs::target` (`ClientPolicy::public().tls13_only()`)
do not. On the day the default changes, every `--tls yes` run of `http-*` and `server-*` with the default identity
`ecdsa-p256` fails, while the other families carry on.

## BUG-168 - The type of a report value depends on the host

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

**The type of a report value depends on the host.** `Report::put` tags a value as number or string by trying to parse its
text. `serving.rs` puts `server_cpus`, `client_cpus` and `excluded_partial_cpus` that way: `0,12` is a string, but a side with
one CPU gives `3`, a number, and none gives an empty string. A label that spells `inf` or `nan` fails the whole report. See STR-360.

## BUG-169 - Options of a bench peer do not mean what they say

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

**Peer options that do not mean what they say.** `http_client/peer.rs::Script::from_args`: `--unsized` is read as
`optional("unsized")?.is_some()`, so `--unsized no` means yes. `--close ANYTHING` other than `behind` means `unanswered`.
Only the parent passes them today, so nothing goes wrong yet.

## BUG-170 - Benches allocate for themselves inside the window that they count

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

**Instruments that allocate for themselves inside the window they count.**
- `http_client/stats.rs::Latencies` is an unreserved `Vec` that grows during the window in `http-callers`, `http-burst`, `http-cancel`,
  `http-connect` and `http-stale`. Growth is in the timed wall, and in `reallocations_per_op` and `bytes_per_op`.
- `tls_stream/connect.rs`: `Slot::on_a_thread` and `on_a_task` create `Tally::new(self.count)` after the release, so each slot's
  latency buffer is allocated in the window. The neighbouring `entries` and `late` are allocated in setup.
- `sample_budget::<Duration>(args, count, 1)` there budgets one vector, but there are up to three of that length, and
  `Checks::new(count)` reserves a `HashSet<ThreadId>` for `count` entries (up to 2^24) though it holds a few thread ids, even if no
  verifier blocks. `http_client` appends all callers' vectors into another one, which can need twice the budget.

## BUG-171 - `sftp-decode --arm session` cannot see wrong data

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

**`sftp-decode --arm session` cannot see wrong data.** The sink (`sftp/session.rs::Counting`) only counts bytes. The contents
repeat every 1 MiB, a power of two and a multiple of every chunk size, which `sftp/server.rs` names as the thing to avoid
("a prime, so that data moved by any number of whole chunks is wrong"). `sftp-transfer` checks the ends of each piece at next to no
cost.

## BUG-172 - `http-send` and `http-idle` measure against a peer made of the code under test

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

**`http-send` and `http-idle` measure against a peer made of the code under test.** `http/peer.rs` is
`straumr_server::blocking::Server` for HTTP/1.1 and `straumr_http_core::h2::conn::ServerConn` for HTTP/2.
`http_client/peer.rs` explains at length why its origin is neither: "a change in the core would move both ends at once and nothing
could be told from the counts". `http-send` is a ranked wall over that same core, so a change to frames, HPACK or flow control
moves both ends. The independent origin already answers a two-byte body; it lacks `100 Continue`, a path that is never answered and
an exact connection hold.

## BUG-173 - Stale text in the benches

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

**Stale text.**
- `fixtures.rs`, module comment: "Each manifest is a flat JSON object of string values ... which is what the instruments parse". They are
  tagged serde documents with integers (`manifest.rs`).
- `benches-server.toml`, header: "The four benches here load ... servers". There are five, and `server-cancel` has no load, no peer
  and no CPU split.
- The version 2 changelog notes of `sftp-ops`, `sftp-list` and `sftp-release` speak of "synthetic names for memory transfers";
  these benches transfer nothing.
- The text in `http-body.lua` on when credit is returned describes the crate's current policy in prose, with a version number.

## BUG-174 - A prepared HPACK block of the load generator assumes short values

*Hunter `bench`; paths relative to `devtools/bench/src/`.*

**Latent: a prepared HPACK block assumes short values.** `server/load/h2.rs::request_block` writes a value's length as one
byte, `u8::try_from(len).unwrap_or(0x7f)`. From 127 bytes on that is a wrong encoding, not a refusal. Today's longest value, the
multipart content type, is about 50 bytes.
