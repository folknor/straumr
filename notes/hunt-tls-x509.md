# Design reading: `tls-x509`

Scope: `crates/straumr-tls/src/x509/` with its tests. I followed questions into `tls/pki/`, `tls/identity.rs`,
`tls/shown.rs`, `system/`, `signature_registry/`, `ident.rs`, `straumr-crypto/src/der` and `straumr-diagnostics`.
Everything here comes from reading. Nothing was built or run, so the behaviours called bugs are traced through the
code and not reproduced. Paths without a prefix are relative to `crates/straumr-tls/src/`.

## The short version

The byte-level reading is strict and mostly has one owner per structure (`signed::Envelope`, `extension::Extensions`,
`name::walk_attributes`, `Frame` in each document). The weaknesses are around it:

1. **Behaviour that looks wrong today** (section 1): a large CRL can be read but neither issued here nor put into a
   store from bytes; an excluded IPv4-mapped name constraint is accepted and then excludes nothing; certificates are
   signed that this crate's own verifier always refuses; the CRL builder cannot write an authority key identifier.
2. **`Certificate` is the odd one out.** CRL, CSR and OCSP values cannot exist with a structural fault. A `Certificate`
   can be nearly any SEQUENCE, so every accessor is fallible, the errors are threaded by hand, and there are about
   ten views of one certificate. Splitting it in two is the largest simplification available.
3. **Path validation has leaked into `x509/`, and X.509 name semantics have leaked into `tls/pki/`.** OCSP responder
   authorization, the signature budget and the root-loading limits sit on the wrong side. So does name equality.
4. **Rules about an extension are spread over five tables**, and rules about a signature algorithm over four.
5. **Issuance takes names and keys as unrelated arguments.** An `Issuer` value made from a CA certificate and its
   signer would remove a class of misuse and most of the sixteen constructors.

I would do the rewrite in section 4.1 to 4.4 as one piece of work, not as a series of patches.

---

## 1. Defects and surprises found on the way

Ordered by how much I think they matter.

### 1.1 Large CRLs can be read, but not issued or loaded into a store from bytes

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

### 1.2 An excluded IPv4-mapped `nameConstraints` subtree is accepted and excludes nothing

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

### 1.3 Certificates are signed that this crate's verifier always refuses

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

### 1.4 The CRL builder writes no `authorityKeyIdentifier`, and offers no way to add one

RFC 5280 section 5.2.1 requires it in every CRL of a conforming issuer. `encode_tbs_cert_list` writes `cRLNumber`
and nothing else, and `CrlBuilder` has no extension argument. Likewise the default certificate profile
(`default_extensions` in `x509/cert/build.rs`) writes `basicConstraints` and the SAN only: a CA issued through
`issue_general` has no `keyUsage`, SKI or AKI, which the RFC asks of conforming CAs. The `Issuer` type of section 4.4
would have the data to do this by default.

### 1.5 Too many extensions is reported by a variant that the documentation does not name

`admit_extension` (`x509/extension.rs`) turns `LimitExceeded(ParseLimit::Extensions)` into
`Error::ExtensionLimit(field, index)`. So `LimitExceeded(Extensions)` is never produced, yet these say it is:
`issue_with_extensions` ("`Error::LimitExceeded` for too many extensions"), `create_with_extensions` in `csr.rs`,
`check_well_formed` in `cert/parse.rs`, and `CertificateReason::Malformed` in `tls/pki/error.rs`. A caller who
follows them matches a variant that never comes, and takes our own limit for a defect in the certificate. A test in
`tls/pki/rule.rs` feeds the impossible value too. There are three limit variants (`LimitExceeded`, `DocumentLimit`,
`ExtensionLimit`) for one fact.

### 1.6 Smaller ones

- **A delegated OCSP responder may have serial number zero.** `Verifier::candidate` (`tls/pki/search.rs`) refuses
  zero for "peer certificates". The responder certificate also comes from the peer, and `authenticate`
  (`x509/ocsp/verify.rs`) does not ask. `platform_leaf` (`tls/pki/verify.rs`) does not either. See 3.2.
- **OCSP builds and reads `removeFromCRL` as a revocation reason.** `CrlReason::in_complete_crl` guards CRLs in both
  directions. `OcspResponseBuilder::revoked` and `read_single_response` skip it. Reading still ends in `Revoked`, so
  it fails closed; writing signs nonsense.
- **`CrlReason::Unspecified` is written by OCSP and dropped by CRLs.** `encode_revoked` leaves it out,
  `build_tbs_response_data` writes reason 0. `None` and `Some(Unspecified)` are two spellings of one fact.
- **`parse_sct_list` says it handles SCTs "in an OCSP response"**, but `OcspSingleResponse` does not surface
  `singleExtensions`, so a caller cannot get at them.
- **`Subtree::from_names` turns `GeneralName::Uri` into a URI host.** A real URL gives a base that is refused later as
  `InvalidBase`. The type of the input promises a URL.
- **`encode_subtrees` checks `s != "."` for DNS.** `strip_trailing_dot(".")` keeps the dot and `is_domain(".")` is
  false, so it is `DnsSubtree::Invalid` already. The extra condition is dead.
- **`OcspCheckError` is missing from the re-exports in `x509/mod.rs`** although its siblings are there. It is
  reachable only as `x509::ocsp::OcspCheckError`.
- **`known.rs` lists by hand the errors that may be shown in full**, and `x509::Unverified` is not among them. Nor are
  `PemCrlsError`, `CrlRefreshError`, `ReferenceNameError`, `UnknownAlgorithm`, `NotSigningKey` or `KeyLogRefusal`. If
  that is deliberate, nothing says so, and a new error type is forgotten silently.
- **`x509` is outside the panic lints.** `lib.rs` denies `expect_used`, `panic`, `unreachable` and `unwrap_used` for
  `tls` and `stream`, because what a peer sends must not end in a panic. `x509` and `signature_registry` parse the
  peer's bytes and are not covered. `x509` has non-test `expect`, `assert!` and `unreachable!` in `cert/parse.rs`,
  `cert/parse/inspection.rs`, `name.rs`, `crl.rs`, `signed.rs`, `serial.rs`, `time.rs`, `extension.rs` and
  `ocsp/build.rs`. I found none that a peer can reach. The types below remove most of them.
- **CSR self-signatures have no policy variant.** Certificates, CRLs and OCSP responses have
  `verify_signature_with_policy`. `CertificationRequest` has only `verify_self_signed`, which takes RSA with SHA-1,
  and `RequestReview` does not show the algorithm. A CA has to know to look.

---

## 2. Axes that should be types

### 2.1 Raw DER slices with different meanings, side by side

The strongest case, since a swap compiles and the result is a plausible failure:

| Item | Arguments |
|---|---|
| `Sct::signed_data_for_precert` (public) | `issuer_spki_der: &[u8], tbs_der: &[u8]` |
| `OcspResponse::check_for_cert_with_issuer_info` (public) | `issuer_name_der: &[u8], issuer_spki_der: &[u8]` |
| `Pair::platform`, `Pair::edge`, `Pair::of` | issuer name of the child, subject and SPKI of the issuer |
| `checked_status`, `signers`, `names` in `ocsp/verify.rs` | the same |
| `build_tbs_raw`, `TbsInput` | five encoded fields |
| `Admitted::new` | `tbs: &[u8], signature: &[u8]` |

`ocsp.rs` already wraps `IssuerName<T>` and `KeyBits<T>` for exactly this reason, but privately and only for the
last step. `checked.rs` has `ValidatedName` and `SubjectKeyInfo`, also private, and hands out bare slices.

Proposed, owned by `x509`: `NameRef<'a>` (a checked `Name` element), `SpkiRef<'a>` (framed as an SPKI, with
`key_bits()` and `sha256() -> SpkiSha256`), `TbsRef<'a>`, `SignatureRef<'a>`. `Name` and the certificate give the
borrowed forms. Then `== EMPTY_NAME` on slices (four times in `checked.rs`, once each in `parse.rs` and
`tls/pki/name_constraints.rs`) becomes `is_empty()`.

### 2.2 Fingerprints

`CertSha256` and `SpkiSha256` exist in the crate, but:

- `Certificate::sha256_thumbprint` returns `[u8; 32]`, and callers write
  `CertSha256(cert.sha256_thumbprint())`.
- `CertSha256(sha256(der))` is spelled out in `store.rs` (twice), `presentation.rs`, `roots.rs`, `system/path.rs` and
  `system/machine.rs`. `SpkiSha256(sha256(..))` is in `keys.rs`, `store.rs` and `ocsp/verify.rs`.
- The tuple fields are public, so any digest becomes either.

Give each one constructor from the thing it is a digest of, and return them from the certificate. `LogId` is the
SHA-256 of an SPKI too, and could be made from an `SpkiSha256`.

### 2.3 Key identifiers

`subject_key_identifier()` returns `Vec<u8>`, `authority_key_identifier(&[u8])` and `subject_key_identifier_raw(&[u8])`
take any bytes, empty included. Passing the SPKI or a SHA-256 fingerprint compiles. A `KeyIdentifier` type with
`of(&AnyPublicKey)` and a checked `from_bytes` fixes that.

### 2.4 Three encodings of an SCT list, all `&[u8]`

`parse_sct_list` wants the TLS bytes, `sct_list_from_extension` wants them in an OCTET STRING,
`Certificate::sct_list_extension` returns the latter, `extension::sct_list` takes the former and checks nothing, and
`serialize_sct_list` takes `&[Sct]` although `SctList` is the checked type. `Certificate::embedded_scts()
-> Result<Option<SctList>>` and `extension::sct_list(&SctList)` leave no byte strings to confuse.

### 2.5 Host names and name constraints

- `Issue::dns_names: &[&str]` and the same argument of six constructors also take IP addresses and wildcards.
  `CertificationRequest::create` too. They are host patterns.
- `GeneralName::{Dns, Email, Uri}(String)` are plain strings. `subject_alt_name` checks the encoded result, so a bad
  value lives until then, and a space or `*.*.com` as a DNS name is signed.
- Whether a name is a wildcard is worked out from the text in `names_from_strings` (`starts_with("*.")`, `&host[2..]`)
  and again in `PresentedDns::wildcard_suffix` (`tls/pki/identity.rs`), which the excluded-subtree check also uses.
- There are two vocabularies for one constraint: `Subtree` (strings, for writing) and `DnsSubtree`, `EmailSubtree`,
  `HostSubtree`, `IpSubtree` (typed, for reading). The writer converts to the reading types only to see whether the
  result is `Invalid`.

Proposed: `CertifiedHost { Exact(DnsName), Wildcard(DnsName), Ip(CertifiedIp) }` in `ident.rs`, where `CertifiedIp`
cannot be mapped, used by issuance and matching alike. For constraints, one set of subtree types with `TryFrom<&str>`
that cannot be invalid, and on the reading side `Base<T> { Known(T), Unintelligible }`. The rule "unintelligible permits
nothing and excludes everything" is then written once, and today's `Invalid` arms and the mapped network of 1.2 fall
under it.

### 2.6 Reasons for a revocation

`CrlReason` holds the ten wire codes, of which `RemoveFromCRL` is never a reason for a revocation in anything this
crate reads or writes, and `Unspecified` means "none given". A `RevocationReason` with the other eight, read as
`Option<RevocationReason>`, makes the check in `in_complete_crl`, `Fault::RemoveFromCrl` on the writing side and both
OCSP differences of 1.6 disappear. The wire enum stays private to the reader.

### 2.7 Serial number magnitudes

A CRL is searched by comparing raw magnitudes. The magnitude comes from different functions on the two sides (see
3.4). A `Magnitude<'a>` that only the INTEGER reader can mint, and that `SerialNumber`, `SortedSerial` and
`CrlNumber` all hold, makes the sides comparable by type.

### 2.8 Durations and skip counts

- `OcspCheckOptions::with_max_age(u64)`, `DEFAULT_MAX_AGE: u64` and `MissingNextUpdate::AtMostSeconds(u64)` are
  seconds by comment only. SCT timestamps are milliseconds. Use `Duration`.
- `path_len: Option<u32>`, `require_explicit`, `inhibit_mapping`, `inhibit_any_policy(u32)` and `PolicyLimits` are all
  RFC 5280 certificate counts that saturate at `u32::MAX`. `certificate_count` applies that, and every doc comment
  repeats it. A `CertificateCount` would carry it. `PolicyCounters`, `PolicyConstraints` and `PolicyLimits` are three
  shapes of the same numbers.

### 2.9 States that callers have to ask for

- **`CertificateRevocationList::check_admission`.** `Listed::number` is a `Result<Option<CrlNumber>, Error>`, and
  whether a list can count is asked by `check_admission`, `required_number`, `StapledCrl::check_admission` and
  `StapledCrl::is_dated`. An `AdmissibleCrl` with a `CrlNumber` and a readable algorithm, plus
  `Expiry::{Until(Time), RevokesOnly}` for `nextUpdate`, turns the questions into construction. See 3.5.
- **`OcspCertStatus` as the success value.** `check_for_cert` returns `Ok(Revoked)`. The example in the documentation
  of `OcspCheckOptions` calls `.unwrap()` and drops the status. None of these is `#[must_use]`. At the least return
  `VerifiedStaple` from all variants (three of four throw away who signed), and give it `require_good()`.
- **The issuer's key usage in OCSP.** `check_for_cert_with_issuer_info` asks in prose that the caller "establish the
  issuer's key usage independently" and then uses `Usage::Established`. A parameter that is either
  `IssuerUsage::Certificate(KeyUsage)` or `IssuerUsage::VouchedForByCaller` says where it came from.
- **`Validity`** has public fields and may be inverted. That it is ordered is asked in `SigningWindow::new`,
  `loopback_profile` and `Frame::read_tbs`. `Validity::new -> Result` with private fields leaves only the reader.
- **`SubjectAltNames::count == 0`** stands for "no SAN extension" in `Names::select` (`tls/pki/name_constraints.rs`).
  It holds only because the reader refuses an empty list. `CertFields::san` should be an `Option`.
- **`Prepared*::finish(&[u8])` and `CertSigner::sign_with_rng -> Vec<u8>`.** The signature loses its algorithm, and the
  comment says that nobody checks that the document was prepared for this signer.

### 2.10 Failures that a caller cannot tell apart

`x509::Error` is one enum for reading, writing, signing, verifying and policy.

- **`UnsupportedAlgorithm`** means: unknown OID; key kind and algorithm do not go together; an X25519 key was asked to
  sign; the signer is not the one the document was prepared for; PSS parameters are absent. The comment on
  `Unverified` says that the error alone does not tell.
- **Typed to untyped and back.** `SignatureRefusal` becomes `Error` becomes `OcspCheckError` in `authenticate`
  (`OcspCheckError::from(Error::from(refusal))`), where `From<Error>` calls itself "the one place that tells a refusal by
  the policy from what cannot be used by anybody". `AdmissionFailure` is flattened into `Unverified::Unchecked(Error)`
  in the same way. `platform_staples::of_check` then has to match `X509(Error::UnsupportedAlgorithm)`.
- **`Malformed(Fault)`** covers both "the peer sent this" and "you asked to issue this". `HostName`,
  `WildcardAddress`, `SerialZero`, `SerialTooWide`, `CrlNumberTooWide`, the distribution point rules, `BlankPart`,
  `Blank` and the SCT length rules can only be the caller's. They are nevertheless in the vocabulary of what a
  verifier reports about a peer, in `tls/pki/rule.rs` and `straumr-diagnostics`.
- **`Prepared*`** return `Error` for certificates, requests and OCSP, and `CrlError` for CRLs. `PreparedOcsp::finish`
  drops the row index and has an `unreachable!` for what it cannot convert.

Proposed: `ReadError { rule or limit, place }`, `IssueError` (caller input, entropy, signing) and `SignatureVerdict`
(`Unknown`, `Refused(SignatureRefusal)`, `Mismatch`, `Invalid(cause)`), with the document errors around them.

---

## 3. Decisions made in more than one place

### 3.1 "Can this crate act on this certificate extension?"

| Site | Its answer |
|---|---|
| `Contents::extension` in `x509/cert/parse/checked.rs` | `Processing::Understood` or `Unsupported` for each `Kind` |
| `CaRole::recognizes_critical` in `tls/pki/profile.rs` | a table of role by `Kind` |
| `codec` constants in `x509/cert/parse.rs` | which kinds have a decoder |
| `Certificate::name_constraints` and its siblings | which kinds can be asked for |
| `check_leaf_profile` in `tls/pki/verify.rs` | which are for CAs only |

A critical extension passes only if the first two agree. `SubjectKey`, `AuthorityKey`, `DistributionPoints`, `Sct`
and `Poison` are listed as unsupported in both. Teaching the crate one of them means finding both, and forgetting one
fails closed but silently. They agree today. The test `critical_certificate_extensions_by_role` in `x509/mod.rs`
is a third copy of the table.

Owner: one row per `Kind`, with the decoder, the roles in which it can be processed, and the criticality that the RFC
fixes, for the writer. `CriticalExtension` should carry the `Kind` and not the OID. `Processing` is then only what it is
needed for: something inside a known extension that we do not know.

### 3.2 "What must any certificate from a peer satisfy before it is looked at further?"

- `decode_peer` in `tls/pki/verify.rs`: strict decoding, then `forbidden_for`.
- `Verifier::candidate` in `tls/pki/search.rs`: that, then serial, distrust, key policy, critical extensions, validity.
- `authenticate` and `check_responder` in `x509/ocsp/verify.rs`: strict decoding, `forbidden_for`, issuer, usage, CA
  status, purpose, critical extensions, validity. No serial. Distrust is added by `check_staple`.
- `platform_leaf`: `decode_peer`, critical extensions, profile, name. No serial.
- `TrustAnchor::new` in `store.rs`: `forbidden_for`, critical extensions.
- `Identity::checked` in `tls/identity.rs`: `forbidden_for`.

They disagree on the serial number (1.6). `forbidden_for` is called at five places, with four different errors for the
same broken rule: `CertificateReason::ForbiddenKeyUsage`, `StoreError::ForbiddenKeyUsage`,
`OcspCheckError::ResponderKeyUsage` (twice) and `Error::Malformed(Fault::MlDsaKeyUsage)`. The place where it is most
missed is issuance.

Owner: `ParsedCert`. A key and its declared usage belong together, so that constructor is where the pair is judged.
Then no `ParsedCert` with a forbidden usage exists. Serial and validity go into one `PeerCertificate::admit(role, now)`
in `tls/pki`.

### 3.3 "Which kinds of key does the usage rule of RFC 9881 apply to?"

`KeyUsage::forbidden_for` (by a `match` on the key), `needs_usage` in `x509/ocsp/verify.rs` (another `match`), and the
`match` in `Identity::checked`. Same answer today, and a new signature algorithm with such a rule has to be added three
times. The compiler asks for an arm in each, but not for the same answer. One `usage_rules(key)` should give the
forbidden bits and whether the usage has to be readable.

### 3.4 "What is the number in this INTEGER?"

- `SerialNumber::from_magnitude` uses `der::integer_magnitude`, which strips all zeros.
- `Entry::read` in `crl.rs` uses `SerialNumber::without_sign_pad`, which strips one.
- `Tbs::serial` uses `without_sign_pad` for the length check and `from_magnitude` for the value.
- `read_number` in `crl.rs` leaves it to `CrlNumber::from_magnitude`.

`contains_serial` looks up the first form in an index of the second. They agree because the DER reader allows at most one
pad, as the comment in `Entry::read` says. If they drift, a revoked certificate is reported as not revoked. That is the
worst consequence of any duplicate I found here, for the smallest amount of code. Owner: `UnsignedInteger` in
`straumr-crypto/src/der`, which already exists and should give the magnitude itself.

### 3.5 "Can this CRL be used?"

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

### 3.6 "Do two names mean the same?"

Three relations exist, and each site picks one by calling a function on bytes:

- Same encoding: `same_name` in `cert/parse.rs`, `==` on `Name`, `check_responder`, the search, `shown.rs`.
- Same by RFC 5280 section 7.1: `name_key` in `tls/pki/name_constraints.rs`, used by `CrlStore`.
- Prefix, with a direction in which to fail: `in_directory` in the same file.

The choice of relation is right in each case and explained there. What is misplaced is the owner. String preparation,
`dn_rdns`, `name_key` and `rdn_matches` are properties of an X.500 name, and `ValueKind` in `x509/name.rs` even defines
what can be read by what can be compared ("a value is read only if it is known when two are equal"). The two files have
to agree on that and nothing says so to the compiler. See 4.3.

### 3.7 "Do the inner and the outer algorithm agree?"

`Frame::read_tbs` and `Fields::keep` (certificates, `Fault::SignatureAlgorithms`), `Frame::read` in `crl.rs`
(`CrlError::AlgorithmMismatch`), `Parts::algorithm` in `partial.rs` (`None`, and then reported as an unsupported
algorithm). The last compares encoded bytes and the others the parsed identifier, which is the same under strict DER.
The rule belongs into `Envelope`: `signed_with_inner(inner) -> Result<Signed>`, for the structures that have an inner one.

### 3.8 "What does this signature algorithm look like in DER?"

- `SignatureAlgId::algorithm_identifier` in `signer.rs` decides NULL, absent or parameters for writing.
- `SignatureAlgorithmIdentifier::read` in `sigalg.rs` decides it for reading, by the arc of the OID.
- `AlgorithmId::x509_oid` in `signature_registry/algorithm.rs` has the OIDs.
- `Sct::verify_signature` has its own table from TLS code points to OIDs: `[4, 1]` and `[4, 3]`. These are the TLS 1.2
  `SignatureScheme` values `0x0401` and `0x0403`, whose meaning `signature_registry/scheme.rs` calls itself "the one
  place" for. `CtScheme([u8; 2])` is a `SignatureScheme` by another name.

There are five types for a signature algorithm: `SignatureAlgId`, `AlgorithmId`, `Operation`,
`SignatureAlgorithmIdentifier` and `SignatureParams`. `SignatureParams` is `Option<PssParams>` and adds nothing;
`params()` and `pss_params()` return the same thing. `SignatureAlgId` is the set of algorithms that can be written, and
should be derived from a registry row that also says what the parameters are.

### 3.9 "Is this signature too weak?"

`uses_broken_hash` in `sigalg.rs` is a list of arcs. `SignaturePolicy` has `Pkcs1Sha1` as an operation that a caller can
permit. `Identity::checked` uses the first and does not ask the policy, so an endpoint whose policy permits SHA-1 cannot
present a chain that it would accept from a peer. The documentation of `Identity` says that it "is held to what the
policy permits the *peer*". Possibly wanted, but then the exception should be stated there.

### 3.10 "Is now inside this window?"

`Window::contains` was made for this. `Validity::check`, `Validity::is_ordered` and the second half of `check_current`
(which works out again why the window did not hold) do it by hand. `Time::current_through` uses it. The ends differ on
purpose: a certificate and a CRL are good through their last second, an OCSP response is not. That difference is only
visible in the bodies. `Window::check -> Result<(), Early | Late>` with constructors named after the document would show
it. Also, `check_current` and `Sct::verify` refuse dates before 1970 because they want unsigned seconds, while `Time` is
signed so that such dates work.

### 3.11 "Which RSA key is worth reading?"

`Certificate::subject_public_key` and `CertificationRequest::public_key` use `RsaPolicy::DEFAULT` (1024 bits and up).
`CertFields::subject_key`, issuance, `subject_public_key_matches` and `SignaturePolicy::key_from_spki` use `LEGACY` (256
and up). `CtLog` has its own floor of 2048, and `DEFAULT_MIN_RSA_BITS` in `x509/limits.rs` is another 2048.

They disagree, and the code knows: `Identity::checked` says "The two readers differ over the size of RSA keys, which is
no matter here". `parse_der` accepts a certificate whose `subject_public_key()` then fails. `SignaturePolicy` documents
the better rule: parse structurally, then let one owner admit the key. Reading should always be structural, and
`subject_public_key` infallible on a parsed certificate.

### 3.12 Limits written into prose, and checked by a test

- `Fault::SerialTooLong`, `SerialTooWide` and `CrlNumberTooWide` spell out 20 octets and 159 bits. The test
  `serial_diagnostics_match_the_wire_limits` compares them with the constants.
- `RequestNonceLength` and `ResponseNonceLength` spell out 32, 1 and 128, which are constants in `ocsp.rs`.
  `KeyUsageLength` spells out two octets, which `KeyUsageBits::width` computes. I saw no test for these.

`described!` supports variants with fields, so the number can be one.

### 3.13 The vocabulary of faults, four times

A rule is a variant and a sentence in `x509/fault.rs`, a name in the projection of `tls/pki/rule.rs`, and a variant with
a string in `straumr-diagnostics/src/certificate.rs`. The matches are exhaustive, so a missing rule does not compile.
But about a hundred names are kept by hand, and the strings are typed twice in the last file. The model in
`straumr-diagnostics` exists so that crate need not know X.509. A stable `code() -> &'static str` generated by
`described!` and passed through would do the same without a second enum.

---

## 4. Structure

### 4.1 Two certificate types in place of one lazy one

`Certificate::from_der` checks that the bytes are one SEQUENCE. Everything after that follows from this choice:

- About thirty public accessors return `Result`, and `crl.rs`, `csr.rs` and `ocsp.rs` do not have that problem. The
  comment on `CertificationRequest` states the principle: "one with a fault in that never exists".
- Errors are threaded to keep their order: `read_dates(issuer: Result<(), Error>, der)`,
  `check_subject(dates: Result<Validity, Error>, der)`, four `OnceLock<Result<..>>` in `Fields`, and `Located::locate`
  with three closures.
- `subject_public_key` fails because of an unreadable date, since `spki_der` asks for names and validity first.
- The same certificate has these views: `Certificate`, `StrictCertificate`, `ParsedCert`, `CertFields`, `Frame`, `Tbs`,
  `Located`, `Inspection` with `Fields`, `Parts`, and `subject_and_key_bits`.
- Three reference-counted handles to the same bytes are kept per certificate (`Document`, `Fields`, `KeptEnvelope`), and `place` recovers
  offsets by comparing pointers.
- `Identity::checked` reads each certificate strictly, then again leniently with a copy of the DER.

Two uses are real: a certificate that this crate relies on or issued, and one that somebody wants to look at however
broken it is. Make them two types.

- **`Certificate`**: read once, completely, at construction, like the other three documents. Shared DER, ranges,
  infallible accessors, the key already parsed. A borrowed `CertificateRef<'a>` takes the place of `StrictCertificate`,
  `ParsedCert` and `CertFields`, and the path search uses that. `check_well_formed` and `parse_der` are gone.
- **`CertificateInspection<'a>`**: finds the fields and answers each question by itself, `Result` per field, with no
  dependence of one on another. It also serves `partial::Parts`, `subject_and_key_bits`, the hint of a subject for a
  rejected issuer, unsigned certificates of RFC 9925, and whoever displays certificates.

The tolerance that is needed above the leaf of an identity ("what a strict reader minds is no fault above the leaf") is
exactly the second type.

One thing has to be decided and not lost: `check_well_formed` lets a certificate with an unknown key or signature
algorithm pass, and `parse_der` does not. In the new `Certificate` the key should be a
`SubjectKey { Known(AnyPublicKey), Unknown(SpkiRef) }`, as the CSR does by deferring it.

`straumr-crypto`'s `Reader` should report positions, so that ranges are read and not reconstructed. That removes
`place`, `checked_range` and their `expect`.

### 4.2 Move responder authorization and the budget out of `x509`

`x509/ocsp/verify.rs` imports `tls::pki::profile::CaRole`, and `x509/signed.rs` imports `tls::pki::limits`. `tls::pki`
in turn imports most of `x509`. The header of `ocsp.rs` says "The PKI layer authorizes the signer in
`OcspResponse::check_for_cert_with_options`", which is a method in `x509`.

What is in `verify.rs` is path policy: roles, purposes, critical extensions, delegation, who may sign for whom. The
trait `SignerFailure`, its `kind()`, the generic `E: From<OcspCheckError>`, the `charge` callbacks and the split between
`check_pair`, `evaluate` and `authenticate` exist because the evaluator does not know its real caller's error type.

Move to `tls/pki/ocsp.rs`: `verify.rs`, `OcspCheckError`, `OcspCheckOptions`, `VerifiedStaple`, `OcspSigner`,
`SignatureBudget` and `Exhausted`. In `x509/ocsp.rs` remain the document, its builder, the signature check, and "which
rows are about this certificate". The current split between `revocation.rs`, `platform_staples.rs` and `verify.rs` then
becomes one module with two callers.

`CaStatus::permits` is an inherent method of an `x509` type written in `tls/pki/profile.rs`, and
`SubjectAltNames::verify_hostname` one in `tls/pki/identity.rs`. They are policy, are in the right file, and should be
functions of `CaRole` and of the matcher.

### 4.3 Move name semantics into `x509`

From `tls/pki/name_constraints.rs` (710 lines) to `x509/name/`: `normalize_dir_string`, `fold_case`, `dn_rdns`,
`name_key`, `rdn_matches`, as `CanonicalName` with `of(&NameRef)`, `==`, and `is_within(base) -> Yes | No | Unknown`.
Whether `Unknown` admits or refuses stays with the constraints. `CrlStore` keys its index with it and no longer imports
from the constraints module.

This also closes the reason for exporting `walk_attributes`, `EMPTY_NAME`, `NameValue::decode` and `NameField` from
`x509`. `dn_rdns` reads SETs without asking for DER order and can return `None` for bytes that are no name. Every name
that production code passes to it has already been read strictly, so that leniency serves only tests, and with
`NameRef` the outer `Option` goes away.

Likewise `dns_san_name`, which `cn_is_plausible_dns_name` borrows, belongs with the host names in `ident.rs`.

### 4.4 Issuance around an `Issuer`

There are sixteen public functions that give a certificate: `issue`, `issue_with_sans`, `issue_general`,
`issue_with_extensions`, `issue_from_csr`, `self_signed`, `self_signed_with_sans`, `self_signed_general`,
`self_signed_with_extensions`, `prepare`, `prepare_general`, `prepare_from_csr` and four for loopback identities.
Several need `#[allow(clippy::too_many_arguments)]`. `issuer` and `subject` are both `&dyn ToName` next to each other.

More important, nothing connects the signer with the name. The documentation asks that `issuer` be the subject of the
CA's certificate and that the signer hold its key. The same holds for `CrlBuilder::new`. A swap or a stale name gives a
document that no verifier links, and nobody notices at issuance.

Proposed:

- `Issuer::from_certificate(&Certificate, CertSigner) -> Result<Issuer, IssueError>`: the key matches, and it knows the
  name, the key identifier, the CA status, the usage and the constraints. `Issuer::self_signed(name, signer)` for roots.
- `issuer.certificate(Profile)`, `issuer.crl(..)` which requires `cRLSign`, `issuer.ocsp(..)`. The AKI follows from the
  issuer, which fixes 1.4. Path length and validity can be checked against the issuer.
- `Profile` with subject, key, validity, serial, role, hosts and extra extensions. A CSR's `AuthorizedRequest` makes one.
- One `Prepared<D>` for the four documents, in place of `PreparedCertificate`, `PreparedCrl`, `PreparedRequest` and
  `PreparedOcsp`. These differ in one real decision: a request verifies the signature it is given (it has the key at
  hand), the other three only say in a comment that they do not. If `Prepared` knows the public key, `finish` verifies always.

`OcspResponseBuilder::delegated_responder_cert(Vec<u8>)` takes bytes and reports a bad one at signing time, next to
arguments that are `&Certificate`. It would take a `Certificate`.

### 4.5 Limits by owner

`x509/limits.rs` holds, besides X.509 limits: `REVOCATION_FETCH` (Windows), `EXTRA_ROOTS`, `ROOT_BUNDLE_BYTES`,
`HASHED_ROOT_BYTES` and the `ROOT_LOAD_*` family, `DETAILS` (how much a search may tell), and the RSA sizes of the
signature policy. Its users are `system/`, `roots/`, `tls/pki/error.rs`, `tls/pki/judgement.rs` and
`signature_registry/`. They should be next to those. The header explains that a check in `brokkr.toml` wants numbers in
one file. That rule can name several files, and should not decide the module boundaries.

`ParseBudget::records` counts CRL entries, OCSP rows plus certificates, or the extensions of a request, and nothing for a
certificate. For a CSR it can never matter at the standard value, since the extension limit is 64. It is a CRL and OCSP
number, and would be clearer as a field of those readers' options. The four functions `from_der`, `from_der_with_budget`,
`from_pem` and `from_pem_with_budget` are written out for each of the four documents. A `Document` trait with one
`decode` and the PEM label would hold them.

### 4.6 A crate of its own

`x509` uses from the rest of `straumr-tls`: `ident`, `described`, `signature_registry`, and the two edges into `tls::pki`
that 4.2 removes. `signature_registry` uses `tls::codec::SignatureScheme` and `ProtocolVersion`, and `x509::Error`.

After 4.2 to 4.5, `x509`, `signature_registry` and `ident` can become `straumr-x509`, with `SignatureScheme` moved there
as the number that it is. Path validation can stay in `straumr-tls` or follow later. What it buys: a CA, a CSR tool or an
OCSP client does not build a TLS stack with drivers; the direction of dependencies is checked by the compiler; and the
panic lints get a natural place. The cycle between `x509` and `signature_registry` (each uses the other's types) is
harmless inside one crate. To cut it, the registry should have its own error, which 2.10 asks for anyway.

### 4.7 Files with several jobs

- **`x509/cert/parse.rs`** (1232 lines): the public API of `Certificate`, the TBS layout, decoders of policies, purposes
  and mappings, and the whole reading of `GeneralNames`, which the CSR uses as well. The decoders belong beside their
  encoders. Today `key_usage` and `basicConstraints` have both halves in `extension.rs`, name constraints are written in
  `extension.rs` and read in `name_constraints.rs`, and policies are written in `extension.rs` and read in `parse.rs`.
  One module per extension (`extension/{basic, usage, names, constraints, policies, ..}.rs`), each with type, reader,
  writer and round-trip test.
- **`x509/extension.rs`** (1169 lines): the kinds, the public types, all writers, the reader of the generic list.
- **`x509/ocsp.rs`** (1167 lines): two error types, options, nonce, response, row reader, hash, target.
- **`x509/csr.rs`** (1348 lines), of which about 860 are tests, inline. Its siblings have a `tests.rs`.
- **`x509/mod.rs`**: `StrictCertificate`, the error of everything, `ParseLimit`, `UnsupportedExtension`, and tests of
  `tls::pki::profile`.
- **`x509/cert/build.rs`** has two tests between its functions. Other files end with a loose `debug_omits_payloads`.

`use super::*` in `checked.rs`, `inspection.rs`, `crl/build.rs` and `ocsp/build.rs` makes these files parts of their
parents and hides what they depend on.

### 4.8 Tests

- `x509/cert/parse/tests.rs`, `tests/tbs.rs`, `cert/build/tests.rs`, `extension/tests.rs`, `mldsa_tests.rs` and
  `x509/mod.rs` test path validation (`CaRole`, `RootCertStore`, `CertificatePolicy`, `Identity`). They are here because
  the fixtures are, and hold the wrong-way edge in place. Move them to `tls/pki` or to `crates/straumr-tls/tests`.
- `structure_tests.rs` puts the same faults into all four documents and is the best test of the design. It has to
  special-case the certificate ("the only one that can exist with a fault"), and map three spellings of an algorithm
  mismatch. After 4.1, 3.7 and 2.10 those cases go away.
- `build_tbs_raw` and `legacy_extensions` are test helpers in production files, used from `tls/`. With `PreparedOcsp`
  built from its fields in tests, they show the need for one unchecked assembler for all four documents, in a test module.
- `STRICT_READS` and `STRUCTURE_READS` are counters in production code that tests use to see that nobody reads twice.
  With 4.1 there is nothing to count.

---

## 5. Performance notes

None of these is measured.

- `OcspSingleResponse` allocates two vectors, an OID and possibly a serial for each row, for up to 262,144 rows, though
  almost always one row matters. The CRL reader keeps ranges and decodes on demand. The same would do here.
- `SerialIndex` keeps a `Range<usize>` (16 bytes) per entry. An offset of 32 bits and a length fit in 8, which halves
  what is resident for a large CRL.
- `VerifiedStaple` with a delegated signer copies the whole certificate (`into_certificate`). Shared DER avoids it.
- `Name::rdns` builds nested vectors for each call, and `check_for_signing` and `attributes` go through it.

---

## 6. What I would leave as it is

- `signed::Envelope`, `Signed` and `Evidence`: the unsigned certificate cannot be verified by accident.
- `extension::Extensions` as the only reader of a list, with the inline first entry for CRLs.
- `Admitted`, which ties the evidence to the exact key that passed the policy.
- `IssuableSerial` and `IssuableNumber`, and separate types for serial and CRL numbers.
- `VerifiedRequest`, `RequestReview` and `AuthorizedRequest`: the approval is of the exact values that are issued.
- `OcspCertId::issuer_name_hash` with its warning that a round trip cannot catch a wrong input.
- Checking the assembled TBS again before signing. That is one answer confirmed, and should be extended (1.3).
- `Fault` naming the place and the rule separately, and `Debug` never printing what a peer sent.

## 7. Order of work

1. Section 1.1 to 1.5, each small and independent.
2. The magnitude (3.4), key and usage in `ParsedCert` (3.2, 3.3), and the extension table (3.1).
3. Typed slices and fingerprints (2.1, 2.2), since the later moves are mechanical with them.
4. OCSP authorization to `tls/pki` (4.2), names to `x509` (4.3), limits to their owners (4.5).
5. The two certificate types (4.1), with the errors split (2.10).
6. `Issuer`, `Profile` and `Prepared<D>` (4.4).
7. The crate (4.6), once nothing points back.
