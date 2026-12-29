# Design reading: `crypto-keys`

Scope: `straumr-crypto/src/{der/, keys/, jose.rs, algorithm_oid.rs, known.rs}` and
`straumr-tls/src/{signature_registry/, ident.rs, known.rs, described.rs}`, plus what those led to.
Everything here comes from reading code. Nothing was built or run. Where a behaviour is claimed, the
path through the code is given so that it can be checked. Paths are relative to `crates/`.

## Summary

The parts are careful, and several are already the model for what is proposed below: `Oid` with its
macro, `PssParams<ExactSalt | MinimumSalt>`, `keys/identifier.rs` (`Codec`, one row for both
directions), `scheme()` with its compile-time checks, `PrivateBlock`. What is wrong is one level up.

1. **There is no type for "a signature algorithm" below TLS, so the question "can this key have made
   this signature" is answered in at least seven places.** They already disagree. One disagreement
   changes the refusal reason and the alert (B1). This is the one large rewrite I recommend: a
   `signature` module in `straumr-crypto` that owns algorithm identity, its `AlgorithmIdentifier`,
   key fit, signing and verification. TLS keeps the schemes and the policy.
2. **`signature_registry` is in a dependency cycle** with `x509` and `tls`, and returns
   `x509::Error` for pure cryptography.
3. **`RsaPolicy` is three things**: parser bounds, a strength policy and a generation range.
4. **Key containers are spread over the arithmetic modules**, with a cycle `keys <-> rsa/ec/mldsa`
   and four error types that name the same import faults differently.
5. **DER output is untyped bytes**: "contents", "one whole element" and "several elements" are all
   `&[u8]`, which the code pays for with `expect("one encoded parameter")`.
6. **DNS names out of certificates stay `&str`**, and the rule that a trailing dot goes first is
   kept by hand at every comparison.

Suggested order: B1 alone if a small fix is wanted first, then S1 (which absorbs B1, D1 to D4, T1, T2),
then S2 with T3, then S3 with D6 and D7. T4 and T5 are independent.

---

## 1. Bugs and surprises

### B1. The kind of a wrong key decides how grave the refusal is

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

### B2. A P-384 or P-521 identity cannot sign TLS 1.2 for a peer that lists only another hash

In TLS 1.2 an ECDSA scheme names a hash and goes with any curve. The verifier, the offer
(`plan.rs::safe_in_tls12`) and the policy all implement that: `modern()` permits `EcdsaP384Sha256` in
handshakes, and `scheme.rs` notes that wolfSSL signs that way. The signing side does not:
`SigningKey::preferences` (`tls/crypto/sign.rs`) returns exactly one scheme, that of
`natural_hash()`, for both versions, and `sign` calls `sign_natural`. A TLS 1.2 client with P-384 among its
groups that offers `ecdsa` with SHA-256 only is refused with `NothingInCommon`, although both
policies permit the signature. It is an interoperability gap, not a security one. `sign::<D>` exists already.

### B3. The list of errors that may be shown has holes, and one was filled in the wrong crate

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

### B4. Smaller ones

- **"Same key" has two answers, and the one for distrust is the weaker.** `x509/cert/parse.rs::certifies`
  says that an RSA key as `rsaEncryption` and as `id-RSASSA-PSS` is one key. `RootCertStore::check_distrust_spki`
  compares exact SPKI bytes for RSA, so distrusting a compromised RSA key by its `rsaEncryption` pin
  does not cover a certificate for the same modulus as `id-RSASSA-PSS`. For EC the code goes out of its
  way to cover both point encodings. This is documented behaviour, but it is the case where the caller means
  the key. See T6.
- **What costs a signature check is decided differently for certificates and CRLs.** `Work::signature`
  (`pki/search.rs`) charges the budget before the policy is asked, so a refused or mismatched edge costs one.
  `SignatureWork::check_crl` takes an `AdmittedCrl` and charges only for real work. It fails closed, but
  `Limit` has the highest severity, so free refusals can mask the real reason. `Admitted` is the type that
  makes the CRL order right, and `verify_cert_against_issuer` hides it inside.
- **A PSS private key cannot be read.** `PrivateCodec` calls `id-RSASSA-PSS` "public-only". It is not: RFC 4055
  allows it in PKCS#8 and `openssl genpkey -algorithm RSA-PSS` writes it. The crate verifies, certifies and
  serves such leaves, so the one missing step sends people to convert the file. `AnyPrivateKey` has nowhere to
  keep the restriction, which is why `SigningKeyRef`'s doc says restrictions are "supplied separately".
- `RsaPrivateKey` and `EcdsaPrivateKey` have `from_pkcs8_der_encrypted`, X25519 and ML-DSA do not
  (`keys/envelope_tests.rs` has a `continue` for them).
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

---

## 2. Structure

### S1. Give signature algorithms a home in `straumr-crypto`

**What is there.** One concept has these representations:

| Type | Where | What it adds |
|---|---|---|
| `Operation` | `signature_registry/algorithm.rs` | the real algebra |
| `Kind` | same | `Operation`, or ECDSA with the curve open |
| `AlgorithmId` | same | 27 flat names, bijective with `Kind` |
| `SignatureAlgId` | `x509/signer.rs` | the same algebra again, for issuing |
| `SignatureAlgorithmIdentifier`, `SignatureParams`, `KeptAlgorithm` | `x509/sigalg.rs` | as read from a certificate |
| `CertSigner` | `x509/signer.rs` | algorithm and key, for issuing |
| `SigningKey` | `tls/identity.rs` | key, for handshakes |
| `SigningKeyRef` | `keys/private.rs` | key that can sign |
| `Family` | `signature_registry/scheme.rs` | kind of scheme |
| `SigKind` | `tls/crypto/suite.rs` | kind of key for TLS 1.2 suites |
| `Ps256` | `jose.rs` | one row, for tokens |

The verifier for an algorithm exists once (`AlgorithmId::verify`). Its counterpart, the signer, exists
three times: `SigningKey::sign`/`sign_rsa`, `CertSigner::sign_with_rng` and `Ps256Signer`. Each picks the
digest, calls `with_digest!`, and maps entropy failures out of `rsa::Error` and `mldsa::Error` for
itself.

**Edges that point the wrong way.** `signature_registry` sits at the crate root as if it were below
`x509` and `tls`. In fact:

- it returns `x509::Error`, reads `x509::limits`, and takes `x509::SignatureAlgorithmIdentifier`;
- it re-exports `tls::codec::SignatureScheme` and uses `tls::ProtocolVersion`;
- `x509` uses it for OIDs, policy and verification, and `x509::signed` also reads
  `tls::pki::limits`;
- `tls` uses both.

So `x509` cannot be understood, tested or published without TLS, and `jose` cannot use the registry at all.

**Proposal.** A module `straumr_crypto::signature`:

```rust
/// How a signature is made. Knows nothing of certificates, schemes or policies.
pub enum SignatureAlgorithm {
    Pkcs1(Pkcs1Hash),           // SHA-1 is a variant here and nowhere else
    Pss(PssParams),             // mask and exact salt included
    PssShake(Shake),
    Ecdsa(HashId),              // the curve is the key's
    MlDsa(ParameterSet),
}

impl SignatureAlgorithm {
    fn read(id: &AlgorithmIdentifier<'_>) -> Result<Self, ReadError>;  // unknown OID is a variant of its own
    fn write(&self) -> Encoded;
    /// The only place that says whether this key makes such signatures.
    fn with_key<'k>(self, key: &'k AnyPublicKey) -> Result<Fitting<'k>, KeyMismatch>;
}

pub enum KeyMismatch { Kind, Curve, ParameterSet, PssOnly, Restriction, NoRoom }

impl Fitting<'_> { fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), VerifyError>; }
impl SigningKeyRef<'_> { fn sign(&self, algorithm: SignatureAlgorithm, ...) -> Result<Vec<u8>, SignError>; }
```

`Fitting` has no other constructor, so there is no verification of a pair that has not been matched, and
`InternalFault::SchemeWithoutVerifier` in `tls/crypto/sign.rs::verify_signature` stops being possible.

What stays in `straumr-tls`:

- `tls::schemes`: `scheme()`, `SCHEMES`, `find_by_tls_scheme`, `tls12_names`, and the `rsae`/`pss` form,
  which is a TLS notion about how the key is certified.
- `SignaturePolicy`, `Use`, the configuration names. It judges a `Fitting`, not an id and a key that
  were matched elsewhere.

`SignatureAlgId` and `CertSigner::algorithm` disappear into `SignatureAlgorithm`. `jose` becomes a table
from JWS names to `SignatureAlgorithm` with a floor, and ES256 or RS256 is a row and not a module.

The PSS parameters also stop getting lost. Today `resolve` turns an identifier with parameters into an
`AlgorithmId` without them, and `verify` pairs the id with `algorithm.params()` again. `SignatureParams::None`
under a PSS entry silently means "the TLS profile". A policy cannot see the mask or the salt: permitting
`rsa-pss-pss-sha256` permits MGF1 with SHA-384 and an empty salt on certificates. That may be the right
policy, but the type should let it be a decision.

### S2. Move key containers out of the arithmetic

`rsa/codec.rs`, `ec/key.rs`, `ec/x25519.rs` and `mldsa/encoding.rs` each read and write PKCS#8 by calling back
into `keys::pkcs8`, `keys::pbes2` and `keys::Codec`, while `keys::private` and `keys::public` call into
them. The cost is visible:

- `rsa::Error` and `ec::Error` have `Decryption(pbes2::Error)` and `UnexpectedAlgorithm`, so a
  *signature verification* has a type that includes "wrong password". `x509::Error` embeds those, and
  `tls/pki/rule.rs` has to map and test `Rsa.Decryption` as a certificate fault.
- The size of the API is a product: `RsaPrivateKey` has ten `from_*` functions (PKCS#1/PKCS#8 x DER/PEM x
  default/policy, plus two encrypted). None honours `byte_limits`, `Pbes2Limits` or
  `authenticated`. Only `PrivateKeyReadOptions` does.
- The four readers say the same thing in four ways. "The public key in the envelope is not its own" is
  `rsa::Error::InvalidKey`, `ec::Error::PublicKeyMismatch`, `X25519Error::PublicKeyMismatch` and
  `mldsa::Error::InvalidKey { form: PrivateEnvelope, fault: Inconsistent }`. `envelope_tests.rs` has a
  translation table (`Kind::encoding`, `unexpected`, `not_its_own`) just to assert that they agree. For RSA the
  caller cannot tell a foreign public key from broken factors.

Proposal: the algorithm modules take components (`RsaPrivateKey::from_crt_components`,
`EcdsaPrivateKey::from_bytes`, `PrivateKey::from_seed` exist). `keys/` owns PKCS#1, SEC 1, PKCS#8, SPKI and
PBES2, with one `KeyImportError { container, fault }`. One reader, `PrivateKeyReadOptions`, with
`read_pem`/`read_der`, and typed access by `LoadedPrivateKey::into_rsa()` or `expected`. Remove the per-type
`from_pkcs8_*` family. `rsa::Error` keeps only what RSA can do wrong.

Four parallel enums then collapse as well: `Codec`, `PrivateCodec`, `PrivateKeyKind` and the variants of
`AnyPrivateKey`. The mapping from a key to its kind is written inline in `PrivateKeyReadOptions::finish`, and
again as strings in `Debug`. `AnyPrivateKey::kind()` should own it. `finish` also checks `expected` only
after the whole import, so a damaged RSA key where ECDSA was asked for is reported as a bad RSA key.
The kind is known from the OID.

### S3. `ident.rs` holds two different things

`ReferenceName`, `DnsName` and their parsing are a public vocabulary that `straumr-proxy` (`pac/wpad.rs`) and
`straumr-http` use as well. The rest (`strip_trailing_dot`, `looks_like_ip_literal`, `has_empty_dns_label`,
`is_plain_host`, `ComparableHost`) are predicates for names found *in certificates*. They are together because
both are about DNS. The second group belongs in `x509`, as the constructor of a type (T5).
`pki/identity.rs::PresentedDns` is a third piece of that type, in a third module.

### S4. Files and tests

- `signature_registry/mod.rs` has the module's docs, `find_by_oid`, room in a modulus, three policy methods on
  `SignaturePolicy`, then `mod policy` inline with the rest of `SignaturePolicy`, then 600 lines of
  tests. The policy is one type with its implementation in two places. It should be a file.
- The tests in `signature_registry/rsa.rs` build PSS SPKIs and parameters by hand (`pss_spki_der`, `pss_params`).
  `x509/sigalg.rs`, `keys/pss.rs`, `keys/public.rs`, `keys/envelope_tests.rs` and `tls/shown.rs` have builders of
  their own for the same bytes. That is only repetition, but it repeats because reading of one structure is
  tested through four layers. With S1 the parameter grammar is tested once, in `keys/pss.rs`.
- `der/mod.rs` is reader, tags, errors, integer helpers and elements in one. `pem` is under `der` and shares
  only `Error::Pem`, which is there so that `?` works. PEM is a container around any bytes and would do better
  as a sibling with its own error. Then `der::Error` no longer says "invalid DER" for a missing block.
- `SignaturePolicy` keeps a sorted `Vec<(Operation, Use)>` over a closed set of 24 operations and two uses. A
  `u64` of bits (or two) would make it `Copy`, usable in `const`, and equality, `without_curve`,
  `has_public_chains` and `permits_curve` one mask each. `has_public_chains` now builds a whole `modern()` and two
  `Vec`s to compare. The indices can come from `AlgorithmId::ALL`.

---

## 3. Decisions made in more than one place

### D1. Can this key have made this signature?

| Site | How it answers |
|---|---|
| `signature_registry/algorithm.rs::Operation::fits` | the policy's view, by use |
| `algorithm.rs::operation` | the ECDSA any-curve half of it |
| `resolve.rs::resolve` (the `known` match) | ML-DSA, PSS restriction, SHAKE |
| `rsa.rs::rsa_key` with three closures, `ec.rs::ecdsa_key`, `mldsa.rs::verify` | again, before the arithmetic |
| `mod.rs::check_verified_link` | with an extra rule for PSS keys |
| `jose.rs::Ps256Verifier::new` | by hand, for one algorithm |
| `tls/crypto/sign.rs::SigningKey::{preferences, sign}` | from the private key, then wraps the public key in whichever form will pass |
| `tls/crypto/sign.rs::leaf_permits` with `LeafRsaForm` | `cfg(test)`, a full second copy |

They disagree today:

- `PssPss*` under an `rsaEncryption` key: `fits` says no, `AlgorithmId::verify` says yes. The difference is
  documented on both sides and means that the public `verify` accepts what TLS forbids, with the caller
  responsible for asking the policy as well.
- A wrong kind is `None` or `Some` in `resolve` (B1).
- SHAKE under an unrestricted PSS key: yes in `check_chain_signature`, no in `check_verified_link`. This one
  is on purpose (the platform gave no evidence of what it checked) and should remain, expressed as an extra
  condition on one answer.

`leaf_permits` is the clearest case of copies kept in step by tests. Shipping code never calls it: engine
fixtures built by `EngineIdentity::from_key` do, so those tests exercise a selection rule that production
does not have. Production goes through `Identity::schemes` and `SignaturePolicy::permits`. Delete
`LeafRsaForm`, `leaf_rsa_form`, `leaf_permits`, `SigningKey::{schemes, negotiate, leaf_form}` and have
the fixtures make an `AnyPublicKey` for the leaf.

Owner: `SignatureAlgorithm::with_key` (S1).

### D2. What does an algorithm's `AlgorithmIdentifier` look like?

- Writing: `SignatureAlgId::algorithm_identifier` (`x509/signer.rs`): `NULL` for PKCS#1, parameters for PSS,
  nothing otherwise.
- Reading: `SignatureAlgorithmIdentifier::read` (`x509/sigalg.rs`), which decides by the *arc* of the OID.
- OID of an algorithm: `AlgorithmId::x509_oid`, with `pkcs1_oid` and `ecdsa_oid` shared, and PSS and ML-DSA spelled
  separately in `signer.rs`.
- `x509/sct.rs::verify_signature` maps `[4, 1]` and `[4, 3]` to OIDs by hand. Those are the code points `0x0401`
  and `0x0403`, which `find_by_tls_scheme(TLSv1_2, ..)` already knows.

For *keys* this was solved: `keys/identifier.rs` says "Each codec owns both directions of its parameter
grammar", and has a compile-time check against duplicates. Signatures should use the same construction. A
new algorithm now needs `registry!`, `x509_oid`, `signer.rs`, `sigalg.rs`, `scheme.rs` and `verify`. The compiler
asks for most of them, but not for the parameter rule in `sigalg.rs`, which falls to the `else` branch.

### D3. Which signature algorithms exist in TLS 1.2?

- `scheme.rs::scheme`: `Defined::Tls13` for ML-DSA. The module calls itself the one place.
- `tls/identity.rs::chain_member_in_tls12`: excludes ML-DSA by `ParameterSet::from_oid`, for keys and signatures.
- `tls/crypto/sign.rs::supports_signing_version`: by variant of `SigningKey`.
- `tls/crypto/suite.rs::SigKind::of`: `None` for ML-DSA.
- `scheme.rs::tls12_names`: special case for `Pkcs1Sha1`, for which `scheme()` says there is no scheme.

The last one contradicts the "one place" directly: `RSA_PKCS1_SHA1` *is* the TLS 1.2 name of that algorithm,
only not one that is offered. Whether a scheme exists and whether it may be offered are two facts, and `Scheme`
should have both. A second post-quantum algorithm would have to be remembered in `chain_member_in_tls12`, and
nothing would ask for it. It can be derived: a chain member is excluded if its known algorithm has no scheme
for `(TLSv1_2, Chain)`, with SHAKE decided on explicitly.

### D4. Which digest does this key sign with?

`CurveId::natural_hash` owns it for ECDSA, and `preferences`, `scheme()`, `CertSigner::algorithm` and
`sign_natural` ask it. But the choice of algorithm and the signature are two separate calls each time:
`CertSigner::algorithm` says `Ecdsa(natural_hash())` and `sign_with_rng` calls `sign_natural`, and a test
(`ecdsa_signing_and_identifier_agree_on_every_curve`) holds them together. `sign(algorithm, ..)` that
takes the algorithm leaves nothing to agree on, and fixes B2. `devtools/bench/src/pki/load.rs` has written the
curve table out again.

### D5. How is a key read that nobody has judged yet?

"Parse under `RsaPolicy::LEGACY`, then ask the policy" is stated or repeated in
`SignaturePolicy::key_from_spki` ("the one way a key this policy will judge is read"),
`x509/cert/parse/checked.rs::read_subject_key`, `Certificate::subject_public_key_matches`,
`Identity::with_signer` and the test copy in `sign.rs`. `Certificate::subject_public_key` uses `DEFAULT` instead,
which `Identity::checked` notices: "The two readers differ over the size of RSA keys". The rule exists because
the default parser has an opinion on strength. Remove that opinion (T3) and there is one parser and no rule.

### D6. How is a private key file classified?

`PrivateKeyReadOptions::read_pem` and `Ps256Signer::from_pem` each match on `PrivateFormat`. The second has no size
budget, does not compare the label with the body (`PemLabelMismatch`), and says `Der(UnexpectedTag)` for an
encrypted key under the wrong label. It should be `PrivateKeyReadOptions::new().expected(Rsa)` and
`Ps256Signer::new`. The options, `KeyOrigin` and `LoadedPrivateKey` are used by nobody outside `keys/`: `read_der`,
`read_pem`, `authenticated`, `expected` and `byte_limits` have no caller in the workspace apart from tests and
fuzzers. `straumr-server::Identity::from_pem` and `from_der` could take the options and would get
encrypted keys for free. Today they answer `PasswordRequired`, and there is no way to give one.

### D7. Which blocks of a PEM bundle count?

- `roots.rs::Certificates`: the family `is_certificate`, numbered among themselves.
- `straumr-server/src/tls.rs::Identity::from_pem`: the same filter and numbering, written again.
- `tls/pki/crls.rs::add_all_pem`: `label().is_some() && known() != X509Crl`, numbered among *all* blocks. Every
  damaged boundary counts, also one of a private key.

`SkippedPem.index` and the index in `PemCrls.skipped` therefore mean different things. `PemBlock` has the notion
(`Family`), private, with two members. Add the CRL family and give `der::pem` one
`blocks_of(text, family) -> impl Iterator<Item = (Index, Result<..>)>`.

### D8. PBES2 bounds of writer and reader

`Pbes2Limits::DEFAULT` and `WRITE` each spell `10_000_000` and `8`. The doc promises that the writer writes nothing
the reader refuses. Tests check it at the corners, and one also searches the text of `docs/tls-trust.md`. Define
`WRITE` as `Self { min_iterations: MIN_ITERATIONS, ..Self::DEFAULT }` and the promise needs no test.

### Not duplicates

Checked and fine: the repeated `Codec::of(..) != Some(..)` in the typed readers (one table, re-asked), the check of
an external signature in `EngineIdentity::check_own_signature`, the RSA self-check after signing, and the three
2048-bit floors of JOSE, transparency logs and the TLS policy, which three different documents set.

---

## 4. Axes that should be types

### T1. The verdict of a policy on a pair

`check_chain_signature` returns `Ok(())` for "permitted" and also for "the policy has a use for both, but they do not
go together, so ask the verifier". `x509/signed.rs` keeps the meaning alive in prose: once the policy has passed,
`UnsupportedAlgorithm` from the verifier "means that the signature is not by this key". The same variant means
"unknown algorithm" everywhere else. A third outcome (`Ok(Permitted)`, `Err(Mismatch)`, `Err(Refused(..))`) removes the
convention, and with it the reason for `Unverified`'s long comment. `fits` and `with_key` give it for nothing.

### T2. `verify_with_params(key, message, signature, params)` and friends

`message` and `signature` are adjacent `&[u8]` in every verifier: `AlgorithmId::verify`,
`signature_registry::verify`, `rsa::verify_*`, `Ps256Verifier::verify`, `mldsa::PublicKey::verify`. Swapping them
compiles and fails closed. `EcdsaSignature` shows the better shape. A borrowed `Signature<'a>(&'a [u8])` is enough.

### T3. RSA sizes and `RsaPolicy`

- `RsaPolicy.min_bits`/`max_bits` are `usize`, `SignaturePolicy.min_rsa_bits` is a public `u32`, `MAX_RSA_BITS` a
  `u32`, with conversions and `unwrap_or(u32::MAX)` in `rsa_sizes`.
- One struct is used as structural bounds (`DEFAULT`, `LEGACY`), as a strength policy (`POLICY` in `jose.rs`,
  `LOG_KEYS` in `sct.rs`) and as the range of the generator (`GENERATION`, whose doc has to say that half its
  fields mean nothing there). `LEGACY` is marked **Insecure** and is what every correct caller in `straumr-tls`
  has to use.
- An empty range is a legal value, and a test in `plan.rs` builds one through the public field.

Proposal: `ModulusBits` as a type, a private constant for what the parsers can process at all (256 to 16384 bits,
exponent, primes), and `RsaStrength(RangeInclusive<ModulusBits>)` for whoever judges. `AnyPublicKey::from_spki_der`
then has no policy argument, and each `*_with_policy` twin disappears. This is a change of default for direct
users of `straumr-crypto`, who get 512-bit keys parsed. The key should then be hard to use without naming a
strength, at the least in `verify`.

### T4. What a buffer of DER is

`encode_sequence(content)`, `encode_context`, `SecretWriter::concat`, `pkcs8::encode(algorithm, private_key)`,
`TbsInput` (seven slices) and `check_tbs_for_signing(tbs, sig_algid)` take `&[u8]` that is sometimes the contents of an
element, sometimes one whole element, sometimes a run of them. `Vec<u8>` comes back in each case. The reader has
`DerElement` for a whole element, and the writer does not return it. So `Parameters::element` parses what the previous
line encoded, with `expect` in `keys/pss.rs`, three times in `keys/pbes2/wire.rs`, twice in `keys/identifier.rs` and in
`x509/signer.rs`, and in `pbes2::encrypt` with a `?` that makes "the encoder is broken" an `Error::Der` of the envelope.

- An owned `Element` (public and secret form) that the encoders return. `sequence([&Element])` takes elements.
  `Parameters::Element` takes one without a check, and the seven `expect`s go.
- `pkcs8::encode(algorithm: &[u8], private_key: &[u8])` can be called the wrong way round, which would put a secret in
  the algorithm field. With `Element` and a secret type it cannot.
- Tags are `u8`. `encode_tlv(0x1f, ..)` writes a header that the reader here rejects, and `encode_string(tag, s)`
  and `encode_unsigned(tag, n)` accept any tag. `ShortTag` exists for context numbers only. A `Tag` type with
  universal constants closes this, and `Error::UnexpectedTag` can print names instead of hex.
- `Codec::fixed()` has an `unreachable!` and `check_fixed` returns `Malformed` for codecs with variable parameters.
  Split the enum into fixed and variable codecs and neither exists.

### T5. DNS names from certificates

`dns_san_name` checks an entry and returns `&str`. It is carried as `Vec<&str>`, `Vec<String>` and
`GeneralName::Dns(String)`. The doc of `strip_trailing_dot` says "every DNS comparison in this module normalizes it
away first", and tells of the constraint that was escaped when one did not. That is now kept by hand in
`pki/identity.rs`, in `pki/name_constraints.rs` (four times), in `x509/name_constraints.rs` (three times) and in the
predicates themselves.

`PresentedDnsName<'a>` should be what `dns_san_name` returns: no trailing dot, not address-like, no empty label,
wildcard known (`Exact | Wildcard { suffix }`), and comparisons that ignore case as its only comparisons. The encoded
form stays available for whoever needs the bytes. `ComparableHost` is nearly that for URIs, but its field is
`pub(crate)`, so the check in `parse` can be stepped around. Mailboxes travel as `(&str, &str)` and need the same.

### T6. `SpkiSha256`

One type for three different values: the hash of an SPKI as it was sent (`Pair::issuer_digest`), of the canonical
re-encoding (`IssuerKey::canonical_spki`), and of a pin that somebody typed. `check_distrust_spki` has to know which it
holds and tries two of them for EC. The event for a skipped staple reports the first, while the memo beside it uses the
second. Make the canonical one a type of its own (`KeyId` nearly is, and hands out the inner value again), and
have it computed from the key without its restriction, which also gives `certifies` and distrust one meaning of "same
key" (B4).

### T7. Smaller axes

- `PrivateKeyReadOptions::byte_limits(input: usize, decoded: usize)`, `Pbes2Limits::new(usize, u32, u32, bool)` and
  `PssParams::new(hash, mgf1_hash, salt_len)` have neighbours that can be swapped. For PSS the pair is named when read
  (`NamedDigests { message, mask }`) and not when written. `allow_cbc: bool` could be the set of `CipherChoice`s.
- `pbes2::Password` and `Plaintext` exist so that the two cannot be confused. The typed layer above drops
  them: `to_pkcs8_der_encrypted(password: &[u8], ..)`, `from_pkcs8_der_encrypted(der: &[u8], password: &[u8])`,
  `PrivateKeyReadOptions::password(&[u8])`. The one call where DER and password are adjacent is the unprotected one.
- PEM labels: writing takes `Into<CheckedPemLabel>`, reading takes `AsRef<str>`. A label that no block can have
  (`"PRIVATE KEY "`) is a silent "not found" when reading and an error when writing. Use one type for both.
- `HandshakeSigner::public_key_spki() -> Option<Vec<u8>>` returns DER that `LocalSigner` encodes from an
  `AnyPublicKey` and `Identity::with_signer` parses back. `Option<AnyPublicKey>` moves the parse error
  (`ConfigError::SignerKey`) to the driver that read the bytes.
- `HashId` has no `const` comparison, so `scheme.rs` compares `as u8`. Give it one.

### Failures that arrive as prose or too coarse

- `der::Error::Malformed` covers a reserved tag, a negative integer, a leading zero, a bad BOOLEAN, unsorted sets, an
  unsupported PKCS#8 version and a wrong OID for PSS. A key file that fails says "malformed DER value", without a
  position or a field. X.509 has `Fault` for this. An offset and the expected construct would do for keys.
- `x509::Error::UnsupportedAlgorithm` means unknown OID, wrong kind of key, forbidden by a PSS restriction, SHA-1 PSS
  defaults, X25519 asked to sign, and a signer that does not match a prepared document (`SignatureAlgId::sign`).
  Its text has an "or" in it. `KeyMismatch` and `ReadError` from S1 split it.
- `PublicKeyError` has `UnsupportedAlgorithm` for an unknown kind of key and for an unknown curve. The OID is known at
  that point and is not handed on, so an operator is not told which one. Printing it needs the usual care, a typed
  field does not.
- `x509::fault` is written with `described!`, copied into `straumr-diagnostics::certificate`, and connected by the
  lists in `tls/pki/rule.rs`. For `Fault` that is exhaustive. For `der`, `rsa`, `ec` and `mldsa` it ends in `_ => Other`,
  and four `ec::Error` variants have gone there (`PublicKeyMismatch`, `Sec1Version`, `MissingCurve`,
  `ConflictingCurves`). With S2 those leave `ec::Error`, and the enums can be closed.

---

## 5. What to keep

- `Oid`/`OidBuf`/`oid!`, `AlgorithmIdentifier` and `UnsignedInteger`. No finding there.
- `pem_blocks` as the one scanner, and the rule that damage concerns every reader. `PrivateBlock`, which has no
  unguarded decode.
- `decrypt_private_key` with the import inside the guard, and one error for all that a wrong password can cause.
- `scheme()` with `Defined` and its compile-time proof that offers and meanings match.
- The closed errors (`PublicKeyError`, `PssParamsError`) and `deny(wildcard_enum_match_arm)` in the registry. They
  are what makes S1 safe to do in one step.
- The table in `resolve.rs::every_key_and_identifier_has_its_answer`. It is the specification for
  `SignatureAlgorithm::with_key` and should be carried over first, with the five rows of B1 changed on purpose.
