# CRY-033 | Best effort at a21e35b

## Record and drift

notes/hunt-tls-pubkey.md at b8f9701^ §1.1 and collected compile-time findings describe an omission risk, with agreement claimed by the hunter. The hunt proposes typed rows and wildcard_enum_match_arm. §1.2 separately concerns encoder arithmetic and §1.3 digest type dispatch. b8f9701 filed this as notes/hygiene-crypto.md CRY-033 and deleted the raw record. git log -G CRY-033 and the filing-to-HEAD diff show only d71c52b rewriting the root to crypto, replacing AnyPublicKey::signature_algorithm with resolve and adding bench disposition. The filing already put the registry in TLS. 2037d2f moved resolution later. The opening prose belongs to the filing snapshot. HEAD describes linear lookup and stable identifiers.

## Decisions and neighbours

notes/crypto-split.md boundary table and Contracts assign policy and code points to TLS and capabilities to crypto. Resolution identifies a pair before verification. 95d63d2 moved capacity rules to primitive methods, superseding CRY-034 arithmetic duplication. CRY-035 digest dispatch now shares with_digest!, CRY-073 overlaps registry round trips. d71c52b removed the stale table count complaint. TLS-108 still tracks loss of OCSP failure detail. notes/hygiene-tls.md verify_cert_against_issuer concerns error conversion. docs/proxy-discovery.md schemes concern URLs. docs/tls-trust.md signature algorithms hit concerns certificate structure.

Ledger write-l2 assigns this scout. Sixth batch b9fa872 TLS-008 preserves DER causes, InvalidPoint and Entropy. Account-6 records the signing assertion Der(Truncated) and remaining TLS-070 prose. af7eb10 TLS-113/007 distinguishes unknown algorithms from wrong key after policy and retains policy refusals as SignaturePolicy. Account-5 covers ML-DSA secret work. No CRY-033 settlement in ledger/account keyword hits.

## bz

bz search --closed registry, scheme, signature_registry, SignaturePolicy, signature algorithm, sign.rs, rsa_fits and ML-DSA found adjacent #25 open PRIVATE ML-DSA requirement, #24 open hardware coverage, #4 open public CA P-256 policy, #48 closed certificate grammar, #41 closed PS256 public key pairing. #22 closed ML-DSA generation concerns primitive arithmetic. #120 server locking and #4 yarn registry are lexical noise.

## Dispatch and history

03b9211 introduced this registry path. 954f8a0 shared negotiation, 17fa5bc aligned offers and checks, 5c4249e unified offers, 4e755f9 checked capacity, 5538000 added certificate ML-DSA and d6a595f private TLS authentication. 7dbfc6b separated crates and 0ddd8a7 typed OIDs. HEAD mod.rs SCHEMES orders ML-DSA descending, ECDSA ascending then RSAE PSS, restricted-key PSS and PKCS1. find_by_tls_scheme selects any curve in TLS 1.2 and specific pairs in 1.3, excludes ML-DSA in 1.2 and limits 1.3 PKCS1 to chains. tls12_names requires standard PSS parameters and both names for unknown issuer. operation checks set, key form and restrictions before falling through to ECDSA pair search. rsa_fits distinguishes handshake digest salt and chain minimum. The scheme meaning test constrains changes to the mapping.

## L1

HEAD x509/signer.rs names the issuance enum SignatureAlgId. The item calls it SignatureAlgId in the table.

## Evidence appendix

Per-path logs newest first, subject matches for fix/fixed/fixes/fixing only. Test-like functions use blame attribution on this path. Helpers included.

### crates/straumr-tls/src/signature_registry/ec.rs (17, 0 fix subjects)
    b9fa872 crypto, tls: an ECDSA signature, its making and an encrypted key keep the cause of a failure
    0ddd8a7 crypto, tls: an object identifier is a type that holds its encoding
    7dbfc6b crypto: straumr-crypto is a crate of its own, made of the lower half of straumr-tls
    ada0757 tls: tests look into the cryptography from one target, through a probe behind a cfg
    95d63d2 tls: the rest of what crosses from the cryptography to TLS is designed and listed, and two events say RSA
    b95c5b5 tls: the cryptography names nothing of the certificates or the protocol
    4a2e9c5 tls: keys have a module and errors of their own, and jose stands on it
    de2c225 Hygiene wave 2: one owner for names, limits and wipes, and the lints that hold them
    4e755f9 Check all RSA signing results and enforce signature capacity
    5c4249e straumr-tls: an offer is worked out as a whole and says only what is accepted
    17fa5bc straumr-tls: offers and checks of signatures mean the same; a silent peer answers one key update; a failed write no longer hides what the peer said
    370dea4 straumr-tls: every handshake authenticates with a certificate; resumption, PSKs, 0-RTT, raw keys, handover and Ed25519 are gone
    8445099 Use verified TLS leaves, guard transient keys and enforce 0-RTT limits
    8df72bf straumr-tls: drive negotiation and resumption from typed TLS registries
    71df306 straumr-tls: one cipher-suite table; typed scheme and certificate-type lists
    954f8a0 straumr-tls: one signing negotiation; typed CA alerts; curves by CurveId
    03b9211 straumr-tls: one SPKI reader, one key-admission rule, registry out of the primitives

    84450992c             fn id(&self) -> super::AlgorithmId { super::AlgorithmId::$name }
    0ddd8a715             fn x509_oids(&self) -> &'static [Oid<'static>] { &[$oid] }
    03b921185             fn verify(&self, key: &AnyPublicKey, message: &[u8], signature: &[u8]) -> Result<(), Error> {
    84450992c             fn id(&self) -> super::AlgorithmId { super::AlgorithmId::$name }
    0ddd8a715             fn x509_oids(&self) -> &'static [Oid<'static>] { &[] }
    03b921185             fn verify(&self, key: &AnyPublicKey, message: &[u8], signature: &[u8]) -> Result<(), Error> {
    03b921185     fn ecdsa_p256_sha256_verify_via_registry() {
    5c4249ee4     fn modern_policy_names_its_curves() {
    03b921185     fn ecdsa_entries_refuse_other_curves_and_key_types() {
### crates/straumr-tls/src/signature_registry/mldsa.rs (4, 0 fix subjects)
    0d2e90f tls, crypto: nothing is signed that its reader refuses, and a refused signature says why
    0ddd8a7 crypto, tls: an object identifier is a type that holds its encoding
    7dbfc6b crypto: straumr-crypto is a crate of its own, made of the lower half of straumr-tls
    5538000 straumr-tls: ML-DSA in keys, certificates, CRLs and OCSP

    553800057                 fn id(&self) -> AlgorithmId {
    0ddd8a715                 fn x509_oids(&self) -> &'static [Oid<'static>] {
    553800057                 fn verify(&self, key: &AnyPublicKey, message: &[u8], signature: &[u8]) -> Result<(), Error> {
### crates/straumr-tls/src/signature_registry/mod.rs (28, 0 fix subjects)
    af7eb10 tls: OCSP responses and requests are read once, and a refusal names what happened
    0ddd8a7 crypto, tls: an object identifier is a type that holds its encoding
    7dbfc6b crypto: straumr-crypto is a crate of its own, made of the lower half of straumr-tls
    ada0757 tls: tests look into the cryptography from one target, through a probe behind a cfg
    95d63d2 tls: the rest of what crosses from the cryptography to TLS is designed and listed, and two events say RSA
    b95c5b5 tls: the cryptography names nothing of the certificates or the protocol
    4a2e9c5 tls: keys have a module and errors of their own, and jose stands on it
    2037d2f tls: the signature registry resolves and verifies, and the public key does not know it
    f8db1f4 Hygiene wave 6: one limit for a hello, names that other tools use, and seeds in the gate
    d71c52b Hygiene wave 5: prose that is true again, reasons that arrive, and checks that keep both
    34d4370 Hygiene wave 3: floods, reasons that were lost, and checks that share one inventory
    de2c225 Hygiene wave 2: one owner for names, limits and wipes, and the lints that hold them
    4e755f9 Check all RSA signing results and enforce signature capacity
    d6a595f straumr-tls: opt into ML-DSA authentication in private TLS 1.3
    5538000 straumr-tls: ML-DSA in keys, certificates, CRLs and OCSP
    6410be5 Release readiness: straumr-tls, straumr-proxy and straumr-ws, and a check that builds the family it has just packed
    3f9adbe A client and a server have a configuration each, made from a policy, and nothing in it can fail for a peer
    2f48dc5 straumr-tls: a client policy starts from a profile, can only be narrowed, and says what it offers
    5c4249e straumr-tls: an offer is worked out as a whole and says only what is accepted
    17fa5bc straumr-tls: offers and checks of signatures mean the same; a silent peer answers one key update; a failed write no longer hides what the peer said
    370dea4 straumr-tls: every handshake authenticates with a certificate; resumption, PSKs, 0-RTT, raw keys, handover and Ed25519 are gone
    e6e83a6 straumr-tls: a refused certificate says why and which one, and a check that could not be made refuses nobody
    8445099 Use verified TLS leaves, guard transient keys and enforce 0-RTT limits
    8df72bf straumr-tls: drive negotiation and resumption from typed TLS registries
    71df306 straumr-tls: one cipher-suite table; typed scheme and certificate-type lists
    954f8a0 straumr-tls: one signing negotiation; typed CA alerts; curves by CurveId
    e758a60 straumr-tls: separate PKI checks and retain typed verification failures
    03b9211 straumr-tls: one SPKI reader, one key-admission rule, registry out of the primitives

    84450992c     fn id(&self) -> AlgorithmId;
    0ddd8a715     fn x509_oids(&self) -> &'static [Oid<'static>];
    03b921185     fn verify(&self, key: &AnyPublicKey, message: &[u8], signature: &[u8]) -> Result<(), Error>;
    ca9263a50     fn verify_with_params(
    84450992c             fn from_str(name: &str) -> Result<Self, Self::Err> {
    84450992c             fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    95d63d2c3     fn pss<S: PssHasher>(key: &BoxedRsaPublicKey, salt: PssSalt, min_salt: usize) -> bool {
    af7eb1029     fn from(refusal: SignatureRefusal) -> Self {
    84450992c         fn insert(&mut self, id: AlgorithmId, usage: Use) {
    5c4249ee4         fn rsa_sizes(&self) -> core::ops::RangeInclusive<u32> {
    ca9263a50         fn default() -> Self {
    ca9263a50     fn registry_keys_are_unique_and_round_trip() {
    ca9263a50     fn lookup_by_oid_and_scheme() {
    17fa5bcad     fn a_tls_scheme_has_one_meaning_for_a_version_and_use() {
    17fa5bcad     fn a_policy_is_made_of_curve_and_hash_pairs() {
    17fa5bcad     fn a_pss_key_with_other_parameters_signs_certificates_only() {
    5c4249ee4     fn a_pss_key_is_held_to_its_own_hash() {
    5c4249ee4     fn a_certificate_needs_the_scheme_of_the_key_that_signed_it() {
    ca9263a50     fn modern_policy_permits_default_set() {
    2f48dc51b     fn no_signature_of_a_256_bit_curve_is_left() {
    e758a6044     fn policy_equality_is_set_equality_including_key_floors() {
    e758a6044     fn sha512_pkcs1_handshake_verification_requires_explicit_opt_in() {
    ca9263a50     fn empty_policy_permits_nothing_until_opt_in() {
    ca9263a50     fn try_permit_rejects_unknown_id() {
    ca9263a50     fn every_cert_signer_verifies_through_registry_and_policy() {
    7dbfc6b96     fn rsa_key_of(bits: usize) -> straumr_crypto::rsa::BoxedRsaPublicKey {
    4e755f966     fn rsa_contract_signature_capacity() {
    03b921185     fn admit_key_owns_the_rsa_size_range() {
    03b921185     fn admit_key_refuses_other_key_types_and_sha512_needs_plain_rsa() {
### crates/straumr-tls/src/signature_registry/resolve.rs (7, 0 fix subjects)
    0ddd8a7 crypto, tls: an object identifier is a type that holds its encoding
    7dbfc6b crypto: straumr-crypto is a crate of its own, made of the lower half of straumr-tls
    ada0757 tls: tests look into the cryptography from one target, through a probe behind a cfg
    95d63d2 tls: the rest of what crosses from the cryptography to TLS is designed and listed, and two events say RSA
    b95c5b5 tls: the cryptography names nothing of the certificates or the protocol
    4a2e9c5 tls: keys have a module and errors of their own, and jose stands on it
    2037d2f tls: the signature registry resolves and verifies, and the public key does not know it

    2037d2fdf     fn rsa() -> AnyPublicKey {
    2037d2fdf     fn pss(restriction: PssRestriction) -> AnyPublicKey {
    2037d2fdf     fn ecdsa(curve: CurveId) -> AnyPublicKey {
    2037d2fdf     fn x25519() -> AnyPublicKey {
    2037d2fdf     fn mldsa(set: ParameterSet) -> AnyPublicKey {
    0ddd8a715     fn pss_sha256(mgf1_hash: HashId, salt_len: u32, trailer_field: u8) -> Algorithm<'static> {
    2037d2fdf     fn every_key_and_identifier_has_its_answer() {
    2037d2fdf     fn a_policy_judges_the_pair_that_was_resolved() {
    2037d2fdf     fn ec_spki_roundtrip_and_verify() {
    2037d2fdf     fn rsa_pss_key_dispatches_only_to_matching_pss_entries() {
### crates/straumr-tls/src/signature_registry/rsa.rs (18, 0 fix subjects)
    0ddd8a7 crypto, tls: an object identifier is a type that holds its encoding
    7dbfc6b crypto: straumr-crypto is a crate of its own, made of the lower half of straumr-tls
    ada0757 tls: tests look into the cryptography from one target, through a probe behind a cfg
    95d63d2 tls: the rest of what crosses from the cryptography to TLS is designed and listed, and two events say RSA
    b95c5b5 tls: the cryptography names nothing of the certificates or the protocol
    4a2e9c5 tls: keys have a module and errors of their own, and jose stands on it
    2037d2f tls: the signature registry resolves and verifies, and the public key does not know it
    4715896 Hygiene wave 9: rules that several crates had, in one place each
    182c337 Hygiene wave 7: faults that are heard of, settings that hold, and limits that agree
    d71c52b Hygiene wave 5: prose that is true again, reasons that arrive, and checks that keep both
    de2c225 Hygiene wave 2: one owner for names, limits and wipes, and the lints that hold them
    b1d2a3a straumr-tls: names under a constraint are compared without new crates or a search, and a key that is not decrypted says why
    17fa5bc straumr-tls: offers and checks of signatures mean the same; a silent peer answers one key update; a failed write no longer hides what the peer said
    8445099 Use verified TLS leaves, guard transient keys and enforce 0-RTT limits
    8df72bf straumr-tls: drive negotiation and resumption from typed TLS registries
    71df306 straumr-tls: one cipher-suite table; typed scheme and certificate-type lists
    e758a60 straumr-tls: separate PKI checks and retain typed verification failures
    03b9211 straumr-tls: one SPKI reader, one key-admission rule, registry out of the primitives

    84450992c             fn id(&self) -> super::AlgorithmId { super::AlgorithmId::$name }
    0ddd8a715             fn x509_oids(&self) -> &'static [Oid<'static>] { &[$oid] }
    03b921185             fn verify(&self, key: &AnyPublicKey, message: &[u8], signature: &[u8]) -> Result<(), Error> {
    84450992c             fn id(&self) -> super::AlgorithmId { super::AlgorithmId::$name }
    0ddd8a715             fn x509_oids(&self) -> &'static [Oid<'static>] { &[] }
    03b921185             fn verify(&self, key: &AnyPublicKey, message: &[u8], signature: &[u8]) -> Result<(), Error> {
    ca9263a50             fn verify_with_params(
    84450992c             fn id(&self) -> super::AlgorithmId { super::AlgorithmId::$name }
    0ddd8a715             fn x509_oids(&self) -> &'static [Oid<'static>] { &[$oid] }
    03b921185             fn verify(&self, key: &AnyPublicKey, message: &[u8], signature: &[u8]) -> Result<(), Error> {
    ca9263a50     fn pkcs1_oids_resolve_to_pkcs1_entries_only() {
    ca9263a50     fn boxed_pk_from_rsa_test_key() -> BoxedRsaPublicKey {
    ca9263a50     fn pkcs1_sha1_verify_via_registry() {
    ca9263a50     fn pss_rsae_entries_require_rsa_encryption_spki() {
    ca9263a50     fn pss_shake_entries_verify_via_registry() {
    ca9263a50     fn pss_pss_sha256_verify_accepts_rsa_encryption_spki() {
    03b921185     fn pss_spki(params: Option<alloc::vec::Vec<u8>>) -> AnyPublicKey {
    03b921185     fn pss_spki_der(params: Option<alloc::vec::Vec<u8>>) -> alloc::vec::Vec<u8> {
    0ddd8a715     fn pss_params(hash: Oid<'_>, mgf1_hash: Oid<'_>, salt_len: u8) -> alloc::vec::Vec<u8> {
    ca9263a50     fn pss_pss_sha256_validates_rsassa_pss_params() {
    ca9263a50     fn pss_verify_with_params_uses_the_signature_salt_length() {
    ca9263a50     fn pss_verify_with_params_honours_the_mgf1_digest() {
    ca9263a50     fn pss_pss_sha384_and_sha512_follow_the_key_restriction() {
    ca9263a50     fn pkcs1_entries_reject_pss_restricted_keys() {
    ca9263a50     fn pkcs1_sha256_verify_via_registry() {
### crates/straumr-tls/src/tls/crypto/sign.rs (33, 1 fix subjects)
    b9fa872 crypto, tls: an ECDSA signature, its making and an encrypted key keep the cause of a failure
    0d2e90f tls, crypto: nothing is signed that its reader refuses, and a refused signature says why
    7dbfc6b crypto: straumr-crypto is a crate of its own, made of the lower half of straumr-tls
    ada0757 tls: tests look into the cryptography from one target, through a probe behind a cfg
    95d63d2 tls: the rest of what crosses from the cryptography to TLS is designed and listed, and two events say RSA
    4a2e9c5 tls: keys have a module and errors of their own, and jose stands on it
    4715896 Hygiene wave 9: rules that several crates had, in one place each
    d71c52b Hygiene wave 5: prose that is true again, reasons that arrive, and checks that keep both
    de2c225 Hygiene wave 2: one owner for names, limits and wipes, and the lints that hold them
    94d7b4f straumr-tls: a connection that failed has no secrets left
    b478c7f straumr-tls: RSA keys can be generated, and PS256 is verified as plainly as signed
    4e755f9 Check all RSA signing results and enforce signature capacity
    d6a595f straumr-tls: opt into ML-DSA authentication in private TLS 1.3
    13dc571 straumr-tls: an alert for a hello is the client's, a failed signer says so, and a wrong RSA signature stays here
    3f9adbe A client and a server have a configuration each, made from a policy, and nothing in it can fail for a peer
    5c4249e straumr-tls: an offer is worked out as a whole and says only what is accepted
    17fa5bc straumr-tls: offers and checks of signatures mean the same; a silent peer answers one key update; a failed write no longer hides what the peer said
    370dea4 straumr-tls: every handshake authenticates with a certificate; resumption, PSKs, 0-RTT, raw keys, handover and Ed25519 are gone
    e6e83a6 straumr-tls: a refused certificate says why and which one, and a check that could not be made refuses nobody
    8445099 Use verified TLS leaves, guard transient keys and enforce 0-RTT limits
    c69d3c0 Share TLS engine configuration and type authentication, limits and stream failures
    8df72bf straumr-tls: drive negotiation and resumption from typed TLS registries
    71df306 straumr-tls: one cipher-suite table; typed scheme and certificate-type lists
    954f8a0 straumr-tls: one signing negotiation; typed CA alerts; curves by CurveId
    03b9211 straumr-tls: one SPKI reader, one key-admission rule, registry out of the primitives
    e05306e Remove panicking boxed EC key generation wrappers
    1464517 straumr-tls: one handshake progress API, curve-bound ECDSA signatures, checked RSA keys
    ed029df straumr-tls: one TLS 1.2 record layer, typestate engine state, doc fixes
    a590e60 Land tls-crypto, tls-protocol passes 2-4, tls-trust (BUG-025), server/http-core, http, proxy, ws, HYG-098 and shared cross-crate work
    611397b PSL through AMBIENT: integrate the networking workspace changes
    2ed8046 TLS-HS: RFC conformance of the handshake and record layer, and a tokio TLS stream
    f52a442 Limit EC and ML-KEM implementations to the TLS profile and remove obsolete transport options
    ca9263a Vendor purecrypto TLS, X.509 and cryptography with a restricted TLS profile, roots and blocking drivers

    13dc57128     fn a_wrong_rsa_signature_is_not_handed_out() {
    ca9263a50     fn every_server_key_type_round_trips_certificate_verify() {
    ca9263a50     fn rsa_pss_scheme_families_are_tied_to_the_spki_form() {
    ca9263a50     fn leaf_spki_form_binds_the_rsa_pss_family() {
    ca9263a50     fn rfc8448_certificate_verify() {
    954f8a087     fn tls12_skips_schemes_a_small_key_cannot_sign() {
    ca9263a50     fn tls12_rsa_scheme_prefers_pss_then_pkcs1() {
    370dea413     fn verifiers_refuse_by_cause() {
### crates/straumr-tls/src/x509/signer.rs (18, 0 fix subjects)
    b9fa872 crypto, tls: an ECDSA signature, its making and an encrypted key keep the cause of a failure
    0ddd8a7 crypto, tls: an object identifier is a type that holds its encoding
    7dbfc6b crypto: straumr-crypto is a crate of its own, made of the lower half of straumr-tls
    95d63d2 tls: the rest of what crosses from the cryptography to TLS is designed and listed, and two events say RSA
    b95c5b5 tls: the cryptography names nothing of the certificates or the protocol
    4a2e9c5 tls: keys have a module and errors of their own, and jose stands on it
    2037d2f tls: the signature registry resolves and verifies, and the public key does not know it
    4715896 Hygiene wave 9: rules that several crates had, in one place each
    de2c225 Hygiene wave 2: one owner for names, limits and wipes, and the lints that hold them
    00569a7 straumr-tls: blind deterministic PSS issuance from the OS
    5538000 straumr-tls: ML-DSA in keys, certificates, CRLs and OCSP
    370dea4 straumr-tls: every handshake authenticates with a certificate; resumption, PSKs, 0-RTT, raw keys, handover and Ed25519 are gone
    8445099 Use verified TLS leaves, guard transient keys and enforce 0-RTT limits
    4fb8974 straumr-tls: unify RSA keys and PSS operations, guard agreement and PKCS#8 outputs
    1464517 straumr-tls: one handshake progress API, curve-bound ECDSA signatures, checked RSA keys
    3bc7b23 straumr-tls: doc truths, dead-code expectations, feature check; restore a blinding test
    f52a442 Limit EC and ML-KEM implementations to the TLS profile and remove obsolete transport options
    ca9263a Vendor purecrypto TLS, X.509 and cryptography with a restricted TLS profile, roots and blocking drivers

    84450992c     fn pss_hash(self) -> Option<HashId> {
    4a2e9c50a     fn try_from(key: &'a AnyPrivateKey) -> Result<Self, Error> {
    95d63d2c3     fn pss_issuance_gives_the_signatures_it_always_gave() {
    95d63d2c3     fn pss_issuance_says_that_a_key_is_too_small() {
    4fb89749d     fn ecdsa_signing_and_identifier_agree_on_every_curve() {
### crates/straumr-tls/src/x509/sigalg.rs (16, 0 fix subjects)
    60abfb9 tls, crypto: one reader each for signed objects, extensions and algorithm identifiers
    0ddd8a7 crypto, tls: an object identifier is a type that holds its encoding
    7dbfc6b crypto: straumr-crypto is a crate of its own, made of the lower half of straumr-tls
    b95c5b5 tls: the cryptography names nothing of the certificates or the protocol
    4a2e9c5 tls: keys have a module and errors of their own, and jose stands on it
    2037d2f tls: the signature registry resolves and verifies, and the public key does not know it
    d71c52b Hygiene wave 5: prose that is true again, reasons that arrive, and checks that keep both
    9e7ebdd Hygiene wave 4: types where a mix-up compiled, and levels, defaults and OIDs in one place
    34d4370 Hygiene wave 3: floods, reasons that were lost, and checks that share one inventory
    de2c225 Hygiene wave 2: one owner for names, limits and wipes, and the lints that hold them
    b1d2a3a straumr-tls: names under a constraint are compared without new crates or a search, and a key that is not decrypted says why
    1c9ddfc straumr-tls: what we sign with and show is checked here first; the ureq connector takes a built configuration
    370dea4 straumr-tls: every handshake authenticates with a certificate; resumption, PSKs, 0-RTT, raw keys, handover and Ed25519 are gone
    8445099 Use verified TLS leaves, guard transient keys and enforce 0-RTT limits
    3bc7b23 straumr-tls: doc truths, dead-code expectations, feature check; restore a blinding test
    ca9263a Vendor purecrypto TLS, X.509 and cryptography with a restricted TLS profile, roots and blocking drivers

    ca9263a50     fn pss_algid(params: &[u8]) -> Vec<u8> {
    0ddd8a715     fn pss_params(hash: Oid<'_>, mgf1_hash: Oid<'_>, salt_len: u8) -> Vec<u8> {
    ca9263a50     fn pss_params_with_trailer(
    ca9263a50     fn decodes_pss_params_and_rejects_defaults() {
    4a2e9c50a     fn keys_and_signatures_read_pss_parameters_alike_unless_they_are_absent() {
    b1d2a3aea     fn pss_salt_length_has_one_encoding() {
    ca9263a50     fn other_oids_carry_no_params() {
    ca9263a50     fn non_pss_parameters_are_validated() {
### Busiest by git log --name-only, nonmerge
[('crates/straumr-tls/src/tls/conn/client.rs', 69), ('crates/straumr-tls/src/tls/config.rs', 61), ('notes/structural.md', 61), ('crates/straumr-tls/src/tls/conn/client12.rs', 60), ('crates/straumr-tls/src/tls/conn/server.rs', 59), ('crates/straumr-server/src/web/drive.rs', 58)]
## Checklist

- Incomplete bz. Closed-inclusive searches above, partial ticket and link reads.
- Done provenance. git show b8f9701^:notes/hunt-tls-pubkey.md §1.1 and enforcement.
- Done drift. git log -G CRY-033 and git diff b8f9701 HEAD for entry.
- Incomplete procedure. Hunt lint proposal read, gate rules pending.
- Incomplete decisions. rg docs reference notes and ledger/account hits only, whole document reads pending.
- Incomplete history. git log per path below HEAD, function range tracing and dated sweep pending.
- Incomplete churn. git log counts for direct files, indirect callers pending.
- Incomplete implementations. git grep HEAD and mod.rs excerpts, full reads and caller traces pending.
- Incomplete tests. git blame names below are last line changes, introduction and external coverage pending.
- Incomplete neighbours. rg signature_registry notes, session crosswalk pending.
- Incomplete settled work. git diff hygiene-crypto, other deleted entries pending.
- Done lateral count 1 from git grep HEAD enum SignatureAlgId.
