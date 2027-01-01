use super::*;

/// A namesake with an incompatible key cannot tell us whether the actual
/// issuer passes policy. Certificates, CRLs and OCSP all reject the pair.
#[test]
fn a_key_of_another_kind_is_refused_by_the_verification() {
    use crate::OcspCheckError;
    use crate::issue::fixtures::{CrlFixture, ResponseData};
    use crate::signature_registry::SignatureRefusal;
    use crate::x509::CertSigner;
    let rsa = rsa_test_key_a();
    let signer = CertSigner::Rsa(&rsa);
    let name = DistinguishedName::common_name("namesake");
    let cert = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&rsa),
        &name,
        &validity(),
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();
    let other = AnyPublicKey::Ecdsa(straumr_test_crypto::p384_key(b"namesake").public_key());
    let x25519 = straumr_crypto::ec::X25519PublicKey::from_bytes([9; 32]);
    let modern = SignaturePolicy::modern();

    let fields = Certificate::decode_checked(cert.to_der()).unwrap().fields;
    let judged = |key: &AnyPublicKey, policy| {
        admit_certificate(&fields, key, policy)
            .and_then(|pair| pair.verify().map_err(SignatureFault::Invalid))
    };
    assert_eq!(judged(&signer.public_key(), &modern), Ok(()));
    let private = SignaturePolicy::private();
    assert_eq!(
        judged(&signer.public_key(), &private),
        Err(SignatureFault::Refused(
            SignatureRefusal::DisallowedAlgorithm
        ))
    );
    let large = modern.clone().with_min_rsa_bits(4096);
    assert_eq!(
        judged(&signer.public_key(), &large),
        Err(SignatureFault::Refused(SignatureRefusal::DisallowedKey))
    );
    let now = Time::fixture();
    let crl = CrlFixture::new(&name, 1.into(), now, Time::utc(2099, 1, 1, 0, 0, 0))
        .unwrap()
        .sign(&signer)
        .unwrap();
    let response = ResponseData::good(&cert, &cert, now, None)
        .unwrap()
        .sign(&signer)
        .unwrap();
    assert_eq!(
        response
            .verify_signature_with_policy(&signer.public_key(), &private)
            .map_err(OcspCheckError::from),
        Err(OcspCheckError::SignaturePolicy)
    );
    use straumr_crypto::keys::PssRestriction;
    use straumr_crypto::mldsa::{MlDsaPrivateKey, ParameterSet};
    let ml = MlDsaPrivateKey::from_seed(ParameterSet::MlDsa44, &[7; 32]);
    let mismatch = crate::x509::Error::KeyMismatch;
    for key in [
        other,
        AnyPublicKey::RsaPss(rsa.public_key().clone(), PssRestriction::Unrestricted),
        AnyPublicKey::MlDsa(ml.public_key().clone()),
    ] {
        assert_eq!(cert.verify_signature_with(&key), Err(mismatch.clone()));
        assert_eq!(crl.verify_signature_with(&key), Err(mismatch.clone()));
        assert_eq!(response.verify_signature_with(&key), Err(mismatch.clone()));
        for policy in [&modern, &private] {
            assert_eq!(
                judged(&key, policy),
                Err(SignatureFault::Refused(SignatureRefusal::Mismatch))
            );
            assert_eq!(
                Fault::signature(SignatureRefusal::Mismatch, None, None).reason,
                Reason::InvalidSignature(Some(mismatch.clone()))
            );
            let failed = Err(crate::x509::Unverified::Failed(mismatch.clone()));
            assert_eq!(cert.verify_signature_with_policy(&key, policy), failed);
            assert_eq!(crl.verify_signature_with_policy(&key, policy), failed);
            assert_eq!(
                response
                    .verify_signature_with_policy(&key, policy)
                    .map_err(OcspCheckError::from),
                Err(OcspCheckError::InvalidSignature(mismatch.clone()))
            );
        }
    }
    // This key signs nothing at all, which is wrong with it whatever the signature.
    let x25519 = AnyPublicKey::X25519(x25519);
    assert_eq!(cert.verify_signature_with(&x25519), Err(mismatch));
    for policy in [&modern, &private] {
        assert_eq!(
            judged(&x25519, policy),
            Err(SignatureFault::Refused(SignatureRefusal::DisallowedKey))
        );
        assert_eq!(
            response
                .verify_signature_with_policy(&x25519, policy)
                .map_err(OcspCheckError::from),
            Err(OcspCheckError::KeyPolicy)
        );
    }
}

#[test]
fn excluded_curves_are_no_keys_for_any_use() {
    use crate::x509::oid;
    use straumr_crypto::der::{encode_bit_string, encode_oid, encode_sequence};
    for curve in [
        oid::SECP256K1,
        oid::SM2_P256V1,
        oid::SECP224R1,
        oid::BRAINPOOL_P224R1,
        oid::BRAINPOOL_P256R1,
        oid::BRAINPOOL_P320R1,
        oid::BRAINPOOL_P384R1,
        oid::BRAINPOOL_P512R1,
    ] {
        let alg = encode_sequence(
            &[encode_oid(algorithm_oid::EC_PUBLIC_KEY), encode_oid(curve)].concat(),
        );
        let spki = encode_sequence(&[alg, encode_bit_string(&[4; 65])].concat());
        // Reject the algorithm identifier before attempting point decoding.
        for usage in [Use::Proof, Use::Chain] {
            assert!(matches!(
                policy().key_from_spki(usage, &spki),
                Err(crate::x509::Error::UnknownKeyCurve(id)) if id.oid()==curve
            ));
        }
    }
}

/// A SHA-1-RSA legacy chain verifies only when the policy explicitly
/// opts in via `permit("rsa-pkcs1-sha1")`. The default `modern()`
/// policy refuses (SHA-1 is in the registry, not on the whitelist).
#[test]
fn legacy_sha1_chain_only_under_opt_in() {
    use crate::issue::fixtures::build_tbs_raw;
    use crate::x509::Certificate;
    use straumr_crypto::der::algorithm_identifier;
    use straumr_crypto::der::{encode_bit_string, encode_sequence};
    use straumr_crypto::hash::Sha1;
    use straumr_crypto::keys::AnyPublicKey;
    use straumr_crypto::rsa::Pkcs1Digest;
    use straumr_test_crypto::rsa_test_key_a;

    // Build a fully-consistent SHA-1-RSA self-signed cert: inner and
    // outer signature AlgorithmIdentifiers are BOTH `sha1WithRSAEncryption`
    // (RFC 5280 §4.1.1.2 requires equality, and chain validation enforces
    // it). The earlier version of this test crafted a mismatch on purpose
    // and is now rejected at the algid-consistency check before ever
    // reaching the policy whitelist - that's the desired behavior.
    assert_eq!(Sha1::DIGEST_INFO_PREFIX.len(), 15);
    let key = rsa_test_key_a();
    let subj = DistinguishedName::common_name("legacy.example");
    // Wrap the const-generic public key into a RsaPublicKey so we
    // can use the AnyPublicKey SPKI encoder.
    let mut n_bytes = alloc::vec![0u8; 256];
    key.public_key()
        .modulus()
        .write_be_bytes(&mut n_bytes)
        .unwrap();
    let mut e_bytes = alloc::vec![0u8; 256];
    key.public_key()
        .exponent()
        .write_be_bytes(&mut e_bytes)
        .unwrap();
    let boxed_pub = straumr_crypto::rsa::RsaPublicKey::try_new(
        straumr_crypto::rsa::BoxedUint::from_be_bytes(&n_bytes),
        straumr_crypto::rsa::BoxedUint::from_be_bytes(&e_bytes),
    )
    .unwrap();
    let spki = AnyPublicKey::Rsa(boxed_pub).to_spki_der();
    let algid = algorithm_identifier(
        algorithm_oid::SHA1_WITH_RSA,
        straumr_crypto::der::Parameters::Null,
    );
    let exts = crate::issue::fixtures::legacy_extensions(true, &[]);
    let tbs = build_tbs_raw(
        1,
        &subj.to_der(),
        &subj.to_der(),
        &validity(),
        &spki,
        &algid,
        &exts,
    )
    .unwrap();
    let sig = key.sign_pkcs1v15::<Sha1>(&tbs).unwrap();
    let der = encode_sequence(&[tbs.clone(), algid.clone(), encode_bit_string(&sig)].concat());
    let legacy = Certificate::from_der(der).unwrap();

    let mut store = RootCertStore::new();
    store.add_der(legacy.to_der()).unwrap();

    // Default policy refuses.
    assert_eq!(
        why(Verifier::new(
            &store,
            &CrlStore::new(),
            &now(),
            &policy(),
            ChainPurpose::Server
        )
        .verify(&[legacy.to_der().to_vec()])),
        Fault::at(Reason::DisallowedAlgorithm, crate::ChainIndex(0))
    );
    // Opt-in permits.
    let with_sha1 =
        SignaturePolicy::modern().permit(crate::signature_registry::AlgorithmId::Pkcs1Sha1);
    Verifier::new(
        &store,
        &CrlStore::new(),
        &now(),
        &with_sha1,
        ChainPurpose::Server,
    )
    .verify(&[legacy.to_der().to_vec()])
    .unwrap();
}

/// A certificate whose inner `signature` AlgorithmIdentifier differs from
/// its outer `signatureAlgorithm` is rejected at the consistency check,
/// even when the signature itself would verify (RFC 5280 §4.1.1.2 /
/// §4.1.2.3).
#[test]
fn rejects_inner_outer_algid_mismatch() {
    use crate::issue::fixtures::build_tbs_raw;
    use crate::x509::Certificate;
    use straumr_crypto::der::algorithm_identifier;
    use straumr_crypto::der::{encode_bit_string, encode_sequence};
    use straumr_crypto::hash::Sha1;
    use straumr_crypto::keys::AnyPublicKey;
    use straumr_crypto::rsa::Pkcs1Digest;
    use straumr_test_crypto::rsa_test_key_a;
    assert_eq!(Sha1::DIGEST_INFO_PREFIX.len(), 15);
    let key = rsa_test_key_a();
    let subj = DistinguishedName::common_name("mismatch.example");
    // Wrap the const-generic public key into a RsaPublicKey so we
    // can use the AnyPublicKey SPKI encoder.
    let mut n_bytes = alloc::vec![0u8; 256];
    key.public_key()
        .modulus()
        .write_be_bytes(&mut n_bytes)
        .unwrap();
    let mut e_bytes = alloc::vec![0u8; 256];
    key.public_key()
        .exponent()
        .write_be_bytes(&mut e_bytes)
        .unwrap();
    let boxed_pub = straumr_crypto::rsa::RsaPublicKey::try_new(
        straumr_crypto::rsa::BoxedUint::from_be_bytes(&n_bytes),
        straumr_crypto::rsa::BoxedUint::from_be_bytes(&e_bytes),
    )
    .unwrap();
    let spki = AnyPublicKey::Rsa(boxed_pub).to_spki_der();
    // Inner = SHA-256, outer = SHA-1 - historically common in attempted
    // algorithm-substitution attacks.
    let inner = algorithm_identifier(
        algorithm_oid::SHA256_WITH_RSA,
        straumr_crypto::der::Parameters::Null,
    );
    let outer = algorithm_identifier(
        algorithm_oid::SHA1_WITH_RSA,
        straumr_crypto::der::Parameters::Null,
    );
    let exts = crate::issue::fixtures::legacy_extensions(true, &[]);
    let tbs = build_tbs_raw(
        1,
        &subj.to_der(),
        &subj.to_der(),
        &validity(),
        &spki,
        &inner,
        &exts,
    )
    .unwrap();
    let sig = key.sign_pkcs1v15::<Sha1>(&tbs).unwrap();
    let der = encode_sequence(&[tbs, outer, encode_bit_string(&sig)].concat());
    assert_eq!(
        Certificate::from_der(der.clone()).unwrap_err(),
        crate::x509::Error::Malformed(crate::x509::Fault::SignatureAlgorithms)
    );
    let mismatched = crate::x509::CertificateInspection::from_der(der).unwrap();

    let mut store = RootCertStore::new();
    assert!(store.add_der(mismatched.to_der()).is_err());

    let with_sha1 =
        SignaturePolicy::modern().permit(crate::signature_registry::AlgorithmId::Pkcs1Sha1);
    assert_eq!(
        why(Verifier::new(
            &store,
            &CrlStore::new(),
            &now(),
            &with_sha1,
            ChainPurpose::Server
        )
        .verify(&[mismatched.to_der().to_vec()])),
        Fault::at(
            Reason::Malformed(Some(crate::x509::Error::Malformed(
                crate::x509::Fault::SignatureAlgorithms
            ))),
            crate::ChainIndex(0)
        )
    );
}

/// A key with which the policy permits no signature is refused, even when the
/// signature itself would verify.
#[test]
fn rejects_a_key_without_a_permitted_algorithm() {
    let key = rsa_test_key_a();
    let cert = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&key),
        &DistinguishedName::common_name("rsa.example"),
        &validity(),
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();

    let mut store = RootCertStore::new();
    store.add_der(cert.to_der()).unwrap();

    // The cert is `sha256WithRSAEncryption`. A policy that permits only
    // P-384 must reject it; the default policy must accept it.
    let p384_only =
        SignaturePolicy::empty().permit(crate::signature_registry::AlgorithmId::EcdsaP384Sha384);
    assert_eq!(
        why(Verifier::new(
            &store,
            &CrlStore::new(),
            &now(),
            &p384_only,
            ChainPurpose::Server
        )
        .verify(&[cert.to_der().to_vec()])),
        Fault::at(Reason::DisallowedKey, crate::ChainIndex(0))
    );
    Verifier::new(
        &store,
        &CrlStore::new(),
        &now(),
        &policy(),
        ChainPurpose::Server,
    )
    .verify(&[cert.to_der().to_vec()])
    .unwrap();
}

/// A CA certified as plain `rsaEncryption` issues an intermediate and a
/// leaf with `id-RSASSA-PSS` signatures over SHA-384 and SHA-512: the
/// signature's own `RSASSA-PSS-params` select the registry entry, so
/// the chain validates under `modern()` (it used to be verified as
/// SHA-256 and fail), and a policy without those entries refuses it.
#[test]
fn rsa_encryption_ca_issuing_pss_sha384_chain_validates() {
    use crate::x509::CertSigner;
    use straumr_crypto::keys::AnyPublicKey;

    let ca_key = rsa_test_key_a();
    let int_key = rsa_test_key_b();
    let mut rng = straumr_test_crypto::drbg(b"pss-rsae-chain", b"n");
    let leaf_key = straumr_crypto::ec::EcdsaPrivateKey::try_generate(
        straumr_crypto::ec::CurveId::P256,
        &mut rng,
    )
    .unwrap();
    let ca_name = DistinguishedName::common_name("rsae-root");
    let int_name = DistinguishedName::common_name("rsae-int");
    let leaf_name = DistinguishedName::common_name("rsae-leaf");
    // The root certifies its key as `rsaEncryption` (PKCS#1 v1.5
    // self-signature) but signs what it issues with PSS-SHA-384.
    let root = Certificate::fixture_self_hosts(
        &CertSigner::Rsa(&ca_key),
        &ca_name,
        &validity(),
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();
    assert!(matches!(root.decoded_key().clone(), AnyPublicKey::Rsa(_)));
    let int = Certificate::fixture(
        &CertSigner::RsaPss(&ca_key, straumr_crypto::hash::HashId::Sha384),
        &ca_name,
        crate::issue::Profile::new(
            &int_name,
            &AnyPublicKey::Rsa(int_key.public_key().clone()),
            &validity(),
            2,
            crate::x509::DeclaredRole::Ca { path_len: None },
        )
        .fixture_names(&[]),
    )
    .unwrap();
    let leaf = Certificate::fixture(
        &CertSigner::RsaPss(&int_key, straumr_crypto::hash::HashId::Sha512),
        &int_name,
        crate::issue::Profile::new(
            &leaf_name,
            &AnyPublicKey::Ecdsa(leaf_key.public_key()),
            &validity(),
            3,
            crate::x509::DeclaredRole::EndEntity,
        )
        .fixture_names(&["pss.example"]),
    )
    .unwrap();
    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    let chain = alloc::vec![leaf.to_der().to_vec(), int.to_der().to_vec()];
    let now = Time::fixture();
    let leaf_pub = Verifier::new(
        &store,
        &CrlStore::new(),
        &now,
        &policy(),
        ChainPurpose::Server,
    )
    .verify(&chain)
    .map(|path| path.leaf_key)
    .unwrap();
    assert!(matches!(leaf_pub, AnyPublicKey::Ecdsa(_)));
    // Gated as `rsa-pss-rsae-sha384` / `-sha512`, for the form of the CAs'
    // keys: a policy with only the SHA-256 entry refuses the chain, and so
    // does one for keys certified for PSS.
    let sha256_only = SignaturePolicy::empty()
        .permit(crate::signature_registry::AlgorithmId::EcdsaSha256AnyCurve)
        .permit(crate::signature_registry::AlgorithmId::Pkcs1Sha256)
        .permit(crate::signature_registry::AlgorithmId::PssRsaeSha256)
        .permit(crate::signature_registry::AlgorithmId::PssPssSha384)
        .permit(crate::signature_registry::AlgorithmId::PssPssSha512);
    assert_eq!(
        why(Verifier::new(
            &store,
            &CrlStore::new(),
            &now,
            &sha256_only,
            ChainPurpose::Server
        )
        .verify(&chain)),
        Fault::at(Reason::DisallowedAlgorithm, crate::ChainIndex(1))
    );
    let with_both = sha256_only
        .permit(crate::signature_registry::AlgorithmId::PssRsaeSha384)
        .permit(crate::signature_registry::AlgorithmId::PssRsaeSha512);
    Verifier::new(
        &store,
        &CrlStore::new(),
        &now,
        &with_both,
        ChainPurpose::Server,
    )
    .verify(&chain)
    .unwrap();
}

/// A CA whose SPKI is `id-RSASSA-PSS` (RFC 4055, SHA-256-restricted)
/// issues an intermediate and a leaf with `id-RSASSA-PSS` signatures; the
/// chain validates under the default `modern()` policy through the
/// `rsa-pss-pss-sha256` entry. Under the same PSS-restricted key a
/// PKCS#1 v1.5 signature is refused, and a leaf issued with SHA-256 PSS
/// is refused when the CA's SPKI pins the key to SHA-384 instead.
#[test]
fn pss_restricted_ca_chain_validates_under_modern_policy() {
    use crate::x509::CertSigner;
    use straumr_crypto::keys::{AnyPublicKey, PssRestriction};

    let ca_key = rsa_test_key_a();
    let int_key = rsa_test_key_b();
    let mut rng = straumr_test_crypto::drbg(b"pss-ca-chain", b"n");
    let leaf_key = straumr_crypto::ec::EcdsaPrivateKey::try_generate(
        straumr_crypto::ec::CurveId::P256,
        &mut rng,
    )
    .unwrap();
    let ca_signer = CertSigner::RsaPss(&ca_key, straumr_crypto::hash::HashId::Sha256);
    let int_signer = CertSigner::RsaPss(&int_key, straumr_crypto::hash::HashId::Sha256);
    let ca_name = DistinguishedName::common_name("pss-root");
    let int_name = DistinguishedName::common_name("pss-int");
    let leaf_name = DistinguishedName::common_name("pss-leaf");

    let root = Certificate::fixture_self_hosts(
        &ca_signer,
        &ca_name,
        &validity(),
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();
    // The CA certifies itself as a PSS-restricted key, and the
    // certificate's own signature is `id-RSASSA-PSS`.
    assert!(matches!(
        root.decoded_key().clone(),
        AnyPublicKey::RsaPss(_, r) if r == PssRestriction::for_hash(straumr_crypto::hash::HashId::Sha256)
    ));
    assert_eq!(root.signature_algorithm_oid(), algorithm_oid::ID_RSASSA_PSS);
    let int = Certificate::fixture(
        &ca_signer,
        &ca_name,
        crate::issue::Profile::new(
            &int_name,
            &int_signer.public_key(),
            &validity(),
            2,
            crate::x509::DeclaredRole::Ca { path_len: None },
        )
        .fixture_names(&[]),
    )
    .unwrap();
    let leaf = Certificate::fixture(
        &int_signer,
        &int_name,
        crate::issue::Profile::new(
            &leaf_name,
            &AnyPublicKey::Ecdsa(leaf_key.public_key()),
            &validity(),
            3,
            crate::x509::DeclaredRole::EndEntity,
        )
        .fixture_names(&["pss.example"]),
    )
    .unwrap();

    let mut store = RootCertStore::new();
    store.add_der(root.to_der()).unwrap();
    let chain = alloc::vec![leaf.to_der().to_vec(), int.to_der().to_vec()];
    let now = Time::fixture();
    let leaf_pub = Verifier::new(
        &store,
        &CrlStore::new(),
        &now,
        &policy(),
        ChainPurpose::Server,
    )
    .verify(&chain)
    .map(|path| path.leaf_key)
    .unwrap();
    assert!(matches!(leaf_pub, AnyPublicKey::Ecdsa(_)));
    for (rsa, cert) in [(&ca_key, &root), (&int_key, &int)] {
        let mut list = DistrustList::new();
        list.add_key(&AnyPublicKey::Rsa(rsa.public_key().clone()));
        assert!(list.is_distrusted(cert.to_der()).unwrap());
        assert!(verify_distrusting(&store, &list, &chain).is_err());
        assert_eq!(store.has_issuer(&list), cert == &int);
    }
    // The chain's signatures are gated as `rsa-pss-pss-sha256`, which a
    // policy without it refuses. No other signature is possible with these keys.
    let no_pss = SignaturePolicy::empty()
        .permit(crate::signature_registry::AlgorithmId::EcdsaP256Sha256)
        .permit(crate::signature_registry::AlgorithmId::EcdsaSha256AnyCurve)
        .permit(crate::signature_registry::AlgorithmId::Pkcs1Sha256)
        .permit(crate::signature_registry::AlgorithmId::PssRsaeSha256);
    assert_eq!(
        why(Verifier::new(
            &store,
            &CrlStore::new(),
            &now,
            &no_pss,
            ChainPurpose::Server
        )
        .verify(&chain)),
        Fault::at(
            Reason::RejectedIssuerCandidate(Reason::DisallowedKey.into()),
            crate::ChainIndex(1)
        )
    );

    // A PSS-only namesake cannot prevent the diagnosis of an untrusted
    // self-signed leaf. Its key differs from the leaf's in both form and modulus.
    let untrusted = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&int_key),
        &ca_name,
        &validity(),
        7,
        crate::x509::DeclaredRole::EndEntity,
        &[],
    )
    .unwrap();
    assert_eq!(
        why(Verifier::new(
            &store,
            &CrlStore::new(),
            &now,
            &policy(),
            ChainPurpose::Server
        )
        .verify(&[untrusted.to_der().to_vec()])),
        Fault::at(Reason::SelfSigned, crate::ChainIndex(0))
    );

    // PKCS#1 v1.5 under the PSS-restricted CA key: the leaf is signed
    // with `sha256WithRSAEncryption` by the same private key, and the
    // chain is refused (RFC 4055 §1.2).
    let leaf_v15 = Certificate::fixture(
        &CertSigner::Rsa(&ca_key),
        &ca_name,
        crate::issue::Profile::new(
            &leaf_name,
            &AnyPublicKey::Ecdsa(leaf_key.public_key()),
            &validity(),
            4,
            crate::x509::DeclaredRole::EndEntity,
        )
        .fixture_names(&["pss.example"]),
    )
    .unwrap();
    assert_eq!(
        why(Verifier::new(
            &store,
            &CrlStore::new(),
            &now,
            &policy(),
            ChainPurpose::Server
        )
        .verify(&[leaf_v15.to_der().to_vec()])),
        Fault::at(
            Reason::InvalidSignature(Some(crate::x509::Error::KeyMismatch)),
            crate::ChainIndex(0)
        )
    );
    // ... whereas the same certificate under the CA's `rsaEncryption`
    // form would verify - the refusal is the restriction, not the math.
    leaf_v15
        .verify_signature_with(&AnyPublicKey::Rsa(ca_key.public_key().clone()))
        .unwrap();

    // Mismatched restriction: a trust anchor certifying the same CA key
    // pinned to SHA-384 refuses the SHA-256 PSS signature on the leaf.
    let ca_sha384 = AnyPublicKey::RsaPss(
        ca_key.public_key().clone(),
        PssRestriction::for_hash(straumr_crypto::hash::HashId::Sha384),
    );
    let leaf_direct = Certificate::fixture(
        &ca_signer,
        &ca_name,
        crate::issue::Profile::new(
            &leaf_name,
            &AnyPublicKey::Ecdsa(leaf_key.public_key()),
            &validity(),
            5,
            crate::x509::DeclaredRole::EndEntity,
        )
        .fixture_names(&["pss.example"]),
    )
    .unwrap();
    let root_sha384 = Certificate::fixture(
        &ca_signer,
        &ca_name,
        crate::issue::Profile::new(
            &ca_name,
            &ca_sha384,
            &validity(),
            6,
            crate::x509::DeclaredRole::Ca { path_len: None },
        )
        .fixture_names(&[]),
    )
    .unwrap();
    let mut store_384 = RootCertStore::new();
    store_384.add_der(root_sha384.to_der()).unwrap();
    assert_eq!(
        why(Verifier::new(
            &store_384,
            &CrlStore::new(),
            &now,
            &policy(),
            ChainPurpose::Server
        )
        .verify(&[leaf_direct.to_der().to_vec()])),
        Fault::at(
            Reason::InvalidSignature(Some(crate::x509::Error::KeyMismatch)),
            crate::ChainIndex(0)
        )
    );
    assert!(leaf_direct.verify_signature_with(&ca_sha384).is_err());
    // Sanity: the correctly-restricted anchor accepts the same leaf.
    Verifier::new(
        &store,
        &CrlStore::new(),
        &now,
        &policy(),
        ChainPurpose::Server,
    )
    .verify(&[leaf_direct.to_der().to_vec()])
    .unwrap();
}
