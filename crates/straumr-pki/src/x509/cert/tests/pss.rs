use super::*;
use straumr_crypto::rsa::{Mgf1Scheme, PssSalt, PssSpec};

/// Assembles `Certificate { tbs, outer_algid, sig }` around a hand-built
/// self-issued TBS for RSA test key A whose inner `signature` field is
/// `inner_algid`; `sign` produces the signature over the TBS bytes.
fn assemble_rsa_cert(
    inner_algid: &[u8],
    outer_algid: &[u8],
    sign: impl FnOnce(&[u8]) -> Vec<u8>,
) -> CertificateInspection {
    let key = rsa_test_key_a();
    let name = DistinguishedName::common_name("pss params");
    let spki = AnyPublicKey::Rsa(key.public_key().clone()).to_spki_der();
    let tbs = build_tbs_raw(
        1,
        &name.to_der(),
        &name.to_der(),
        &validity(),
        &spki,
        inner_algid,
        &[],
    )
    .unwrap();
    let sig = sign(&tbs);
    CertificateInspection::from_der(encode_sequence(
        &[tbs, outer_algid.to_vec(), encode_bit_string(&sig)].concat(),
    ))
    .unwrap()
}

/// The `id-RSASSA-PSS` `AlgorithmIdentifier` naming `params`.
fn pss_algid(params: straumr_crypto::rsa::PssParams) -> Vec<u8> {
    straumr_test_crypto::pss::identifier(&params.encode())
}

/// RFC 4055 §3.1: the digest of an `id-RSASSA-PSS` certificate signature
/// is the one its `RSASSA-PSS-params` name. A CA certified as plain
/// `rsaEncryption` issuing with PSS-SHA-384 / SHA-512 verifies (this
/// used to be verified as SHA-256 and fail), the dispatch entry is the
/// one for the signature's digest and the form of the key, the PSS forms of the issuer key apply
/// their restriction to the same parameters, and two-phase issuance
/// writes the identical identifier.
#[test]
fn pss_signature_params_select_the_verifier() {
    use crate::signature_registry::SignaturePolicy;
    use crate::x509::{CertSigner, SignatureAlgorithm, SignatureAlgorithmIdentifier};
    use straumr_crypto::hash::{Sha384, Sha512};
    use straumr_crypto::keys::{AnyPublicKey, PssRestriction};
    use straumr_crypto::rsa::PssParams;
    let ca_key = rsa_test_key_a();
    let leaf_key = rsa_test_key_b();
    let ca_name = DistinguishedName::common_name("pss issuer");
    let leaf_name = DistinguishedName::common_name("pss leaf");
    let leaf_pub = AnyPublicKey::Rsa(leaf_key.public_key().clone());
    let ca_rsa = AnyPublicKey::Rsa(ca_key.public_key().clone());
    let policy = SignaturePolicy::modern();
    for (hash, id, alg_id) in [
        (
            straumr_crypto::hash::HashId::Sha256,
            crate::signature_registry::AlgorithmId::PssRsaeSha256,
            SignatureAlgorithm::rsa_pss(straumr_crypto::hash::HashId::Sha256),
        ),
        (
            straumr_crypto::hash::HashId::Sha384,
            crate::signature_registry::AlgorithmId::PssRsaeSha384,
            SignatureAlgorithm::rsa_pss(straumr_crypto::hash::HashId::Sha384),
        ),
        (
            straumr_crypto::hash::HashId::Sha512,
            crate::signature_registry::AlgorithmId::PssRsaeSha512,
            SignatureAlgorithm::rsa_pss(straumr_crypto::hash::HashId::Sha512),
        ),
    ] {
        let leaf = Certificate::fixture(
            &CertSigner::RsaPss(&ca_key, hash),
            &ca_name,
            crate::issue::Profile::new(
                &leaf_name,
                &leaf_pub,
                &validity(),
                1,
                crate::x509::DeclaredRole::EndEntity,
            )
            .fixture_names(&["pss.example"]),
        )
        .unwrap();
        let alg = leaf.signature_algorithm();
        assert_eq!(
            alg,
            SignatureAlgorithmIdentifier::rsa_pss(PssParams::for_hash(hash))
        );
        assert_eq!(leaf.signature_algorithm_oid(), algorithm_oid::ID_RSASSA_PSS);
        assert!(Certificate::from_der(leaf.to_der().to_vec()).is_ok());
        leaf.verify_signature_with(&ca_rsa).unwrap();
        let algo = crate::signature_registry::resolve(&ca_rsa, &alg)
            .map(|pair| crate::signature_registry::AlgorithmId::certificate(pair).unwrap())
            .unwrap();
        assert_eq!(algo, id);
        assert!(policy.permits_name(crate::signature_registry::Use::Chain, algo, &ca_rsa));
        // The PSS forms of the issuer key: unrestricted and pinned to
        // the signature's parameter set accept, pinned elsewhere refuses.
        leaf.verify_signature_with(&AnyPublicKey::RsaPss(
            ca_key.public_key().clone(),
            PssRestriction::Unrestricted,
        ))
        .unwrap();
        leaf.verify_signature_with(&AnyPublicKey::RsaPss(
            ca_key.public_key().clone(),
            PssRestriction::for_hash(hash),
        ))
        .unwrap();
        let other = if hash == straumr_crypto::hash::HashId::Sha256 {
            straumr_crypto::hash::HashId::Sha384
        } else {
            straumr_crypto::hash::HashId::Sha256
        };
        assert_eq!(
            leaf.verify_signature_with(&AnyPublicKey::RsaPss(
                ca_key.public_key().clone(),
                PssRestriction::for_hash(other),
            ))
            .err(),
            Some(Error::KeyMismatch)
        );
        // Tampering is caught through the same path.
        let mut der = leaf.to_der().to_vec();
        let i = der.len() / 3;
        der[i] ^= 0x01;
        if let Ok(bad) = CertificateInspection::from_der(der) {
            assert!(bad.verify_signature_with(&ca_rsa).is_err());
        }
        // Two-phase issuance: the same identifier, an external PSS
        // signature over the named digest.
        let prepared = Certificate::fixture_tbs(
            alg_id,
            &ca_name,
            Ok(crate::issue::Profile::from_extensions(
                &leaf_name,
                &leaf_pub,
                &validity(),
                2,
                &[],
            )),
        )
        .unwrap();
        let mut rng = straumr_test_crypto::drbg(b"cert-pss-external", b"n");
        let sig = match hash {
            straumr_crypto::hash::HashId::Sha256 => PssSpec::<Mgf1Scheme<Sha256>>::new(
                PssSalt::Digest,
            )
            .sign(&ca_key, prepared.tbs(), &mut rng),
            straumr_crypto::hash::HashId::Sha384 => PssSpec::<Mgf1Scheme<Sha384>>::new(
                PssSalt::Digest,
            )
            .sign(&ca_key, prepared.tbs(), &mut rng),
            straumr_crypto::hash::HashId::Sha512 => PssSpec::<Mgf1Scheme<Sha512>>::new(
                PssSalt::Digest,
            )
            .sign(&ca_key, prepared.tbs(), &mut rng),
        }
        .unwrap();
        let external = prepared.finish(&sig).unwrap();
        assert_eq!(external.signature_algorithm(), alg);
        external.verify_signature_with(&ca_rsa).unwrap();
    }
}

/// RFC 5280 §4.1.1.2 covers the parameters too: the same
/// `id-RSASSA-PSS` OID inside and out, with the outer parameters
/// naming the digest the signature was really made with and the inner
/// ones another, is malformed - an outer-only verifier would accept it.
#[test]
fn pss_params_must_match_between_tbs_and_outer_algid() {
    use straumr_crypto::hash::Sha384;
    use straumr_crypto::rsa::PssParams;
    let key = rsa_test_key_a();
    let mut rng = straumr_test_crypto::drbg(b"cert-pss-mismatch", b"n");
    let inner = pss_algid(PssParams::for_hash(straumr_crypto::hash::HashId::Sha256));
    let outer = pss_algid(PssParams::for_hash(straumr_crypto::hash::HashId::Sha384));
    let cert = assemble_rsa_cert(&inner, &outer, |tbs| {
        PssSpec::<Mgf1Scheme<Sha384>>::new(PssSalt::Digest)
            .sign(&key, tbs, &mut rng)
            .unwrap()
    });
    let pub_key = cert.subject_public_key().unwrap();
    assert_eq!(
        cert.signature_algorithm_oid().unwrap(),
        algorithm_oid::ID_RSASSA_PSS
    );
    assert_eq!(
        cert.signature_algorithm()
            .unwrap()
            .pss_params()
            .unwrap()
            .hash(),
        straumr_crypto::hash::HashId::Sha384
    );
    assert!(matches!(
        cert.consistent(),
        Err(Error::Malformed(Fault::SignatureAlgorithms))
    ));
    assert!(matches!(
        cert.verify_signature_with(&pub_key),
        Err(Error::Malformed(Fault::SignatureAlgorithms))
    ));
    // Consistent parameters: the same signature verifies.
    let cert = assemble_rsa_cert(&outer, &outer, |tbs| {
        PssSpec::<Mgf1Scheme<Sha384>>::new(PssSalt::Digest)
            .sign(&key, tbs, &mut rng)
            .unwrap()
    });
    cert.verify_signature_with(&pub_key).unwrap();
}

/// The signature's `saltLength` is honoured rather than assumed equal to
/// the digest length, and RFC 4055 §3.3 bounds it from below by a
/// PSS-restricted issuer key's own `saltLength`: a salt-20 signature
/// verifies under an `rsaEncryption` key or a key restricted to a salt
/// of at most 20, and is refused under one restricted to 32.
#[test]
fn pss_salt_shorter_than_restricted_key_salt_is_refused() {
    use straumr_crypto::keys::{AnyPublicKey, PssRestriction};
    use straumr_crypto::rsa::PssParams;
    let key = rsa_test_key_a();
    let pk = key.public_key();
    let mut rng = straumr_test_crypto::drbg(b"cert-pss-salt", b"n");
    let salt = |salt_len| {
        PssParams::new(
            straumr_crypto::rsa::PssDigests {
                message: straumr_crypto::hash::HashId::Sha256,
                mask: straumr_crypto::hash::HashId::Sha256,
            },
            salt_len,
        )
    };
    let algid20 = pss_algid(salt(20));
    let cert = assemble_rsa_cert(&algid20, &algid20, |tbs| {
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(20))
            .sign(&key, tbs, &mut rng)
            .unwrap()
    });
    assert_eq!(
        cert.signature_algorithm().unwrap().pss_params(),
        Some(&salt(20))
    );
    cert.verify_signature_with(&AnyPublicKey::Rsa(pk.clone()))
        .unwrap();
    for restriction in [
        PssRestriction::Unrestricted,
        PssRestriction::Restricted(salt(20).minimum()),
        PssRestriction::Restricted(salt(16).minimum()),
        PssRestriction::Restricted(salt(0).minimum()),
    ] {
        cert.verify_signature_with(&AnyPublicKey::RsaPss(pk.clone(), restriction))
            .unwrap();
    }
    for restriction in [
        PssRestriction::for_hash(straumr_crypto::hash::HashId::Sha256),
        PssRestriction::Restricted(salt(21).minimum()),
    ] {
        assert_eq!(
            cert.verify_signature_with(&AnyPublicKey::RsaPss(pk.clone(), restriction))
                .err(),
            Some(Error::KeyMismatch)
        );
    }
    // The parameters are what is verified with: the same salt-20
    // signature labelled as salt 32 fails the RSA check (it is not
    // silently re-verified with the recovered salt).
    let algid32 = pss_algid(salt(32));
    let mislabelled = assemble_rsa_cert(&algid32, &algid32, |tbs| {
        PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(20))
            .sign(&key, tbs, &mut rng)
            .unwrap()
    });
    assert!(matches!(
        mislabelled.verify_signature_with(&AnyPublicKey::Rsa(pk.clone())),
        Err(Error::Rsa(_))
    ));
}

/// An `id-RSASSA-PSS` signature `AlgorithmIdentifier` without
/// parameters (or with an empty SEQUENCE) means the DER defaults -
/// SHA-1 / MGF1-SHA-1 / salt 20 - which the crate does not implement:
/// `UnsupportedAlgorithm`, never a silent SHA-256 assumption. The bare
/// OID accessor still works for inspection.
#[test]
fn pss_signature_without_params_is_unsupported() {
    let key = rsa_test_key_a();
    let mut rng = straumr_test_crypto::drbg(b"cert-pss-noparams", b"n");
    let bare = encode_sequence(&encode_oid(algorithm_oid::ID_RSASSA_PSS));
    let empty = encode_sequence(
        &[
            encode_oid(algorithm_oid::ID_RSASSA_PSS),
            encode_sequence(&[]),
        ]
        .concat(),
    );
    for algid in [bare, empty] {
        let cert = assemble_rsa_cert(&algid, &algid, |tbs| {
            PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
                .sign(&key, tbs, &mut rng)
                .unwrap()
        });
        assert_eq!(
            cert.signature_algorithm_oid().unwrap(),
            algorithm_oid::ID_RSASSA_PSS
        );
        assert_eq!(
            cert.signature_algorithm().err(),
            Some(Error::UnsupportedPssParameters)
        );
        let pub_key = cert.subject_public_key().unwrap();
        assert_eq!(
            cert.verify_signature_with(&pub_key).err(),
            Some(Error::UnsupportedPssParameters)
        );
        // The rest of the certificate remains inspectable.
        assert_eq!(
            cert.subject().unwrap(),
            DistinguishedName::common_name("pss params")
                .to_name()
                .unwrap()
        );
    }
}

/// OpenSSL 3 fixtures (`openssl req -x509 -sha384 -sigopt
/// rsa_padding_mode:pss -sigopt rsa_pss_saltlen:48`): a self-signed
/// certificate whose signature is `id-RSASSA-PSS` with SHA-384 /
/// MGF1-SHA-384 / salt 48 over an `rsaEncryption` key, and one over an
/// `RSA-PSS` key (`openssl genpkey -algorithm RSA-PSS -pkeyopt
/// rsa_pss_keygen_md:sha384 ...`) whose SPKI restricts the key to the
/// same parameters.
#[test]
fn openssl_pss_sha384_fixtures_verify() {
    use crate::x509::SignatureAlgorithmIdentifier;
    use straumr_crypto::keys::{AnyPublicKey, PssRestriction};
    use straumr_crypto::rsa::PssParams;
    let want = SignatureAlgorithmIdentifier::rsa_pss(PssParams::for_hash(
        straumr_crypto::hash::HashId::Sha384,
    ));
    let rsae = Certificate::from_pem(include_str!(
        "../../../../testdata/rsa_pss_sha384_openssl.pem"
    ))
    .unwrap();
    let pss = Certificate::from_pem(include_str!(
        "../../../../testdata/rsa_pss_pss_sha384_openssl.pem"
    ))
    .unwrap();
    let rsae_key = rsae.decoded_key().clone();
    assert!(matches!(rsae_key, AnyPublicKey::Rsa(_)));
    let pss_key = pss.decoded_key().clone();
    assert!(matches!(
        &pss_key,
        AnyPublicKey::RsaPss(_, r) if *r == PssRestriction::for_hash(straumr_crypto::hash::HashId::Sha384)
    ));
    use crate::signature_registry::AlgorithmId as Id;
    for (cert, key, id) in [
        (&rsae, &rsae_key, Id::PssRsaeSha384),
        (&pss, &pss_key, Id::PssPssSha384),
    ] {
        assert_eq!(cert.signature_algorithm(), want);
        assert!(Certificate::from_der(cert.to_der().to_vec()).is_ok());
        cert.verify_signature_with(key).unwrap();
        assert_eq!(
            crate::signature_registry::resolve(key, &want)
                .map(|pair| crate::signature_registry::AlgorithmId::certificate(pair).unwrap())
                .unwrap(),
            id
        );
        let mut der = cert.to_der().to_vec();
        let i = der.len() / 2;
        der[i] ^= 0x01;
        if let Ok(bad) = CertificateInspection::from_der(der) {
            assert!(bad.verify_signature_with(key).is_err());
        }
    }
    // The two keys differ; neither verifies the other's certificate.
    assert!(rsae.verify_signature_with(&pss_key).is_err());
    assert!(pss.verify_signature_with(&rsae_key).is_err());
}

#[test]
fn certification_of_rsa_keys_is_not_transitive() {
    use straumr_crypto::keys::PssRestriction;
    let key = rsa_test_key_a().public_key().clone();
    let plain = AnyPublicKey::Rsa(key.clone());
    let restricted = |hash| AnyPublicKey::RsaPss(key.clone(), PssRestriction::for_hash(hash));
    let a = restricted(straumr_crypto::hash::HashId::Sha256);
    let b = restricted(straumr_crypto::hash::HashId::Sha384);
    assert_ne!(a, b);
    assert_ne!(a, plain);
    assert!(crate::x509::cert::certifies(&a, &plain));
    assert!(crate::x509::cert::certifies(&plain, &b));
    assert!(!crate::x509::cert::certifies(&a, &b));
}
