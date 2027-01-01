//! What RFC 9881 says of the use of a key, where a path is judged.
use super::*;
use crate::signature_registry::{AlgorithmId, SignaturePolicy};
use crate::x509::{
    CertSigner, DeclaredRole, Error, Extension, Fault, KeyUsageBit, KeyUsageBits,
    SignatureAlgorithm, extension,
};
use crate::{CertificatePolicy, CertificateReason, RootCertStore, StoreError};
use straumr_base::time::UnixSecond;
use straumr_crypto::keys::AnyPublicKey;
use straumr_crypto::mldsa::{MlDsaPrivateKey, ParameterSet};

fn validity() -> Validity {
    Validity::new(
        Time::from_unix(UnixSecond::new(1)),
        Time::from_unix(UnixSecond::new(1000)),
    )
    .unwrap()
}

#[test]
fn a_signature_bit_cannot_excuse_a_forbidden_bit() {
    use KeyUsageBit::*;
    use KeyUsageBits as Ku;
    let key = MlDsaPrivateKey::from_seed(ParameterSet::MlDsa44, &[4; 32]);
    let issuer = CertSigner::MlDsa(&key);
    let name = DistinguishedName::common_name("issuer");
    let extensions = |usage| {
        [
            extension::basic_constraints(DeclaredRole::Ca { path_len: None }),
            extension::key_usage(usage).unwrap(),
        ]
    };
    let legal = Ku::DIGITAL_SIGNATURE | Ku::KEY_CERT_SIGN;
    let root =
        Certificate::fixture_self(&issuer, &name, &validity(), 1, &extensions(legal)).unwrap();
    let mut roots = RootCertStore::new();
    roots.add_der(root.to_der()).unwrap();
    let policy = SignaturePolicy::empty().permit(AlgorithmId::MlDsa44);
    let verify = CertificatePolicy::new(roots)
        .with_signature_policy(policy)
        .unwrap();
    for (bits, bit) in [
        (Ku::KEY_ENCIPHERMENT, KeyEncipherment),
        (Ku::DATA_ENCIPHERMENT, DataEncipherment),
        (Ku::KEY_AGREEMENT, KeyAgreement),
        (Ku::ENCIPHER_ONLY, EncipherOnly),
        (Ku::DECIPHER_ONLY, DecipherOnly),
    ] {
        let exts = extensions(legal | bits);
        let expected = Error::Malformed(Fault::MlDsaKeyUsage);
        assert_eq!(
            Certificate::fixture_self(&issuer, &name, &validity(), 1, &exts),
            Err(expected.clone())
        );
        // The subject key governs this even when the issuer uses ECDSA.
        let public = issuer.public_key();
        let prepared = Certificate::fixture_tbs(
            SignatureAlgorithm::Ecdsa(straumr_crypto::hash::HashId::Sha384),
            &name,
            Ok(crate::issue::Profile::from_extensions(
                &name,
                &public,
                &validity(),
                1,
                &exts,
            )),
        );
        assert_eq!(prepared.err(), Some(expected));
        let bad = Certificate::fixture_with_extensions(
            &issuer,
            &name,
            &name,
            &public,
            &validity(),
            1,
            &exts,
        )
        .to_der()
        .to_vec();
        assert_eq!(
            RootCertStore::new().add_der(bad.clone()),
            Err(StoreError::ForbiddenKeyUsage(bit))
        );
        let error = verify
            .verify_server_path(&[bad], &Time::from_unix(UnixSecond::new(100)))
            .unwrap_err();
        assert_eq!(error.reason(), &CertificateReason::ForbiddenKeyUsage(bit));
    }
}

/// RFC 9881 judges the usage of ML-DSA keys alone. For any other key nobody here reads the
/// extension of an issuer, so what is wrong with it is not reported either.
#[test]
fn an_unreadable_key_usage_is_a_fault_of_mldsa_issuers_only() {
    use crate::local::{LocalChain, LocalError as IdentityError};
    let ec = straumr_test_crypto::p384_key(b"usage");
    let ml = MlDsaPrivateKey::from_seed(ParameterSet::MlDsa44, &[5; 32]);
    let leaf_key = straumr_test_crypto::p384_key(b"usage leaf");
    let ca = DistinguishedName::common_name("authority");
    let ee = DistinguishedName::common_name("host.test");
    // More unused bits than an octet has.
    let unreadable = Extension {
        oid: oid::KEY_USAGE.into(),
        critical: true,
        value: straumr_crypto::der::encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<{ straumr_crypto::der::tag::BIT_STRING }>(),
            &[0xff, 0x80],
        ),
    };
    for (issuer, judged) in [
        (CertSigner::Ecdsa(&ec), false),
        (CertSigner::MlDsa(&ml), true),
    ] {
        let extensions = core::slice::from_ref(&unreadable);
        assert_eq!(
            Certificate::fixture_self(&issuer, &ca, &validity(), 1, extensions),
            Err(Error::Malformed(Fault::KeyUsageBits))
        );
        let root = Certificate::fixture_with_extensions(
            &issuer,
            &ca,
            &ca,
            &issuer.public_key(),
            &validity(),
            1,
            extensions,
        );
        assert_eq!(root.key_usage(), Err(Error::Malformed(Fault::KeyUsageBits)));
        let public = AnyPublicKey::Ecdsa(leaf_key.public_key());
        let leaf = Certificate::fixture(
            &issuer,
            &ca,
            Ok(crate::issue::Profile::from_extensions(
                &ee,
                &public,
                &validity(),
                2,
                &[],
            )),
        )
        .unwrap();

        assert_eq!(
            Certificate::from_der(root.to_der().to_vec()),
            Err(Error::Malformed(Fault::KeyUsageBits))
        );
        let chain = vec![leaf.to_der().to_vec(), root.to_der().to_vec()];
        let identity = LocalChain::check(
            &crate::CertChain::new(chain).unwrap(),
            Some(&AnyPublicKey::Ecdsa(leaf_key.public_key())),
            |_| true,
        )
        .err();
        if judged {
            let fault = IdentityError::Certificate {
                index: crate::IdentityIndex(1),
                cause: Error::Malformed(Fault::KeyUsageBits),
            };
            assert_eq!(identity, Some(fault));
        } else {
            assert_eq!(identity, None);
        }
    }
}
