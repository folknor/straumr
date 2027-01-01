#[cfg(test)]
mod tests {
    use crate::signature_registry::verify_named;
    use crate::signature_registry::{SignaturePolicy, find_by_oid};
    use crate::x509::Error;
    use straumr_crypto::algorithm_oid;
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};
    use straumr_crypto::hash::Sha256;
    use straumr_crypto::keys::AnyPublicKey;
    use straumr_crypto::signature::Signature;

    #[test]
    fn ecdsa_p256_sha256_verify_via_registry() {
        let mut rng = straumr_test_crypto::drbg(b"reg-ec-p256", b"n");
        let sk = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let pk = AnyPublicKey::Ecdsa(sk.public_key());
        let sig = sk.sign::<Sha256>(b"hi").unwrap().to_der();

        let algo = crate::signature_registry::AlgorithmId::EcdsaP256Sha256;
        verify_named(algo, &pk, b"hi", Signature(&sig)).unwrap();
        assert_eq!(
            verify_named(algo, &pk, b"other", Signature(&sig)),
            Err(Error::Ec(straumr_crypto::ec::VerificationFailed))
        );
        assert_eq!(
            verify_named(algo, &pk, b"hi", Signature(&sig[..1])),
            Err(Error::EcSignature(straumr_crypto::ec::SignatureError::Der(
                straumr_crypto::der::Error::Truncated
            )))
        );

        // The X.509 OID resolves to the any-curve entry.
        let by_oid = find_by_oid(algorithm_oid::ECDSA_WITH_SHA256).unwrap();
        assert_eq!(
            by_oid,
            crate::signature_registry::AlgorithmId::EcdsaSha256AnyCurve
        );
        verify_named(by_oid, &pk, b"hi", Signature(&sig)).unwrap();
    }

    /// Curves are permitted by name and by use: P-521 signs certificates and no
    /// handshakes, and neither do the others with SHA-512.
    #[test]
    fn modern_policy_names_its_curves() {
        use crate::signature_registry::{AlgorithmId as Id, Use};
        let mut rng = straumr_test_crypto::drbg(b"reg-ec-floor", b"n");
        let modern = SignaturePolicy::modern();
        for &curve in CurveId::ALL {
            let key = EcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
            let key = AnyPublicKey::Ecdsa(key.public_key());
            let handshakes = curve != CurveId::P521;
            assert_eq!(modern.admit_key(Use::Proof, &key).is_ok(), handshakes);
            assert!(modern.admit_key(Use::Chain, &key).is_ok());
            for (id, sha512) in [
                (Id::EcdsaSha256AnyCurve, false),
                (Id::EcdsaSha384AnyCurve, false),
                (Id::EcdsaSha512AnyCurve, true),
            ] {
                let algo = id;
                assert!(
                    modern.permits_name(Use::Chain, algo, &key),
                    "{curve:?} {id}"
                );
                assert_eq!(
                    modern.permits_name(Use::Proof, algo, &key),
                    handshakes && !sha512,
                    "{curve:?} {id}"
                );
            }
        }
    }

    /// A strict-pair entry refuses a key on another curve, and every EC
    /// entry refuses a non-EC key, as `UnsupportedAlgorithm` (the TLS layer
    /// maps that to a scheme/key mismatch).
    #[test]
    fn ecdsa_entries_refuse_other_curves_and_key_types() {
        let mut rng = straumr_test_crypto::drbg(b"reg-ec-p256-2", b"n");
        let sk = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let pk = AnyPublicKey::Ecdsa(sk.public_key());
        let sig = sk.sign::<Sha256>(b"hi").unwrap().to_der();
        let algo = crate::signature_registry::AlgorithmId::EcdsaP384Sha384;
        assert_eq!(
            verify_named(algo, &pk, b"hi", Signature(&sig)).err(),
            Some(Error::KeyMismatch)
        );
        let rsa = AnyPublicKey::Rsa(straumr_test_crypto::rsa_test_key_a().public_key().clone());
        for id in [
            crate::signature_registry::AlgorithmId::EcdsaSha256AnyCurve,
            crate::signature_registry::AlgorithmId::EcdsaP256Sha256,
        ] {
            assert_eq!(
                verify_named(id, &rsa, b"hi", Signature(&sig)).err(),
                Some(Error::KeyMismatch),
                "{id}"
            );
        }
    }
}
