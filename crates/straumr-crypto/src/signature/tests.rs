use super::*;

#[test]
fn every_identifier_round_trips() {
    for &oid in SignatureAlgorithm::IDENTIFIERS {
        let algorithm = if oid == oid::ID_RSASSA_PSS {
            Pss(PssParams::new(
                crate::rsa::PssDigests {
                    message: HashId::Sha384,
                    mask: HashId::Sha256,
                },
                0,
            ))
        } else {
            SignatureAlgorithm::from_oid(oid).unwrap()
        };
        let der = algorithm.algorithm_identifier();
        let id = AlgorithmIdentifier::from_der(&der).unwrap();
        assert_eq!(id.oid(), oid);
        assert_eq!(SignatureAlgorithm::read(&id), Ok(Some(algorithm)));
    }
}

#[test]
fn signing_and_verification_fit_the_same_exact_encoding() {
    let key = crate::test_util::rsa_test_key_a();
    let mut rng = crate::test_util::drbg(b"signature", b"pss");
    let public = AnyPublicKey::Rsa(key.public_key().clone());
    let private = SigningKeyRef::Rsa(&key);
    let profile = |salt| {
        Pss(PssParams::new(
            crate::rsa::PssDigests {
                message: HashId::Sha256,
                mask: HashId::Sha384,
            },
            salt,
        ))
    };
    let maximum = key
        .public_key()
        .modulus()
        .bit_len()
        .saturating_sub(1)
        .div_ceil(8)
        - 34;
    let maximum = u32::try_from(maximum).unwrap();
    for salt in [0, 32, maximum] {
        let algorithm = profile(salt);
        let signer = algorithm.with_signer(private).unwrap();
        let signature = signer
            .sign(b"message", Some(&mut rng), SelfCheck::RsaSignature)
            .unwrap();
        let pair = algorithm.with_key(&public).unwrap();
        assert_eq!(pair.algorithm(), signer.pair().algorithm());
        pair.verify(b"message", Signature(&signature)).unwrap();
        let standard = SignatureAlgorithm::rsa_pss(HashId::Sha256)
            .with_key(&public)
            .unwrap();
        assert!(standard.verify(b"message", Signature(&signature)).is_err());
    }
    let too_long = profile(maximum + 1);
    let error = too_long.with_key(&public).unwrap_err();
    assert!(matches!(error, KeyMismatch::NoRoom(_)));
    assert_eq!(too_long.with_signer(private).err(), Some(error));
}
