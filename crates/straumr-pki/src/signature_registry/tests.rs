use super::*;
use alloc::vec::Vec;
use straumr_crypto::hash::HashId;

/// The lookup takes the first algorithm that has an OID, so a second one with
/// the same would never be found. For the schemes that is checked when they are compiled.
#[test]
fn an_oid_names_one_algorithm() {
    let mut oids: Vec<Oid<'_>> = Vec::new();
    for &id in AlgorithmId::ALL {
        if let Some(oid) = id.x509_oid() {
            assert!(!oids.contains(&oid), "{id}: duplicate OID {oid:?}");
            oids.push(oid);
            assert_eq!(find_by_oid(oid), Some(id));
        }
    }
    // Unknown keys resolve to nothing rather than to a neighbour.
    assert!("".parse::<AlgorithmId>().is_err());
    assert!(find_by_oid(straumr_crypto::oid!(1, 2, 840, 113549, 1, 1)).is_none());
}

#[test]
fn lookup_by_oid_and_scheme() {
    // X.509 OID for ecdsa-with-SHA256 dispatches through the OID-keyed
    // any-curve entry (the strict pair entries have no X.509 OIDs).
    let algo =
        find_by_oid(straumr_crypto::oid!(1, 2, 840, 10045, 4, 3, 2)).expect("ecdsa-with-SHA256");
    assert_eq!(algo, AlgorithmId::EcdsaSha256AnyCurve);
}

/// An entry for any curve and those for its pairs say the same, one by one and
/// all together, and a key is judged as the pair it makes.
#[test]
fn a_policy_is_made_of_curve_and_hash_pairs() {
    use AlgorithmId as Id;
    let any = SignaturePolicy::empty().permit(Id::EcdsaSha256AnyCurve);
    let pairs = SignaturePolicy::empty()
        .permit(Id::EcdsaP521Sha256)
        .permit(Id::EcdsaP256Sha256)
        .permit(Id::EcdsaP384Sha256);
    assert_eq!(any, pairs);
    assert!(
        SignaturePolicy::modern()
            .permit(Id::EcdsaP384Sha256)
            .has_public_chains()
    );
    let mut rng = crate::test_util::drbg(b"pairs", b"n");
    let [p256, p384] = [CurveId::P256, CurveId::P384].map(|curve| {
        let key = straumr_crypto::ec::EcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
        AnyPublicKey::Ecdsa(key.public_key())
    });
    let one = SignaturePolicy::empty().permit(Id::EcdsaP256Sha256);
    for usage in [Use::Proof, Use::Chain] {
        for (id, key, by_one, by_any) in [
            (Id::EcdsaSha256AnyCurve, &p256, true, true),
            (Id::EcdsaSha256AnyCurve, &p384, false, true),
            (Id::EcdsaP256Sha256, &p256, true, true),
            (Id::EcdsaP256Sha256, &p384, false, false),
            (Id::EcdsaP384Sha256, &p384, false, true),
            (Id::EcdsaSha384AnyCurve, &p256, false, false),
        ] {
            assert_eq!(one.permits_name(usage, id, key), by_one, "{id}");
            assert_eq!(any.permits_name(usage, id, key), by_any, "{id}");
        }
    }
    // A key of another kind makes no such signature.
    let rsa = AnyPublicKey::Rsa(rsa_key_of(2048));
    assert!(!any.permits_name(Use::Chain, Id::EcdsaSha256AnyCurve, &rsa));
}

/// The parameters that a PSS key demands can rule out the ones a TLS scheme
/// has, and a certificate can still use them.
#[test]
fn a_pss_key_with_other_parameters_signs_certificates_only() {
    use straumr_crypto::keys::PssRestriction;
    use straumr_crypto::rsa::PssParams;
    let params = PssParams::new(
        straumr_crypto::rsa::PssDigests {
            message: HashId::Sha256,
            mask: HashId::Sha256,
        },
        48,
    )
    .minimum();
    let demanding = AnyPublicKey::RsaPss(rsa_key_of(2048), PssRestriction::Restricted(params));
    let (policy, algo) = (SignaturePolicy::modern(), AlgorithmId::PssPssSha256);
    assert!(policy.permits_name(Use::Chain, algo, &demanding));
    assert!(!policy.permits_name(Use::Proof, algo, &demanding));
}

/// A key is admitted only if some permitted signature is possible with it.
#[test]
fn a_pss_key_is_held_to_its_own_hash() {
    use straumr_crypto::rsa::PssParams;
    let sha256 = SignaturePolicy::empty().permit(AlgorithmId::PssPssSha256);
    let shake = SignaturePolicy::empty().permit(AlgorithmId::PssShake128);
    let with = |restriction| AnyPublicKey::RsaPss(rsa_key_of(2048), restriction);
    let minimum = |n| {
        PssParams::new(
            straumr_crypto::rsa::PssDigests {
                message: HashId::Sha256,
                mask: HashId::Sha256,
            },
            n,
        )
        .minimum()
    };
    let long_salt = minimum(222);
    let too_long = minimum(223);
    for (key, by_sha256, by_shake) in [
        (with(PssRestriction::Unrestricted), true, true),
        (with(PssRestriction::for_hash(HashId::Sha256)), true, false),
        (with(PssRestriction::for_hash(HashId::Sha384)), false, false),
        (with(PssRestriction::Restricted(long_salt)), true, false),
        (with(PssRestriction::Restricted(too_long)), false, false),
    ] {
        assert_eq!(sha256.admit_key(Use::Chain, &key).is_ok(), by_sha256);
        assert_eq!(
            sha256.permits_name(Use::Chain, AlgorithmId::PssPssSha256, &key),
            by_sha256
        );
        assert_eq!(shake.admit_key(Use::Chain, &key).is_ok(), by_shake);
    }
}

#[test]
fn modern_policy_permits_default_set() {
    assert_eq!(
        SignaturePolicy::modern().min_rsa_bits,
        crate::signature_registry::limits::DEFAULT_MIN_RSA_BITS
    );
    let policy = SignaturePolicy::modern();
    for id in [
        AlgorithmId::Pkcs1Sha256,
        AlgorithmId::Pkcs1Sha384,
        AlgorithmId::PssRsaeSha256,
        AlgorithmId::PssRsaeSha384,
        AlgorithmId::PssRsaeSha512,
        AlgorithmId::EcdsaP256Sha256,
        AlgorithmId::EcdsaP384Sha384,
    ] {
        let algo = id;
        assert!(
            policy.permits_some(Use::Proof, algo),
            "modern() should permit {id}"
        );
    }
}

/// Everything that is permitted where both ends are ours, and where P-256 is taken
/// away from the public set.
#[test]
fn no_signature_of_a_256_bit_curve_is_left() {
    let permitted = |policy: &SignaturePolicy, usage| -> Vec<&str> {
        let all = AlgorithmId::ALL.iter().filter_map(|id| id.concrete());
        all.filter(|&operation| policy.has(usage, operation))
            .map(AlgorithmId::as_str)
            .collect()
    };
    let private = SignaturePolicy::private();
    assert_eq!(permitted(&private, Use::Proof), ["ecdsa-secp384r1-sha384"]);
    assert_eq!(
        permitted(&private, Use::Chain),
        [
            "ecdsa-secp384r1-sha384",
            "ecdsa-secp384r1-sha256",
            "ecdsa-secp384r1-sha512"
        ]
    );
    assert_eq!(private.clone().without_curve(CurveId::P256), private);
    let modern = SignaturePolicy::modern();
    let without = modern.clone().without_curve(CurveId::P256);
    for usage in [Use::Proof, Use::Chain] {
        let mut expected = permitted(&modern, usage);
        expected.retain(|name| !name.contains("secp256r1"));
        assert_eq!(permitted(&without, usage), expected);
        assert!(modern.permits_curve(usage, CurveId::P256));
        assert!(!without.permits_curve(usage, CurveId::P256));
        assert!(without.permits_curve(usage, CurveId::P384));
    }
    // Another curve, and one that is permitted in one use alone.
    assert_eq!(
        private.without_curve(CurveId::P384),
        SignaturePolicy::empty()
    );
    assert!(modern.permits_curve(Use::Chain, CurveId::P521));
    assert!(!modern.permits_curve(Use::Proof, CurveId::P521));
    let without = modern.without_curve(CurveId::P521);
    assert!(!without.permits_curve(Use::Chain, CurveId::P521));
    assert!(without.permits_curve(Use::Chain, CurveId::P256));
}

#[test]
fn policy_equality_is_set_equality_including_key_floors() {
    let modern = SignaturePolicy::modern();
    let a = SignaturePolicy::empty()
        .permit(AlgorithmId::Pkcs1Sha384)
        .permit(AlgorithmId::EcdsaP384Sha384);
    let b = SignaturePolicy::empty()
        .permit(AlgorithmId::EcdsaP384Sha384)
        .permit(AlgorithmId::Pkcs1Sha384)
        .permit(AlgorithmId::EcdsaP384Sha384);
    assert_eq!(a, b);
    assert!(
        modern
            .clone()
            .permit(AlgorithmId::EcdsaP384Sha384)
            .has_public_chains()
    );
    // It is permitted on certificates already, and a handshake is another matter.
    assert!(
        modern
            .clone()
            .permit(AlgorithmId::Pkcs1Sha512)
            .has_public_chains()
    );
    assert!(!modern.clone().with_min_rsa_bits(4096).has_public_chains());
    assert!(!modern.permit(AlgorithmId::Pkcs1Sha1).has_public_chains());
}

#[test]
fn sha512_pkcs1_handshake_verification_requires_explicit_opt_in() {
    let algo = AlgorithmId::Pkcs1Sha512;
    let key = AnyPublicKey::Rsa(rsa_key_of(2048));
    for (policy, handshake) in [
        (SignaturePolicy::modern(), false),
        (SignaturePolicy::empty().permit(algo), true),
        (SignaturePolicy::modern().permit(algo), true),
    ] {
        assert_eq!(policy.permits_name(Use::Proof, algo, &key), handshake);
        assert!(policy.permits_name(Use::Chain, algo, &key));
    }
    assert!(!SignaturePolicy::empty().permits_name(Use::Chain, algo, &key));
}

#[test]
fn empty_policy_permits_nothing_until_opt_in() {
    let algo = AlgorithmId::EcdsaP384Sha384;
    let policy = SignaturePolicy::empty();
    assert!(!policy.permits_some(Use::Proof, algo));
    let policy = policy.permit(AlgorithmId::EcdsaP384Sha384);
    assert!(policy.permits_some(Use::Proof, algo));
}

#[test]
fn try_permit_rejects_unknown_id() {
    let message = alloc::format!("{}", "marker-invalid".parse::<AlgorithmId>().unwrap_err());
    assert!(!message.contains("marker-invalid"));
    for &id in AlgorithmId::ALL {
        assert_eq!(id.as_str().parse(), Ok(id));
        assert!(message.contains(id.as_str()));
    }
    let algo = AlgorithmId::EcdsaP384Sha384;
    assert!("ecdsa-secp384r1-typo".parse::<AlgorithmId>().is_err());
    assert!(matches!(
        SignaturePolicy::empty().try_permit("ecdsa-secp384r1-typo"),
        Err(UnknownAlgorithm)
    ));
    assert!(matches!(
        SignaturePolicy::empty().try_permit(""),
        Err(UnknownAlgorithm)
    ));
    // No algorithm here is Ed25519.
    assert!(matches!(
        SignaturePolicy::empty().try_permit("ed25519"),
        Err(UnknownAlgorithm)
    ));
    assert!(find_by_oid(straumr_crypto::algorithm_oid::ID_ED25519).is_none());
    let policy = SignaturePolicy::empty()
        .try_permit("ecdsa-secp384r1-sha384")
        .unwrap()
        .try_permit("ecdsa-secp384r1-sha384")
        .unwrap();
    assert!(policy.permits_some(Use::Proof, algo));
}

/// Every `x509::CertSigner` variant issues a self-signed certificate
/// whose `signatureAlgorithm` OID resolves to a registry entry that
/// verifies the certificate under its own subject key (for
/// `id-RSASSA-PSS`, the entry the signature's parameters select), and
/// the default `modern()` policy's verdict on that entry is the
/// documented one for each built-in signer.
#[test]
fn every_cert_signer_verifies_through_registry_and_policy() {
    use crate::x509::{CertSigner, Certificate, DistinguishedName};
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};

    let mut rng = crate::test_util::drbg(b"registry-all-signers", b"nonce");
    let name = DistinguishedName::common_name("registry.example");
    let validity = crate::test_dates::validity();
    let policy = SignaturePolicy::modern();

    let rsa = crate::test_util::rsa_test_key_a();
    let ec: alloc::vec::Vec<EcdsaPrivateKey> = [CurveId::P256, CurveId::P384, CurveId::P521]
        .into_iter()
        .map(|c| EcdsaPrivateKey::try_generate(c, &mut rng).unwrap())
        .collect();

    // (signer, registry id the signature AlgorithmIdentifier must resolve
    // to under the subject key, permitted by modern()).
    let cases: alloc::vec::Vec<(CertSigner<'_>, AlgorithmId, bool)> = alloc::vec![
        (CertSigner::Rsa(&rsa), AlgorithmId::Pkcs1Sha256, true),
        (
            CertSigner::RsaPss(&rsa, straumr_crypto::hash::HashId::Sha256),
            AlgorithmId::PssPssSha256,
            true
        ),
        (
            CertSigner::RsaPss(&rsa, straumr_crypto::hash::HashId::Sha384),
            AlgorithmId::PssPssSha384,
            true
        ),
        (
            CertSigner::RsaPss(&rsa, straumr_crypto::hash::HashId::Sha512),
            AlgorithmId::PssPssSha512,
            true
        ),
        (
            CertSigner::Ecdsa(&ec[0]),
            AlgorithmId::EcdsaSha256AnyCurve,
            true
        ),
        (
            CertSigner::Ecdsa(&ec[1]),
            AlgorithmId::EcdsaSha384AnyCurve,
            true
        ),
        (
            CertSigner::Ecdsa(&ec[2]),
            AlgorithmId::EcdsaSha512AnyCurve,
            true
        ),
    ];

    for (signer, id, permitted) in &cases {
        let cert = Certificate::fixture_self_hosts(
            signer,
            &name,
            &validity,
            1,
            crate::x509::DeclaredRole::EndEntity,
            &[],
        )
        .unwrap();
        let subject = cert.decoded_key().clone();
        // The subject key the certificate carries is the signer's key.
        assert_eq!(
            subject.to_spki_der(),
            signer.public_key().to_spki_der(),
            "{id}"
        );
        cert.verify_signature_with(&subject)
            .unwrap_or_else(|e| panic!("{id}: {e:?}"));
        let alg = cert.signature_algorithm();
        let algo = resolve(&subject, &alg)
            .map(|pair| crate::signature_registry::AlgorithmId::certificate(pair).unwrap())
            .unwrap_or_else(|_| panic!("{id}: signature algorithm not in registry"));
        assert_eq!(algo, *id);
        // Every OID but `id-RSASSA-PSS` (whose digest lives in the
        // parameters) also resolves by bare OID lookup.
        if alg.oid() != straumr_crypto::algorithm_oid::ID_RSASSA_PSS {
            assert_eq!(find_by_oid(alg.oid()).unwrap(), *id);
        } else {
            assert!(find_by_oid(alg.oid()).is_none());
        }
        assert_eq!(
            policy.permits_name(Use::Chain, algo, &subject),
            *permitted,
            "modern() verdict for {id}"
        );
        // Tampering with the TBS breaks verification through the same path.
        let mut der = cert.to_der().to_vec();
        let flip = der.len() / 2;
        der[flip] ^= 0x01;
        if let Ok(bad) = Certificate::from_der(der) {
            assert!(bad.verify_signature_with(&subject).is_err(), "{id}");
        }
    }
}

/// `2^(bits-1) + 1`. Admission reads only the width of a modulus, so it need not be that
/// of a real RSA key.
fn modulus_of(bits: usize) -> Vec<u8> {
    let mut n = alloc::vec![0u8; bits.div_ceil(8)];
    n[0] = 1 << ((bits - 1) % 8);
    *n.last_mut().unwrap() |= 1;
    n
}

/// An RSA public key with that modulus and `e = 65537`, of any size that is supported.
fn rsa_key_of(bits: usize) -> straumr_crypto::rsa::RsaPublicKey {
    use straumr_crypto::rsa::{BoxedUint, ModulusSizes, RsaPublicKey};
    RsaPublicKey::try_new_with_sizes(
        BoxedUint::from_be_bytes(&modulus_of(bits)),
        BoxedUint::from_be_bytes(&[1, 0, 1]),
        ModulusSizes::SUPPORTED,
    )
    .unwrap()
}

#[test]
fn chain_only_algorithms_cannot_admit_a_handshake_key() {
    use AlgorithmId as Id;
    let key = AnyPublicKey::Rsa(rsa_key_of(2048));
    let spki = key.to_spki_der();
    for id in [Id::Pkcs1Sha1, Id::PssShake128, Id::PssShake256] {
        let policy = SignaturePolicy::empty().permit(id);
        assert!(policy.permits_name(Use::Chain, id, &key));
        policy.key_from_spki(Use::Chain, &spki).unwrap();
        assert!(!policy.permits_some(Use::Proof, id));
        assert!(!policy.permits_name(Use::Proof, id, &key));
        assert_eq!(
            policy.key_from_spki(Use::Proof, &spki).err(),
            Some(Error::DisallowedKey)
        );
    }
}

#[test]
fn rsa_contract_signature_capacity() {
    use AlgorithmId as Id;
    // The smallest bit length that leaves enough encoded octets.
    for (id, usage, minimum) in [
        (Id::Pkcs1Sha256, Use::Proof, 489),
        (Id::PssRsaeSha256, Use::Proof, 522),
        (Id::PssPssSha512, Use::Proof, 1034),
        (Id::PssRsaeSha256, Use::Chain, 266),
        (Id::PssShake128, Use::Chain, 522),
        (Id::PssShake256, Use::Chain, 1034),
    ] {
        let policy = SignaturePolicy::empty().permit(id).with_min_rsa_bits(0);
        for bits in [minimum - 1, minimum] {
            let key = if id == Id::PssPssSha512 {
                AnyPublicKey::RsaPss(rsa_key_of(bits), PssRestriction::Unrestricted)
            } else {
                AnyPublicKey::Rsa(rsa_key_of(bits))
            };
            let fits = bits == minimum;
            assert_eq!(policy.permits_name(usage, id, &key), fits, "{id} {bits}");
            assert_eq!(policy.admit_key(usage, &key).is_ok(), fits, "{id} {bits}");
        }
    }
}

/// `admit_key` is the one key-size answer: RSA within
/// [`min_rsa_bits`, `MAX_RSA_BITS`] in both forms, and
/// `key_from_spki` agrees with it on every key. What is smaller or larger than any
/// supported key does not even become one, however low the floor is.
#[test]
fn admit_key_owns_the_rsa_size_range() {
    use straumr_crypto::der;
    use straumr_crypto::keys::PssRestriction;
    let modern = SignaturePolicy::modern();
    let lowered = SignaturePolicy::modern().with_min_rsa_bits(0);
    for (bits, allowed) in [(100, false), (255, false), (256, true), (16385, false)] {
        let (mut n, mut algorithm) = (modulus_of(bits), Vec::new());
        if n[0] & 0x80 != 0 {
            n.insert(0, 0);
        }
        algorithm.extend(der::encode_oid(
            straumr_crypto::algorithm_oid::RSA_ENCRYPTION,
        ));
        algorithm.extend(der::encode_null());
        let key = [der::encode_integer(&n), der::encode_integer(&[1, 0, 1])].concat();
        let key = der::encode_bit_string(&der::encode_sequence(&key));
        let spki = der::encode_sequence(&[der::encode_sequence(&algorithm), key].concat());
        let error = lowered.key_from_spki(Use::Chain, &spki).err().unwrap();
        if allowed {
            assert_eq!(error, Error::DisallowedKey, "{bits}");
        } else {
            assert!(
                matches!(
                    error,
                    Error::RsaKey(straumr_crypto::rsa::Error::ModulusBits { bits: read, .. })
                        if read == bits
                ),
                "{error:?}"
            );
        }
    }

    let ceiling = SignaturePolicy::MAX_RSA_BITS as usize;
    for (bits, by_modern, by_lowered) in [
        // Nothing that is signed fits into it.
        (256, false, false),
        (512, false, true),
        (1024, false, true),
        (2047, false, true),
        (2048, true, true),
        (ceiling, true, true),
        (ceiling + 1, false, false),
        (16384, false, false),
    ] {
        let k = rsa_key_of(bits);
        for key in [
            AnyPublicKey::Rsa(k.clone()),
            AnyPublicKey::RsaPss(k, PssRestriction::Unrestricted),
        ] {
            assert_eq!(
                modern.admit_key(Use::Chain, &key).is_ok(),
                by_modern,
                "{bits}"
            );
            assert_eq!(
                lowered.admit_key(Use::Chain, &key).is_ok(),
                by_lowered,
                "{bits}"
            );
            let spki = key.to_spki_der();
            assert_eq!(
                modern.key_from_spki(Use::Chain, &spki).is_ok(),
                by_modern,
                "{bits}"
            );
            assert_eq!(
                lowered.key_from_spki(Use::Chain, &spki).is_ok(),
                by_lowered,
                "{bits}"
            );
        }
    }
    // A floor above the ceiling leaves no RSA, and no other key is touched by it.
    for bits in [SignaturePolicy::MAX_RSA_BITS + 1, u32::MAX] {
        let none = SignaturePolicy::modern().with_min_rsa_bits(bits);
        let largest = AnyPublicKey::Rsa(rsa_key_of(ceiling));
        assert!(none.admit_key(Use::Chain, &largest).is_err());
        assert!(!none.has(Use::Chain, AlgorithmId::Pkcs1Sha256));
        assert!(none.has(Use::Chain, AlgorithmId::EcdsaP256Sha256));
        assert!(none.has_rsa());
    }
    let algo = AlgorithmId::Pkcs1Sha256;
    let key = AnyPublicKey::Rsa(rsa_key_of(2048));
    assert!(modern.permits_name(Use::Proof, algo, &key));
    assert!(
        !modern
            .clone()
            .with_min_rsa_bits(4096)
            .permits_name(Use::Proof, algo, &key)
    );
    // A key the whitelist does not name is refused whatever its size.
    assert!(!SignaturePolicy::empty().permits_name(Use::Proof, algo, &key));
}

/// Keys no entry verifies under are not admitted, and the chain-only
/// PKCS#1 SHA-512 allowance needs an admitted `rsaEncryption` key.
#[test]
fn admit_key_refuses_other_key_types_and_sha512_needs_plain_rsa() {
    use straumr_crypto::keys::PssRestriction;
    let policy = SignaturePolicy::modern();
    let x25519 = AnyPublicKey::X25519(straumr_crypto::ec::X25519PublicKey::from_bytes([9; 32]));
    assert_eq!(
        policy.admit_key(Use::Chain, &x25519),
        Err(Error::DisallowedKey)
    );
    // An Ed25519 SubjectPublicKeyInfo names no key this crate has.
    let ed25519 = straumr_crypto::der::encode_sequence(
        &[
            straumr_crypto::der::encode_sequence(&straumr_crypto::der::encode_oid(
                straumr_crypto::algorithm_oid::ID_ED25519,
            )),
            straumr_crypto::der::encode_bit_string(&[9; 32]),
        ]
        .concat(),
    );
    assert!(
        matches!(policy.key_from_spki(Use::Chain, &ed25519),Err(Error::UnknownKeyAlgorithm(id)) if id.oid()==straumr_crypto::algorithm_oid::ID_ED25519)
    );

    let sha512 = AlgorithmId::Pkcs1Sha512;
    let k = rsa_key_of(2048);
    assert!(!policy.permits_name(Use::Proof, sha512, &AnyPublicKey::Rsa(k.clone())));
    assert!(policy.permits_name(Use::Chain, sha512, &AnyPublicKey::Rsa(k.clone())));
    assert!(!policy.permits_name(
        Use::Chain,
        sha512,
        &AnyPublicKey::RsaPss(k, PssRestriction::Unrestricted)
    ));
    assert!(!policy.permits_name(Use::Chain, sha512, &AnyPublicKey::Rsa(rsa_key_of(1024))));
    let ec = AnyPublicKey::Ecdsa(crate::test_util::p384_key(b"registry").public_key());
    assert!(!policy.permits_name(Use::Chain, sha512, &ec));
}
