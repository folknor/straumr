use super::*;
use crate::bignum::BoxedUint;
use crate::ct::ConstantTimeLess;
use crate::ec::curves::{P256_ENGINE, P256Params, for_each_engine, hex};
use crate::ec::weierstrass::{CurveParams, Engine, narrow, widen};
use crate::hash::{Sha256, Sha384, Sha512};
use alloc::vec;
use straumr_test_support::from_hex_vec;

#[test]
fn key_generation_rejects_a_stuck_rng_at_draw_limit() {
    #[derive(Default)]
    struct StuckRng(usize);

    impl RngCore for StuckRng {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
            self.0 += 1;
            assert!(self.0 <= crate::bignum::prime::DRAW_LIMIT);
            dest.fill(0);
            Ok(())
        }
    }

    impl CryptoRng for StuckRng {}

    let mut rng = StuckRng::default();
    assert_eq!(
        EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).err(),
        Some(RngError::RetryLimitExceeded)
    );
    assert_eq!(rng.0, crate::bignum::prime::DRAW_LIMIT);

    let mut rng = StuckRng::default();
    assert_eq!(
        EcdhPrivateKey::try_generate(CurveId::P521, &mut rng).err(),
        Some(RngError::RetryLimitExceeded)
    );
    assert_eq!(rng.0, crate::bignum::prime::DRAW_LIMIT);
}

// RFC 6979 A.2.5 - P-256, SHA-256, message "sample".
#[test]
fn rfc6979_p256_sample() {
    let d = from_hex_vec("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
    let sk = EcdsaPrivateKey::from_bytes(CurveId::P256, &d).unwrap();
    let sig = sk.sign::<Sha256>(b"sample").unwrap();
    assert_eq!(
        sig.r_bytes(),
        from_hex_vec("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716")
    );
    assert_eq!(
        sig.s_bytes(),
        from_hex_vec("f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8")
    );
    sk.public_key().verify::<Sha256>(b"sample", &sig).unwrap();
}

// Prehash signing matches the message-hashing path (and thus the RFC 6979
// vector): sign_prehash::<D>(D::digest(m)) == sign::<D>(m), and the result
// verifies both ways. Covers P-256/384/521 and a SHA-512 prehash on P-256
// (digest wider than the order, truncated per FIPS 186-5).
#[test]
fn sign_prehash_matches_message_signing() {
    use crate::hash::Digest;
    let mut rng = crate::test_util::drbg(b"prehash-ec", b"n");
    for curve in [CurveId::P256, CurveId::P384, CurveId::P521] {
        let sk = EcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
        let msg = b"prehash equivalence";
        let from_msg = sk.sign::<Sha256>(msg).unwrap();
        let from_hash = sk
            .sign_prehash::<Sha256>(Sha256::digest(msg).as_ref())
            .unwrap();
        assert_eq!(from_msg.r_bytes(), from_hash.r_bytes());
        assert_eq!(from_msg.s_bytes(), from_hash.s_bytes());
        // verify_prehash accepts a signature made over the message, and the
        // message-hashing verify accepts a signature made over the prehash.
        let pk = sk.public_key();
        pk.verify_prehash(Sha256::digest(msg).as_ref(), &from_msg)
            .unwrap();
        pk.verify::<Sha256>(msg, &from_hash).unwrap();
        // A different prehash must not verify.
        assert!(
            pk.verify_prehash(Sha256::digest(b"other").as_ref(), &from_msg)
                .is_err()
        );
    }
    // RFC 6979 A.2.5 exact vector via the prehash entry point.
    let d = from_hex_vec("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
    let sk = EcdsaPrivateKey::from_bytes(CurveId::P256, &d).unwrap();
    let sig = sk
        .sign_prehash::<Sha256>(Sha256::digest(b"sample").as_ref())
        .unwrap();
    assert_eq!(
        sig.r_bytes(),
        from_hex_vec("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716")
    );
}

// RFC 6979 A.2.6 - P-384, SHA-384, message "sample".
#[test]
fn rfc6979_p384_sample() {
    let d = from_hex_vec(
        "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d8\
         96d5724e4c70a825f872c9ea60d2edf5",
    );
    let sk = EcdsaPrivateKey::from_bytes(CurveId::P384, &d).unwrap();
    assert_eq!(
        sk.public_key().to_sec1(),
        from_hex_vec(
            "04\
             ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64\
             def8f0ea9055866064a254515480bc13\
             8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1\
             288b231c3ae0d4fe7344fd2533264720"
        )
    );
    let sig = sk.sign::<Sha384>(b"sample").unwrap();
    assert_eq!(
        sig.r_bytes(),
        from_hex_vec(
            "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c\
             81a648152e44acf96e36dd1e80fabe46"
        )
    );
    assert_eq!(
        sig.s_bytes(),
        from_hex_vec(
            "99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94f\
             a329c145786e679e7b82c71a38628ac8"
        )
    );
    sk.public_key().verify::<Sha384>(b"sample", &sig).unwrap();
}

// RFC 6979 A.2.7 - P-521, SHA-512, message "sample".
#[test]
fn rfc6979_p521_sample() {
    let d = from_hex_vec(
        "00fad06daa62ba3b25d2fb40133da757205de67f5bb0018fee8c86e1b68c7e75\
         caa896eb32f1f47c70855836a6d16fcc1466f6d8fbec67db89ec0c08b0e996b8\
         3538",
    );
    let sk = EcdsaPrivateKey::from_bytes(CurveId::P521, &d).unwrap();
    let sig = sk.sign::<Sha512>(b"sample").unwrap();
    assert_eq!(
        sig.r_bytes(),
        from_hex_vec(
            "00c328fafcbd79dd77850370c46325d987cb525569fb63c5d3bc53950e6d4c5f\
             174e25a1ee9017b5d450606add152b534931d7d4e8455cc91f9b15bf05ec36e3\
             77fa"
        )
    );
    sk.public_key().verify::<Sha512>(b"sample", &sig).unwrap();
}

#[test]
fn ec_private_key_sec1_roundtrip() {
    for curve in [CurveId::P256, CurveId::P384, CurveId::P521] {
        let mut rng = crate::test_util::drbg(b"sec1", b"n");
        let sk = EcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();

        let pem = sk.to_sec1_pem();
        assert!(pem.starts_with("-----BEGIN EC PRIVATE KEY-----"));
        let parsed = EcdsaPrivateKey::from_sec1_pem(&pem).unwrap();
        assert_eq!(parsed.curve(), curve);
        // Same key: public points match.
        assert_eq!(parsed.public_key().to_sec1(), sk.public_key().to_sec1());
    }
}

// Compressed (0x02/0x03 || X) SEC1 parsing recovers the same point as the
// uncompressed form, across every supported curve - i.e. a correct lift_x.
#[test]
fn from_sec1_compressed_roundtrip() {
    for curve in [CurveId::P256, CurveId::P384, CurveId::P521] {
        let mut rng = crate::test_util::drbg(b"compressed", b"n");
        let flen = curve.field_len();
        for _ in 0..4 {
            let pk = EcdsaPrivateKey::try_generate(curve, &mut rng)
                .unwrap()
                .public_key();
            let uncompressed = pk.to_sec1(); // 0x04 || X || Y
            let x = &uncompressed[1..1 + flen];
            let y_odd = uncompressed[1 + 2 * flen - 1] & 1;
            let mut compressed = alloc::vec![0x02 | y_odd];
            compressed.extend_from_slice(x);
            let parsed = EcPublicKey::from_sec1(curve, &compressed).unwrap();
            assert_eq!(parsed.to_sec1(), uncompressed);
        }
    }
    // A bad tag / length is rejected.
    assert!(EcPublicKey::from_sec1(CurveId::P256, &[0x05; 33]).is_err());
    assert!(EcPublicKey::from_sec1(CurveId::P256, &[0x02; 10]).is_err());
}

#[test]
fn ec_pkcs8_roundtrip() {
    for curve in [CurveId::P256, CurveId::P384, CurveId::P521] {
        let mut rng = crate::test_util::drbg(b"pkcs8", b"n");
        let sk = EcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
        // Unencrypted PKCS#8 PEM round-trip.
        let pem = sk.to_pkcs8_pem();
        assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"));
        let parsed = EcdsaPrivateKey::from_pkcs8_pem(&pem).unwrap();
        assert_eq!(parsed.curve(), curve);
        assert_eq!(parsed.public_key().to_sec1(), sk.public_key().to_sec1());
        // DER round-trip too.
        let parsed_der = EcdsaPrivateKey::from_pkcs8_der(&sk.to_pkcs8_der()).unwrap();
        assert_eq!(parsed_der.public_key().to_sec1(), sk.public_key().to_sec1());
    }
}

/// The value of the scalar decides, not the number of octets it was
/// written in: leading zeros may be missing or in excess, as in the key
/// files of old OpenSSL. The range check, the public key check and our
/// own encoding are unaffected.
#[test]
fn ec_private_key_of_any_width_is_read_in_both_containers() {
    use crate::der::{
        encode_bit_string, encode_context, encode_integer, encode_octet_string, encode_sequence,
    };
    for &curve in CurveId::ALL {
        let params = curve.to_ec_parameters_der();
        let alg = key_algorithm(curve);
        let width = curve.order_len();
        let public = |scalar: u8| {
            EcdsaPrivateKey::from_bytes(curve, &[scalar])
                .unwrap()
                .public_key()
                .to_sec1()
        };
        // The same scalar octets and public key as SEC1 and as PKCS#8.
        let parse = |d: &[u8], point: &[u8]| {
            let head = [encode_integer(&[1]), encode_octet_string(d)].concat();
            let point = encode_context(1, &encode_bit_string(point));
            let sec1 =
                encode_sequence(&[&head[..], &encode_context(0, &params)[..], &point[..]].concat());
            let inner = encode_octet_string(&encode_sequence(&[head, point].concat()));
            let pkcs8 = encode_sequence(&[encode_integer(&[0]), alg.clone(), inner].concat());
            [
                EcdsaPrivateKey::from_sec1_der(&sec1),
                EcdsaPrivateKey::from_pkcs8_der(&pkcs8),
            ]
        };
        let mut full = vec![0; width];
        full[width - 1] = 3;
        let expected = EcdsaPrivateKey::from_bytes(curve, &full).unwrap();
        for len in [1, width - 1, width, width + 1, width + 40] {
            let mut d = vec![0; len];
            d[len - 1] = 3;
            for parsed in parse(&d, &public(3)) {
                let key = parsed.unwrap();
                assert_eq!(key.to_bytes()[..], full, "{curve:?} {len}");
                assert_eq!(*key.to_sec1_der(), *expected.to_sec1_der());
            }
            for parsed in parse(&d, &public(5)) {
                assert_eq!(parsed.err(), Some(Error::InvalidKey), "{curve:?} {len}");
            }
        }
        // Zero, the order, and a value just above the order's width.
        let n = hex(curve.params().n);
        let mut above = vec![0; width + 1];
        above[0] = 1;
        for d in [
            vec![],
            vec![0; width],
            n.to_be_bytes(width).unwrap(),
            n.to_be_bytes(width + 1).unwrap(),
            above,
        ] {
            for parsed in parse(&d, &public(3)) {
                assert_eq!(parsed.err(), Some(Error::InvalidKey), "{curve:?} {d:x?}");
            }
        }
    }
}

/// A SEC1 / PKCS#8 EC key must agree with itself: an embedded `[1]`
/// publicKey belonging to a different scalar, an inner `[0]` naming a
/// different curve, and trailing data are all rejected - while keys
/// without the optional fields still load.
#[test]
fn ec_private_key_optional_fields_are_validated() {
    use crate::der::{
        encode_bit_string, encode_context, encode_integer, encode_octet_string, encode_oid,
        encode_sequence,
    };
    let mut rng = crate::test_util::drbg(b"pkcs8-strict", b"n");
    let sk = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let other = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();

    // Builds a SEC1 ECPrivateKey with the given optional fields.
    let sec1 = |params: Option<CurveId>, pubkey: Option<&EcdsaPrivateKey>| {
        let mut body = encode_integer(&[1]);
        body.extend_from_slice(&encode_octet_string(&sk.to_bytes()));
        if let Some(c) = params {
            body.extend_from_slice(&encode_context(0, &encode_oid(c.named_curve_oid())));
        }
        if let Some(k) = pubkey {
            body.extend_from_slice(&encode_context(
                1,
                &encode_bit_string(&k.public_key().to_sec1()),
            ));
        }
        encode_sequence(&body)
    };
    let pkcs8 = |inner: Vec<u8>| {
        let algid = key_algorithm(CurveId::P256);
        encode_sequence(&[encode_integer(&[0]), algid, encode_octet_string(&inner)].concat())
    };

    // Baseline: with and without the optional public key.
    for der in [
        sec1(Some(CurveId::P256), Some(&sk)),
        sec1(Some(CurveId::P256), None),
    ] {
        let k = EcdsaPrivateKey::from_sec1_der(&der).unwrap();
        assert_eq!(k.public_key().to_sec1(), sk.public_key().to_sec1());
    }
    for inner in [
        sec1(None, None),
        sec1(None, Some(&sk)),
        sec1(Some(CurveId::P256), Some(&sk)),
    ] {
        let k = EcdsaPrivateKey::from_pkcs8_der(&pkcs8(inner)).unwrap();
        assert_eq!(k.public_key().to_sec1(), sk.public_key().to_sec1());
    }

    // A public key belonging to a different scalar: rejected either way.
    let mismatched = sec1(Some(CurveId::P256), Some(&other));
    let refused = |read: Result<EcdsaPrivateKey, Error>, error| {
        assert_eq!(read.err(), Some(error));
    };
    refused(
        EcdsaPrivateKey::from_sec1_der(&mismatched),
        Error::InvalidKey,
    );
    refused(
        EcdsaPrivateKey::from_pkcs8_der(&pkcs8(mismatched.clone())),
        Error::InvalidKey,
    );

    // An inner [0] naming a different curve than the PKCS#8 parameter.
    let wrong_curve = sec1(Some(CurveId::P384), Some(&sk));
    refused(
        EcdsaPrivateKey::from_pkcs8_der(&pkcs8(wrong_curve)),
        Error::Malformed,
    );

    // Trailing data after either structure.
    let mut trailing = sec1(Some(CurveId::P256), Some(&sk));
    trailing.push(0x00);
    let more = Error::Der(crate::der::Error::TrailingData);
    refused(EcdsaPrivateKey::from_sec1_der(&trailing), more);
    let mut trailing8 = pkcs8(sec1(None, None));
    trailing8.extend_from_slice(&[0x00, 0x00]);
    refused(EcdsaPrivateKey::from_pkcs8_der(&trailing8), more);
    // ... and inside the SEC1 structure wrapped by PKCS#8.
    let mut inner_trailing = sec1(None, None);
    inner_trailing.push(0x05);
    refused(
        EcdsaPrivateKey::from_pkcs8_der(&pkcs8(inner_trailing)),
        more,
    );

    // The keys this crate emits still load.
    EcdsaPrivateKey::from_sec1_der(&sk.to_sec1_der()).unwrap();
    EcdsaPrivateKey::from_pkcs8_der(&sk.to_pkcs8_der()).unwrap();
}

/// Each fault in a key file is told as what it is.
#[test]
fn a_refused_key_says_why() {
    use crate::der::{Error as DerError, PemError, encode_bit_string, encode_context, tag};
    use crate::der::{encode_integer, encode_octet_string, encode_sequence};
    let sk = EcdsaPrivateKey::from_bytes(CurveId::P256, &[7]).unwrap();
    let sec1 = EcdsaPrivateKey::from_sec1_pem;
    let pkcs8 = EcdsaPrivateKey::from_pkcs8_pem;
    let other = |found| {
        let found = Some(found);
        Some(Error::Der(PemError::OtherLabel { found }.into()))
    };
    assert_eq!(sec1(&sk.to_pkcs8_pem()).err(), other(PemLabel::PrivateKey));
    assert_eq!(
        pkcs8(&sk.to_sec1_pem()).err(),
        other(PemLabel::EcPrivateKey)
    );
    // What is broken is no sound key of another format.
    let broken = sk.to_sec1_pem().replace("MI", "!!").replace("MH", "!!");
    let base64 = Some(Error::Der(PemError::Base64.into()));
    assert_eq!(pkcs8(&broken).err(), base64);
    assert_eq!(sec1(&broken).err(), base64);

    let key = |scalar: Vec<u8>, rest: &[Vec<u8>]| {
        let head = [encode_integer(&[1]), scalar].concat();
        EcdsaPrivateKey::from_sec1_der(&encode_sequence(&[head, rest.concat()].concat()))
    };
    let scalar = || encode_octet_string(&[7]);
    let curve = || encode_context(0, &CurveId::P256.to_ec_parameters_der());
    let point = |octets: &[u8]| encode_context(1, &encode_bit_string(octets));
    let public = sk.public_key().to_sec1();
    assert!(key(scalar(), &[curve(), point(&public)]).is_ok());
    assert!(key(scalar(), &[curve(), point(&compressed(public.clone()))]).is_ok());

    let tag_of_the_scalar = DerError::UnexpectedTag {
        expected: tag::OCTET_STRING,
        found: tag::INTEGER,
    };
    let refused = key(encode_integer(&[7]), &[curve()]);
    assert_eq!(refused.err(), Some(Error::Der(tag_of_the_scalar)));
    // Sound DER that does not say which curve it is.
    assert_eq!(key(scalar(), &[]).err(), Some(Error::Malformed));
    // Another scalar's point, none at all, one off the curve, and an unknown form.
    let mut off_curve = public.clone();
    off_curve[64] ^= 1;
    let mut hybrid = public.clone();
    hybrid[0] = 6 | (public[64] & 1);
    let mut other_root = compressed(public);
    other_root[0] ^= 1;
    for octets in [&other_root[..], &[], &off_curve, &hybrid] {
        let refused = key(scalar(), &[curve(), point(octets)]);
        assert_eq!(refused.err(), Some(Error::InvalidKey), "{octets:02x?}");
    }
}

/// Interop: load a P-256 PKCS#8 key generated by OpenSSL 3.x, both the
/// plaintext `PRIVATE KEY` form and the PBES2 (PBKDF2 + AES-256-CBC)
/// `ENCRYPTED PRIVATE KEY` form, and confirm both recover the same public
/// key.
#[test]
fn ec_pkcs8_openssl_interop() {
    const PLAIN: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgPWfLPOd/TFwWJTCr\n\
E5f4wo4KaaIPIAZWZMFAqEMjTfKhRANCAAQ2q5yE2IGZsOoMACF7A+349UNU4/bo\n\
HCwXnzad7AT3M3i/cpHzz4hQ5SamPVsiQHh79RPMIhptanrHl+IqHnZW\n\
-----END PRIVATE KEY-----\n";
    // PBES2 with PBKDF2-HMAC-SHA256 (100000 iterations) +
    // AES-256-CBC, generated by `openssl pkcs8 -topk8 -v2 aes-256-cbc
    // -iter 100000` (password "swordfish").
    const ENC: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----\n\
MIH1MGAGCSqGSIb3DQEFDTBTMDIGCSqGSIb3DQEFDDAlBBCY+UTuXFns/MwLo3Ki\n\
xoqQAgMBhqAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEED21Z94FK0DiNUk7\n\
kyKSLr4EgZBQ3Gv8EdxHAbYJW4EQErkkR2BQcDXl94uMRcxb9grTUueECvaCoOJ\n\
FN7ev05ViuIhHs4Nf8urHf8E9mS7xW18RnHM0LqbtkLBpFgOCM7v0JXWsyacSGg\n\
E2aHEj9+RUM5NRAvRB/ggKn1BUHMrJ1RRFpTJHBmL+XV9GJ8KiIeIyiCcogoils\n\
x2dqVh/sT12MnE=\n\
-----END ENCRYPTED PRIVATE KEY-----\n";
    let expected = from_hex_vec(
        "0436ab9c84d88199b0ea0c00217b03edf8f54354e3f6e81c2c179f369dec04f733\
         78bf7291f3cf8850e526a63d5b2240787bf513cc221a6d6a7ac797e22a1e7656",
    );
    let plain = EcdsaPrivateKey::from_pkcs8_pem(PLAIN).unwrap();
    assert_eq!(plain.curve(), CurveId::P256);
    assert_eq!(plain.public_key().to_sec1(), expected);

    let enc = EcdsaPrivateKey::from_pkcs8_pem_encrypted(ENC, b"swordfish").unwrap();
    assert_eq!(enc.public_key().to_sec1(), expected);
    assert!(EcdsaPrivateKey::from_pkcs8_pem_encrypted(ENC, b"bad").is_err());
}

#[test]
fn ec_encrypted_pkcs8_roundtrip() {
    let mut rng = crate::test_util::drbg(b"ec-pbes2", b"nonce");
    let sk = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let params = crate::der::pkcs8::pbes2::Pbes2Params::new(
        crate::der::pkcs8::pbes2::Prf::Sha256,
        10_000,
        crate::der::pkcs8::pbes2::CipherChoice::Aes256Gcm,
        16,
    )
    .unwrap();
    // PEM round-trip.
    let pem = sk
        .to_pkcs8_pem_encrypted(b"swordfish", &params, &mut rng)
        .unwrap();
    assert!(pem.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
    let parsed = EcdsaPrivateKey::from_pkcs8_pem_encrypted(&pem, b"swordfish").unwrap();
    assert_eq!(parsed.public_key().to_sec1(), sk.public_key().to_sec1());
    // Wrong password is rejected.
    assert!(EcdsaPrivateKey::from_pkcs8_pem_encrypted(&pem, b"wrong").is_err());
    // DER round-trip.
    let der = sk
        .to_pkcs8_der_encrypted(b"swordfish", &params, &mut rng)
        .unwrap();
    let parsed_der = EcdsaPrivateKey::from_pkcs8_der_encrypted(&der, b"swordfish").unwrap();
    assert_eq!(parsed_der.public_key().to_sec1(), sk.public_key().to_sec1());
    assert_eq!(
        EcdsaPrivateKey::from_pkcs8_der_encrypted(&der, b"wrong").err(),
        Some(Error::Decryption(
            crate::der::pkcs8::pbes2::Error::Decryption
        ))
    );
}

#[test]
fn both_parties_of_an_agreement_have_the_same_secret() {
    let mut rng = crate::test_util::drbg(b"ecdh", b"n");
    let a = EcdhPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let b = EcdhPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let ab = a.diffie_hellman(&b.public_key()).unwrap();
    let ba = b.diffie_hellman(&a.public_key()).unwrap();
    assert_eq!(ab[..], ba[..]);
}

#[test]
fn a_signature_is_made_again_of_its_halves() {
    // Generate a real signature, then deconstruct/reconstruct via r/s.
    let mut rng = crate::test_util::drbg(b"sig-rs", b"n");
    for curve in [CurveId::P256, CurveId::P384, CurveId::P521] {
        let sk = EcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
        let sig = sk.sign::<Sha256>(b"hello").unwrap();

        // r and s round-trip via from_components.
        let rebuilt =
            EcdsaSignature::from_components(curve, &sig.r_bytes(), &sig.s_bytes()).unwrap();
        assert_eq!(rebuilt, sig);

        // r_bytes/s_bytes concatenate to to_bytes(curve).
        let mut concat = sig.r_bytes();
        concat.extend_from_slice(&sig.s_bytes());
        assert_eq!(concat, sig.to_bytes());

        // Equal only if both halves are.
        let made = |r: &[u8], s: &[u8]| EcdsaSignature::from_components(curve, r, s).unwrap();
        assert_ne!(made(&[1], &sig.s_bytes()), sig);
        assert_ne!(made(&sig.r_bytes(), &[1]), sig);
    }
}

#[test]
fn signature_curve_controls_encoding_and_verification() {
    use crate::der::{encode_integer, encode_sequence};

    let der = encode_sequence(&[encode_integer(&[0x7f; 40]), encode_integer(&[1])].concat());
    assert_eq!(
        EcdsaSignature::from_der(&der, CurveId::P256),
        Err(Error::Verification)
    );
    let sig = EcdsaSignature::from_der(&der, CurveId::P384).unwrap();
    assert_eq!(sig.r_bytes().len(), 48);
    assert_eq!(sig.s_bytes().len(), 48);
    assert_eq!(sig.to_bytes().len(), 96);
    assert_eq!(sig.to_der(), der);

    // Rebind small, canonical integers to another curve. Both orders
    // admit them, so only the curve identity distinguishes the signatures.
    let sk = EcdsaPrivateKey::from_bytes(CurveId::P256, &[1]).unwrap();
    let sig = sk.sign::<Sha256>(b"hello").unwrap();
    let der = sig.to_der();
    assert_eq!(EcdsaSignature::from_der(&der, CurveId::P256).unwrap(), sig);
    let other = EcdsaSignature::from_der(&der, CurveId::P384).unwrap();
    assert_ne!(sig, other);
    assert_eq!(
        sk.public_key().verify::<Sha256>(b"hello", &other),
        Err(Error::Verification)
    );
}

use straumr_test_support::random::splitmix64;

fn rand_bytes(state: &mut u64, len: usize) -> Vec<u8> {
    (0..len).map(|_| splitmix64(state) as u8).collect()
}

/// The P-256 fixed backend behind the runtime-curve API must be
/// indistinguishable from the generic arithmetic they replace: the same
/// public keys, signatures, verification verdicts and shared secrets.
#[test]
fn fixed_backends_match_generic() {
    let curve = CurveId::P256;
    let one = BoxedUint::from_u64(1);
    let n = hex(curve.params().n);
    let mut st = 0x5eed_0000 ^ curve as u64;
    let mut scalars = vec![
        one.clone(),
        BoxedUint::from_u64(2),
        n.sub(&one),
        n.sub(&BoxedUint::from_u64(2)),
        n.shr_bits(1),
    ];
    while scalars.len() < 8 {
        let v = BoxedUint::from_be_bytes(&rand_bytes(&mut st, 32)).reduce(&n);
        if !v.is_zero() {
            scalars.push(v);
        }
    }
    let peer = EcdhPrivateKey::from_bytes(curve, &rand_bytes(&mut st, 32))
        .unwrap()
        .public_key();
    let PointOn::P256(peer_point) = &peer.0 else {
        unreachable!()
    };
    let bytes = |v: &BoxedUint| v.to_be_bytes(33).unwrap();
    // Number by number, and not with the `==` of signatures.
    let limbs = |sig: &Signature<P256Params, 4>| [sig.r(), sig.s()].map(|v| *v.value().as_limbs());
    let halves = |sig: &EcdsaSignature| {
        let SignatureOn::P256(raw) = &sig.0 else {
            unreachable!()
        };
        limbs(raw)
    };
    for d in &scalars {
        let sk = EcdsaPrivateKey::from_bytes(curve, &d.to_be_bytes(32).unwrap()).unwrap();
        let scalar =
            SecretScalar::<P256Params, 4>::from_be_bytes(&d.to_be_bytes(32).unwrap()).unwrap();
        let pk = sk.public_key();
        let point = scalar.public_point(&P256_ENGINE);
        assert_eq!(pk.to_sec1(), point.to_sec1(), "public key");

        let dh = EcdhPrivateKey::from(sk.clone());
        assert_eq!(
            dh.diffie_hellman(&peer).unwrap()[..],
            ecdsa::ecdh(&P256_ENGINE, &scalar, peer_point)[..],
            "ECDH"
        );

        for len in [0usize, 20, 33, 64] {
            let h = rand_bytes(&mut st, len);
            // Raw signature, two nonce hashes.
            let sig = sk.sign_prehash::<Sha256>(&h).unwrap();
            let raw = ecdsa::sign::<Sha256, _, _>(&P256_ENGINE, &scalar, &h).unwrap();
            assert_eq!(halves(&sig), limbs(&raw), "sign len {len}");
            let sig512 = sk.sign_prehash::<Sha512>(&h).unwrap();
            let raw = ecdsa::sign::<Sha512, _, _>(&P256_ENGINE, &scalar, &h).unwrap();
            assert_eq!(halves(&sig512), limbs(&raw), "sign/SHA-512 len {len}");
            // Verification verdicts.
            let r = BoxedUint::from_be_bytes(&sig.r_bytes());
            let s = BoxedUint::from_be_bytes(&sig.s_bytes());
            let made = |r: &BoxedUint, s: &BoxedUint| {
                EcdsaSignature::from_components(curve, &bytes(r), &bytes(s))
            };
            let neg_s = made(&r, &n.sub(&s)).unwrap();
            let mut cases = vec![
                (sig.clone(), h.clone()),
                (neg_s.clone(), h.clone()),
                (sig.clone(), Sha256::digest(&h).to_vec()),
            ];
            let zero = BoxedUint::zero(4);
            for (r, s) in [
                (&r.add(&one), &s),
                (&r, &s.add(&one)),
                (&zero, &s),
                (&r, &zero),
                (&n, &s),
                (&r, &n),
                (&n.sub(&one), &s),
                (&r.add(&n), &s),
            ] {
                let in_range = [r, s].iter().all(|v| !v.is_zero() && v.lt(&n));
                match made(r, s) {
                    Ok(candidate) => {
                        assert!(in_range);
                        cases.push((candidate, h.clone()));
                    }
                    Err(error) => {
                        assert!(!in_range);
                        assert_eq!(error, Error::Verification);
                    }
                }
            }
            for (i, (cand, msg)) in cases.iter().enumerate() {
                let SignatureOn::P256(raw) = &cand.0 else {
                    unreachable!()
                };
                assert_eq!(
                    pk.verify_prehash(msg, cand),
                    ecdsa::verify(&P256_ENGINE, &point, msg, raw),
                    "verify case {i} len {len}"
                );
            }
            assert!(pk.verify_prehash(&h, &sig).is_ok());
            assert!(pk.verify_prehash(&h, &neg_s).is_ok());
        }
    }
}

/// `ct_lt` against `lt`, and `reduce_once` against the long division of
/// `reduce`, for every curve's order and field prime, on the edges of the
/// `[0, 2n)` domain and a random sweep (including operands stored wider
/// than the modulus, as a 64-byte digest is).
#[test]
fn reduce_once_matches_long_division() {
    let mut st = 0xd1ff_u64;
    for_each_engine!(check, &mut st);

    fn check<C: CurveParams<L>, const L: usize>(curve: CurveId, _: &Engine<C, L>, st: &mut u64) {
        let (p, n) = (widen(&C::P), widen(&C::N));
        // Both ECDSA x-coordinate reductions rely on this bound.
        assert!(p.lt(&n.add(&n)), "{curve:?}");
        for m in [n, p] {
            let one = BoxedUint::from_u64(1);
            let two_m = m.add(&m);
            let mut vals = vec![
                BoxedUint::zero(1),
                one.clone(),
                m.sub(&one),
                m.clone(),
                m.add(&one),
                two_m.sub(&one),
                BoxedUint::from_limbs(vec![0; m.limbs() + 3]),
            ];
            for _ in 0..64 {
                let bytes = rand_bytes(st, 8 * m.limbs() + 8);
                vals.push(BoxedUint::from_be_bytes(&bytes).reduce(&two_m));
            }
            for v in &vals {
                assert_eq!(bool::from(v.ct_lt(&m)), v.lt(&m), "{curve:?}");
                assert_eq!(bool::from(m.ct_lt(v)), m.lt(v), "{curve:?}");
                let r = v.reduce_once(&m);
                assert_eq!(r, v.reduce(&m), "{curve:?}");
                assert_eq!(r.limbs(), m.limbs());
                // The stack arithmetic only gets values that fit its width.
                if v.bit_len() <= 64 * L {
                    let reduced = narrow::<L>(v).reduce_once(&narrow(&m));
                    assert_eq!(widen(&reduced), r, "{curve:?}");
                }
            }
        }
    }
}

/// `to_bytes` returns the scalar at the curve's order width, left-padded,
/// and round-trips through `from_bytes` for both types of private key - on
/// every width class (32, 48 and the 66-byte P-521), and for a scalar
/// with leading zero bytes.
#[test]
fn private_scalar_to_bytes_fixed_width() {
    // RFC 6979 A.2.5 P-256 key.
    let d = from_hex_vec("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
    let sk = EcdsaPrivateKey::from_bytes(CurveId::P256, &d).unwrap();
    assert_eq!(sk.to_bytes()[..], d);
    let ek = EcdhPrivateKey::from(sk.clone());
    assert_eq!(ek.to_bytes()[..], d);

    // A small scalar comes back zero-padded to the full order width.
    for (curve, width) in [
        (CurveId::P256, 32),
        (CurveId::P384, 48),
        (CurveId::P521, 66),
    ] {
        let sk = EcdsaPrivateKey::from_bytes(curve, &[0x01, 0x23]).unwrap();
        let b = sk.to_bytes();
        assert_eq!(b.len(), width, "{curve:?}");
        assert!(b[..width - 2].iter().all(|&x| x == 0));
        assert_eq!(&b[width - 2..], &[0x01, 0x23]);
        let ek = EcdhPrivateKey::from_bytes(curve, &b).unwrap();
        assert_eq!(*ek.to_bytes(), *b);

        let mut rng = crate::test_util::drbg(b"to_bytes", b"n");
        let sk = EcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
        let b = sk.to_bytes();
        assert_eq!(b.len(), width);
        let back = EcdsaPrivateKey::from_bytes(curve, &b).unwrap();
        assert_eq!(back.public_key().to_sec1(), sk.public_key().to_sec1());
        let mut rng = crate::test_util::drbg(b"to_bytes-ecdh", b"n");
        let ek = EcdhPrivateKey::try_generate(curve, &mut rng).unwrap();
        let b = ek.to_bytes();
        assert_eq!(b.len(), width);
        let back = EcdhPrivateKey::from_bytes(curve, &b).unwrap();
        assert_eq!(back.public_key().to_sec1(), ek.public_key().to_sec1());
    }
}

/// The scalar `to_bytes` returns is the `privateKey` OCTET STRING of the
/// SEC1 encoding.
#[test]
fn private_scalar_matches_sec1_octets() {
    let mut rng = crate::test_util::drbg(b"to_bytes-sec1", b"n");
    let sk = EcdsaPrivateKey::try_generate(CurveId::P384, &mut rng).unwrap();
    let der = sk.to_sec1_der();
    let d = sk.to_bytes();
    // SEQUENCE { INTEGER 1, OCTET STRING d, ... }: the scalar follows
    // the 30 xx 02 01 01 04 30 header.
    let pos = der.windows(2).position(|w| w == [0x04, 48]).unwrap();
    assert_eq!(&der[pos + 2..pos + 2 + 48], &d[..]);
}

#[test]
fn sec1_version_encoding_errors_keep_the_der_cause() {
    use crate::der::{encode_context, encode_octet_string, encode_sequence, encode_tlv, tag};

    let curve = CurveId::P256;
    let parameters = encode_context(0, &curve.to_ec_parameters_der());
    let scalar = encode_octet_string(&[7; 32]);
    for body in [&[][..], &[0, 1]] {
        let version = encode_tlv(tag::INTEGER, body);
        let sec1 = encode_sequence(&[&version[..], &scalar, &parameters].concat());
        let pkcs8 = crate::der::pkcs8::encode(&key_algorithm(curve), &sec1);
        let cause = Some(Error::Der(crate::der::Error::Malformed));
        assert_eq!(EcdsaPrivateKey::from_sec1_der(&sec1).err(), cause);
        assert_eq!(EcdsaPrivateKey::from_pkcs8_der(&pkcs8).err(), cause);
    }
}

/// The SEC1 and PKCS#8 parsers check the version INTEGERs: SEC1 must be
/// `ecPrivkeyVer1`, PKCS#8 v1 or v2.
#[test]
fn private_key_parsers_check_the_version() {
    let d: Vec<u8> = (1..=32u8).collect();
    let sk = EcdsaPrivateKey::from_bytes(CurveId::P256, &d).unwrap();
    let public = sk.public_key().to_sec1();

    // SEQUENCE { INTEGER version, ... }: the version byte is at offset 4
    // (30 77 02 01 vv).
    let sec1 = sk.to_sec1_der();
    assert_eq!(sec1[2..5], [0x02, 0x01, 0x01]);
    for v in [0u8, 2, 0x7f] {
        let mut bad = sec1.to_vec();
        bad[4] = v;
        assert_eq!(
            EcdsaPrivateKey::from_sec1_der(&bad).err(),
            Some(Error::Malformed),
            "SEC1 version {v}"
        );
    }

    // PKCS#8: 30 81 93 02 01 vv - the version byte is at offset 5.
    let p8 = sk.to_pkcs8_der();
    assert_eq!(p8[3..6], [0x02, 0x01, 0x00]);
    // v2 (OneAsymmetricKey) without a public key in the PKCS#8 structure is the same key.
    let mut v2 = p8.to_vec();
    v2[5] = 1;
    let read = EcdsaPrivateKey::from_pkcs8_der(&v2).unwrap();
    assert_eq!(*read.to_pkcs8_der(), *p8);
    let with_public = |version, point: &[u8]| {
        let mut body = p8[3..].to_vec();
        body[2] = version;
        body.extend(crate::der::encode_tlv(0x81, &[&[0][..], point].concat()));
        crate::der::encode_sequence(&body)
    };
    let wrong = EcdsaPrivateKey::from_bytes(CurveId::P256, &[1])
        .unwrap()
        .public_key()
        .to_sec1();
    assert!(EcdsaPrivateKey::from_pkcs8_der(&with_public(1, &public)).is_ok());
    assert!(EcdsaPrivateKey::from_pkcs8_der(&with_public(0, &public)).is_err());
    assert_eq!(
        EcdsaPrivateKey::from_pkcs8_der(&with_public(1, &wrong)).err(),
        Some(Error::InvalidKey)
    );
    for v in [2u8, 0x7f] {
        let mut bad = p8.to_vec();
        bad[5] = v;
        assert_eq!(
            EcdsaPrivateKey::from_pkcs8_der(&bad).err(),
            Some(Error::Der(crate::der::Error::Malformed)),
            "PKCS#8 version {v}"
        );
    }
    // The inner SEC1 version, at the start of the privateKey OCTET
    // STRING (... 04 79 30 77 02 01 vv).
    let at = p8.len() - sec1.len() + 4;
    assert_eq!(p8[at - 2..=at], [0x02, 0x01, 0x01]);
    let mut bad = p8.to_vec();
    bad[at] = 0;
    assert_eq!(
        EcdsaPrivateKey::from_pkcs8_der(&bad).err(),
        Some(Error::Malformed)
    );
}

#[test]
fn der_signature_components_must_be_nonzero_and_below_the_order() {
    use crate::der::{encode_integer, encode_sequence};

    for &curve in CurveId::ALL {
        let n = hex(curve.params().n);
        let max = n
            .sub(&BoxedUint::from_be_bytes(&[1]))
            .to_be_bytes(curve.order_len())
            .unwrap();
        let der =
            |r: &[u8], s: &[u8]| encode_sequence(&[encode_integer(r), encode_integer(s)].concat());
        assert!(EcdsaSignature::from_der(&der(&max, &max), curve).is_ok());

        for invalid in [&[0][..], &n.to_be_bytes(curve.order_len()).unwrap()] {
            for encoded in [der(invalid, &[1]), der(&[1], invalid)] {
                assert_eq!(
                    EcdsaSignature::from_der(&encoded, curve),
                    Err(Error::Verification)
                );
            }
        }
        let wide = vec![0xff; curve.order_len() + 1];
        for encoded in [der(&wide, &[1]), der(&[1], &wide)] {
            assert_eq!(
                EcdsaSignature::from_der(&encoded, curve),
                Err(Error::Verification)
            );
        }
    }
}

/// The private-key encoders' output is pinned byte for byte (captured
/// before their temporaries were made wipe-on-drop).
#[test]
fn private_key_encodings_are_pinned() {
    let d: Vec<u8> = (1..=32u8).collect();
    let d_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    let sec1_256 = [
        "30770201010420",
        d_hex,
        "a00a06082a8648ce3d030107a14403420004",
        "515c3d6eb9e396b904d3feca7f54fdcd0cc1e997bf375dca515ad0a6c3b4035f",
        "4536be3a50f318fbf9a5475902a221502bef0d57e08c53b2cc0a56f17d9f9354",
    ]
    .concat();
    let p8_256 = [
        "308193020100301306072a8648ce3d020106082a8648ce3d0301070479",
        &sec1_256,
    ]
    .concat();
    let sk = EcdsaPrivateKey::from_bytes(CurveId::P256, &d).unwrap();
    assert_eq!(*sk.to_sec1_der(), from_hex_vec(&sec1_256));
    assert_eq!(*sk.to_pkcs8_der(), from_hex_vec(&p8_256));

    // P-521: the scalar is left-padded to the 66-byte order width.
    let sec1_521 = [
        "3081dc0201010442",
        &"00".repeat(34),
        d_hex,
        "a00706052b81040023a181890381860004",
        "00e0cc20a810bd546bef70c86a146a580bedebc7c26a89674de52eb8c6b95ab2",
        "5e149f3c99a437f91dfaf13d3d82b3aae1f0a2c08d9112c0ef4defb099b87562",
        "b61001fb28728578fbf97491819b8b6b25da2826a352605ed26eb0abfb841165",
        "60177f7887b327dd4d7d8df6f98d50e86e355db3e81ace9ebfba8a3417ee13f9",
        "4c608f67",
    ]
    .concat();
    let p8_521 = [
        "3081f7020100301006072a8648ce3d020106052b810400230481df",
        &sec1_521,
    ]
    .concat();
    let sk = EcdsaPrivateKey::from_bytes(CurveId::P521, &d).unwrap();
    assert_eq!(*sk.to_sec1_der(), from_hex_vec(&sec1_521));
    assert_eq!(*sk.to_pkcs8_der(), from_hex_vec(&p8_521));
    // The PEM bodies are the same bytes.
    assert_eq!(
        crate::der::pem_decode(&sk.to_sec1_pem(), "EC PRIVATE KEY").unwrap(),
        from_hex_vec(&sec1_521)
    );
    assert_eq!(
        crate::der::pem_decode(&sk.to_pkcs8_pem(), "PRIVATE KEY").unwrap(),
        from_hex_vec(&p8_521)
    );
}
