use crate::ec::{
    Curve, CurveId, CurveMismatch, EcPublicKey, EcdhPrivateKey, EcdhPublicKey, EcdsaPrivateKey,
    Error, P256, P384, P521, agreement::on_named_curve,
};
use straumr_test_support::from_hex;

#[test]
fn nist_kas_ecc_cdh_p256() {
    // NIST CAVP KAS-ECC-CDH, P-256, first vector.
    let secret = EcdhPrivateKey::<P256>::from_bytes(&from_hex::<32>(
        "7d7dc5f71eb29ddaf80d6214632eeae03d9058af1fb6d22ed80badb62bc1a534",
    ))
    .unwrap();

    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..33].copy_from_slice(&from_hex::<32>(
        "700c48f77f56584c5cc632ca65640db91b6bacce3a4df6b42ce7cc838833d287",
    ));
    sec1[33..65].copy_from_slice(&from_hex::<32>(
        "db71e509e3fd9b060ddb20ba5c51dcc5948d46fbf640dfe0441782cab85fa4ac",
    ));
    let peer = EcdhPublicKey::<P256>::from_uncompressed_sec1(&sec1).unwrap();

    let z = secret.diffie_hellman(&peer);
    assert_eq!(
        z[..],
        from_hex::<32>("46fc62106420ff012e54a434fbdd2d25ccc5852060561e68040dd7778997bd7b")
    );
}

/// A key whose curve was read becomes one of that curve alone.
#[test]
fn a_public_key_is_taken_for_its_own_curve() {
    for &id in CurveId::ALL {
        let key = EcdsaPrivateKey::from_bytes(id, &[1]).unwrap().public_key();
        fn taken<C: Curve>(key: &EcPublicKey) -> Result<alloc::vec::Vec<u8>, CurveMismatch> {
            let typed = EcdhPublicKey::<C>::try_from(key)?;
            assert_eq!(EcPublicKey::from(typed.clone()).curve(), C::ID);
            assert_eq!(EcPublicKey::from(typed.clone()).to_sec1(), key.to_sec1());
            Ok(typed.to_sec1())
        }
        let results = [
            (CurveId::P256, taken::<P256>(&key)),
            (CurveId::P384, taken::<P384>(&key)),
            (CurveId::P521, taken::<P521>(&key)),
        ];
        for (wanted, result) in results {
            let expected = if wanted == id {
                Ok(key.to_sec1())
            } else {
                Err(CurveMismatch)
            };
            assert_eq!(result, expected, "{id:?} {wanted:?}");
        }
    }
}

/// The share of a peer is refused by its length, then its form, then its coordinates.
#[test]
fn a_share_is_an_uncompressed_point_of_the_curve() {
    fn check<C: Curve>() {
        let ours = EcdhPrivateKey::<C>::from_bytes(&[7]).unwrap();
        let share = ours.public_key().to_sec1();
        let read = |bytes: &[u8]| EcdhPublicKey::<C>::from_uncompressed_sec1(bytes);
        assert_eq!(read(&share).unwrap().to_sec1(), share);
        let long = [&share[..], &[0]].concat();
        let short = &share[..share.len() - 1];
        for bytes in [&[][..], short, &long, &share[..=C::ID.field_len()]] {
            assert_eq!(read(bytes).err(), Some(Error::PointLength), "{:?}", C::ID);
        }
        for form in [0, 2, 3, 6, 7] {
            let mut other = share.clone();
            other[0] = form;
            assert_eq!(read(&other).err(), Some(Error::PointTag), "{:?}", C::ID);
        }
        let mut off_curve = share.clone();
        *off_curve.last_mut().unwrap() ^= 1;
        assert_eq!(read(&off_curve).err(), Some(Error::InvalidPoint));
    }
    for &id in CurveId::ALL {
        on_named_curve!(id, C => check::<C>());
    }
}

/// On every curve, as wide as its field.
#[test]
fn alice_bob_agree() {
    for &id in CurveId::ALL {
        let mut rng = crate::test_util::drbg(b"ecdh-agree", b"nonce");
        on_named_curve!(id, C => {
            let alice = EcdhPrivateKey::<C>::try_generate(&mut rng).unwrap();
            let bob = EcdhPrivateKey::<C>::try_generate(&mut rng).unwrap();
            let a_shared = alice.diffie_hellman(&bob.public_key());
            let b_shared = bob.clone().diffie_hellman(&alice.public_key());
            assert_eq!(a_shared[..], b_shared[..]);
            assert!(a_shared.iter().any(|&octet| octet != 0));
            assert_eq!(a_shared.len(), id.field_len());
        });
    }
}

/// `to_bytes` is the inverse of `from_bytes` (NIST KAS-ECC-CDH P-256 key
/// and a generated one), matching the ECDSA key's encoding of the same
/// scalar.
#[test]
fn to_bytes_roundtrip() {
    let d = from_hex::<32>("7d7dc5f71eb29ddaf80d6214632eeae03d9058af1fb6d22ed80badb62bc1a534");
    let k = EcdhPrivateKey::<P256>::from_bytes(&d).unwrap();
    assert_eq!(*k.to_bytes(), d);
    assert_eq!(
        *EcdsaPrivateKey::from_bytes(CurveId::P256, &d)
            .unwrap()
            .to_bytes(),
        *k.to_bytes()
    );
    let mut rng = crate::test_util::drbg(b"ecdh-to-bytes", b"n");
    let k = EcdhPrivateKey::<P256>::try_generate(&mut rng).unwrap();
    let back = EcdhPrivateKey::<P256>::from_bytes(&k.to_bytes()).unwrap();
    assert_eq!(back.public_key().to_sec1(), k.public_key().to_sec1());
}
