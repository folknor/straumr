#[cfg(test)]
mod tests {
    use super::super::p256::fe_from_hex;
    use crate::ec::{BoxedEcPublicKey, BoxedEcdhPrivateKey, CurveId};
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;

    fn be32(hex: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        fe_from_hex(hex).write_be_bytes(&mut out);
        out
    }

    #[test]
    fn nist_kas_ecc_cdh_p256() {
        // NIST CAVP KAS-ECC-CDH, P-256, first vector.
        let secret = BoxedEcdhPrivateKey::from_bytes(
            CurveId::P256,
            &be32("7d7dc5f71eb29ddaf80d6214632eeae03d9058af1fb6d22ed80badb62bc1a534"),
        )
        .unwrap();

        let mut sec1 = [0u8; 65];
        sec1[0] = 0x04;
        sec1[1..33].copy_from_slice(&be32(
            "700c48f77f56584c5cc632ca65640db91b6bacce3a4df6b42ce7cc838833d287",
        ));
        sec1[33..65].copy_from_slice(&be32(
            "db71e509e3fd9b060ddb20ba5c51dcc5948d46fbf640dfe0441782cab85fa4ac",
        ));
        let peer = BoxedEcPublicKey::from_sec1(CurveId::P256, &sec1).unwrap();

        let z = secret.diffie_hellman(&peer).unwrap();
        assert_eq!(
            z[..],
            be32("46fc62106420ff012e54a434fbdd2d25ccc5852060561e68040dd7778997bd7b")
        );
    }

    #[test]
    fn rejects_peer_on_a_different_curve() {
        let local = BoxedEcdhPrivateKey::from_bytes(CurveId::P256, &[1]).unwrap();
        let peer = BoxedEcdhPrivateKey::from_bytes(CurveId::P384, &[1])
            .unwrap()
            .public_key();
        assert_eq!(
            local.diffie_hellman(&peer).unwrap_err(),
            crate::ec::Error::InvalidInput
        );
    }

    #[test]
    fn alice_bob_agree() {
        let mut rng = HmacDrbg::<Sha256>::fixed(b"ecdh-agree", b"nonce", &[]);
        let alice = crate::ec::BoxedEcdhPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let bob = crate::ec::BoxedEcdhPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();

        let a_shared = alice.diffie_hellman(&bob.public_key()).unwrap();
        let b_shared = bob.diffie_hellman(&alice.public_key()).unwrap();
        assert_eq!(a_shared[..], b_shared[..]);
        assert_ne!(a_shared[..], [0u8; 32]);
    }
    /// `to_bytes` is the inverse of `from_bytes` (NIST KAS-ECC-CDH P-256 key
    /// and a generated one), matching the ECDSA key's encoding of the same
    /// scalar.
    #[test]
    fn to_bytes_roundtrip() {
        let d = be32("7d7dc5f71eb29ddaf80d6214632eeae03d9058af1fb6d22ed80badb62bc1a534");
        let k = crate::ec::BoxedEcdhPrivateKey::from_bytes(CurveId::P256, &d).unwrap();
        assert_eq!(*k.to_bytes(), d);
        assert_eq!(
            *crate::ec::BoxedEcdsaPrivateKey::from_bytes(CurveId::P256, &d)
                .unwrap()
                .to_bytes(),
            *k.to_bytes()
        );
        let mut rng = HmacDrbg::<Sha256>::fixed(b"ecdh-to-bytes", b"n", &[]);
        let k = crate::ec::BoxedEcdhPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let back =
            crate::ec::BoxedEcdhPrivateKey::from_bytes(CurveId::P256, &k.to_bytes()).unwrap();
        assert_eq!(back.public_key().to_sec1(), k.public_key().to_sec1());
    }
}
