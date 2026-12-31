// The tests run on the embedded test keys, parsed from PEM fixtures.
mod tests {
    use crate::hash::{Digest, Sha256, Sha384};
    use crate::rsa::Pkcs1Digest;
    use crate::test_util::rsa_test_key_a;
    use alloc::vec::Vec;

    #[test]
    fn sign_verify_roundtrip() {
        let key = rsa_test_key_a();
        let pk = key.public_key();

        let msg = b"sign me";
        let sig = key.sign_pkcs1v15::<Sha256>(msg).unwrap();
        assert_eq!(sig.len(), 256);
        assert!(
            pk.verify_pkcs1v15::<Sha256>(msg, crate::signature::Signature(&sig))
                .is_ok()
        );

        // Wrong message fails.
        assert_eq!(
            pk.verify_pkcs1v15::<Sha256>(b"other", crate::signature::Signature(&sig)),
            Err(crate::rsa::VerifyError::Verification)
        );
        // Tampered signature fails.
        let mut bad = sig.clone();
        bad[40] ^= 1;
        assert_eq!(
            pk.verify_pkcs1v15::<Sha256>(msg, crate::signature::Signature(&bad)),
            Err(crate::rsa::VerifyError::Verification)
        );
        // Wrong hash algorithm fails (different DigestInfo).
        assert_eq!(
            pk.verify_pkcs1v15::<Sha384>(msg, crate::signature::Signature(&sig)),
            Err(crate::rsa::VerifyError::Verification)
        );
    }

    /// RFC 8017 §8.2.2 step 4 requires comparing the *whole* encoded message
    /// `EM' = 0x00 ‖ 0x01 ‖ PS ‖ 0x00 ‖ T` against the recovered one. A
    /// verifier that instead parses `EM` - skips the `0xFF` run, finds the
    /// `0x00`, then only checks that `T` follows - accepts encodings with a
    /// short `PS` and trailing garbage after `T`, which is exactly what makes
    /// the Bleichenbacher `e = 3` cube-root forgery (2006) and its `DigestInfo`
    /// parameter variants (CVE-2006-4339 and successors) work. This pins the
    /// strict behaviour: every malformed `EM` below is signed with the real
    /// private key (so the signature is a perfectly valid RSA representative
    /// of that `EM`) and must still be refused, while a canonical `EM`
    /// assembled the same way is accepted.
    #[test]
    fn pkcs1v15_verify_rejects_malformed_encodings() {
        let key = rsa_test_key_a();
        let pk = key.public_key();
        let msg = b"strict EMSA-PKCS1-v1_5 comparison";
        let k = 256usize;
        let t: Vec<u8> = [
            <Sha256 as Pkcs1Digest>::DIGEST_INFO_PREFIX,
            Sha256::digest(msg).as_ref(),
        ]
        .concat();
        let ps_len = k - t.len() - 3;

        // Signs an arbitrary `k`-octet encoded message with the private key.
        let sign_em = |em: &[u8]| -> Vec<u8> {
            assert_eq!(em.len(), k);
            assert_eq!(em[0], 0x00, "EM must be < n");
            crate::rsa::fixtures::raw_private(&[0x5a; 16], &key, em).unwrap()
        };

        // Canonical: 00 01 FF...FF 00 T - must verify (proves the harness).
        let canonical = [&[0x00, 0x01][..], &alloc::vec![0xffu8; ps_len], &[0x00], &t].concat();
        pk.verify_pkcs1v15::<Sha256>(msg, crate::signature::Signature(&sign_em(&canonical)))
            .unwrap();

        let garbage = alloc::vec![0x42u8; ps_len - 8];
        let malformed: [(&str, Vec<u8>); 5] = [
            (
                "short PS + trailing garbage after T (Bleichenbacher '06 shape)",
                [&[0x00, 0x01][..], &[0xff; 8], &[0x00], &t, &garbage].concat(),
            ),
            (
                "T followed by a single trailing octet",
                [
                    &[0x00, 0x01][..],
                    &alloc::vec![0xffu8; ps_len - 1],
                    &[0x00],
                    &t,
                    &[0x00],
                ]
                .concat(),
            ),
            ("non-0xFF octet inside PS", {
                let mut em = canonical.clone();
                em[2 + ps_len / 2] = 0xfe;
                em
            }),
            ("block type 0x02 instead of 0x01", {
                let mut em = canonical.clone();
                em[1] = 0x02;
                em
            }),
            (
                "PS shorter than 8 octets padded with zeros before T",
                [
                    &[0x00, 0x01][..],
                    &[0xff; 7],
                    &[0x00],
                    &alloc::vec![0u8; ps_len - 7],
                    &t,
                ]
                .concat(),
            ),
        ];
        for (what, em) in &malformed {
            assert_eq!(em.len(), k, "{what}");
            assert_eq!(
                pk.verify_pkcs1v15::<Sha256>(msg, crate::signature::Signature(&sign_em(em))),
                Err(crate::rsa::VerifyError::Verification),
                "{what} must be rejected"
            );
        }
    }

    /// The source is asked for the salt of the blinding, and not at all if the modulus has no
    /// room for the encoding.
    #[test]
    fn signing_asks_its_source_only_if_there_is_room() {
        use crate::hash::Sha512;
        use crate::rng::{CryptoRng, RngCore, RngError};
        struct Fails(Vec<usize>);
        impl RngCore for Fails {
            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
                self.0.push(dest.len());
                Err(RngError::Entropy(straumr_base::entropy::EntropyError::Os(
                    5,
                )))
            }
        }
        impl CryptoRng for Fails {}

        let mut rng = crate::test_util::drbg(b"pkcs1-room", b"nonce");
        let e = crate::bignum::BoxedUint::from_u64(65537);
        let key = crate::rsa::fixtures::generate_fixture(512, e, &mut rng).unwrap();
        let mut source = Fails(Vec::new());
        let signed = key.sign_pkcs1v15_with_rng::<Sha512, _>(b"m", &mut source);
        assert!(
            alloc::format!("{}", signed.as_ref().unwrap_err()).contains("PKCS#1 v1.5 encoding")
        );
        assert_eq!(
            (signed, &source.0[..]),
            (
                Err(crate::rsa::SignError::Pkcs1Capacity {
                    available: 64,
                    required: 94
                }),
                &[][..]
            )
        );
        let signed = key.sign_pkcs1v15_with_rng::<Sha256, _>(b"m", &mut source);
        let failed = Err(crate::rsa::SignError::Entropy(RngError::Entropy(
            straumr_base::entropy::EntropyError::Os(5),
        )));
        assert_eq!((signed, &source.0[..]), (failed, &[16][..]));
    }
}
