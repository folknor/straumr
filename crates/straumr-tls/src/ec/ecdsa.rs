//! ECDSA over NIST P-256, with RFC 6979 deterministic nonces.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

use super::p256::Fe;
use crate::ct::ConstantTimeLess;
use crate::hash::{Digest, Hmac};
use crate::zeroize::Zeroize;

/// Interprets the leftmost 256 bits of `hash` as an integer (RFC 6979
/// `bits2int` for a 256-bit group).
///
pub(super) fn bits2int(hash: &[u8]) -> Fe {
    if hash.len() >= 32 {
        Fe::from_be_bytes(&hash[..32])
    } else {
        Fe::from_be_bytes(hash)
    }
}

/// Returns true iff `1 <= v < n`. The two [`Choice`]s are combined with a
/// non-short-circuiting `&` so a secret `v` (private-key import) does not
/// shape the timing of a rejection.
pub(super) fn in_range(v: &Fe, n: &Fe) -> bool {
    // Public in every caller: a key-import verdict the caller sees as
    // `Ok`/`Err`, or an RFC 6979 / FIPS 186-5 A.4.2 rejection-sampling
    // decision whose only observable is the (public) retry count.
    (!v.is_zero() & v.ct_lt(n)).declassify()
}

/// RFC 6979 deterministic nonce generation for a 256-bit group of order `n`,
/// using HMAC-`D`.
pub(super) fn generate_k<D: Digest>(d: &Fe, hash: &[u8], n: &Fe) -> Fe {
    let mut d_oct = [0u8; 32];
    d.write_be_bytes(&mut d_oct);
    // bits2octets(hash) = (bits2int(hash) mod n), 32 bytes.
    let mut h_oct = [0u8; 32];
    bits2int(hash).reduce_once(n).write_be_bytes(&mut h_oct);

    let mut v = D::zeroed_output();
    for b in v.as_mut() {
        *b = 0x01;
    }
    let mut k = D::zeroed_output(); // all zero

    // K = HMAC_K(V || 0x00 || int2octets(d) || bits2octets(h)); V = HMAC_K(V)
    for &sep in &[0x00u8, 0x01u8] {
        let mut mac = Hmac::<D>::new(k.as_ref());
        mac.update(v.as_ref());
        mac.update(&[sep]);
        mac.update(&d_oct);
        mac.update(&h_oct);
        k = mac.finalize();
        v = Hmac::<D>::mac(k.as_ref(), v.as_ref());
    }

    let candidate = loop {
        // T = leftmost 256 bits of successive HMAC blocks.
        let mut t = [0u8; 32];
        let mut filled = 0;
        while filled < 32 {
            v = Hmac::<D>::mac(k.as_ref(), v.as_ref());
            let block = v.as_ref();
            let take = (32 - filled).min(block.len());
            t[filled..filled + take].copy_from_slice(&block[..take]);
            filled += take;
        }
        let candidate = bits2int(&t);
        t.zeroize();
        if in_range(&candidate, n) {
            break candidate;
        }
        let mut mac = Hmac::<D>::new(k.as_ref());
        mac.update(v.as_ref());
        mac.update(&[0x00]);
        k = mac.finalize();
        v = Hmac::<D>::mac(k.as_ref(), v.as_ref());
    };

    // `d_oct` is a verbatim copy of the long-term private scalar and the
    // HMAC-DRBG state (`k`, `v`) reproduces the nonce; wipe all of it before
    // the frame is released.
    d_oct.zeroize();
    h_oct.zeroize();
    k.as_mut().zeroize();
    v.as_mut().zeroize();
    candidate
}

#[cfg(test)]
mod tests {
    use crate::bignum::BoxedUint;
    use crate::ec::{
        BoxedEcdsaPrivateKey, BoxedEcdsaPublicKey, BoxedEcdsaSignature as Signature, CurveId,
        Error,
        p256::{P256, fe_from_hex},
    };
    const CURVE: CurveId = CurveId::P256;
    fn signature(r: Fe, s: Fe) -> Signature {
        let mut bytes = [0; 32];
        let mut boxed = |x: Fe| {
            x.write_be_bytes(&mut bytes);
            BoxedUint::from_be_bytes(&bytes)
        };
        Signature::from_components(CURVE, boxed(r), boxed(s)).unwrap()
    }
    fn components(sig: &Signature) -> (Fe, Fe) {
        (
            Fe::from_be_bytes(&sig.r_bytes()),
            Fe::from_be_bytes(&sig.s_bytes()),
        )
    }
    use super::*;
    use crate::ct::ConstantTimeEq;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;

    // RFC 6979 Appendix A.2.5 - P-256, SHA-256.
    const RFC6979_X: &str = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721";
    const RFC6979_UX: &str = "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6";
    const RFC6979_UY: &str = "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299";

    fn priv_key() -> BoxedEcdsaPrivateKey {
        let mut b = [0u8; 32];
        fe_from_hex(RFC6979_X).write_be_bytes(&mut b);
        BoxedEcdsaPrivateKey::from_bytes(CURVE, &b).unwrap()
    }

    #[test]
    fn rfc6979_public_key() {
        let pk = priv_key().public_key();
        assert_eq!(
            Fe::from_be_bytes(&pk.to_sec1()[1..33]),
            fe_from_hex(RFC6979_UX)
        );
        assert_eq!(
            Fe::from_be_bytes(&pk.to_sec1()[33..]),
            fe_from_hex(RFC6979_UY)
        );
    }

    #[test]
    fn rfc6979_sample_signature() {
        // "sample" / SHA-256 known answer.
        let sig = priv_key().sign::<Sha256>(b"sample").unwrap();
        assert_eq!(
            components(&sig).0,
            fe_from_hex("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716")
        );
        assert_eq!(
            components(&sig).1,
            fe_from_hex("f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8")
        );
    }

    #[test]
    fn sign_prehash_matches_message() {
        use crate::hash::Digest;
        // sign_prehash::<Sha256>(SHA256("sample")) reproduces the RFC 6979
        // vector and equals sign::<Sha256>("sample"); verify_prehash agrees.
        let sk = priv_key();
        let by_msg = sk.sign::<Sha256>(b"sample").unwrap();
        let by_hash = sk
            .sign_prehash::<Sha256>(Sha256::digest(b"sample").as_ref())
            .unwrap();
        assert_eq!(by_msg, by_hash);
        assert_eq!(
            components(&by_hash).0,
            fe_from_hex("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716")
        );
        let pk = sk.public_key();
        pk.verify_prehash(Sha256::digest(b"sample").as_ref(), &by_msg)
            .unwrap();
        assert!(
            pk.verify_prehash(Sha256::digest(b"other").as_ref(), &by_msg)
                .is_err()
        );
    }

    #[test]
    fn rfc6979_test_signature() {
        // "test" / SHA-256 known answer.
        let sig = priv_key().sign::<Sha256>(b"test").unwrap();
        assert_eq!(
            components(&sig).0,
            fe_from_hex("f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367")
        );
        assert_eq!(
            components(&sig).1,
            fe_from_hex("019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083")
        );
    }

    /// RFC 6979 A.2.5 with SHA-512: the digest (512 bits) is wider than the
    /// order (256 bits), so both `bits2int` truncation and the HMAC-SHA-512
    /// DRBG (64-byte `V`, truncated to 32 bytes per candidate) are on the
    /// path - neither is covered by the SHA-256 vectors.
    #[test]
    fn rfc6979_sha512_vectors() {
        use crate::hash::Sha512;
        let sk = priv_key();
        let pk = sk.public_key();
        for (msg, r, s) in [
            (
                &b"sample"[..],
                "8496a60b5e9b47c825488827e0495b0e3fa109ec4568fd3f8d1097678eb97f00",
                "2362ab1adbe2b8adf9cb9edab740ea6049c028114f2460f96554f61fae3302fe",
            ),
            (
                &b"test"[..],
                "461d93f31b6540894788fd206c07cfa0cc35f46fa3c91816fff1040ad1581a04",
                "39af9f15de0db8d97e72719c74820d304ce5226e32dedae67519e840d1194e55",
            ),
        ] {
            let sig = sk.sign::<Sha512>(msg).unwrap();
            assert_eq!(components(&sig).0, fe_from_hex(r), "r mismatch for {msg:?}");
            assert_eq!(components(&sig).1, fe_from_hex(s), "s mismatch for {msg:?}");
            pk.verify::<Sha512>(msg, &sig).unwrap();
        }
    }

    #[test]
    fn verify_known_signature_and_negatives() {
        let pk = priv_key().public_key();
        let sig = priv_key().sign::<Sha256>(b"sample").unwrap();
        pk.verify::<Sha256>(b"sample", &sig).unwrap();
        // Wrong message.
        assert!(pk.verify::<Sha256>(b"Sample", &sig).is_err());
        // Tampered signature.
        let mut raw = sig.to_bytes();
        raw[0] ^= 1;
        assert!(
            pk.verify::<Sha256>(
                b"sample",
                &signature(Fe::from_be_bytes(&raw[..32]), Fe::from_be_bytes(&raw[32..]))
            )
            .is_err()
        );
    }

    #[test]
    fn der_signature_roundtrip() {
        let sig = priv_key().sign::<Sha256>(b"sample").unwrap();
        let der = sig.to_der();
        assert_eq!(der[0], 0x30); // SEQUENCE
        assert_eq!(Signature::from_der(&der, CURVE).unwrap(), sig);
        // A DER-decoded signature still verifies.
        let pk = priv_key().public_key();
        pk.verify::<Sha256>(b"sample", &Signature::from_der(&der, CURVE).unwrap())
            .unwrap();
        // Garbage DER is rejected.
        assert!(Signature::from_der(&[0x30, 0x00], CURVE).is_err());
    }

    #[test]
    fn generated_key_roundtrip() {
        let mut rng = HmacDrbg::<Sha256>::new(b"ecdsa-keygen", b"nonce", &[]);
        let sk = BoxedEcdsaPrivateKey::try_generate(CURVE, &mut rng).unwrap();
        let pk = sk.public_key();

        // SEC1 public-key round-trip (validates on-curve check too).
        let sec1 = pk.to_sec1();
        assert_eq!(
            BoxedEcdsaPublicKey::from_sec1(CURVE, &sec1)
                .unwrap()
                .to_sec1(),
            sec1
        );

        let sig = sk.sign::<Sha256>(b"hello ecdsa").unwrap();
        pk.verify::<Sha256>(b"hello ecdsa", &sig).unwrap();
    }

    #[test]
    fn rejects_off_curve_point() {
        let mut sec1 = priv_key().public_key().to_sec1();
        sec1[64] ^= 1; // perturb Y
        assert_eq!(
            BoxedEcdsaPublicKey::from_sec1(CURVE, &sec1).unwrap_err(),
            Error::InvalidInput
        );
    }

    /// Reference verification over the constant-time scalar-multiplication
    /// paths (`mul_generator` + `scalar_mul`) - the exact computation
    /// `verify_prehash` performed before the variable-time double-scalar
    /// path was introduced.
    fn verify_ct_reference(pk: &BoxedEcdsaPublicKey, prehash: &[u8], sig: &Signature) -> bool {
        let curve = P256::new();
        let n = P256::order();
        let fq = P256::order_modulus();
        let (r, s) = components(sig);
        if !in_range(&r, &n) || !in_range(&s, &n) {
            return false;
        }
        let z = bits2int(prehash).reduce_once(&n);
        let w = fq.inv_prime(&s);
        let u1 = fq.mul_mod(&z, &w);
        let u2 = fq.mul_mod(&r, &w);
        let bytes = pk.to_sec1();
        let point = curve.lift_affine(
            &Fe::from_be_bytes(&bytes[1..33]),
            &Fe::from_be_bytes(&bytes[33..]),
        );
        let sum = curve.point_add(&curve.mul_generator(&u1), &curve.scalar_mul(&u2, &point));
        match curve.to_affine(&sum) {
            Some((vx, _)) => bool::from(vx.reduce_once(&n).ct_eq(&r)),
            None => false,
        }
    }

    /// The variable-time verify path must accept exactly what the
    /// constant-time path accepts: differential over many random
    /// sign/verify pairs, plus corrupted signatures (bit-flipped r, s and
    /// digest, swapped halves, and the n−s malleability twin, which both
    /// paths accept by ECDSA's definition).
    #[test]
    fn vartime_verify_matches_constant_time_path() {
        use crate::hash::Digest;
        let mut rng = HmacDrbg::<Sha256>::new(b"ecdsa-vartime-diff", b"nonce", &[]);
        for i in 0..48u32 {
            let sk = BoxedEcdsaPrivateKey::try_generate(CURVE, &mut rng).unwrap();
            let pk = sk.public_key();
            let msg = [i as u8, (i >> 8) as u8, 0xA5, 0x5A];
            let digest = Sha256::digest(&msg);
            let sig = sk.sign_prehash::<Sha256>(digest.as_ref()).unwrap();

            let agree = |sig: &Signature, digest: &[u8]| {
                let vt = pk.verify_prehash(digest, sig).is_ok();
                let ct = verify_ct_reference(&pk, digest, sig);
                assert_eq!(vt, ct, "vartime/ct verdict mismatch (iteration {i})");
                vt
            };

            // Valid signature: both accept.
            assert!(agree(&sig, digest.as_ref()));
            // Malleability twin (r, n − s): both accept.
            let (r, s) = components(&sig);
            assert!(agree(
                &signature(r, P256::order().wrapping_sub(&s)),
                &digest
            ));
            assert!(!agree(&signature(r.wrapping_add(&Fe::ONE), s), &digest));
            assert!(!agree(&signature(r, s.wrapping_add(&Fe::ONE)), &digest));
            let mut bad_digest = [0u8; 32];
            bad_digest.copy_from_slice(digest.as_ref());
            bad_digest[i as usize % 32] ^= 1 << (i % 8);
            assert!(!agree(&sig, &bad_digest));
            let swapped = signature(s, r);
            assert!(!agree(&swapped, digest.as_ref()));
        }
    }

    #[test]
    fn signature_r_s_accessors_roundtrip() {
        let mut rng = HmacDrbg::<Sha256>::new(b"ecdsa-rs", b"nonce", &[]);
        let sk = BoxedEcdsaPrivateKey::try_generate(CURVE, &mut rng).unwrap();
        let sig = sk.sign::<Sha256>(b"hello").unwrap();

        let r = sig.r_bytes();
        let s = sig.s_bytes();
        let rebuilt = Signature::from_components(
            CURVE,
            BoxedUint::from_be_bytes(&r),
            BoxedUint::from_be_bytes(&s),
        )
        .unwrap();
        assert_eq!(rebuilt, sig);

        // r_bytes ‖ s_bytes equals to_bytes().
        let mut concat = [0u8; 64];
        concat[..32].copy_from_slice(&r);
        concat[32..].copy_from_slice(&s);
        assert_eq!(concat.as_slice(), sig.to_bytes());
    }
}
