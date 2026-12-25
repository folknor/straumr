//! Stack arithmetic shared by ECDSA and ECDH. The key boundary supplies a
//! single backend, including the scalar field, for the entire operation.

use super::{
    Error,
    curves::{P256_ENGINE, P256Params},
    p256::{Fe, P256},
    weierstrass::{self, CurveParams, Engine, narrow, widen},
};
use crate::bignum::{BoxedUint, Uint};
use crate::ct::{ConstantTimeEq, ConstantTimeLess};
use crate::hash::Digest;
use crate::zeroize::{Zeroize, Zeroizing};
use alloc::vec::Vec;

/// All supported curves use the same integer width for coordinates and
/// scalars. Projective points are local to each backend.
pub(super) trait CurveArith<const L: usize> {
    type Params: CurveParams<L>;
    fn codec(&self) -> &Engine<Self::Params, L>;
    fn inverse(&self, k: &Uint<L>) -> Uint<L>;
    fn product(&self, a: &Uint<L>, b: &Uint<L>) -> Uint<L>;
    fn generator_mul(&self, k: &Uint<L>) -> Option<(Uint<L>, Uint<L>)>;
    fn point_mul(&self, k: &Uint<L>, x: &Uint<L>, y: &Uint<L>) -> Option<(Uint<L>, Uint<L>)>;
    /// Public verification inputs only.
    fn double_mul_x_eq_vartime(
        &self,
        u: &Uint<L>,
        v: &Uint<L>,
        x: &Uint<L>,
        y: &Uint<L>,
        r: &Uint<L>,
    ) -> bool;
    fn order(&self) -> BoxedUint {
        widen(&Self::Params::N)
    }
}

impl<C: CurveParams<L>, const L: usize> CurveArith<L> for Engine<C, L> {
    type Params = C;
    fn codec(&self) -> &Self {
        self
    }
    fn inverse(&self, k: &Uint<L>) -> Uint<L> {
        self.invert_mod_n(k)
    }
    fn product(&self, a: &Uint<L>, b: &Uint<L>) -> Uint<L> {
        self.mul_mod_n(a, b)
    }
    fn generator_mul(&self, k: &Uint<L>) -> Option<(Uint<L>, Uint<L>)> {
        self.to_affine(&Zeroizing::new(self.mul_generator(k)))
    }
    fn point_mul(&self, k: &Uint<L>, x: &Uint<L>, y: &Uint<L>) -> Option<(Uint<L>, Uint<L>)> {
        self.to_affine(&Zeroizing::new(self.scalar_mul(k, &self.lift_affine(x, y))))
    }
    fn double_mul_x_eq_vartime(
        &self,
        u: &Uint<L>,
        v: &Uint<L>,
        x: &Uint<L>,
        y: &Uint<L>,
        r: &Uint<L>,
    ) -> bool {
        self.affine_x_eq_mod_n(&self.mul_double_vartime(u, v, &self.lift_affine(x, y)), r)
    }
}

impl CurveArith<4> for P256 {
    type Params = P256Params;
    fn codec(&self) -> &Engine<P256Params, 4> {
        &P256_ENGINE
    }
    fn inverse(&self, k: &Fe) -> Fe {
        Self::invert_scalar(k)
    }
    fn product(&self, a: &Fe, b: &Fe) -> Fe {
        Self::order_modulus().mul_mod(a, b)
    }
    fn generator_mul(&self, k: &Fe) -> Option<(Fe, Fe)> {
        self.to_affine(&Zeroizing::new(self.mul_generator(k)))
    }
    fn point_mul(&self, k: &Fe, x: &Fe, y: &Fe) -> Option<(Fe, Fe)> {
        self.to_affine(&Zeroizing::new(self.scalar_mul(k, &self.lift_affine(x, y))))
    }
    fn double_mul_x_eq_vartime(&self, u: &Fe, v: &Fe, x: &Fe, y: &Fe, r: &Fe) -> bool {
        self.to_affine(&self.mul_double_vartime(u, v, &self.lift_affine(x, y)))
            .is_some_and(|(vx, _)| vx.reduce_once(&Self::order()).ct_eq(r).declassify())
    }
}

pub(super) fn decode<const L: usize, C: CurveArith<L>>(
    c: &C,
    bytes: &[u8],
) -> Result<(BoxedUint, BoxedUint), Error> {
    let len = C::Params::P_BITS.div_ceil(8);
    let engine = c.codec();
    let (x, y) = match bytes {
        [tag @ (2 | 3), x @ ..] if x.len() == len => engine
            .decompress(&Uint::from_be_bytes(x), *tag == 3)
            .ok_or(Error::InvalidInput)?,
        [4, xy @ ..] if xy.len() == 2 * len => {
            let x = Uint::from_be_bytes(&xy[..len]);
            let y = Uint::from_be_bytes(&xy[len..]);
            if !engine.is_on_curve(&x, &y) {
                return Err(Error::InvalidInput);
            }
            (x, y)
        }
        _ => return Err(Error::Malformed),
    };
    Ok((widen(&x), widen(&y)))
}

// RFC 6979 bits2int. P-521 candidates drop seven low bits.
fn bits2int<const L: usize>(data: &[u8], bits: usize) -> Uint<L> {
    let len = data.len().min(bits.div_ceil(8));
    Uint::from_be_bytes(&data[..len]).shr_bits((8 * len).saturating_sub(bits))
}

fn in_range<const L: usize>(v: &Uint<L>, n: &Uint<L>) -> bool {
    super::scalar_in_range(v.is_zero(), v.ct_lt(n))
}

const MAX_BYTES: usize = weierstrass::MAX_LIMBS * 8;

// Uint encodes whole limbs. RFC 6979 and SEC1 use just the significant
// octets of the modulus, e.g. 66 of the 72 bytes on P-521.
fn octets<const L: usize>(v: &Uint<L>) -> Zeroizing<[u8; MAX_BYTES]> {
    let mut buf = Zeroizing::new([0; MAX_BYTES]);
    v.write_be_bytes(&mut buf[MAX_BYTES - 8 * L..]);
    buf
}

fn public_pair<const L: usize>(x: &Uint<L>, y: &Uint<L>) -> (BoxedUint, BoxedUint) {
    crate::ct::declassify_val(x.as_limbs());
    crate::ct::declassify_val(y.as_limbs());
    (widen(x), widen(y))
}

pub(super) fn public_key<const L: usize, C: CurveArith<L>>(
    c: &C,
    d: &BoxedUint,
) -> (BoxedUint, BoxedUint) {
    let (x, y) = c
        .generator_mul(&Zeroizing::new(narrow(d)))
        .expect("validated nonzero scalar");
    public_pair(&x, &y)
}

pub(super) fn ecdh<const L: usize, C: CurveArith<L>>(
    c: &C,
    d: &BoxedUint,
    x: &BoxedUint,
    y: &BoxedUint,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let (mut sx, mut sy) = c
        .point_mul(&Zeroizing::new(narrow(d)), &narrow(x), &narrow(y))
        .ok_or(Error::InvalidInput)?;
    let out = octets(&sx);
    sx.zeroize();
    sy.zeroize();
    Ok(Zeroizing::new(
        out[MAX_BYTES - C::Params::P_BITS.div_ceil(8)..].to_vec(),
    ))
}

pub(super) fn sign<D: Digest, const L: usize, C: CurveArith<L>>(
    c: &C,
    d: &BoxedUint,
    hash: &[u8],
) -> Result<(BoxedUint, BoxedUint), Error> {
    let n = C::Params::N;
    let bits = C::Params::N_BITS;
    let d = Zeroizing::new(narrow(d));
    let z = bits2int(hash, bits).reduce_once(&n);
    let start = MAX_BYTES - bits.div_ceil(8);
    let mut scratch = Zeroizing::new([0; MAX_BYTES]);
    // RFC 6979 §§3.2, 3.4 and SEC 1 §4.1.3. Keep the same DRBG until
    // both signature components are usable. Restarting repeats the nonce.
    crate::rng::rfc6979::<D, _>(
        &octets(&d)[start..],
        &octets(&z)[start..],
        &mut scratch[start..],
        |bytes| {
            let k = Zeroizing::new(bits2int(bytes, bits));
            if !in_range(&k, &n) {
                return None;
            }
            let Some((x, mut y)) = c.generator_mul(&k) else {
                // An in-range scalar times the generator must be finite.
                return Some(Err(Error::InvalidInput));
            };
            y.zeroize();
            // On every supported curve p < 2n, so one subtraction suffices.
            let r = x.reduce_once(&n);
            if r.is_zero().declassify() {
                return None;
            }
            let inverse = Zeroizing::new(c.inverse(&k));
            let rd = Zeroizing::new(c.product(&r, &d));
            let sum = Zeroizing::new(weierstrass::add_mod(&z, &rd, &n));
            let s = c.product(&inverse, &sum);
            if s.is_zero().declassify() {
                return None;
            }
            Some(Ok(public_pair(&r, &s)))
        },
    )
    .map_err(|_| Error::InvalidInput)?
}

/// Inputs have been checked at import and are bound to the same curve.
pub(super) fn verify<const L: usize, C: CurveArith<L>>(
    c: &C,
    x: &BoxedUint,
    y: &BoxedUint,
    hash: &[u8],
    r: &BoxedUint,
    s: &BoxedUint,
) -> Result<(), Error> {
    let r = narrow(r);
    let z = bits2int(hash, C::Params::N_BITS).reduce_once(&C::Params::N);
    let w = c.inverse(&narrow(s));
    let u = c.product(&z, &w);
    let v = c.product(&r, &w);
    if c.double_mul_x_eq_vartime(&u, &v, &narrow(x), &narrow(y), &r) {
        Ok(())
    } else {
        Err(Error::Verification)
    }
}

#[cfg(test)]
mod tests {
    use crate::bignum::BoxedUint;
    use crate::ec::{
        BoxedEcPublicKey, BoxedEcdsaPrivateKey, BoxedEcdsaSignature as Signature, CurveId, Error,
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
    fn rfc6979_retries_zero_signature_components() {
        // On this small prime-order curve the exceptional results occur
        // frequently enough to exercise the real signing loop.
        struct Small;
        impl CurveParams<1> for Small {
            const P: Uint<1> = Uint::from_u64(23);
            const A: Uint<1> = Uint::from_u64(20);
            const B: Uint<1> = Uint::ONE;
            const GX: Uint<1> = Uint::ZERO;
            const GY: Uint<1> = Uint::ONE;
            const N: Uint<1> = Uint::from_u64(23);
        }
        let curve = Engine::<Small, 1>::new();
        let mut saw_zero_r = false;
        let mut saw_zero_s = false;
        for scalar in 1..23 {
            let d = BoxedUint::from_be_bytes(&[scalar]);
            let (x, y) = public_key(&curve, &d);
            for z in 0..23 {
                // Check which component would fail with the first in-range
                // draw. With n = p = 23, r is exactly the x-coordinate.
                let mut drbg = HmacDrbg::<Sha256>::fixed(&[scalar], &[z], &[]);
                let k = loop {
                    let mut buf = [0];
                    drbg.generate(&mut buf, &[]).unwrap();
                    let candidate = buf[0] >> 3;
                    if (1..23).contains(&candidate) {
                        break Uint::from_u64(u64::from(candidate));
                    }
                };
                let first_r = curve.generator_mul(&k).unwrap().0.as_limbs()[0];
                if first_r == 0 {
                    saw_zero_r = true;
                } else if (u64::from(z) + u64::from(scalar) * first_r).is_multiple_of(23) {
                    saw_zero_s = true;
                } else {
                    continue;
                }
                let hash = [z << 3];
                let (r, s) = sign::<Sha256, _, _>(&curve, &d, &hash).unwrap();
                assert!(!r.ct_is_zero().declassify() && !s.ct_is_zero().declassify());
                verify(&curve, &x, &y, &hash, &r, &s).unwrap();
                if saw_zero_r && saw_zero_s {
                    return;
                }
            }
        }
        panic!("missing retry case: zero r = {saw_zero_r}, zero s = {saw_zero_s}");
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
        let mut rng = HmacDrbg::<Sha256>::fixed(b"ecdsa-keygen", b"nonce", &[]);
        let sk = BoxedEcdsaPrivateKey::try_generate(CURVE, &mut rng).unwrap();
        let pk = sk.public_key();

        // SEC1 public-key round-trip (validates on-curve check too).
        let sec1 = pk.to_sec1();
        assert_eq!(
            BoxedEcPublicKey::from_sec1(CURVE, &sec1).unwrap().to_sec1(),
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
            BoxedEcPublicKey::from_sec1(CURVE, &sec1).unwrap_err(),
            Error::InvalidInput
        );
    }

    /// Reference verification over the constant-time scalar-multiplication
    /// paths (`mul_generator` + `scalar_mul`) - the exact computation
    /// `verify_prehash` performed before the variable-time double-scalar
    /// path was introduced.
    fn verify_ct_reference(pk: &BoxedEcPublicKey, prehash: &[u8], sig: &Signature) -> bool {
        let curve = P256::new();
        let n = P256::order();
        let fq = P256::order_modulus();
        let (r, s) = components(sig);
        if !in_range(&r, &n) || !in_range(&s, &n) {
            return false;
        }
        let z = bits2int(prehash, 256).reduce_once(&n);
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
        let mut rng = HmacDrbg::<Sha256>::fixed(b"ecdsa-vartime-diff", b"nonce", &[]);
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
        let mut rng = HmacDrbg::<Sha256>::fixed(b"ecdsa-rs", b"nonce", &[]);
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
