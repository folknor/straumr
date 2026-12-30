//! Stack arithmetic shared by ECDSA and ECDH. The key boundary supplies a
//! single backend, including the scalar field, for the entire operation.

use super::{
    curves::P256Params,
    p256::P256,
    values::{Affine, MAX_BYTES, Product, Scalar, Signature, octets},
    weierstrass::{self, CurveParams, Engine},
};
use crate::bignum::Uint;
use crate::ct::ConstantTimeEq;
use crate::ec::values::Order;
use crate::hash::Digest;
use crate::zeroize::Zeroizing;
use alloc::vec::Vec;
#[cfg(test)]
type Integer = Uint<4>;

impl<C: CurveParams<L>, const L: usize> Order<C, L> {
    fn digest(hash: &[u8]) -> Self {
        Self::reduced(bits2int(hash, C::N_BITS).reduce_once(&C::N))
    }
    fn add(&self, rhs: &Self) -> Self {
        Self::reduced(weierstrass::add_mod(self.integer(), rhs.integer(), &C::N))
    }
}

/// The two public multipliers are named to keep their bases explicit.
pub(super) struct Verification<C, const L: usize> {
    generator: Order<C, L>,
    public_key: Order<C, L>,
}

pub(super) trait CurveArith<const L: usize> {
    type Params: CurveParams<L>;
    fn inverse(&self, k: &Scalar<Self::Params, L>) -> Order<Self::Params, L>;
    fn product(
        &self,
        a: &Order<Self::Params, L>,
        b: &Order<Self::Params, L>,
    ) -> Order<Self::Params, L>;
    fn generator_mul(&self, k: &Scalar<Self::Params, L>) -> Product<Self::Params, L>;
    fn point_mul(
        &self,
        k: &Scalar<Self::Params, L>,
        point: &Affine<Self::Params, L>,
    ) -> Product<Self::Params, L>;
    fn double_mul_x_eq_vartime(
        &self,
        weights: &Verification<Self::Params, L>,
        key: &Affine<Self::Params, L>,
        r: &Scalar<Self::Params, L>,
    ) -> bool;
}
impl<C: CurveParams<L>, const L: usize> CurveArith<L> for Engine<C, L> {
    type Params = C;
    fn inverse(&self, k: &Scalar<C, L>) -> Order<C, L> {
        self.invert_mod_n(k.residue())
    }
    fn product(&self, a: &Order<C, L>, b: &Order<C, L>) -> Order<C, L> {
        self.mul_mod_n(a, b)
    }
    fn generator_mul(&self, k: &Scalar<C, L>) -> Product<C, L> {
        Product::finite(self.to_affine(&Zeroizing::new(
            self.mul_generator(k.residue().multiplier()),
        )))
    }
    fn point_mul(&self, k: &Scalar<C, L>, point: &Affine<C, L>) -> Product<C, L> {
        Product::finite(self.to_affine(&Zeroizing::new(
            self.scalar_mul(k.residue().multiplier(), &self.lift_affine(point)),
        )))
    }
    fn double_mul_x_eq_vartime(
        &self,
        weights: &Verification<C, L>,
        key: &Affine<C, L>,
        r: &Scalar<C, L>,
    ) -> bool {
        let point = self.mul_double_vartime(
            weights.generator.multiplier(),
            weights.public_key.multiplier(),
            &self.lift_affine(key),
        );
        self.affine_x_eq_mod_n(&point, r.residue())
    }
}
impl CurveArith<4> for P256 {
    type Params = P256Params;
    fn inverse(&self, k: &Scalar<P256Params, 4>) -> Order<P256Params, 4> {
        Self::invert_scalar(k.residue())
    }
    fn product(&self, a: &Order<P256Params, 4>, b: &Order<P256Params, 4>) -> Order<P256Params, 4> {
        Order::reduced(Self::order_modulus().mul_mod(a.integer(), b.integer()))
    }
    fn generator_mul(&self, k: &Scalar<P256Params, 4>) -> Product<P256Params, 4> {
        Product::finite(self.to_affine(&Zeroizing::new(
            self.mul_generator(k.residue().multiplier()),
        )))
    }
    fn point_mul(
        &self,
        k: &Scalar<P256Params, 4>,
        point: &Affine<P256Params, 4>,
    ) -> Product<P256Params, 4> {
        Product::finite(self.to_affine(&Zeroizing::new(
            self.scalar_mul(k.residue().multiplier(), &self.lift_affine(point)),
        )))
    }
    fn double_mul_x_eq_vartime(
        &self,
        weights: &Verification<P256Params, 4>,
        key: &Affine<P256Params, 4>,
        r: &Scalar<P256Params, 4>,
    ) -> bool {
        let point = self.mul_double_vartime(
            weights.generator.multiplier(),
            weights.public_key.multiplier(),
            &self.lift_affine(key),
        );
        self.to_affine(&point)
            .is_some_and(|(vx, _)| vx.reduce_once(&Self::order()).ct_eq(r.value()).declassify())
    }
}
// RFC 6979 bits2int. P-521 candidates drop seven low bits.
fn bits2int<const L: usize>(data: &[u8], bits: usize) -> Uint<L> {
    let len = data.len().min(bits.div_ceil(8));
    Uint::from_be_bytes(&data[..len]).shr_bits((8 * len).saturating_sub(bits))
}

/// The x-coordinate of `d` times the point, as wide as the field.
pub(super) fn ecdh<const L: usize, C: CurveArith<L>>(
    c: &C,
    d: &Scalar<C::Params, L>,
    peer: &Affine<C::Params, L>,
) -> Zeroizing<Vec<u8>> {
    let width = C::Params::P_BITS.div_ceil(8);
    let product = d.times(c, peer);
    Zeroizing::new(octets(product.x())[MAX_BYTES - width..].to_vec())
}

pub(super) fn sign<D: Digest, const L: usize, C: CurveArith<L>>(
    c: &C,
    d: &Scalar<C::Params, L>,
    hash: &[u8],
) -> Result<Signature<C::Params, L>, crate::rng::RngError> {
    let n = C::Params::N;
    let bits = C::Params::N_BITS;
    let z = Order::digest(hash);
    let start = MAX_BYTES - bits.div_ceil(8);
    let mut scratch = Zeroizing::new([0; MAX_BYTES]);
    // RFC 6979 §§3.2, 3.4 and SEC 1 §4.1.3. Keep the same DRBG until the nonce and
    // both signature components are scalars. Restarting repeats the nonce.
    crate::rng::rfc6979::<D, _>(
        &octets(d.value())[start..],
        &octets(z.integer())[start..],
        &mut scratch[start..],
        |bytes| {
            let k = Scalar::new(Zeroizing::new(bits2int(bytes, bits)))?;
            // On every supported curve p < 2n, so one subtraction suffices. Hence r, and s
            // as a product mod n, can only be refused for being zero, unless
            // the computation went wrong. Then another nonce is tried, too.
            let r = k.times_generator(c).x().reduce_once(&n);
            let r = Scalar::new(Zeroizing::new(r))?;
            let inverse = c.inverse(&k);
            let rd = c.product(r.residue(), d.residue());
            let s = Scalar::new(c.product(&inverse, &z.add(&rd)).into_integer())?;
            Some(Signature::finish(r, s))
        },
    )
}

pub(super) fn verify<const L: usize, C: CurveArith<L>>(
    c: &C,
    key: &Affine<C::Params, L>,
    hash: &[u8],
    signature: &Signature<C::Params, L>,
) -> Result<(), super::VerificationFailed> {
    let r = signature.r();
    let w = c.inverse(signature.s());
    let weights = Verification {
        generator: c.product(&Order::digest(hash), &w),
        public_key: c.product(r.residue(), &w),
    };
    if c.double_mul_x_eq_vartime(&weights, key, r) {
        Ok(())
    } else {
        Err(super::VerificationFailed)
    }
}

#[cfg(test)]
mod tests {
    use crate::ec::values::SecretScalar;
    use crate::ec::{
        CurveId, EcPublicKey, EcdsaPrivateKey, EcdsaSignature as Signature, Error,
        p256::{P256, fe_from_hex},
    };
    const CURVE: CurveId = CurveId::P256;
    fn signature(r: Integer, s: Integer) -> Signature {
        let octets = |x: Integer| {
            let mut bytes = [0; 32];
            x.write_be_bytes(&mut bytes);
            bytes
        };
        Signature::from_components(CURVE, &octets(r), &octets(s)).unwrap()
    }
    fn components(sig: &Signature) -> (Integer, Integer) {
        (
            Integer::from_be_bytes(&sig.r_bytes()),
            Integer::from_be_bytes(&sig.s_bytes()),
        )
    }
    use super::*;
    use crate::ct::ConstantTimeLess;
    use crate::ec::values::Multiplier;
    use crate::hash::Sha256;

    // RFC 6979 Appendix A.2.5 - P-256, SHA-256.
    const RFC6979_X: &str = "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721";
    const RFC6979_UX: &str = "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6";
    const RFC6979_UY: &str = "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299";

    fn priv_key() -> EcdsaPrivateKey {
        let b = straumr_test_support::from_hex::<32>(RFC6979_X);
        EcdsaPrivateKey::from_bytes(CURVE, &b).unwrap()
    }

    #[test]
    fn p256_order_product_masks_both_reductions() {
        let curve = P256::new();
        let masks = crate::ct::barrier::count_masks(|| {
            assert_eq!(
                *curve
                    .product(&Order::reduced(Integer::ONE), &Order::reduced(Integer::ONE))
                    .integer(),
                Integer::ONE
            );
        });
        assert_eq!(masks, 2);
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
            let d = SecretScalar::<Small, 1>::from_be_bytes(&[scalar]).unwrap();
            let public = d.public_point(&curve);
            for z in 0..23 {
                // Check which component would fail with the first in-range
                // draw. With n = p = 23, r is exactly the x-coordinate.
                let mut drbg = crate::test_util::drbg(&[scalar], &[z]);
                let k = loop {
                    let mut buf = [0];
                    crate::rng::RngCore::try_fill_bytes(&mut drbg, &mut buf).unwrap();
                    let candidate = buf[0] >> 3;
                    if (1..23).contains(&candidate) {
                        break Uint::from_u64(u64::from(candidate));
                    }
                };
                let first_r = curve
                    .generator_mul(&Scalar::new(Zeroizing::new(k)).unwrap())
                    .x()
                    .as_limbs()[0];
                if first_r == 0 {
                    saw_zero_r = true;
                } else if (u64::from(z) + u64::from(scalar) * first_r).is_multiple_of(23) {
                    saw_zero_s = true;
                } else {
                    continue;
                }
                let hash = [z << 3];
                let signature = sign::<Sha256, _, _>(&curve, &d, &hash).unwrap();
                // By the integers, since signing makes the type's promise true here.
                for half in [signature.r(), signature.s()] {
                    assert!((1..23).contains(&half.value().as_limbs()[0]));
                }
                verify(&curve, &public, &hash, &signature).unwrap();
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
            Integer::from_be_bytes(&pk.to_sec1()[1..33]),
            fe_from_hex(RFC6979_UX)
        );
        assert_eq!(
            Integer::from_be_bytes(&pk.to_sec1()[33..]),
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
        // sign_prehash::<Sha256>(SHA256("sample")) reproduces the RFC 6979
        // vector and equals sign::<Sha256>("sample"); verify_prehash agrees.
        let sk = priv_key();
        let by_msg = sk.sign::<Sha256>(b"sample").unwrap();
        let by_hash = sk
            .sign_prehash::<Sha256>(&crate::ec::Prehash::<Sha256>::digest(b"sample"))
            .unwrap();
        assert_eq!(by_msg, by_hash);
        assert_eq!(
            components(&by_hash).0,
            fe_from_hex("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716")
        );
        let pk = sk.public_key();
        pk.verify_prehash(&crate::ec::Prehash::<Sha256>::digest(b"sample"), &by_msg)
            .unwrap();
        assert!(
            pk.verify_prehash(&crate::ec::Prehash::<Sha256>::digest(b"other"), &by_msg)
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
                &signature(
                    Integer::from_be_bytes(&raw[..32]),
                    Integer::from_be_bytes(&raw[32..])
                )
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
        let mut rng = crate::test_util::drbg(b"ecdsa-keygen", b"nonce");
        let sk = EcdsaPrivateKey::try_generate(CURVE, &mut rng).unwrap();
        let pk = sk.public_key();

        // SEC1 public-key round-trip (validates on-curve check too).
        let sec1 = pk.to_sec1();
        assert_eq!(
            EcPublicKey::from_sec1(CURVE, &sec1).unwrap().to_sec1(),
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
            EcPublicKey::from_sec1(CURVE, &sec1).unwrap_err(),
            Error::InvalidPoint
        );
    }

    /// Reference verification over the constant-time scalar-multiplication
    /// paths (`mul_generator` + `scalar_mul`) - the exact computation
    /// `verify_prehash` performed before the variable-time double-scalar
    /// path was introduced.
    fn verify_ct_reference(pk: &EcPublicKey, prehash: &[u8], sig: &Signature) -> bool {
        let curve = P256::new();
        let n = P256::order();
        let fq = P256::order_modulus();
        let (r, s) = components(sig);
        // Not left to the types: this is what they are compared with.
        for half in [&r, &s] {
            if half.is_zero().declassify() || !half.ct_lt(&n).declassify() {
                return false;
            }
        }
        let z = bits2int(prehash, 256).reduce_once(&n);
        let w = fq.inv_prime(&s);
        let u1 = fq.mul_mod(&z, &w);
        let u2 = fq.mul_mod(&r, &w);
        let bytes = pk.to_sec1();
        let point = curve.lift_affine(&Affine::checked(
            Integer::from_be_bytes(&bytes[1..33]),
            Integer::from_be_bytes(&bytes[33..]),
        ));
        let sum = curve.point_add(
            &curve.mul_generator(Multiplier::bits(&u1)),
            &curve.scalar_mul(Multiplier::bits(&u2), &point),
        );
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
        let mut rng = crate::test_util::drbg(b"ecdsa-vartime-diff", b"nonce");
        for i in 0..48u32 {
            let sk = EcdsaPrivateKey::try_generate(CURVE, &mut rng).unwrap();
            let pk = sk.public_key();
            let msg = [i as u8, (i >> 8) as u8, 0xA5, 0x5A];
            let digest = Sha256::digest(&msg);
            let sig = sk
                .sign_prehash(&crate::ec::Prehash::<Sha256>::from_external(digest))
                .unwrap();

            let agree = |sig: &Signature, digest: &[u8]| {
                let vt = pk
                    .verify_prehash(
                        &crate::ec::Prehash::<Sha256>::from_external(digest.try_into().unwrap()),
                        sig,
                    )
                    .is_ok();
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
            assert!(!agree(
                &signature(r.wrapping_add(&Integer::ONE), s),
                &digest
            ));
            assert!(!agree(
                &signature(r, s.wrapping_add(&Integer::ONE)),
                &digest
            ));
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
        let mut rng = crate::test_util::drbg(b"ecdsa-rs", b"nonce");
        let sk = EcdsaPrivateKey::try_generate(CURVE, &mut rng).unwrap();
        let sig = sk.sign::<Sha256>(b"hello").unwrap();

        let r = sig.r_bytes();
        let s = sig.s_bytes();
        let rebuilt = Signature::from_components(CURVE, &r, &s).unwrap();
        assert_eq!(rebuilt, sig);

        // r_bytes ‖ s_bytes equals to_bytes().
        let mut concat = [0u8; 64];
        concat[..32].copy_from_slice(&r);
        concat[32..].copy_from_slice(&s);
        assert_eq!(concat.as_slice(), sig.to_bytes());
    }
}
