//! Arithmetic modulo the edwards25519 group order
//! `L = 2²⁵² + 27742317777372353535851937790883648493`.
//!
//! These are the low-level scalar helpers shared by Ed25519 and the public
//! `Scalar` newtype in [`crate::ec::edwards25519::hazmat`] /
//! [`crate::ec::ristretto255`]. Every product and hash output is reduced by
//! [`reduce512`], a constant-time Barrett reduction specialised to `L`.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

use crate::bignum::Uint;
use crate::ct::{Choice, ConditionallySelectable};
use crate::zeroize::Zeroize;

use super::field::ScalarInt;

/// `L` as five 64-bit limbs (little-endian), the Barrett working width.
const L5: Uint<5> = Uint::from_limbs([
    0x5812_631a_5cf5_d3ed,
    0x14de_f9de_a2f7_9cd6,
    0,
    0x1000_0000_0000_0000,
    0,
]);

/// The Barrett constant `μ = ⌊2⁵¹²/L⌋` (260 bits), little-endian limbs.
/// Checked against a long division by the `barrett_mu_is_floor_2_512_div_l`
/// test.
const MU: Uint<5> = Uint::from_limbs([
    0xed9c_e5a3_0a2c_131b,
    0x2106_215d_0863_29a7,
    0xffff_ffff_ffff_ffeb,
    0xffff_ffff_ffff_ffff,
    0x0000_0000_0000_000f,
]);

/// Subtracts `L` from `r` iff `r ≥ L`, without branching on `r`.
#[inline]
fn sub_l_if_ge(r: &Uint<5>) -> Uint<5> {
    let (d, borrow) = r.sbb(&L5, 0);
    Uint::conditional_select(&d, r, Choice::from((borrow ^ 1) as u8))
}

/// Reduces any 512-bit integer modulo `L` (Barrett, HAC Algorithm 14.42 with
/// `b = 2⁶⁴`, `k = 4`).
///
/// Constant time: a fixed sequence of limb multiplies and adds, then exactly
/// two masked conditional subtractions. HAC 14.42 bounds the remainder
/// estimate by `r < 3L`, so two always suffice. There is no data-dependent
/// branch or early exit.
///
/// The input is often secret (a nonce hash, or `r + k·a` with a secret `a`),
/// so every intermediate - the quotient estimate, the partial remainders
/// and the dropped product halves - is wiped before returning.
fn reduce512(x: &Uint<8>) -> ScalarInt {
    let x = x.as_limbs();
    // q1 = ⌊x / b^(k−1)⌋ = x >> 192, five limbs.
    let mut q1 = Uint::<5>::from_limbs([x[3], x[4], x[5], x[6], x[7]]);
    // q3 = ⌊q1·μ / b^(k+1)⌋: the high half of the ten-limb product.
    let (mut q2, mut q3) = q1.mul_wide(&MU);
    // r = (x − q3·L) mod b^(k+1); the true value is in [0, 3L).
    let mut r1 = Uint::<5>::from_limbs([x[0], x[1], x[2], x[3], x[4]]);
    let (mut r2, mut r2_hi) = q3.mul_wide(&L5);
    let mut r3 = r1.wrapping_sub(&r2);
    let mut r4 = sub_l_if_ge(&r3);
    let mut r = sub_l_if_ge(&r4);
    let l = r.as_limbs();
    // r < L < 2²⁵³, so the top limb is zero.
    let out = Uint::from_limbs([l[0], l[1], l[2], l[3]]);
    q1.zeroize();
    q2.zeroize();
    q3.zeroize();
    r1.zeroize();
    r2.zeroize();
    r2_hi.zeroize();
    r3.zeroize();
    r4.zeroize();
    r.zeroize();
    out
}

/// Joins low/high 256-bit halves into a 512-bit integer.
fn join(lo: &ScalarInt, hi: &ScalarInt) -> Uint<8> {
    let a = lo.as_limbs();
    let b = hi.as_limbs();
    Uint::from_limbs([a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3]])
}

/// Zero-extends a 256-bit integer to 512 bits.
fn widen(a: &ScalarInt) -> Uint<8> {
    let l = a.as_limbs();
    Uint::from_limbs([l[0], l[1], l[2], l[3], 0, 0, 0, 0])
}

/// Reduces a 64-byte little-endian integer modulo `L`.
pub(crate) fn scalar_reduce_wide(bytes: &[u8; 64]) -> ScalarInt {
    reduce512(&Uint::<8>::from_le_bytes(bytes))
}

/// Computes `(r + k·a) mod L`.
///
/// In Ed25519 signing `k` is the public challenge while `r` (the nonce) and
/// `a` (the secret scalar) are secret, so `k·a` and the 512-bit sum reveal
/// `a`: they are wiped before returning (as is everything inside
/// [`reduce512`]).
pub(crate) fn scalar_muladd(r: &ScalarInt, k: &ScalarInt, a: &ScalarInt) -> ScalarInt {
    // k, a < 2²⁵⁶ and r < 2²⁵⁶, so k·a + r < 2⁵¹²: the carry out is zero.
    let (mut lo, mut hi) = k.mul_wide(a);
    let mut prod = join(&lo, &hi);
    let mut wide_r = widen(r);
    let (mut sum, _) = prod.adc(&wide_r, 0);
    let out = reduce512(&sum);
    lo.zeroize();
    hi.zeroize();
    prod.zeroize();
    wide_r.zeroize();
    sum.zeroize();
    out
}

/// Clamps the lower half of the seed hash into the secret scalar (RFC 8032).
pub(crate) fn clamp(b: &mut [u8; 32]) {
    b[0] &= 248;
    b[31] &= 127;
    b[31] |= 64;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bit-serial constant-time long division the Barrett path replaced,
    /// kept as the oracle.
    fn reduce512_ref(x: &Uint<8>) -> ScalarInt {
        let l = L5.as_limbs();
        let l8 = Uint::<8>::from_limbs([l[0], l[1], l[2], l[3], 0, 0, 0, 0]);
        let r = x.reduce(&l8);
        let r = r.as_limbs();
        Uint::from_limbs([r[0], r[1], r[2], r[3]])
    }

    /// splitmix64: a dependency-free deterministic stream for the
    /// differential test.
    fn next(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    #[test]
    fn barrett_mu_is_floor_2_512_div_l() {
        // μ·L ≤ 2⁵¹² < (μ + 1)·L, checked in 640-bit arithmetic as
        // 2⁵¹² − μ·L ∈ [0, L).
        let (lo, hi) = MU.mul_wide(&L5);
        let mut ml = [0u64; 10];
        ml[..5].copy_from_slice(lo.as_limbs());
        ml[5..].copy_from_slice(hi.as_limbs());
        let mut two512 = [0u64; 10];
        two512[8] = 1;
        let (diff, borrow) = Uint::<10>::from_limbs(two512).sbb(&Uint::from_limbs(ml), 0);
        assert_eq!(borrow, 0, "μ·L exceeds 2⁵¹²");
        let d = diff.as_limbs();
        assert!(d[5..].iter().all(|&w| w == 0));
        let d5 = Uint::<5>::from_limbs([d[0], d[1], d[2], d[3], d[4]]);
        assert_eq!(d5.sbb(&L5, 0).1, 1, "2⁵¹² − μ·L ≥ L");
    }

    #[test]
    fn reduce512_matches_long_division() {
        let l = L5.as_limbs();
        // (L−1)², the largest scalar_mul input, and (2²⁵⁶−1)·(L−1).
        let lm1 = ScalarInt::from_limbs([l[0] - 1, l[1], l[2], l[3]]);
        let (lo, hi) = lm1.mul_wide(&lm1);
        let lm1_sq = join(&lo, &hi);
        let (lo, hi) = ScalarInt::from_limbs([u64::MAX; 4]).mul_wide(&lm1);
        let big_mul = join(&lo, &hi);
        let edges: [Uint<8>; 8] = [
            Uint::ZERO,
            Uint::ONE,
            Uint::from_limbs([u64::MAX; 8]),
            Uint::from_limbs([l[0], l[1], l[2], l[3], 0, 0, 0, 0]),
            Uint::from_limbs([l[0] - 1, l[1], l[2], l[3], 0, 0, 0, 0]),
            Uint::from_limbs([l[0] + 1, l[1], l[2], l[3], 0, 0, 0, 0]),
            lm1_sq,
            big_mul,
        ];
        for x in &edges {
            assert_eq!(reduce512(x), reduce512_ref(x), "edge {x:?}");
        }

        let mut st = 0x2545_f491_4f6c_dd1d;
        for _ in 0..20_000 {
            let mut w = [0u64; 8];
            for limb in &mut w {
                *limb = next(&mut st);
            }
            // Also hit sparse top limbs (short hash-like inputs, products).
            let top = (next(&mut st) % 9) as usize;
            for limb in &mut w[top..] {
                *limb = 0;
            }
            let x = Uint::<8>::from_limbs(w);
            assert_eq!(reduce512(&x), reduce512_ref(&x), "input {x:?}");
        }
    }
}
