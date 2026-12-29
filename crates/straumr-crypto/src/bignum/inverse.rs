//! Constant-time modular inversion of runtime-sized integers, for RSA key
//! generation: `d = e⁻¹ mod φ(n)` for a **public odd** `e` and a secret `φ` of
//! either parity.
//!
//! The direct extended Euclid on `φ` has a data-dependent trip count, so instead:
//! `t = φ mod e` (constant-time long division), `y = (−t)⁻¹ mod e` by
//! [`invert_odd`], and `d = (1 + φ·y) / e`. That division is exact, so it is
//! done as a multiplication by `e⁻¹ mod 2^W` (Newton iteration on the public `e`):
//! no secret-dependent division anywhere.
//!
//! "No inverse" (`gcd ≠ 1`) is a [`Choice`] beside the value, which then means
//! nothing. Whether to branch on it is for the caller.

use super::LIMB_BITS;
use super::boxed::{BoxedUint, adc_limbs, sbb_limbs};
use super::boxed_montgomery::sub_mod_limbs;
use super::limbs::Limbs;
use super::safegcd::invert_odd;
use crate::ct::Choice;

/// `e⁻¹ mod phi` for a public odd `e ≥ 3` and a secret `phi > e` of either parity,
/// and whether there is one. The result has `phi`'s limb count.
///
/// With `t = phi mod e` and `y = (−t)⁻¹ mod e`, `1 + phi·y` is an exact multiple of
/// `e`, and `d = (1 + phi·y)/e` satisfies `e·d ≡ 1 (mod phi)` and `d < phi`. So `d`
/// fits in `phi`'s limbs, and everything can be computed modulo their radix.
pub(crate) fn invert_public_exponent(e: &BoxedUint, phi: &BoxedUint) -> (BoxedUint, Choice) {
    assert!(e.is_odd(), "invert_public_exponent: e must be odd");
    let w = phi.limbs();
    let t = phi.reduce(e);
    let zero = Limbs::zeroed(e.limbs());
    let neg_t = sub_mod_limbs(e.as_limbs(), &zero, &t.limbs_at(e.limbs()));
    // When there is no inverse `y` is garbage, and the arithmetic below runs on it
    // regardless (same work).
    let (y, ok) = invert_odd(&BoxedUint { limbs: neg_t }, e);
    // e⁻¹ mod 2^(64·w) by Newton iteration on the public `e`.
    let e_low = e.limbs_resized(w);
    let mut inv = e_low.clone();
    let mut correct_bits = 3;
    while correct_bits < w * LIMB_BITS {
        let e_inv = BoxedUint {
            limbs: e_low.clone(),
        }
        .mul(&BoxedUint { limbs: inv.clone() })
        .limbs_resized(w);
        let two_minus = BoxedUint::from_u64(2).limbs_resized(w);
        let (two_minus, _) = sbb_limbs(&two_minus, &e_inv, 0);
        inv = BoxedUint { limbs: inv }
            .mul(&BoxedUint { limbs: two_minus })
            .limbs_resized(w);
        correct_bits *= 2;
    }
    let num = phi.mul(&y).limbs_resized(w);
    let (num, _) = adc_limbs(&num, &BoxedUint::from_u64(1).limbs_resized(w), 0);
    let d = BoxedUint { limbs: num }
        .mul(&BoxedUint { limbs: inv })
        .limbs_resized(w);
    (BoxedUint { limbs: d }, ok)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bignum::test_support::inverse_oracle::inv_mod_boxed;
    use alloc::vec::Vec;
    use straumr_test_support::random::Stream;

    fn random(state: &mut Stream, limbs: usize) -> Vec<u64> {
        (0..limbs).map(|_| state.word()).collect()
    }

    fn public((value, present): (BoxedUint, Choice)) -> Option<BoxedUint> {
        present.declassify().then_some(value)
    }

    /// Even and odd `φ` alike, for exponents up to the 256 bits that an RSA key
    /// may have, and with `φ` in more limbs than it needs.
    #[test]
    fn inverse_of_a_public_exponent_matches_euclid() {
        let mut state = Stream::seeded(0xdead_beef_0bad_f00d);
        let small = [3, 5, 17, 257, 65537, 0x1_0000_0001, (1u64 << 63) | 12345];
        let mut exponents = small.map(BoxedUint::from_u64).to_vec();
        exponents.push(BoxedUint::from_limbs(alloc::vec![
            0x1234_5679,
            0xabcd,
            0,
            0x8000_0000_0000_0001
        ]));
        for e in &exponents {
            for i in 0..40 {
                let mut limbs = random(&mut state, 6);
                limbs.resize(6 + i % 3, 0);
                let phi = BoxedUint::from_limbs(limbs);
                let d = public(invert_public_exponent(e, &phi));
                assert_eq!(d, inv_mod_boxed(e, &phi), "e={:x?}", e.as_limbs());
                if let Some(d) = d {
                    assert!(d.lt(&phi));
                    assert_eq!(e.mul(&d).reduce(&phi), BoxedUint::from_u64(1));
                }
            }
        }
    }
}
