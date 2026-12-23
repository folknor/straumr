//! Constant-time modular inversion of runtime-sized integers, for RSA key
//! generation: `d = e⁻¹ mod φ(n)` for a **public odd** `e` and a secret `φ` of
//! either parity.
//!
//! The direct extended Euclid on `φ` has a data-dependent trip count, so instead:
//! `t = φ mod e` (constant-time long division), `y = (−t)⁻¹ mod e` by a binary
//! extended GCD that runs a fixed `2·bits(e)` iterations and selects among its
//! steps with masks, and `d = (1 + φ·y) / e`. That division is exact, so it is
//! done as a multiplication by `e⁻¹ mod 2^W` (Newton iteration on the public `e`):
//! no secret-dependent division anywhere.
//!
//! "No inverse" (`gcd ≠ 1`) is a [`Choice`] beside the value, which then means
//! nothing. Whether to branch on it is for the caller.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

use super::LIMB_BITS;
use super::boxed::{BoxedUint, adc_limbs, sbb_limbs, select_limbs};
use crate::ct::{Choice, ConstantTimeEq};
use crate::zeroize::Zeroizing;
use alloc::vec::Vec;

/// `(a − b) mod m` on limb slices of equal length, `a, b < m`.
fn sub_mod_limbs(a: &[u64], b: &[u64], m: &[u64]) -> Vec<u64> {
    let (diff, borrow) = sbb_limbs(a, b, 0);
    let diff = Zeroizing::new(diff);
    let (fixed, _) = adc_limbs(&diff, m, 0);
    let fixed = Zeroizing::new(fixed);
    select_limbs(&fixed, &diff, Choice::from(borrow as u8))
}

/// `dst ← src` when `choice`, else unchanged (constant time).
fn cmov(dst: &mut [u64], src: &[u64], choice: Choice) {
    // One opaque mask per move, applied across the limbs.
    crate::ct::assign_limbs(dst, src, choice);
}

/// `x ← (x >> 1) | (top << 63)` in place; `top` is 0 or 1.
fn shr1_in_place(x: &mut [u64], top: u64) {
    let mut carry = top;
    for limb in x.iter_mut().rev() {
        let next = *limb & 1;
        *limb = (*limb >> 1) | (carry << (LIMB_BITS - 1));
        carry = next;
    }
}

/// `x ← x − y` in place, returning the borrow.
fn sub_in_place(x: &mut [u64], y: &[u64]) -> u64 {
    let mut bo = 0;
    for (xi, &yi) in x.iter_mut().zip(y) {
        let (d, b) = super::uint::sbb(*xi, yi, bo);
        *xi = d;
        bo = b;
    }
    bo
}

/// `x ← x + (y & mask)` in place, returning the carry. `mask` is 0 or all
/// ones derived from a secret bit; it goes through `ct::barrier`, as in
/// `u64::conditional_select`, because otherwise LLVM sees the 0 / −1 range
/// and on x86 can turn the masked add into a branch.
fn add_masked_in_place(x: &mut [u64], y: &[u64], mask: u64) -> u64 {
    let mask = crate::ct::barrier::opaque(mask);
    let mut c = 0;
    for (xi, &yi) in x.iter_mut().zip(y) {
        let (s, co) = super::uint::adc(*xi, yi & mask, c);
        *xi = s;
        c = co;
    }
    c
}

/// `a⁻¹ mod m` for a public odd `m ≥ 3` and a secret `a`, and whether there is
/// one. The result has `m`'s limb count.
///
/// The binary extended GCD, `2·bits(m)` rounds of one of four steps. Invariant:
/// `A·a ≡ u` and `C·a ≡ v (mod m)`, with `u` or `v` shrinking by at least one bit
/// in each round until `u = 0`, at which point `v = gcd(a, m)` and `C` is the
/// inverse if that is 1. Every step updates exactly one side: `(u, A)` if u is
/// even, or both are odd and `u ≥ v`, and otherwise `(v, C)`. Each round therefore
/// selects that side into a scratch pair, applies the one shared shape -
/// subtract the other side when both `u` and `v` are odd, then halve (mod
/// `m` for the coefficient) - and writes it back under the same mask. That
/// is one subtraction and one halving per round, all in place over fixed scratch
/// buffers.
/// Every limb loop runs over `m`'s (public) width and every choice is a
/// mask, so nothing branches on or is indexed by `a`.
fn inv_mod_odd_ct_boxed(a: &BoxedUint, m: &BoxedUint) -> (BoxedUint, Choice) {
    assert!(m.is_odd(), "inv_mod_odd_ct_boxed: modulus must be odd");
    let n = m.limbs();
    let ml = m.as_limbs();
    let mut u = a.reduce(m).limbs_resized(n);
    let mut v = ml.to_vec();
    let mut big_a = alloc::vec![0u64; n];
    big_a[0] = 1;
    let mut big_c = alloc::vec![0u64; n];
    let mut x = alloc::vec![0u64; n];
    let mut t = alloc::vec![0u64; n];
    let mut d = alloc::vec![0u64; n];
    for _ in 0..2 * m.bit_len() {
        let u_odd = Choice::from((u[0] & 1) as u8);
        let v_odd = Choice::from((v[0] & 1) as u8);
        // u ≥ v, from the borrow of u − v (computed into `t`, discarded).
        t.copy_from_slice(&u);
        let u_ge_v = !Choice::from(sub_in_place(&mut t, &v) as u8);
        let both = u_odd & v_odd;
        // The (u, A) side moves when u is even, or both are odd and u ≥ v.
        let su = !u_odd | (v_odd & u_ge_v);

        // Integer side: x = selected, minus the other when both are odd
        // (then x ≥ other, so no borrow), halved.
        x.copy_from_slice(&v);
        cmov(&mut x, &u, su);
        t.copy_from_slice(&u);
        cmov(&mut t, &v, su); // t = the other side
        d.copy_from_slice(&x);
        sub_in_place(&mut d, &t);
        cmov(&mut x, &d, both);
        shr1_in_place(&mut x, 0);
        cmov(&mut u, &x, su);
        cmov(&mut v, &x, !su);

        // Coefficient side, mod m: X = selected − other (mod m) when both
        // are odd, then X / 2 mod m.
        x.copy_from_slice(&big_c);
        cmov(&mut x, &big_a, su);
        t.copy_from_slice(&big_a);
        cmov(&mut t, &big_c, su);
        d.copy_from_slice(&x);
        let borrow = sub_in_place(&mut d, &t);
        add_masked_in_place(&mut d, ml, borrow.wrapping_neg());
        cmov(&mut x, &d, both);
        // Halve mod m: (x + m) / 2 when x is odd, x / 2 otherwise; the carry
        // out of x + m becomes the shifted-in top bit.
        let odd = x[0] & 1;
        let carry = add_masked_in_place(&mut x, ml, odd.wrapping_neg());
        shr1_in_place(&mut x, carry);
        cmov(&mut big_a, &x, su);
        cmov(&mut big_c, &x, !su);
    }
    crate::zeroize::Zeroize::zeroize(d.as_mut_slice());
    crate::zeroize::Zeroize::zeroize(x.as_mut_slice());
    crate::zeroize::Zeroize::zeroize(t.as_mut_slice());
    crate::zeroize::Zeroize::zeroize(u.as_mut_slice());
    crate::zeroize::Zeroize::zeroize(big_a.as_mut_slice());
    let is_one = BoxedUint::from_limbs(v).ct_eq(&BoxedUint::from_u64(1));
    (BoxedUint::from_limbs(big_c), is_one)
}

/// `e⁻¹ mod phi` for a public odd `e ≥ 3` and a secret `phi > e` of either parity,
/// and whether there is one. The result has `phi`'s limb count.
///
/// With `t = phi mod e` and `y = (−t)⁻¹ mod e`, `1 + phi·y` is an exact multiple of
/// `e`, and `d = (1 + phi·y)/e` satisfies `e·d ≡ 1 (mod phi)` and `d < phi`. So `d`
/// fits in `phi`'s limbs, and everything can be computed modulo their radix.
pub(crate) fn inv_mod_ct_boxed(e: &BoxedUint, phi: &BoxedUint) -> (BoxedUint, Choice) {
    assert!(e.is_odd(), "inv_mod_ct_boxed: e must be odd");
    let w = phi.limbs();
    let t = phi.reduce(e);
    let zero = alloc::vec![0u64; e.limbs()];
    let neg_t = sub_mod_limbs(&zero, &t.limbs_at(e.limbs()), e.as_limbs());
    // When there is no inverse `y` is garbage, and the arithmetic below runs on it
    // regardless (same work).
    let (y, ok) = inv_mod_odd_ct_boxed(&BoxedUint::from_limbs(neg_t), e);
    // e⁻¹ mod 2^(64·w) by Newton iteration on the public `e`.
    let e_low = e.limbs_resized(w);
    let mut inv = e_low.clone();
    let mut correct_bits = 3;
    while correct_bits < w * LIMB_BITS {
        let e_inv = BoxedUint::from_limbs(e_low.clone())
            .mul(&BoxedUint::from_limbs(inv.clone()))
            .limbs_resized(w);
        let two_minus = BoxedUint::from_u64(2).limbs_resized(w);
        let (two_minus, _) = sbb_limbs(&two_minus, &e_inv, 0);
        inv = BoxedUint::from_limbs(inv)
            .mul(&BoxedUint::from_limbs(two_minus))
            .limbs_resized(w);
        correct_bits *= 2;
    }
    let num = Zeroizing::new(phi.mul(&y).limbs_resized(w));
    let (num, _) = adc_limbs(&num, &BoxedUint::from_u64(1).limbs_resized(w), 0);
    let d = BoxedUint::from_limbs(num)
        .mul(&BoxedUint::from_limbs(inv))
        .limbs_resized(w);
    (BoxedUint::from_limbs(d), ok)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bignum::test_support::inverse_oracle::inv_mod_boxed;

    fn lcg(state: &mut u64) -> u64 {
        *state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *state ^ (*state >> 29)
    }

    fn random(state: &mut u64, limbs: usize) -> Vec<u64> {
        (0..limbs).map(|_| lcg(state)).collect()
    }

    fn public((value, present): (BoxedUint, Choice)) -> Option<BoxedUint> {
        present.declassify().then_some(value)
    }

    /// The in-place one-sided xgcd against the variable-time Euclid oracle
    /// across widths, including short moduli, non-coprime inputs, `a ≡ 0`,
    /// `a = 1`, `a = m − 1`, and `a` wider than `m`.
    #[test]
    fn inverse_modulo_an_odd_number_matches_euclid() {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        for limbs in 1..=17usize {
            for k in 0..4 {
                let mut ml = random(&mut state, limbs);
                if k == 1 {
                    ml[limbs - 1] = (ml[limbs - 1] >> 37).max(1);
                }
                if k == 2 {
                    // A multiple of 3, so inputs sharing that factor exist.
                    ml[limbs - 1] >>= 2;
                    ml[0] |= 1;
                    let m3 = BoxedUint::from_limbs(ml.clone()).mul(&BoxedUint::from_u64(3));
                    ml = m3.as_limbs().to_vec();
                }
                ml[0] |= 1;
                if ml == [1] {
                    ml[0] = 3;
                }
                let m = BoxedUint::from_limbs(ml);
                let mut inputs = alloc::vec![
                    BoxedUint::zero(1),
                    BoxedUint::from_u64(1),
                    BoxedUint::from_u64(3),
                    m.sub(&BoxedUint::from_u64(1)),
                    m.clone(),
                ];
                for w in [limbs, limbs + 2] {
                    inputs.push(BoxedUint::from_limbs(random(&mut state, w)));
                }
                for a in &inputs {
                    assert_eq!(
                        public(inv_mod_odd_ct_boxed(a, &m)),
                        inv_mod_boxed(a, &m),
                        "a={:x?} m={:x?}",
                        a.as_limbs(),
                        m.as_limbs()
                    );
                }
            }
        }
    }

    /// Even and odd `φ` alike, for exponents up to the 256 bits that an RSA key
    /// may have, and with `φ` in more limbs than it needs.
    #[test]
    fn inverse_of_a_public_exponent_matches_euclid() {
        let mut state = 0xdead_beef_0bad_f00du64;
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
                let d = public(inv_mod_ct_boxed(e, &phi));
                assert_eq!(d, inv_mod_boxed(e, &phi), "e={:x?}", e.as_limbs());
                if let Some(d) = d {
                    assert!(d.lt(&phi));
                    assert_eq!(e.mul(&d).reduce(&phi), BoxedUint::from_u64(1));
                }
            }
        }
    }
}
