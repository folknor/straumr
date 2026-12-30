//! Native base-field arithmetic for NIST P-256 over the prime
//! `p = 2²⁵⁶ − 2²²⁴ + 2¹⁹² + 2⁹⁶ − 1`, in Montgomery form.
//!
//! Field elements are held as **Montgomery residues** `a·R mod p` with
//! `R = 2²⁵⁶`, four little-endian `u64` limbs in `[0, p)`. Multiplication is
//! a schoolbook 256×256→512 product followed by a word-serial Montgomery
//! reduction specialised to `p`: because `p ≡ −1 (mod 2⁶⁴)` the Montgomery
//! constant is `n' = −p⁻¹ mod 2⁶⁴ = 1`, so each of the four reduction steps
//! takes its multiplier straight from the lowest live limb, and `m·p =
//! m·2²⁵⁶ − m·2²²⁴ + m·2¹⁹² + m·2⁹⁶ − m` adds into the accumulator through two
//! shifted terms (limb `i` is cleared exactly, limb `i+1` gains `m·2³²`, limb
//! `i+3` gains `m·(2⁶⁴ − 2³² + 1)`), never a general 64×64 multiply. This
//! replaced the FIPS 186 / Solinas fold of the plain-residue backend. The fold costs
//! nine signed 32-bit word recombinations plus a `+8p` offset and a second
//! fold, about 14 ns on its own, where the Montgomery pass is four fixed
//! shift-and-add steps.
//!
//! Only the SEC1 boundaries convert: [`to_mont`] on decode / [`from_mont`]
//! on encode (each one multiplication), so the point formulas run entirely
//! in Montgomery form and the precomputed generator table is stored in it.
//!
//! Everything is constant time in the element values: all loop bounds are
//! fixed, carries propagate on a fixed schedule, and the final
//! canonicalisation is a mask-based conditional subtraction. Inversion is
//! the Bernstein-Yang safegcd over a fixed 590-divstep schedule
//! ([`SafegcdModulus`]) on the Montgomery representative, corrected back
//! into Montgomery form by one multiplication with `R³`.
//!
//! The generic-Montgomery path is retained under `#[cfg(test)]` as a
//! differential oracle: every operation is cross-checked against
//! [`MontModulus`] (which uses the same `R`, so Montgomery products compare
//! limb-for-limb) over edge values and large
//! deterministic random batches.
//!
//! [`MontModulus`]: crate::bignum::MontModulus
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]
#![allow(
    clippy::cast_possible_wrap,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]
#![allow(
    clippy::cast_sign_loss,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]

use crate::bignum::Uint;
use crate::bignum::safegcd::SafegcdModulus;
use crate::ct::barrier::mask_from_bit;

/// A 256-bit base-field element in Montgomery form (`a·R mod p`, `R = 2²⁵⁶`),
/// four little-endian 64-bit limbs in `[0, p)`.
pub(crate) type Fe = super::weierstrass::Field<super::curves::P256Params, 4>;

/// The prime `p = 2²⁵⁶ − 2²²⁴ + 2¹⁹² + 2⁹⁶ − 1` as little-endian 64-bit limbs.
pub(crate) const P_LIMBS: [u64; 4] = *P.as_limbs();

/// The prime `p` as a [`Uint`].
pub(crate) const P: Uint<4> = Uint::from_be_hex_const(super::CurveId::P256.params().p);

/// `R mod p = 2²⁵⁶ − p = 2²²⁴ − 2¹⁹² − 2⁹⁶ + 1`: the Montgomery form of `1`.
const R_LIMBS: [u64; 4] = [
    0x0000_0000_0000_0001,
    0xFFFF_FFFF_0000_0000,
    0xFFFF_FFFF_FFFF_FFFF,
    0x0000_0000_FFFF_FFFE,
];

/// The field element `1` in Montgomery form (`R mod p`).
pub(crate) const ONE: Fe = Fe::from_limbs(R_LIMBS);

/// `R² mod p`, the [`to_mont`] multiplier, derived at compile time by 256
/// modular doublings of `R mod p`.
const R2: Uint<4> = {
    let mut x = R_LIMBS;
    let mut i = 0;
    while i < 256 {
        x = double_mod_p(&x);
        i += 1;
    }
    Uint::from_limbs(x)
};

/// `R³ mod p`: turns the safegcd inverse of a Montgomery representative
/// (`(aR)⁻¹ = a⁻¹R⁻¹`) back into Montgomery form (`a⁻¹R`) with one
/// multiplication (`a⁻¹R⁻¹ · R³ · R⁻¹`).
const R3: Uint<4> = mul_const(&R2, &R2);

/// Computes `r - p` over four limbs plus an incoming high bit `hi` (so the
/// operand is `hi·2²⁵⁶ + r`, `hi ∈ {0, 1}`), returning the difference limbs
/// and a 0/1 bit that is 1 iff `hi·2²⁵⁶ + r >= p` (i.e. the subtraction did
/// not underflow). The caller applies the runtime or const barrier.
#[inline(always)]
const fn sub_p_bit(r: &[u64; 4], hi: u64) -> ([u64; 4], u64) {
    let mut out = [0u64; 4];
    let mut borrow: u128 = 0;
    let mut i = 0;
    while i < 4 {
        // r[i] - P_LIMBS[i] - borrow, in two's-complement over 128 bits.
        let tmp = (r[i] as u128).wrapping_sub(P_LIMBS[i] as u128 + borrow);
        out[i] = tmp as u64;
        borrow = (tmp >> 64) & 1;
        i += 1;
    }
    // The value is >= p iff there is a high bit, or no final borrow.
    (out, hi | (borrow as u64 ^ 1))
}

/// Selects the first argument for a set mask.
#[inline(always)]
const fn select(a: &[u64; 4], b: &[u64; 4], mask: crate::ct::barrier::Mask) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut i = 0;
    while i < 4 {
        out[i] = mask.select(a[i], b[i]);
        i += 1;
    }
    out
}

/// Reduces `(r, hi)` - a value `hi·2²⁵⁶ + r` with `hi <= 1` and `r < 2²⁵⁶`,
/// known to be `< 2p` - into canonical `[0, p)` form via one mask-based
/// conditional subtraction of `p` (a value `< 2p` needs at most one). The
/// subtraction runs unconditionally and selects via a mask, so there is no
/// secret-dependent branch.
#[inline(always)]
fn reduce_once(r: [u64; 4], hi: u64) -> [u64; 4] {
    let (diff, ge) = sub_p_bit(&r, hi);
    select(&diff, &r, mask_from_bit(ge))
}

/// [`reduce_once`] for the compile-time constant chain.
#[inline(always)]
const fn reduce_once_const(r: [u64; 4], hi: u64) -> [u64; 4] {
    let (diff, ge) = sub_p_bit(&r, hi);
    select(&diff, &r, crate::ct::barrier::Mask::public_const(ge))
}

/// `2a mod p` for `a < p` (compile-time constant derivation only).
const fn double_mod_p(a: &[u64; 4]) -> [u64; 4] {
    let mut r = [0u64; 4];
    let mut carry = 0u64;
    let mut i = 0;
    while i < 4 {
        r[i] = (a[i] << 1) | carry;
        carry = a[i] >> 63;
        i += 1;
    }
    reduce_once_const(r, carry)
}

/// Schoolbook 256×256→512 multiply of two little-endian 4-limb operands.
#[inline(always)]
const fn mul_wide(a: &[u64; 4], b: &[u64; 4]) -> [u64; 8] {
    let mut t = [0u64; 8];
    let mut i = 0;
    while i < 4 {
        let mut carry: u128 = 0;
        let mut j = 0;
        while j < 4 {
            let acc = (t[i + j] as u128) + (a[i] as u128) * (b[j] as u128) + carry;
            t[i + j] = acc as u64;
            carry = acc >> 64;
            j += 1;
        }
        t[i + 4] = carry as u64;
        i += 1;
    }
    t
}

/// Dedicated 256-bit squaring: the six cross products are computed once and
/// doubled (the cross sum is `< 2⁵¹¹`, so the shift cannot overflow), then the
/// four diagonal squares are added in. Saves six of the sixteen schoolbook
/// word multiplies versus `mul_wide(a, a)`.
#[inline(always)]
const fn sqr_wide(a: &[u64; 4]) -> [u64; 8] {
    let mut t = [0u64; 8];

    // Cross products a[i]·a[j] for i < j, accumulated at position i + j.
    let mut carry: u128 = 0;
    let mut j = 1;
    while j < 4 {
        let acc = (t[j] as u128) + (a[0] as u128) * (a[j] as u128) + carry;
        t[j] = acc as u64;
        carry = acc >> 64;
        j += 1;
    }
    t[4] = carry as u64;
    carry = 0;
    let mut j = 2;
    while j < 4 {
        let acc = (t[1 + j] as u128) + (a[1] as u128) * (a[j] as u128) + carry;
        t[1 + j] = acc as u64;
        carry = acc >> 64;
        j += 1;
    }
    t[5] = carry as u64;
    let acc = (t[5] as u128) + (a[2] as u128) * (a[3] as u128);
    t[5] = acc as u64;
    t[6] = (acc >> 64) as u64;

    // Double the cross-product sum (top bit provably clear).
    let mut top = 0u64;
    let mut i = 0;
    while i < 8 {
        let v = t[i];
        t[i] = (v << 1) | top;
        top = v >> 63;
        i += 1;
    }

    // Add the diagonal squares a[i]² at position 2i.
    let mut carry: u128 = 0;
    let mut i = 0;
    while i < 4 {
        let sq = (a[i] as u128) * (a[i] as u128);
        let acc = (t[2 * i] as u128) + (sq & 0xFFFF_FFFF_FFFF_FFFF) + carry;
        t[2 * i] = acc as u64;
        carry = acc >> 64;
        let acc = (t[2 * i + 1] as u128) + (sq >> 64) + carry;
        t[2 * i + 1] = acc as u64;
        carry = acc >> 64;
        i += 1;
    }
    t
}

/// Montgomery reduction of a 512-bit product `t < p·2²⁵⁶` (true of any
/// product of two residues `< p`): returns `t·R⁻¹ mod p` in canonical
/// `[0, p)` form.
///
/// Word-serial (`i = 0..4`): with `m = t[i]` (the Montgomery constant is
/// `n' = 1` because `p ≡ −1 mod 2⁶⁴`), `t += m·p·2⁶⁴ⁱ` clears limb `i`
/// exactly - `t[i] + m·(2⁶⁴ − 1) = m·2⁶⁴` - and the carried `m` folds into
/// the next limb's `m·(2³² − 1)` to make `m·2³²`; limb `i+2` only takes the
/// carry (`p`'s third limb is zero) and limb `i+3` takes `m·(2⁶⁴ − 2³² + 1)`,
/// formed by shifts. The carry out of limb `i+3` is not propagated to the
/// top: it belongs to limb `i+4`, which is exactly the limb the next step
/// updates last, so it rides along as that step's extra addend (the `u128`
/// sum stays below `2¹²⁸ − 2⁹⁶ + 3·2⁶⁴`, so it cannot overflow); only the
/// last step's carry needs an explicit add into limb 7. After four steps
/// the low 256 bits are zero and `t[4..8]` plus the carry-out is `< 2p`,
/// so one masked subtraction canonicalises.
#[inline(always)]
fn mont_reduce(t: &[u64; 8]) -> [u64; 4] {
    let (r, hi) = mont_reduce_raw(t);
    reduce_once(r, hi)
}

/// [`mont_reduce`] for the compile-time constant chain.
#[inline(always)]
const fn mont_reduce_const(t: &[u64; 8]) -> [u64; 4] {
    let (r, hi) = mont_reduce_raw(t);
    reduce_once_const(r, hi)
}

/// The reduction proper, up to (not including) the final masked `−p`:
/// returns the value as four limbs plus a high bit, `< 2p`.
#[inline(always)]
const fn mont_reduce_raw(t: &[u64; 8]) -> ([u64; 4], u64) {
    let mut acc = *t;
    let mut carry: u128 = 0;
    let mut i = 0;
    while i < 4 {
        let m = acc[i];
        // Limb i: acc[i] + m·(2⁶⁴ − 1) = m·2⁶⁴ - zero, carry m.
        // Limb i+1: acc[i+1] + m·(2³² − 1) + m = acc[i+1] + m·2³².
        let r = (acc[i + 1] as u128) + ((m as u128) << 32);
        acc[i + 1] = r as u64;
        let r = (acc[i + 2] as u128) + (r >> 64);
        acc[i + 2] = r as u64;
        let m3 = ((m as u128) << 64) + (m as u128) - ((m as u128) << 32);
        let r = (acc[i + 3] as u128) + m3 + (r >> 64) + carry;
        acc[i + 3] = r as u64;
        carry = r >> 64;
        i += 1;
    }
    let r = (acc[7] as u128) + carry;
    ([acc[4], acc[5], acc[6], r as u64], (r >> 64) as u64)
}

/// Returns `(a + b) mod p`. Operands must be in `[0, p)` (representation
/// agnostic: Montgomery form is closed under addition).
#[inline]
pub(crate) fn add(a: &Fe, b: &Fe) -> Fe {
    // a + b = a − (p − b): `p − b` is in [1, p] and needs no reduction, and
    // the subtraction's masked +p is cheaper than a sum's masked −p
    // (which needs a full compare-and-select after the carry chain).
    let b = b.as_limbs();
    let mut nb = [0u64; 4];
    let mut borrow: u128 = 0;
    let mut i = 0;
    while i < 4 {
        let tmp = (P_LIMBS[i] as u128).wrapping_sub(b[i] as u128 + borrow);
        nb[i] = tmp as u64;
        borrow = (tmp >> 64) & 1;
        i += 1;
    }
    sub_limbs(a.as_limbs(), &nb)
}

/// Returns `(a - b) mod p`. Operands must be in `[0, p)`.
#[inline]
pub(crate) fn sub(a: &Fe, b: &Fe) -> Fe {
    sub_limbs(a.as_limbs(), b.as_limbs())
}

/// `(a − b) mod p` on raw limbs, for `a < p` and `b <= p`.
#[inline(always)]
fn sub_limbs(a: &[u64; 4], b: &[u64; 4]) -> Fe {
    let mut r = [0u64; 4];
    let mut borrow: u128 = 0;
    let mut i = 0;
    while i < 4 {
        let tmp = (a[i] as u128).wrapping_sub(b[i] as u128 + borrow);
        r[i] = tmp as u64;
        borrow = (tmp >> 64) & 1;
        i += 1;
    }
    // On underflow, add p back (constant-time, mask-driven).
    let mask = mask_from_bit(borrow as u64);
    let mut out = [0u64; 4];
    let mut carry: u128 = 0;
    let mut j = 0;
    while j < 4 {
        let acc = (r[j] as u128) + ((P_LIMBS[j] & mask.word()) as u128) + carry;
        out[j] = acc as u64;
        carry = acc >> 64;
        j += 1;
    }
    Fe::from_limbs(out)
}

/// Returns `(c·a) mod p` for a small constant `1 <= c <= 8` (representation
/// agnostic, like [`add`]): the point formulas' `3·t`, `4·t` and `8·t` in
/// one pass instead of a chain of two or three modular additions.
///
/// `a·c` is four limbs plus a top word `hi < c`; since `2²⁵⁶ ≡ R (mod p)`
/// with `R = 2²⁵⁶ − p < 2²²⁴`, `hi·2²⁵⁶ + r ≡ r + hi·R`, and that sum is
/// `< 2²⁵⁶ + 2²²⁷ < 2p`, so one masked subtraction canonicalises.
#[inline]
pub(crate) fn mul_small(a: &Fe, c: u64) -> Fe {
    debug_assert!((1..=8).contains(&c));
    let a = a.as_limbs();
    let mut r = [0u64; 4];
    let mut carry: u128 = 0;
    let mut i = 0;
    while i < 4 {
        let acc = (a[i] as u128) * (c as u128) + carry;
        r[i] = acc as u64;
        carry = acc >> 64;
        i += 1;
    }
    let hi = carry as u64;
    let mut out = [0u64; 4];
    let mut carry: u128 = 0;
    let mut i = 0;
    while i < 4 {
        let acc = (r[i] as u128) + (hi as u128) * (R_LIMBS[i] as u128) + carry;
        out[i] = acc as u64;
        carry = acc >> 64;
        i += 1;
    }
    Fe::from_limbs(reduce_once(out, carry as u64))
}

/// Returns `(-a) mod p`. The operand must be in `[0, p)`.
#[inline]
pub(crate) fn negate(a: &Fe) -> Fe {
    let a = a.as_limbs();
    // p - a, then select 0 when a == 0 (since p - 0 == p is non-canonical).
    let mut r = [0u64; 4];
    let mut borrow: u128 = 0;
    let mut i = 0;
    while i < 4 {
        let tmp = (P_LIMBS[i] as u128).wrapping_sub(a[i] as u128 + borrow);
        r[i] = tmp as u64;
        borrow = (tmp >> 64) & 1;
        i += 1;
    }
    // Branch-free zero test: OR the limbs, fold to a 0/1 bit, build a mask.
    let or = a[0] | a[1] | a[2] | a[3];
    let zero_mask = crate::ct::barrier::eq_mask(or, 0);
    Fe::from_limbs(select(&[0u64; 4], &r, zero_mask))
}

/// Montgomery product `a·b·R⁻¹ mod p`: the Montgomery form of the product of
/// two Montgomery-form operands. Operands must be in `[0, p)`.
#[inline]
pub(crate) fn mul(a: &Fe, b: &Fe) -> Fe {
    Fe::from_limbs(mont_reduce(&mul_wide(a.as_limbs(), b.as_limbs())))
}

/// Montgomery reduction for public compile-time constants.
#[inline]
const fn mul_const(a: &Uint<4>, b: &Uint<4>) -> Uint<4> {
    Uint::from_limbs(mont_reduce_const(&mul_wide(a.as_limbs(), b.as_limbs())))
}

/// Montgomery square `a²·R⁻¹ mod p`. The operand must be in `[0, p)`.
#[inline]
pub(crate) fn square(a: &Fe) -> Fe {
    Fe::from_limbs(mont_reduce(&sqr_wide(a.as_limbs())))
}

/// Converts a plain residue `a < p` into Montgomery form `a·R mod p`.
#[inline]
pub(crate) fn to_mont(a: &Uint<4>) -> Fe {
    Fe::from_limbs(mont_reduce(&mul_wide(a.as_limbs(), R2.as_limbs())))
}

/// [`to_mont`] for compile-time constants (see [`mul_const`]).
#[inline]
pub(crate) const fn to_mont_const(a: &Uint<4>) -> Fe {
    Fe::encoded(mul_const(a, &R2))
}

/// Converts a Montgomery-form element back into the plain residue `a < p`.
#[inline]
pub(crate) fn from_mont(a: &Fe) -> Uint<4> {
    Uint::from_limbs(mont_reduce(&mul_wide(a.as_limbs(), Uint::ONE.as_limbs())))
}

/// The safegcd inversion context for `p`, built at compile time.
const SAFEGCD_P: SafegcdModulus = SafegcdModulus::new(&P);

/// Returns the Montgomery-form inverse `a⁻¹·R mod p` of a Montgomery-form
/// `a·R` in `[0, p)`; the inverse of `0` is `0`. Bernstein-Yang safegcd on
/// the representative gives `(aR)⁻¹ = a⁻¹R⁻¹`, which one multiplication by
/// `R³` turns into `a⁻¹R`. A fixed 590-divstep schedule with masked steps,
/// so constant time in `a`.
pub(crate) fn invert(a: &Fe) -> Fe {
    Fe::from_limbs(mont_reduce(&mul_wide(
        SAFEGCD_P.invert(a.raw()).as_limbs(),
        R3.as_limbs(),
    )))
}

#[cfg(test)]
mod tests {
    //! Differential tests: the native Montgomery backend must agree
    //! byte-for-byte with the generic Montgomery oracle ([`MontModulus`],
    //! same R, so products compare directly) across edge cases and random batches.

    use super::*;
    type Integer = Uint<4>;
    use crate::bignum::MontModulus;

    use straumr_test_support::random::Stream;

    /// Generic-Montgomery differential oracle over the same prime.
    struct Oracle {
        fp: MontModulus<4, super::super::curves::P256Params>,
    }

    impl Oracle {
        fn new() -> Self {
            Oracle {
                fp: MontModulus::new(P),
            }
        }
        fn add(&self, a: &Integer, b: &Integer) -> Integer {
            self.fp.add_mod(a, b)
        }
        fn sub(&self, a: &Integer, b: &Integer) -> Integer {
            self.fp.sub_mod(a, b)
        }
        /// Plain-residue product.
        fn mul_plain(&self, a: &Integer, b: &Integer) -> Integer {
            self.fp.mul_mod(a, b)
        }
        /// Montgomery product.
        fn mont_mul(&self, a: &Integer, b: &Integer) -> Integer {
            *self.fp.mont_mul(&Fe::encoded(*a), &Fe::encoded(*b)).raw()
        }
        fn negate(&self, a: &Integer) -> Integer {
            self.fp.sub_mod(&Integer::ZERO, a)
        }
        /// Plain-residue inverse.
        fn invert_plain(&self, a: &Integer) -> Integer {
            self.fp.inv_prime(a)
        }
    }

    /// A pseudo-random 256-bit value reduced into `[0, p)`.
    fn rand_fe(rng: &mut Stream) -> Integer {
        let limbs = [rng.word(), rng.word(), rng.word(), rng.word()];
        Integer::from_limbs(limbs).reduce(&P)
    }

    /// Field elements at and around the dangerous boundaries, all in `[0, p)`.
    /// The Montgomery reduction's shifted terms are stressed hardest by power-of-two words
    /// (2⁹⁶, 2¹⁹², 2²²⁴) and saturated-word values.
    fn edge_cases() -> [Integer; 14] {
        let p_minus_1 = P.wrapping_sub(&Integer::ONE);
        let p_minus_2 = P.wrapping_sub(&Integer::from_u64(2));
        // 2²⁵⁶ − 1 reduced mod p (== R − 1, the largest near-2²⁵⁶ pattern).
        let all_ones = Integer::from_limbs([u64::MAX; 4]).reduce(&P);
        [
            Integer::ZERO,
            Integer::ONE,
            Integer::from_u64(2),
            Integer::from_u64(7),
            p_minus_1,
            p_minus_2,
            all_ones,
            // 2⁹⁶, 2¹⁹², 2²²⁴ - the prime's own power-of-two terms.
            Integer::from_limbs([0, 1 << 32, 0, 0]),
            Integer::from_limbs([0, 0, 0, 1]),
            Integer::from_limbs([0, 0, 0, 1 << 32]),
            // R mod p and R − 1.
            *ONE.raw(),
            Integer::from_limbs([0, R_LIMBS[1], R_LIMBS[2], R_LIMBS[3]]),
            // Alternating saturated 32-bit words.
            Integer::from_limbs([0xFFFF_FFFF, 0xFFFF_FFFF_0000_0000, 0xFFFF_FFFF, 0]),
            // High half saturated, low half zero.
            Integer::from_limbs([0, 0, u64::MAX, 0xFFFF_FFFF]),
        ]
    }

    fn bytes(a: &Integer) -> [u8; 32] {
        let mut out = [0u8; 32];
        a.write_be_bytes(&mut out);
        out
    }

    /// Binary operations on two residues `a, b` (interpreted both as plain
    /// values and as Montgomery representatives).
    fn check_pair(g: &Oracle, a: &Integer, b: &Integer) {
        assert_eq!(
            bytes(&g.add(a, b)),
            bytes(add(&Fe::encoded(*a), &Fe::encoded(*b)).raw()),
            "add mismatch: a={:x?} b={:x?}",
            a.as_limbs(),
            b.as_limbs()
        );
        assert_eq!(
            bytes(&g.sub(a, b)),
            bytes(sub(&Fe::encoded(*a), &Fe::encoded(*b)).raw()),
            "sub mismatch: a={:x?} b={:x?}",
            a.as_limbs(),
            b.as_limbs()
        );
        // Montgomery product against the generic CIOS (same R).
        assert_eq!(
            bytes(&g.mont_mul(a, b)),
            bytes(mul(&Fe::encoded(*a), &Fe::encoded(*b)).raw()),
            "mont mul mismatch: a={:x?} b={:x?}",
            a.as_limbs(),
            b.as_limbs()
        );
        // Plain product through the conversion: (aR)·b·R⁻¹ = ab.
        let plain = mul(&to_mont(a), &Fe::encoded(*b));
        assert_eq!(
            bytes(&g.mul_plain(a, b)),
            bytes(plain.raw()),
            "plain mul mismatch: a={:x?} b={:x?}",
            a.as_limbs(),
            b.as_limbs()
        );
    }

    fn check_unary(g: &Oracle, a: &Integer) {
        assert_eq!(
            bytes(&g.mont_mul(a, a)),
            bytes(square(&Fe::encoded(*a)).raw()),
            "square mismatch: a={:x?}",
            a.as_limbs()
        );
        assert_eq!(
            bytes(&g.negate(a)),
            bytes(negate(&Fe::encoded(*a)).raw()),
            "negate mismatch: a={:x?}",
            a.as_limbs()
        );
        // Small-constant multiples against repeated (oracle) addition.
        let mut sum = *a;
        for c in 1..=8u64 {
            assert_eq!(
                bytes(&sum),
                bytes(mul_small(&Fe::encoded(*a), c).raw()),
                "mul_small({c}) mismatch: a={:x?}",
                a.as_limbs()
            );
            sum = g.add(&sum, a);
        }
        // Conversions round-trip and match the generic oracle's.
        let am = to_mont(a);
        assert_eq!(
            bytes(g.fp.to_mont(a).raw()),
            bytes(am.raw()),
            "to_mont mismatch"
        );
        assert_eq!(bytes(&from_mont(&am)), bytes(a), "from_mont round trip");
        // Inverse of the Montgomery form is the Montgomery form of the
        // plain inverse.
        assert_eq!(
            bytes(to_mont(&g.invert_plain(a)).raw()),
            bytes(invert(&am).raw()),
            "invert mismatch: a={:x?}",
            a.as_limbs()
        );
    }

    #[test]
    fn constants() {
        let g = Oracle::new();
        assert_eq!(
            bytes(ONE.raw()),
            bytes(g.fp.to_mont(&Integer::ONE).raw()),
            "R mod p"
        );
        assert_eq!(bytes(&R2), bytes(g.fp.to_mont(ONE.raw()).raw()), "R² mod p");
        assert_eq!(bytes(&R3), bytes(g.fp.to_mont(&R2).raw()), "R³ mod p");
        assert_eq!(bytes(&from_mont(&ONE)), bytes(&Integer::ONE));
        assert_eq!(bytes(to_mont(&Integer::ONE).raw()), bytes(ONE.raw()));
    }

    #[test]
    fn native_matches_generic_edge_cases() {
        let g = Oracle::new();
        let cases = edge_cases();
        for a in &cases {
            check_unary(&g, a);
            for b in &cases {
                check_pair(&g, a, b);
            }
        }
    }

    #[test]
    fn native_matches_generic_random_batch() {
        let g = Oracle::new();
        let mut rng = Stream::seeded(0x0123_4567_89AB_CDEF);
        // 100k random operands; each iteration exercises every binary op
        // plus the dedicated squaring.
        for _ in 0..100_000 {
            let a = rand_fe(&mut rng);
            let b = rand_fe(&mut rng);
            check_pair(&g, &a, &b);
            assert_eq!(
                bytes(&g.mont_mul(&a, &a)),
                bytes(square(&Fe::encoded(a)).raw())
            );
        }
    }

    #[test]
    fn native_matches_generic_random_unary() {
        let g = Oracle::new();
        let mut rng = Stream::seeded(0xDEAD_BEEF_CAFE_F00D);
        // Inversion is the expensive one; a smaller but still large batch.
        for _ in 0..2_000 {
            let a = rand_fe(&mut rng);
            check_unary(&g, &a);
        }
    }

    #[test]
    fn invert_roundtrips_and_handles_zero() {
        let mut rng = Stream::seeded(0xA5A5_5A5A_F0F0_0F0F);
        for _ in 0..1_000 {
            let a = rand_fe(&mut rng);
            if bool::from(a.is_zero()) {
                continue;
            }
            // In Montgomery form: (aR)·(a⁻¹R)·R⁻¹ = R = ONE.
            assert_eq!(
                bytes(mul(&Fe::encoded(a), &invert(&Fe::encoded(a))).raw()),
                bytes(ONE.raw())
            );
        }
        assert_eq!(bytes(invert(&Fe::ZERO).raw()), bytes(&Integer::ZERO));
    }

    /// Edge-shaped *operands* whose wide products exercise extreme carry
    /// patterns in the reduction.
    #[test]
    fn extreme_word_patterns() {
        let g = Oracle::new();
        let patterns = [
            Integer::from_limbs([u64::MAX, 0, u64::MAX, 0]).reduce(&P),
            Integer::from_limbs([0, u64::MAX, 0, u64::MAX]).reduce(&P),
            Integer::from_limbs([
                0xFFFF_FFFF_0000_0000,
                0xFFFF_FFFF,
                0xFFFF_FFFF_0000_0000,
                0xFFFF_FFFF,
            ])
            .reduce(&P),
            P.wrapping_sub(&Integer::ONE),
            Integer::from_limbs([u64::MAX; 4]).reduce(&P),
        ];
        for a in &patterns {
            for b in &patterns {
                check_pair(&g, a, b);
            }
            check_unary(&g, a);
        }
    }
}
