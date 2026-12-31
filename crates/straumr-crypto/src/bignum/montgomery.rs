//! Constant-time modular arithmetic in Montgomery form.
//!
//! For an odd modulus `N` of `LIMBS` limbs and `R = 2^(64*LIMBS)`, a value `x`
//! is represented in *Montgomery form* as `xR mod N`. The product of two
//! Montgomery-form values is computed with [`MontModulus::raw_product`], which
//! yields `abR^-1 mod N` - i.e. the Montgomery form of `ab mod N` - using the
//! CIOS algorithm with no data-dependent branches.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

use super::mul::mac;
use super::uint::{Limb, adc, sbb};
use crate::ct::barrier::mask_from_bit;

use super::Uint;
use crate::ct::{Choice, ConstantTimeEq};
use straumr_base::wipe::Zeroize;
/// A Montgomery residue for the modulus named by C. Only the field kernels and the
/// precomputed tables construct it from an already encoded representative.
#[repr(transparent)]
pub(crate) struct MontValue<C, const L: usize>(Uint<L>, core::marker::PhantomData<C>);
impl<C, const L: usize> Copy for MontValue<C, L> {}
impl<C, const L: usize> Clone for MontValue<C, L> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<C, const L: usize> MontValue<C, L> {
    pub(crate) const ZERO: Self = Self::encoded(Uint::ZERO);
    pub(crate) const fn encoded(x: Uint<L>) -> Self {
        Self(x, core::marker::PhantomData)
    }
    pub(crate) const fn from_limbs(x: [u64; L]) -> Self {
        Self::encoded(Uint::from_limbs(x))
    }
    pub(crate) const fn raw(&self) -> &Uint<L> {
        &self.0
    }
    pub(crate) const fn as_limbs(&self) -> &[u64; L] {
        self.0.as_limbs()
    }
    pub(crate) fn is_zero(&self) -> Choice {
        self.0.is_zero()
    }
}
impl<C, const L: usize> Zeroize for MontValue<C, L> {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}
impl<C, const L: usize> ConstantTimeEq for MontValue<C, L> {
    fn ct_eq(&self, b: &Self) -> Choice {
        self.0.ct_eq(&b.0)
    }
}
impl<C, const L: usize> crate::ct::ConditionallySelectable for MontValue<C, L> {
    fn conditional_select(a: &Self, b: &Self, c: Choice) -> Self {
        Self::encoded(Uint::conditional_select(&a.0, &b.0, c))
    }
}
#[cfg(test)]
impl<C, const L: usize> PartialEq for MontValue<C, L> {
    fn eq(&self, b: &Self) -> bool {
        self.0 == b.0
    }
}
#[cfg(test)]
impl<C, const L: usize> core::fmt::Debug for MontValue<C, L> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

/// Computes `n^-1 mod 2^64` for odd `n` via Newton's iteration (each step
/// doubles the number of correct low bits; six steps cover 64 bits). Shared
/// with [`super::boxed_montgomery`].
pub(crate) const fn inv_mod_2_64(n: u64) -> u64 {
    let mut x = 1u64; // correct mod 2 (n is odd)
    let mut i = 0;
    while i < 6 {
        x = x.wrapping_mul(2u64.wrapping_sub(n.wrapping_mul(x)));
        i += 1;
    }
    x
}

/// Conditional final subtraction shared by the Montgomery kernels: the
/// `(l + 1)`-limb value `(t, ts)` is `< 2n`; `out ← t − n` when it is `≥ n`,
/// else `out ← t`. One opaque mask covers all limbs.
#[inline(always)]
pub(crate) fn mont_final_sub(n: &[Limb], t: &[Limb], ts: Limb, out: &mut [Limb]) {
    let l = n.len();
    let mut bo: Limb = 0;
    let mut j = 0;
    while j < l {
        let (d, b) = sbb(t[j], n[j], bo);
        out[j] = d;
        bo = b;
        j += 1;
    }
    let (_, borrow) = sbb(ts, 0, bo);
    // All-ones when (t, ts) >= n (no borrow): keep the difference.
    let mask = mask_from_bit(borrow ^ 1);
    let mut j = 0;
    while j < l {
        out[j] = mask.select(out[j], t[j]);
        j += 1;
    }
}

/// CIOS Montgomery multiplication kernel over limb slices: `out ← a·b·R⁻¹
/// mod n` for `R = 2^(64·l)`, `l = n.len()`, `n` odd with `n' = −n⁻¹ mod
/// 2^64`, and `a, b < n` (one operand may be any value `< R`; the result is
/// then `< 2n` before the final subtraction, which still brings it below
/// `n` - [`super::BoxedMontModulus::reduce`] relies on this). `t` is `l`
/// limbs of scratch; `out` receives `l` limbs. Wider slices are cut to `l`
/// up front so the bounds checks hoist out of the loops.
///
/// Each CIOS row is *merged*: the `a·b[i]` accumulation and the `m·n`
/// reduction run in one pass with two independent carry chains, so the
/// row-`i` accumulator is read and written once instead of twice. Rows are
/// then taken two at a time - row `i + 1` consumes row `i`'s output one
/// limb behind, so the pair streams through `t` in a single pass with four
/// carry chains in flight - and an odd `l` finishes with one single-row
/// step. Every loop bound is a function of `l` alone; the only conditional
/// is the odd-`l` tail, a public width.
///
/// The curve engine specialises a separate single-row loop to its fixed moduli.
#[inline(always)]
pub(crate) fn mont_mul_kernel(
    n: &[Limb],
    np: Limb,
    a: &[Limb],
    b: &[Limb],
    t: &mut [Limb],
    out: &mut [Limb],
) {
    let ts = mont_product(n, np, a, b, t);
    mont_final_sub(n, t, ts, out);
}

/// Unreduced product in `t` and the returned high limb. No selection here,
/// so public parameter construction can share the entire accumulation.
#[inline(always)]
const fn mont_product(n: &[Limb], np: Limb, a: &[Limb], b: &[Limb], t: &mut [Limb]) -> Limb {
    let l = n.len();
    let (a, _) = a.split_at(l);
    let (b, _) = b.split_at(l);
    let (t, _) = t.split_at_mut(l);
    let mut j = 0;
    while j < l {
        t[j] = 0;
        j += 1;
    }
    // `t` is the accumulator's low `l` limbs; `ts` its limb `l` (at most 1:
    // the accumulator stays below `a + n < 2n` after every row).
    let mut ts: Limb = 0;
    let mut i = 0;
    while i + 1 < l {
        let b0 = b[i];
        let b1 = b[i + 1];
        // Row i, column 0: decides m0; the low limb cancels.
        let (s0, mut c1) = mac(t[0], a[0], b0, 0);
        let m0 = s0.wrapping_mul(np);
        let (_, mut c2) = mac(s0, m0, n[0], 0);
        // Row i, column 1 -> row-i output limb 0, which row i + 1 consumes
        // at once (its column 0, deciding m1).
        let (s, cc1) = mac(t[1], a[1], b0, c1);
        c1 = cc1;
        let (tp0, cc2) = mac(s, m0, n[1], c2);
        c2 = cc2;
        let (u0, mut d1) = mac(tp0, a[0], b1, 0);
        let m1 = u0.wrapping_mul(np);
        let (_, mut d2) = mac(u0, m1, n[0], 0);
        // Column j of row i is column j − 1 of row i + 1, whose result is
        // limb j − 2 of the pair's output.
        let mut j = 2;
        while j < l {
            let (s, cc1) = mac(t[j], a[j], b0, c1);
            c1 = cc1;
            let (tpj1, cc2) = mac(s, m0, n[j], c2);
            c2 = cc2;
            let (u, dd1) = mac(tpj1, a[j - 1], b1, d1);
            d1 = dd1;
            let (u2, dd2) = mac(u, m1, n[j - 1], d2);
            d2 = dd2;
            t[j - 2] = u2;
            j += 1;
        }
        // Row i's top: limb l − 1 of its output is ts + c1 + c2, limb l the
        // carry out of that sum.
        let s = ts as u128 + c1 as u128 + c2 as u128;
        let tpl1 = s as Limb;
        let tpl = (s >> 64) as Limb;
        let (u, dd1) = mac(tpl1, a[l - 1], b1, d1);
        d1 = dd1;
        let (u2, dd2) = mac(u, m1, n[l - 1], d2);
        d2 = dd2;
        t[l - 2] = u2;
        let s = tpl as u128 + d1 as u128 + d2 as u128;
        t[l - 1] = s as Limb;
        ts = (s >> 64) as Limb;
        i += 2;
    }
    if i < l {
        // Odd width: one merged single row for b[l − 1].
        let bi = b[i];
        let (s0, mut c1) = mac(t[0], a[0], bi, 0);
        let m = s0.wrapping_mul(np);
        let (_, mut c2) = mac(s0, m, n[0], 0);
        let mut j = 1;
        while j < l {
            let (s, cc1) = mac(t[j], a[j], bi, c1);
            c1 = cc1;
            let (s2, cc2) = mac(s, m, n[j], c2);
            c2 = cc2;
            t[j - 1] = s2;
            j += 1;
        }
        let s = ts as u128 + c1 as u128 + c2 as u128;
        t[l - 1] = s as Limb;
        ts = (s >> 64) as Limb;
    }
    ts
}

/// Montgomery squaring kernel over limb slices: `out ← a²·R⁻¹ mod n`,
/// bit-identical to [`mont_mul_kernel`]`(a, a)`, for `a < n`. `p` is
/// `2·l` limbs of scratch holding the full square; `out` receives `l` limbs.
///
/// The square is formed with the usual optimisation - each off-diagonal
/// product `a[i]·a[j]` (`i < j`) once, the triangle doubled by a shift,
/// then the diagonal `a[i]²` added - and the triangle itself takes two rows
/// per pass (row `i + 1` trailing row `i` by one column). The Montgomery
/// reduction is a separate SOS pass over the `2·l`-limb product, also two
/// rows per pass: `m_{i+1}` is decided from row `i`'s updated limb `i + 1`,
/// then both `m·n` rows stream through the product together. Odd `l` ends
/// each phase with a single-row step.
///
/// Constant time: every loop bound and every conditional is a function of
/// `l` and the loop indices (public widths); the doubling is an
/// unconditional shift across the whole product, and the final subtraction
/// is the shared one-mask select.
#[inline(always)]
pub(crate) fn mont_sqr_kernel(n: &[Limb], np: Limb, a: &[Limb], p: &mut [Limb], out: &mut [Limb]) {
    let l = n.len();
    let a = &a[..l];
    let p = &mut p[..2 * l];
    p.fill(0);

    // Off-diagonal triangle, rows i and i + 1 together. Row i writes columns
    // 2i+1 ..= i+l−1 and drops its carry into i+l; row i + 1 writes columns
    // 2i+3 ..= i+l and its carry into i+l+1. From column 2i+3 on both rows
    // contribute, so the merged loop pipelines row i one column ahead.
    let mut i = 0;
    while i + 1 < l {
        let ai = a[i];
        let ai1 = a[i + 1];
        let (s, mut c0) = mac(p[2 * i + 1], ai, ai1, 0);
        p[2 * i + 1] = s;
        let mut c1: Limb = 0;
        if i + 2 < l {
            let (s, cc0) = mac(p[2 * i + 2], ai, a[i + 2], c0);
            c0 = cc0;
            p[2 * i + 2] = s;
        }
        for j in (i + 3)..l {
            let (s, cc0) = mac(p[i + j], ai, a[j], c0);
            c0 = cc0;
            let (s2, cc1) = mac(s, ai1, a[j - 1], c1);
            c1 = cc1;
            p[i + j] = s2;
        }
        if i + 3 <= l {
            // Row i + 1's last product lands on row i's carry column.
            let (s2, cc1) = mac(c0, ai1, a[l - 1], c1);
            p[i + l] = s2;
            p[i + l + 1] = cc1;
        } else {
            p[i + l] = c0;
        }
        i += 2;
    }
    // (An odd l leaves row l − 1, which has no off-diagonal products.)

    // Double the triangle: 2S <= a² < 2^(128·l), so the shift cannot carry
    // out of the 2l-limb product.
    let mut carry: Limb = 0;
    for w in p.iter_mut() {
        let next = *w >> 63;
        *w = (*w << 1) | carry;
        carry = next;
    }

    // Add the diagonal a[i]² at (2i, 2i+1); the odd position's carry-out is
    // the next even position's carry-in. The total is a², so the last carry
    // out is zero.
    let mut carry: Limb = 0;
    for i in 0..l {
        let (s, c) = mac(p[2 * i], a[i], a[i], carry);
        p[2 * i] = s;
        let (s, c2) = adc(p[2 * i + 1], c, 0);
        p[2 * i + 1] = s;
        carry = c2;
    }

    // SOS reduction, two rows per pass. `hi` is the carry riding above the
    // top limb a pass touched (position i + l + 2 for a pair, i + l + 1 for
    // the odd tail), which is exactly where the next pass's top add lands.
    let mut hi: Limb = 0;
    let mut i = 0;
    while i + 1 < l {
        let m0 = p[i].wrapping_mul(np);
        let (_, mut c0) = mac(p[i], m0, n[0], 0);
        // Row i, column i + 1: its result decides m1.
        let (s, cc) = mac(p[i + 1], m0, n[1], c0);
        c0 = cc;
        let m1 = s.wrapping_mul(np);
        let (_, mut c1) = mac(s, m1, n[0], 0);
        for j in 2..l {
            let (s, cc) = mac(p[i + j], m0, n[j], c0);
            c0 = cc;
            let (s2, cc1) = mac(s, m1, n[j - 1], c1);
            c1 = cc1;
            p[i + j] = s2;
        }
        // Column i + l: row i's carry (plus the riding carry) and row
        // i + 1's last product; column i + l + 1: the two carries out.
        let s = p[i + l] as u128 + c0 as u128 + hi as u128;
        let (s2, cc1) = mac(s as Limb, m1, n[l - 1], c1);
        p[i + l] = s2;
        let s3 = p[i + l + 1] as u128 + cc1 as u128 + (s >> 64);
        p[i + l + 1] = s3 as Limb;
        hi = (s3 >> 64) as Limb;
        i += 2;
    }
    if i < l {
        // Odd width: one single row.
        let m = p[i].wrapping_mul(np);
        let mut carry: Limb = 0;
        for j in 0..l {
            let (s, c) = mac(p[i + j], m, n[j], carry);
            p[i + j] = s;
            carry = c;
        }
        let (s, c) = adc(p[i + l], carry, hi);
        p[i + l] = s;
        hi = c;
    }

    // The result is the (l+1)-limb value (p[l..2l], hi) < 2n.
    mont_final_sub(n, &p[l..], hi, out);
}

/// Variable-time addition for public parameters below `n`.
const fn add_mod<const LIMBS: usize>(
    n: &Uint<LIMBS>,
    a: &Uint<LIMBS>,
    b: &Uint<LIMBS>,
) -> Uint<LIMBS> {
    let (sum, carry) = a.adc(b, 0);
    let (diff, borrow) = sum.sbb(n, 0);
    // Subtract n when the sum overflowed (carry) or sum >= n (no borrow).
    let subtract = carry | (borrow ^ 1);
    if subtract == 1 { diff } else { sum }
}

/// Parameters for modular arithmetic with a fixed odd modulus and `R = 2^(64·LIMBS)`:
/// the field or the order of a curve, so the modulus is public. An RSA modulus or
/// prime, whose width is known only at run time, is a [`super::BoxedMontModulus`].
pub(crate) struct MontModulus<const LIMBS: usize, Domain = ()> {
    domain: core::marker::PhantomData<Domain>,
    modulus: Uint<LIMBS>,
    /// `-N^-1 mod 2^64`.
    n_prime: Limb,
    /// `R^2 mod N`, used to convert into Montgomery form.
    r2: Uint<LIMBS>,
}

impl<const LIMBS: usize, Domain> MontModulus<LIMBS, Domain> {
    /// Builds modular parameters for an odd `modulus` above one, best once and as a
    /// `const`.
    ///
    /// # Panics
    /// Panics if `modulus` is even or one. In a `const` context that panic is a
    /// compile error.
    ///
    /// `R² mod N` is made without the `2·64·LIMBS` doublings of the textbook loop.
    /// With `M(x) = x·R mod N`, a modular doubling maps `M(2^e)` to `M(2^(e+1))`
    /// and a Montgomery squaring maps it to `M(2^(2e))`; the target is
    /// `R² = M(2^(64·LIMBS))`. Starting from `2^(bits−1)` - below `N`, which has
    /// that bit set and is odd - `64·LIMBS − bits + 1 + LIMBS` doublings reach
    /// `M(2^LIMBS)`, and six squarings (`64 = 2^6`) then reach `M(2^(64·LIMBS))`.
    pub(crate) const fn new(modulus: Uint<LIMBS>) -> Self {
        let low = modulus.as_limbs()[0];
        assert!(low & 1 == 1, "Montgomery modulus must be odd");
        let bits = modulus.bit_len();
        assert!(bits > 1, "Montgomery modulus must be above one");
        let mut m = MontModulus {
            domain: core::marker::PhantomData,
            modulus,
            n_prime: inv_mod_2_64(low).wrapping_neg(),
            r2: Uint::ZERO,
        };
        let mut start = [0 as Limb; LIMBS];
        start[(bits - 1) / 64] = 1 << ((bits - 1) % 64);
        let mut x = Uint::from_limbs(start);
        let mut i = 0;
        while i < 64 * LIMBS - bits + 1 + LIMBS {
            x = add_mod(&modulus, &x, &x);
            i += 1;
        }
        let mut i = 0;
        while i < 6 {
            x = m.public_product(&x, &x);
            i += 1;
        }
        m.r2 = x;
        m
    }

    /// Montgomery multiplication: given `a, b` in Montgomery form, returns
    /// `a*b*R^-1 mod N` (the Montgomery form of the product). CIOS with
    /// merged, two-rows-per-pass inner loops (`mont_mul_kernel`), constant
    /// time.
    fn raw_product(&self, a: &Uint<LIMBS>, b: &Uint<LIMBS>) -> Uint<LIMBS> {
        // The scratch ends as the product before its final subtraction, so of a
        // secret product it is another copy.
        let mut t = straumr_base::wipe::Zeroizing::new([0 as Limb; LIMBS]);
        let mut out = [0 as Limb; LIMBS];
        mont_mul_kernel(
            self.modulus.as_limbs(),
            self.n_prime,
            a.as_limbs(),
            b.as_limbs(),
            &mut t[..],
            &mut out,
        );
        Uint::from_limbs(out)
    }

    /// Variable-time, exclusively for public curve parameters.
    const fn public_product(&self, a: &Uint<LIMBS>, b: &Uint<LIMBS>) -> Uint<LIMBS> {
        let mut t = [0; LIMBS];
        let high = mont_product(
            self.modulus.as_limbs(),
            self.n_prime,
            a.as_limbs(),
            b.as_limbs(),
            &mut t,
        );
        let low = Uint::from_limbs(t);
        let (diff, borrow) = low.sbb(&self.modulus, 0);
        if high >= borrow { diff } else { low }
    }

    /// Variable-time conversion of public curve constants to Montgomery form.
    ///
    /// # Panics
    /// Panics if `x >= N`.
    #[inline]
    pub(crate) const fn public_to_mont(&self, x: &Uint<LIMBS>) -> MontValue<Domain, LIMBS> {
        // x < N iff x − N borrows (a `const`-usable comparison).
        assert!(
            x.sbb(&self.modulus, 0).1 == 1,
            "to_mont precondition violated: base must be < N"
        );
        MontValue::encoded(self.public_product(x, &self.r2))
    }

    #[cfg(test)]
    pub(crate) fn to_mont(&self, x: &Uint<LIMBS>) -> MontValue<Domain, LIMBS> {
        assert!(
            x.sbb(&self.modulus, 0).1 == 1,
            "to_mont precondition violated: base must be < N"
        );
        MontValue::encoded(self.raw_product(x, &self.r2))
    }

    /// Returns `(a * b) mod N` for plain residues `a, b < N`.
    pub(crate) fn mul_mod(&self, a: &Uint<LIMBS>, b: &Uint<LIMBS>) -> Uint<LIMBS> {
        // mont_mul(a, b) = ab·R^-1; multiplying by R^2 (·R^-1) restores ab.
        // In r·d of ECDSA the first product is as secret as d: r is public.
        let t = straumr_base::wipe::Zeroizing::new(self.raw_product(a, b));
        self.raw_product(&t, &self.r2)
    }
}

/// What the tests of the curves compare their own field arithmetic with.
#[cfg(test)]
impl<const LIMBS: usize, Domain> MontModulus<LIMBS, Domain> {
    /// The modulus `N`.
    pub(crate) const fn modulus(&self) -> &Uint<LIMBS> {
        &self.modulus
    }

    /// Converts `x` out of Montgomery form, returning the plain residue.
    pub(crate) fn demont(&self, x: &MontValue<Domain, LIMBS>) -> Uint<LIMBS> {
        self.raw_product(x.raw(), &Uint::ONE)
    }
    pub(crate) fn mont_mul(
        &self,
        a: &MontValue<Domain, LIMBS>,
        b: &MontValue<Domain, LIMBS>,
    ) -> MontValue<Domain, LIMBS> {
        MontValue::encoded(self.raw_product(a.raw(), b.raw()))
    }
    pub(crate) fn mont_add(
        &self,
        a: &MontValue<Domain, LIMBS>,
        b: &MontValue<Domain, LIMBS>,
    ) -> MontValue<Domain, LIMBS> {
        MontValue::encoded(self.add_mod(a.raw(), b.raw()))
    }
    pub(crate) fn mont_sub(
        &self,
        a: &MontValue<Domain, LIMBS>,
        b: &MontValue<Domain, LIMBS>,
    ) -> MontValue<Domain, LIMBS> {
        MontValue::encoded(self.sub_mod(a.raw(), b.raw()))
    }

    /// Returns `(a + b) mod N` for residues `a, b < N`.
    pub(crate) const fn add_mod(&self, a: &Uint<LIMBS>, b: &Uint<LIMBS>) -> Uint<LIMBS> {
        add_mod(&self.modulus, a, b)
    }

    /// Returns `(a - b) mod N` for residues `a, b < N`.
    pub(crate) const fn sub_mod(&self, a: &Uint<LIMBS>, b: &Uint<LIMBS>) -> Uint<LIMBS> {
        let (diff, borrow) = a.sbb(b, 0);
        let (wrapped, _) = diff.adc(&self.modulus, 0);
        // If a < b (borrow), the true result wrapped negative; add N back.
        if borrow == 1 { wrapped } else { diff }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ct::{ConstantTimeEq, ConstantTimeGreater};
    use straumr_test_support::random::Stream;

    #[test]
    fn secret_products_mask_every_final_subtraction() {
        use crate::ct::barrier::count_masks;
        // R = 1 mod n. Squaring n − 1 needs the final subtraction, zero does not.
        let n = [u64::MAX];
        let np = inv_mod_2_64(n[0]).wrapping_neg();
        for x in [[0], [u64::MAX - 1]] {
            let mut out = [0];
            let mul = count_masks(|| mont_mul_kernel(&n, np, &x, &x, &mut [0], &mut out));
            let sqr = count_masks(|| mont_sqr_kernel(&n, np, &x, &mut [0; 2], &mut out));
            assert_eq!((mul, sqr), (1, 1));
        }
    }

    // --- independent reference modular arithmetic (comparison-based) ---

    fn ge<const L: usize>(a: &Uint<L>, n: &Uint<L>) -> bool {
        bool::from(a.ct_gt(n)) || bool::from(a.ct_eq(n))
    }

    fn addmod_ref<const L: usize>(a: &Uint<L>, b: &Uint<L>, n: &Uint<L>) -> Uint<L> {
        let (s, carry) = a.adc(b, 0);
        if carry == 1 || ge(&s, n) {
            s.wrapping_sub(n)
        } else {
            s
        }
    }

    fn mulmod_ref<const L: usize>(a: &Uint<L>, b: &Uint<L>, n: &Uint<L>) -> Uint<L> {
        // Double-and-add; assumes a, b < n.
        let mut res = Uint::ZERO;
        for li in (0..L).rev() {
            let limb = b.as_limbs()[li];
            for bit in (0..64).rev() {
                res = addmod_ref(&res, &res, n);
                if (limb >> bit) & 1 == 1 {
                    res = addmod_ref(&res, a, n);
                }
            }
        }
        res
    }

    #[test]
    fn mulmod_matches_u128_for_64bit() {
        let n_vals: [u64; 3] = [0xFFFF_FFFF_FFFF_FFFF, 0x8000_0000_0000_0001, 97];
        let vals: [u64; 5] = [0, 1, 2, 0x1234_5678_9abc_def1, 0xfedc_ba98_7654_3211];
        for &nv in &n_vals {
            let m = MontModulus::<_>::new(Uint::<1>::from_u64(nv));
            for &av in &vals {
                for &bv in &vals {
                    let a = Uint::<1>::from_u64(av % nv);
                    let b = Uint::<1>::from_u64(bv % nv);
                    let got = m.mul_mod(&a, &b).as_limbs()[0];
                    let expected = ((av % nv) as u128 * (bv % nv) as u128 % nv as u128) as u64;
                    assert_eq!(got, expected, "n={nv} a={av} b={bv}");
                }
            }
        }
    }

    #[test]
    #[should_panic(expected = "to_mont precondition violated")]
    fn to_mont_rejects_modulus() {
        let n = Uint::<1>::from_u64(17);
        let _ = MontModulus::<_>::new(n).to_mont(&n);
    }

    #[test]
    #[should_panic(expected = "Montgomery modulus must be above one")]
    fn new_rejects_one() {
        let _ = MontModulus::<_>::new(Uint::<2>::ONE);
    }

    /// Three limbs take a pass over two rows and one over the last row, here also for a
    /// modulus that leaves its top limb empty.
    #[test]
    fn mulmod_matches_reference_192bit() {
        let mut rng = Stream::seeded(0x3A5C_96E1_0F7B_2D48);
        for top in [0, 1, u64::MAX >> 1] {
            let n = Uint::<3>::from_limbs([rng.word() | 1, rng.word() >> 1, top]);
            let m = MontModulus::<_>::new(n);
            for _ in 0..20 {
                let [a, b] = [(); 2].map(|()| {
                    let limbs = [(); 3].map(|()| rng.word());
                    reduce(&Uint::from_limbs(limbs), &n)
                });
                assert_eq!(m.mul_mod(&a, &b), mulmod_ref(&a, &b, &n), "top={top:x}");
            }
        }
    }

    #[test]
    fn mulmod_matches_reference_128bit() {
        // Odd 128-bit moduli with values spanning both limbs.
        let moduli = [
            Uint::<2>::from_limbs([0xFFFF_FFFF_FFFF_FFFF, 0x7FFF_FFFF_FFFF_FFFF]),
            Uint::<2>::from_limbs([0x1234_5678_9abc_def1, 0x0fed_cba9_8765_4321]),
            Uint::<2>::from_limbs([3, 0]),
        ];
        let vals = [
            Uint::<2>::from_limbs([0xdead_beef_cafe_babe, 0x0123_4567_89ab_cdef]),
            Uint::<2>::from_limbs([0, 1]),
            Uint::<2>::from_limbs([1, 0]),
            Uint::<2>::from_limbs([0xFFFF_FFFF_FFFF_FFFE, 0x7FFF_FFFF_FFFF_FFFE]),
        ];
        for n in &moduli {
            let m = MontModulus::<_>::new(*n);
            for a0 in &vals {
                // reduce a, b below n
                let a = reduce(a0, n);
                for b0 in &vals {
                    let b = reduce(b0, n);
                    assert_eq!(m.mul_mod(&a, &b), mulmod_ref(&a, &b, n));
                    assert_eq!(m.add_mod(&a, &b), addmod_ref(&a, &b, n));
                    // Montgomery roundtrip.
                    assert_eq!(m.demont(&m.to_mont(&a)), a);
                }
            }
        }
    }

    /// Reduces `x mod n` via binary long division (test moduli have their top
    /// bit clear, so `r * 2` never overflows the width).
    fn reduce<const L: usize>(x: &Uint<L>, n: &Uint<L>) -> Uint<L> {
        let mut r = Uint::ZERO;
        for li in (0..L).rev() {
            let limb = x.as_limbs()[li];
            for bit in (0..64).rev() {
                let b = (limb >> bit) & 1;
                r = r.wrapping_add(&r).wrapping_add(&Uint::from_u64(b)); // (r << 1) | b
                if ge(&r, n) {
                    r = r.wrapping_sub(n);
                }
            }
        }
        r
    }

    /// The textbook `R²` loop `new` replaced: `2·64·L` doublings of 1.
    fn r2_by_doubling<const L: usize>(n: &Uint<L>) -> Uint<L> {
        let mut r2 = Uint::ONE;
        for _ in 0..2 * 64 * L {
            r2 = add_mod(n, &r2, &r2);
        }
        r2
    }

    fn r2_matches_width<const L: usize>(rng: &mut Stream) {
        for k in 0..8 {
            let mut v = [0 as Limb; L];
            for l in &mut v {
                *l = rng.word();
            }
            // Full-width, short (leading zero limbs), and a single-limb top.
            let top = if k < 3 { L } else { 1 + (k % L) };
            for l in v.iter_mut().skip(top) {
                *l = 0;
            }
            if k == 1 {
                v[top - 1] = 1;
            }
            v[0] |= 1;
            if v[0] == 1 && top == 1 {
                v[0] = 3;
            }
            let n = Uint::<L>::from_limbs(v);
            assert_eq!(
                MontModulus::<_>::new(n).r2,
                r2_by_doubling(&n),
                "L={L} {v:x?}"
            );
        }
    }

    #[test]
    fn r2_matches_doubling_oracle() {
        let mut rng = Stream::seeded(0x5151_7E57_0DD5_EED5);
        for v in [3u64, 5, 97, 0xFFFF_FFFF_FFFF_FFC5, u64::MAX] {
            let n = Uint::<1>::from_u64(v);
            assert_eq!(MontModulus::<_>::new(n).r2, r2_by_doubling(&n));
            let n = Uint::<3>::from_u64(v);
            assert_eq!(MontModulus::<_>::new(n).r2, r2_by_doubling(&n));
        }
        r2_matches_width::<1>(&mut rng);
        r2_matches_width::<2>(&mut rng);
        r2_matches_width::<3>(&mut rng);
        r2_matches_width::<4>(&mut rng);
        r2_matches_width::<5>(&mut rng);
        r2_matches_width::<7>(&mut rng);
        r2_matches_width::<8>(&mut rng);
        r2_matches_width::<16>(&mut rng);
        r2_matches_width::<17>(&mut rng);
        r2_matches_width::<32>(&mut rng);
        r2_matches_width::<48>(&mut rng);
    }

    #[test]
    fn sub_mod_wraps() {
        let n = Uint::<2>::from_limbs([101, 0]);
        let m = MontModulus::<_>::new(n);
        let a = Uint::<2>::from_u64(3);
        let b = Uint::<2>::from_u64(10);
        // 3 - 10 mod 101 = 94
        assert_eq!(m.sub_mod(&a, &b), Uint::<2>::from_u64(94));
    }
}
