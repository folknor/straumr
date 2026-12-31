//! Signed windows for secret multipliers and Straus for public verification.
use super::{CurveParams, Engine, Field, MAX_NAF, Multiplier, Point, Uint};
use crate::ct::ConditionallySelectable;
use crate::ct::barrier::{eq_mask, mask_from_bit};
use straumr_base::wipe::{Zeroize, Zeroizing};

impl<C: CurveParams<L>, const L: usize> Engine<C, L> {
    fn window(i: usize) -> &'static [Entry<C, L>] {
        let len = 1 << (C::WIDTH - 1);
        &C::TABLE[i * len..(i + 1) * len]
    }
    /// Constant-time scalar multiplication `scalar * point` by a fixed
    /// signed base-16 window over the odd recoding of [`OddScalar::new`]:
    /// the accumulator starts at `P` (the recoding's implicit top digit
    /// +1), then each of the windows, most significant first, is 4
    /// doublings and one *unconditional* addition of `[dᵢ]P`, `dᵢ ∈ {±1, ±3,
    /// ..., ±15}`. The operand is fetched by a masked scan of the 8 odd
    /// multiples (one opaque mask per entry, no secret-indexed memory
    /// access) and negated through a mask, so the schedule depends only on
    /// the (public) scalar width. No digit is zero, so no addition is ever a
    /// no-op.
    ///
    /// The odd multiples are normalised to affine with one inversion (the
    /// base point is public in every caller - a peer's public key, the
    /// generator - so the table is too), and all but the last window run in
    /// Jacobian coordinates: `dbl-2001-b` doublings (3M + 5S) and
    /// `madd-1998-cmo` mixed additions (8M + 3S), against 8M + 3S and
    /// 12M + 2m_b for the complete projective formulas. Those Jacobian
    /// formulas are incomplete, but the odd recoding keeps every one of
    /// these steps away from their exceptional inputs (see
    /// [`Self::jac_madd`]); the last window, the only one that can
    /// meet `acc = ±[d₀]P` (including `k ≡ 0 mod n`), runs on the complete
    /// mixed addition [`Self::add_complete`] after a projective conversion.
    ///
    /// Only the scalar is secret; a base point that is the identity (never
    /// produced by SEC1 decoding) maps to the identity.
    pub(crate) fn scalar_mul(
        &self,
        scalar: Multiplier<'_, C, L>,
        point: &Point<C, L>,
    ) -> Point<C, L> {
        if point.z.is_zero().declassify() {
            return *point;
        }
        let table = self.odd_multiples_affine(point);
        let mut k = OddScalar::new(scalar);
        let mut acc = Jacobian {
            x: table[0].x,
            y: table[0].y,
            z: C::ONE_MONT,
        };
        let mut i = C::N_BITS.div_ceil(4);
        while i > 1 {
            i -= 1;
            acc = self.jac_double(&acc);
            acc = self.jac_double(&acc);
            acc = self.jac_double(&acc);
            acc = self.jac_double(&acc);
            let term = gather_affine(&table, k.digit(i));
            acc = self.jac_madd(&acc, &term.x, &term.y);
        }
        acc = self.jac_double(&acc);
        acc = self.jac_double(&acc);
        acc = self.jac_double(&acc);
        acc = self.jac_double(&acc);
        let mut out = self.finish_ladder(&mut acc, &table, k.digit(0));
        // The ladder's accumulators are as secret as the scalar.
        out.y = negate_masked(&out.y, k.negate_result);
        k.zeroize();
        out
    }

    /// The last window of both constant-time ladders: `acc` (Jacobian) is
    /// converted to projective `(X·Z : Y : Z³)` and window 0's digit is
    /// added with the complete mixed formula, which absorbs the only
    /// exceptional cases the ladders can reach. Wipes `acc`.
    #[inline]
    fn finish_ladder(
        &self,
        acc: &mut Jacobian<C, L>,
        table: &[Entry<C, L>],
        digit: Digit,
    ) -> Point<C, L> {
        let proj = Zeroizing::new(acc.projective(self));
        acc.zeroize();
        let term = gather_affine(table, digit);
        self.add_complete(&proj, &term.x, &term.y, None)
    }

    /// Constant-time fixed-base multiplication `scalar * G` via the
    /// precomputed comb table `C::TABLE`: with the odd recoding of
    /// [`OddScalar::new`] in base `B = 2^C::WIDTH`, `[k]G = [B^W]G +
    /// Σᵢ [dᵢ·Bⁱ]G` over `W = C::N_BITS.div_ceil(C::WIDTH)` odd digits `|dᵢ| < B`, so there
    /// are **no doublings** - just `W` unconditional mixed additions from
    /// the constant `[B^W]G` (`C::TOP`), each operand fetched by a
    /// masked scan of that window's stored affine points (one opaque mask
    /// per entry, the coordinate limbs only, no secret-indexed memory
    /// access - the same gather discipline as [`Self::scalar_mul`]) and
    /// negated through a mask. The schedule depends only on the (public)
    /// scalar width.
    ///
    /// The windows are added most significant first, which keeps every
    /// window but the last away from the exceptional inputs of the
    /// Jacobian `madd-1998-cmo` (8M + 3S, see [`Self::jac_madd`]), used
    /// instead of the complete projective mixed addition (11M + 2m_b);
    /// window 0 goes through the complete formula ([`Self::finish_ladder`]).
    pub(crate) fn mul_generator(&self, scalar: Multiplier<'_, C, L>) -> Point<C, L> {
        let mut k = OddScalar::new(scalar);
        let mut acc = Jacobian {
            x: C::TOP.x,
            y: C::TOP.y,
            z: C::ONE_MONT,
        };
        let mut i = C::N_BITS.div_ceil(C::WIDTH);
        while i > 1 {
            i -= 1;
            let term = gather_affine(Self::window(i), k.digit_w(C::WIDTH, i));
            acc = self.jac_madd(&acc, &term.x, &term.y);
        }
        let mut out = self.finish_ladder(&mut acc, Self::window(0), k.digit_w(C::WIDTH, 0));
        out.y = negate_masked(&out.y, k.negate_result);
        k.zeroize();
        out
    }

    #[cfg(test)]
    pub(crate) fn mul_double_vartime(
        &self,
        u1: Multiplier<'_, C, L>,
        u2: Multiplier<'_, C, L>,
        q: &Point<C, L>,
    ) -> Point<C, L> {
        self.straus_vartime(u1, u2, q).projective(self)
    }

    /// **VARIABLE-TIME** double-scalar multiplication `u1·G + u2·Q`.
    ///
    /// # Warning - never call with secret scalars
    /// The execution time, branch pattern and memory-access pattern all
    /// depend on `u1`, `u2` and `q`. This is only sound when every input is
    /// public - which is exactly the ECDSA *verification* setting (signature,
    /// message digest and public key are all public). Signing, key
    /// generation and ECDH must keep using the constant-time
    /// [`Self::mul_generator`] / [`Self::scalar_mul`] paths.
    ///
    /// Strategy: Straus-Shamir interleaving of two wNAF ladders (one shared
    /// run of doublings; width 5 for `Q` and width
    /// `C::WIDTH + 1` for `G` with the comb table) over Jacobian
    /// coordinates - `dbl-2001-b` doublings (3M + 5S, `a = −3`) and
    /// `madd-1998-cmo` mixed additions (8M + 3S) with the exceptional cases
    /// handled explicitly. Both operand tables are affine: the odd
    /// multiples of `G` come straight from the comb table's first window,
    /// and the odd multiples of `Q` are batch-normalised with one inversion
    /// (Montgomery's trick).
    /// Variable time. Both weights and the key must be public.
    pub(in crate::ec) fn straus_vartime(
        &self,
        u1: Multiplier<'_, C, L>,
        u2: Multiplier<'_, C, L>,
        q: &Point<C, L>,
    ) -> Jacobian<C, L> {
        let g_odd: &[Entry<C, L>] = Self::window(0);

        // u2·Q vanishes for the identity (and its odd multiples could not
        // be normalised); `q` is public, so the branch is sound.
        let q_identity = q.z.is_zero().declassify();
        let q_odd = if q_identity {
            [Entry {
                x: Field::ZERO,
                y: Field::ZERO,
            }; 8]
        } else {
            self.odd_multiples_affine(q)
        };
        let (naf1, len1) = wnaf(u1.integer(), C::WIDTH as u32 + 1);
        let (naf2, len2) = if q_identity {
            ([0i8; MAX_NAF], 0)
        } else {
            wnaf(u2.integer(), 5)
        };

        let mut acc = Jacobian::IDENTITY;
        for i in (0..len1.max(len2)).rev() {
            acc = self.jac_double(&acc);
            if naf1[i] != 0 {
                acc = self.jac_add_naf_digit(&acc, naf1[i], g_odd);
            }
            if naf2[i] != 0 {
                acc = self.jac_add_naf_digit(&acc, naf2[i], &q_odd);
            }
        }
        acc
    }

    /// Adds the nonzero wNAF digit `d` (odd, `|d| < 2·odd.len()`) times the point
    /// whose affine odd multiples are `odd`. **Variable-time.**
    #[inline]
    fn jac_add_naf_digit(
        &self,
        acc: &Jacobian<C, L>,
        d: i8,
        odd: &[Entry<C, L>],
    ) -> Jacobian<C, L> {
        let entry = &odd[(d.unsigned_abs() as usize - 1) / 2];
        let x = entry.x;
        let mut y = entry.y;
        if d < 0 {
            y = C::negate(&y);
        }
        self.jac_add_affine(acc, &x, &y)
    }

    /// The odd multiples `[1]P, [3]P, ..., [15]P` of a non-identity `P` as
    /// affine points (Montgomery form, `x‖y` limbs), built with the complete
    /// projective formulas and normalised together with a single inversion
    /// (Montgomery's trick: `3(n − 1)` multiplications replace `n − 1`
    /// inversions). Branch-free (the inversion is the constant-time
    /// safegcd), though every caller passes a public point: the
    /// verification ladder and the ECDH ladder [`Self::scalar_mul`].
    fn odd_multiples_affine(&self, point: &Point<C, L>) -> [Entry<C, L>; 8] {
        let two_p = self.double(point);
        let mut table = [*point; 8];
        for i in 1..8 {
            table[i] = self.point_add(&table[i - 1], &two_p);
        }
        // prefix[i] = z₀·z₁·...·zᵢ; one inversion of prefix[7], then peel.
        let mut prefix = [table[0].z; 8];
        for i in 1..8 {
            prefix[i] = self.mul(&prefix[i - 1], &table[i].z);
        }
        let mut inv = self.invert_mont(&prefix[7]);
        let mut out = [Entry {
            x: Field::ZERO,
            y: Field::ZERO,
        }; 8];
        for i in (0..8).rev() {
            let z_inv = if i > 0 {
                self.mul(&inv, &prefix[i - 1])
            } else {
                inv
            };
            inv = self.mul(&inv, &table[i].z);
            let x = self.mul(&table[i].x, &z_inv);
            let y = self.mul(&table[i].y, &z_inv);
            out[i] = Entry { x, y };
        }
        out
    }

    /// Jacobian doubling `dbl-2001-b` for `a = −3` (3M + 5S). The identity
    /// (`Z = 0`) doubles to itself (`Z3 = 2·Y·Z = 0`), and with no point of
    /// order two in any of these groups there is no other exceptional input, so the
    /// formula is complete. Branch-free: shared by the verification ladder
    /// and the constant-time [`Self::scalar_mul`].
    fn jac_double(&self, p: &Jacobian<C, L>) -> Jacobian<C, L> {
        let delta = self.sqr(&p.z);
        let gamma = self.sqr(&p.y);
        let beta = self.mul(&p.x, &gamma);
        // alpha = 3·(X − delta)·(X + delta)
        let t = self.mul(&self.sub(&p.x, &delta), &self.add(&p.x, &delta));
        let alpha = C::mul_small(&t, 3);
        // X3 = alpha² − 8·beta
        let beta4 = C::mul_small(&beta, 4);
        let beta8 = self.add(&beta4, &beta4);
        let x3 = self.sub(&self.sqr(&alpha), &beta8);
        // Z3 = 2·Y·Z (= (Y + Z)² − gamma − delta; the dedicated squaring
        // is no cheaper than a product here, so the product form saves two
        // subtractions).
        let yz = self.mul(&p.y, &p.z);
        let z3 = self.add(&yz, &yz);
        // Y3 = alpha·(4·beta − X3) − 8·gamma²
        let g8 = C::mul_small(&self.sqr(&gamma), 8);
        let y3 = self.sub(&self.mul(&alpha, &self.sub(&beta4, &x3)), &g8);
        Jacobian {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Mixed Jacobian + affine addition `madd-1998-cmo` (8M + 3S) with the
    /// exceptional cases handled explicitly: an identity accumulator
    /// returns the affine point; `H = 0` (same x) is a doubling when the
    /// y's agree and the identity when they are opposite. **Variable-time**
    /// callers only (the branches are on the operands).
    fn jac_add_affine(
        &self,
        p: &Jacobian<C, L>,
        x2: &Field<C, L>,
        y2: &Field<C, L>,
    ) -> Jacobian<C, L> {
        if p.z.is_zero().declassify() {
            return Jacobian {
                x: *x2,
                y: *y2,
                z: C::ONE_MONT,
            };
        }
        let (h, r) = self.madd_differences(p, x2, y2);
        if h.is_zero().declassify() {
            if r.is_zero().declassify() {
                return self.jac_double(p);
            }
            return Jacobian::IDENTITY;
        }
        self.madd_tail(p, &h, &r)
    }

    /// Branch-free mixed Jacobian + affine addition `madd-1998-cmo`
    /// (8M + 3S): `p + (x2, y2)`, constant time in all operands.
    ///
    /// # Preconditions
    /// `p` is not the identity and `p ≠ ±(x2, y2)`; otherwise the result is
    /// wrong (`p = −(x2, y2)` happens to give `Z3 = 0`, the identity, but
    /// `p = (x2, y2)` gives `(0 : 0 : 0)`). The constant-time ladders meet
    /// these by construction. With the odd recoding `k' ∈ [1, n]` of
    /// [`OddScalar`] in base `B = 2^w` (plain digits `eᵢ`, signed odd digits
    /// `|dᵢ| < B`), the windows above `i` sum to `Vᵢ₊₁ = Bⁱ⁺¹·qᵢ₊₁` with
    /// `qᵢ₊₁ = ⌊k'/Bⁱ⁺¹⌋ + [eᵢ₊₁ even]`, so `1 ≤ qᵢ₊₁` and
    /// `B·qᵢ₊₁ ≤ k'/Bⁱ + B`.
    ///
    /// - Comb ([`Self::mul_generator`], no doublings): window `i` adds
    ///   `[dᵢ·Bⁱ]G` to `[Bⁱ⁺¹·qᵢ₊₁]G`.
    /// - Horner ladder ([`Self::scalar_mul`], `w = 4`): window `i` adds
    ///   `[dᵢ]P` to `[B·qᵢ₊₁]P`.
    ///
    /// Both collide iff `B·qᵢ₊₁ ∓ dᵢ ≡ 0 (mod n)` (for the comb after
    /// cancelling the invertible `Bⁱ`). For `i ≥ 1`, `B·qᵢ₊₁ ∓ dᵢ` lies in
    /// `[1, n/B + 2B)` ⊂ `[1, n)`, so it never does. Likewise the
    /// accumulator `[qᵢ]` (times `Bⁱ`) is never the identity for `i ≥ 1`
    /// (`1 ≤ qᵢ < n`), and with each odd prime order the Jacobian doublings in
    /// between are exception-free too. The declarations check this for
    /// P-256 (256 bits, B=16,32), P-384 (384 bits, B=16,64) and
    /// P-521 (521 bits, B=16,64). In particular n/B + 2B <= n/16 + 128 < n.
    /// No bound is assumed at i=0. The complete formula handles both
    /// doubling and cancellation for every low residue of n.
    #[inline]
    fn jac_madd(&self, p: &Jacobian<C, L>, x2: &Field<C, L>, y2: &Field<C, L>) -> Jacobian<C, L> {
        let (h, r) = self.madd_differences(p, x2, y2);
        self.madd_tail(p, &h, &r)
    }

    #[inline(always)]
    fn madd_differences(
        &self,
        p: &Jacobian<C, L>,
        x2: &Field<C, L>,
        y2: &Field<C, L>,
    ) -> (Field<C, L>, Field<C, L>) {
        let z2 = self.sqr(&p.z);
        let u2 = self.mul(x2, &z2);
        let s2 = self.mul(y2, &self.mul(&p.z, &z2));
        (self.sub(&u2, &p.x), self.sub(&s2, &p.y))
    }

    /// The common tail of `madd-1998-cmo` once `H = U2 − X1` and
    /// `r = S2 − Y1` are known (branch-free).
    #[inline(always)]
    fn madd_tail(&self, p: &Jacobian<C, L>, h: &Field<C, L>, r: &Field<C, L>) -> Jacobian<C, L> {
        // Use Z3 = Z1·H directly. Scaling it by two would require
        // corresponding factors of four on X3 and eight on Y3.
        let hh = self.sqr(h);
        let j = self.mul(h, &hh);
        let v = self.mul(&p.x, &hh);
        let x3 = self.sub(&self.sub(&self.sqr(r), &j), &self.add(&v, &v));
        let y3 = self.sub(&self.mul(r, &self.sub(&v, &x3)), &self.mul(&p.y, &j));
        let z3 = self.mul(&p.z, h);
        Jacobian {
            x: x3,
            y: y3,
            z: z3,
        }
    }
}
/// A point in Jacobian coordinates `(X : Y : Z)` - affine `(X/Z², Y/Z³)`,
/// identity `Z = 0`. Its doubling (3M + 5S) and mixed addition (8M + 3S)
/// are cheaper than the complete projective formulas. The variable-time
/// verification ladder branches on the exceptional cases of the addition.
/// The constant-time ladders never meet them (see [`Engine::jac_madd`]).
#[derive(Clone, Copy)]
pub(in crate::ec) struct Jacobian<C, const L: usize> {
    pub(in crate::ec) x: Field<C, L>,
    pub(in crate::ec) y: Field<C, L>,
    pub(in crate::ec) z: Field<C, L>,
}

impl<C, const L: usize> Zeroize for Jacobian<C, L> {
    #[inline]
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
    }
}

/// A window's operand for the constant-time ladders: for the digit
/// `(index, neg)` of [`OddScalar::digit_w`], the affine entry `index` of the
/// odd-multiple table `window` fetched by a masked scan (one opaque mask per
/// entry over all coordinate limbs, no secret-indexed memory access; the table length
/// is public), with `y` negated through a mask when the digit is negative.
/// Which entry it is tells the digit, `x` its magnitude and `y` its sign as
/// well, so both are wiped.
#[inline(always)]
fn gather_affine<C: CurveParams<L>, const L: usize>(
    window: &[Entry<C, L>],
    Digit { index, neg }: Digit,
) -> Zeroizing<Entry<C, L>> {
    let mut x = [0; L];
    let mut y = [0; L];
    for (j, entry) in window.iter().enumerate() {
        let mask = eq_mask(j as u64, index);
        for i in 0..L {
            x[i] |= entry.x.as_limbs()[i] & mask.word();
            y[i] |= entry.y.as_limbs()[i] & mask.word();
        }
    }
    let result = Zeroizing::new(Entry {
        x: Field::from_limbs(x),
        y: negate_masked(&Field::from_limbs(y), neg),
    });
    x.zeroize();
    y.zeroize();
    result
}

#[derive(Clone, Copy)]
pub(crate) struct Entry<C, const L: usize> {
    pub(in crate::ec) x: Field<C, L>,
    pub(in crate::ec) y: Field<C, L>,
}
impl<C, const L: usize> Zeroize for Entry<C, L> {
    #[inline]
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
    }
}
struct Digit {
    index: u64,
    neg: crate::ct::barrier::Mask,
}

impl<C: CurveParams<L>, const L: usize> Jacobian<C, L> {
    pub(super) fn projective(&self, c: &Engine<C, L>) -> Point<C, L> {
        let z2 = straumr_base::wipe::Zeroizing::new(c.sqr(&self.z));
        Point {
            x: c.mul(&self.x, &self.z),
            y: self.y,
            z: c.mul(&z2, &self.z),
        }
    }
    /// The identity `(1 : 1 : 0)`.
    const IDENTITY: Jacobian<C, L> = Jacobian {
        x: C::ONE_MONT,
        y: C::ONE_MONT,
        z: Field::ZERO,
    };
}

/// A scalar recoded for the constant-time ladders.
///
/// `k' = k mod n` made odd: an even `k` is replaced by `n − k` (odd, since
/// `n` is) and the result negated at the end (`[k]P = −[n − k]P`), through
/// a mask. In radix B the signed digits are odd and nonzero, with
/// implicit leading digit one. Each even window borrows one from the
/// next window and lends B to its predecessor. See [`Self::digit_w`].
struct OddScalar<const L: usize> {
    /// The odd representative `k'`.
    k: Uint<L>,
    /// All-ones iff the ladder's result must be negated (`k mod n` even).
    negate_result: crate::ct::barrier::Mask,
}

impl<const L: usize> OddScalar<L> {
    fn new<C: CurveParams<L>>(scalar: Multiplier<'_, C, L>) -> Self {
        // The full limb width includes 55 padding bits on P-521.
        // For a < R and b < n, ab < Rn, so Montgomery reduction still
        // needs just one final subtraction. Multiplying by R restores k.
        // Either candidate is the scalar itself, not only the one that is kept.
        let k = Zeroizing::new(if C::N_BITS == L * 64 {
            scalar.integer().reduce_once(&C::N)
        } else {
            super::mont_mul(scalar.integer(), &C::ONE_MONT_N, &C::N, C::N_INV)
        });
        let even = !k.is_odd();
        let n_minus_k = Zeroizing::new(C::N.wrapping_sub(&k));
        OddScalar {
            k: Uint::conditional_select(&n_minus_k, &k, even),
            negate_result: crate::ct::limb_mask(even),
        }
    }

    /// Digit `i` of the base-16 recoding (window `i` of the scalar); see
    /// [`Self::digit_w`].
    #[inline]
    fn digit(&self, i: usize) -> Digit {
        self.digit_w(4, i)
    }

    /// Digit `i` of the recoding in base `2^w` (`2 <= w <= 8`, window `i`
    /// of `⌈bits/w⌉`) as `(table index (|dᵢ| − 1) / 2, mask that is
    /// all-ones iff dᵢ < 0)`: with `eᵢ` the plain base-`2^w` digits of `k'`,
    /// `dᵢ = (eᵢ + 1 − (eᵢ mod 2)) − 2^w·(1 − (eᵢ₊₁ mod 2))`, and
    /// `k' = 2^(w·⌈bits/w⌉) + Σ dᵢ·2^(w·i)` (the description on
    /// [`OddScalar`] carries over unchanged). Constant time in the scalar
    /// (`w` and `i` are public).
    #[inline]
    fn digit_w(&self, w: usize, i: usize) -> Digit {
        let e = self.bits(w * i, w);
        // Lowest bit of window i + 1 (zero above the top window).
        let next_odd = self.bits(w * (i + 1), 1);
        // Odd value in [1, 2^w − 1]; negative iff the window above is even.
        let v = e + 1 - (e & 1);
        let neg = mask_from_bit(next_odd ^ 1);
        let mag = v ^ ((v ^ ((1u64 << w) - v)) & neg.word());
        Digit {
            index: mag >> 1,
            neg,
        }
    }

    /// The `w` bits of `k'` starting at bit `pos` (zero above the last limb).
    /// Branches only on the public `pos` and `w`.
    #[inline(always)]
    fn bits(&self, pos: usize, w: usize) -> u64 {
        if pos >= 64 * L {
            return 0;
        }
        let limbs = self.k.as_limbs();
        let (idx, sh) = (pos / 64, pos % 64);
        let mut x = limbs[idx] >> sh;
        if sh + w > 64 && idx + 1 < L {
            x |= limbs[idx + 1] << (64 - sh);
        }
        x & ((1u64 << w) - 1)
    }
}

impl<const L: usize> Zeroize for OddScalar<L> {
    fn zeroize(&mut self) {
        self.k.zeroize();
        self.negate_result.zeroize();
    }
}

/// `−y` when `mask` is all-ones, `y` when it is zero (a masked select over
/// the limbs; the negation itself is always computed).
#[inline]
fn negate_masked<C: CurveParams<L>, const L: usize>(
    y: &Field<C, L>,
    mask: crate::ct::barrier::Mask,
) -> Field<C, L> {
    let n = C::negate(y);
    let y = y.as_limbs();
    let n = n.as_limbs();
    Field::from_limbs(core::array::from_fn(|i| {
        y[i] ^ ((y[i] ^ n[i]) & mask.word())
    }))
}

/// Width-`w` wNAF recoding of a public scalar (`2 <= w <= 7`): digits
/// odd with `|d| < 2^(w−1)`, or zero, with any two nonzero digits at least
/// `w` positions apart. **Variable time** in the scalar - public scalars
/// only.
pub(super) fn wnaf<const L: usize>(k: &Uint<L>, w: u32) -> ([i8; MAX_NAF], usize) {
    let mut naf = [0i8; MAX_NAF];
    let mut k = *k;
    let mut i = 0;
    let full = 1i16 << w;
    while !k.is_zero().declassify() {
        if k.is_odd().declassify() {
            let low = (k.as_limbs()[0] & (full as u64 - 1)) as i16;
            let d = if low > full / 2 { low - full } else { low };
            naf[i] = d as i8;
            if d > 0 {
                k = k.wrapping_sub(&Uint::from_u64(d as u64));
            } else {
                // Public weights are below n, with room for 63 (checked at declaration).
                k = k.wrapping_add(&Uint::from_u64((-d) as u64));
            }
        }
        k = k.shr1();
        i += 1;
    }
    (naf, i)
}

#[cfg(test)]
mod tests;
