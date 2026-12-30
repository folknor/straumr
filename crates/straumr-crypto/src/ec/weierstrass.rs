//! Short-Weierstrass curve arithmetic for the runtime-curve API, on the stack.
//!
//! Every supported prime-order curve is a [`CurveParams`] implementor: a
//! zero-sized marker type whose associated constants are the field modulus,
//! coefficients, generator and order (plus the Montgomery constants derived
//! from them at compile time). The curve type fixes the field multiply,
//! and the limb count fixes every stack buffer used by the group formulas.
//!
//! Point addition uses the Renes-Costello-Batina **complete** formulas
//! (Algorithms 4, 5 and 6), correct for all inputs including the identity
//! and equal points. The ladder and fixed-base comb each have a fixed schedule.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]
#![allow(
    clippy::cast_sign_loss,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]

#[cfg(test)]
use crate::bignum::BoxedUint;
use crate::bignum::safegcd::CurveModulus;
use crate::bignum::{Limb, MontModulus, Uint, adc, inv_mod_2_64, mac, sbb};
use crate::ct::barrier::mask_from_bit;
use crate::ct::{Choice, ConstantTimeEq};
use crate::ec::values::{Multiplier, Order};
use crate::zeroize::{Zeroize, Zeroizing};

mod p384;

pub(super) use crate::bignum::MontValue as Field;

/// Limbs of the widest field (P-521: 521 bits → 9 × 64).
pub(crate) const MAX_LIMBS: usize = 9;

/// The parameters of one prime-order short-Weierstrass curve
/// `y² = x³ + a·x + b (mod p)` over `L` limbs, as compile-time constants.
///
/// Implementors give the six SEC 1 parameters; everything else has a
/// default computed from them at compile time (the Montgomery constants via
/// [`MontModulus::new`], which is `const`). `L` must cover both `p` and `n`
/// (on every supported curve they have the same limb count).
pub(crate) trait CurveParams<const L: usize>: 'static + Sync + Sized {
    /// The field modulus `p`.
    const P: Uint<L>;
    /// The coefficient `a`.
    const A: Uint<L>;
    /// The coefficient `b`.
    const B: Uint<L>;
    /// The generator's affine x-coordinate.
    const GX: Uint<L>;
    /// The generator's affine y-coordinate.
    const GY: Uint<L>;
    /// The (prime) group order `n`.
    const N: Uint<L>;

    /// Montgomery context for `p` - used at compile time only, to derive the
    /// constants below; the field kernel takes `P` and `P_INV` as
    /// immediates.
    const FP: MontModulus<L, Self> = MontModulus::new(Self::P);
    /// Montgomery context for `n` (compile time only, as `FP`).
    const FQ: MontModulus<L, Order<Self, L>> = MontModulus::new(Self::N);
    /// `−p⁻¹ mod 2⁶⁴`.
    const P_INV: Limb = inv_mod_2_64(Self::P.as_limbs()[0]).wrapping_neg();
    /// `−n⁻¹ mod 2⁶⁴`.
    const N_INV: Limb = inv_mod_2_64(Self::N.as_limbs()[0]).wrapping_neg();
    /// `R mod p`: the Montgomery form of 1.
    const ONE_MONT: Field<Self, L> = Self::FP.public_to_mont(&Uint::ONE);
    /// `R² mod p`: multiplying by it converts into Montgomery form.
    const R2_P: Uint<L> = *Self::FP.public_to_mont(Self::ONE_MONT.raw()).raw();
    /// `R mod n`.
    const ONE_MONT_N: Uint<L> = *Self::FQ.public_to_mont(&Uint::ONE).raw();
    /// `R² mod n`.
    const R2_N: Uint<L> = *Self::FQ.public_to_mont(&Self::ONE_MONT_N).raw();
    /// `a` in Montgomery form.
    const A_MONT: Field<Self, L> = Self::FP.public_to_mont(&Self::A);
    /// `b` in Montgomery form.
    const B_MONT: Field<Self, L> = Self::FP.public_to_mont(&Self::B);
    /// `3b` in Montgomery form.
    #[cfg(test)]
    const B3_MONT: Field<Self, L> =
        Self::FP.public_to_mont(&Self::FP.add_mod(&Self::FP.add_mod(&Self::B, &Self::B), &Self::B));
    /// Corrects an inverse of a Montgomery representative back to Montgomery form.
    const R3_P: Uint<L> = *Self::FP.public_to_mont(&Self::R2_P).raw();
    const FIELD_INVERSE: CurveModulus<L> = CurveModulus::new(&Self::P);
    const ORDER_INVERSE: CurveModulus<L> = CurveModulus::new(&Self::N);
    /// `(p + 1) / 4`, the square-root exponent when `p ≡ 3 (mod 4)`.
    const SQRT_EXP: Uint<L> = Self::P.adc(&Uint::ONE, 0).0.shr1().shr1();
    /// Bit length of `p`.
    const P_BITS: usize = Self::P.bit_len();
    /// Bit length of `n`.
    const N_BITS: usize = Self::N.bit_len();

    /// Constant-time base multiplication over the full scalar width.
    /// Curves without a precomputed table use the general ladder.
    fn mul_generator(engine: &Engine<Self, L>, scalar: Multiplier<'_, Self, L>) -> Point<Self, L>
    where
        Self: Sized,
    {
        engine.scalar_mul(scalar, &engine.generator())
    }
}

/// Montgomery multiplication `a·b·R⁻¹ mod m` (CIOS) for `a, b < m`, with the
/// modulus `m` and `−m⁻¹ mod 2⁶⁴` as parameters. Always inlined into its
/// per-curve callers, where both are compile-time constants, so the limb
/// loop specialises to the curve's immediates. The final subtraction is a
/// masked select (no branch on the value).
///
/// The runtime-width kernel in `bignum::montgomery` merges pairs of rows
/// instead. Both pass the final selection through [`mask_from_bit`].
#[inline(always)]
fn mont_mul<const L: usize>(a: &Uint<L>, b: &Uint<L>, m: &Uint<L>, m_inv: Limb) -> Uint<L> {
    let (a, b, m) = (a.as_limbs(), b.as_limbs(), m.as_limbs());
    // t spans L + 2 words: t[0..L] in the array, t[L] in `ts`, t[L + 1] in
    // `ts1` (which only lives within one iteration).
    let mut t = [0 as Limb; L];
    let mut ts: Limb = 0;
    for &bi in b {
        let mut carry = 0;
        for j in 0..L {
            let (s, c) = mac(t[j], a[j], bi, carry);
            t[j] = s;
            carry = c;
        }
        let (s, ts1) = adc(ts, carry, 0);
        ts = s;
        let q = t[0].wrapping_mul(m_inv);
        let (_, mut carry) = mac(t[0], q, m[0], 0);
        for j in 1..L {
            let (s, c) = mac(t[j], q, m[j], carry);
            t[j - 1] = s;
            carry = c;
        }
        let (s, c) = adc(ts, carry, 0);
        t[L - 1] = s;
        ts = ts1 + c;
    }
    // (t, ts) < 2m: subtract m once when it is >= m.
    let mut diff = [0 as Limb; L];
    let mut borrow = 0;
    for j in 0..L {
        let (d, b) = sbb(t[j], m[j], borrow);
        diff[j] = d;
        borrow = b;
    }
    let (_, borrow) = sbb(ts, 0, borrow);
    // borrow == 1: the value was below m, keep t.
    let keep_t = mask_from_bit(borrow);
    for j in 0..L {
        diff[j] ^= keep_t.word() & (diff[j] ^ t[j]);
    }
    Uint::from_limbs(diff)
}

/// `(a + b) mod m` for `a, b < m`, branch-free.
#[inline(always)]
pub(crate) fn add_mod<const L: usize>(a: &Uint<L>, b: &Uint<L>, m: &Uint<L>) -> Uint<L> {
    let (sum, carry) = a.adc(b, 0);
    let (diff, borrow) = sum.sbb(m, 0);
    // Keep the sum iff it neither overflowed nor reached m.
    let keep_sum = mask_from_bit(borrow & (carry ^ 1));
    let (s, d) = (sum.as_limbs(), diff.as_limbs());
    let mut out = [0 as Limb; L];
    for j in 0..L {
        out[j] = d[j] ^ (keep_sum.word() & (d[j] ^ s[j]));
    }
    Uint::from_limbs(out)
}

/// `(a − b) mod m` for `a, b < m`, branch-free.
#[inline(always)]
fn sub_mod<const L: usize>(a: &Uint<L>, b: &Uint<L>, m: &Uint<L>) -> Uint<L> {
    let (diff, borrow) = a.sbb(b, 0);
    let (wrapped, _) = diff.adc(m, 0);
    // A borrow means the true difference was negative: add m back.
    let add_m = mask_from_bit(borrow);
    let (d, w) = (diff.as_limbs(), wrapped.as_limbs());
    let mut out = [0 as Limb; L];
    for j in 0..L {
        out[j] = d[j] ^ (add_m.word() & (d[j] ^ w[j]));
    }
    Uint::from_limbs(out)
}

/// Constant-time `a < b` as a [`Choice`] (one borrow chain).
#[inline]
fn ct_lt<const L: usize>(a: &Uint<L>, b: &Uint<L>) -> Choice {
    Choice::from_bit(a.sbb(b, 0).1 as u8)
}

/// `v` as a `Uint`, for the tests that compare with the heap arithmetic. Its allocation may
/// be wider, its value may not.
#[cfg(test)]
pub(super) fn narrow<const L: usize>(v: &BoxedUint) -> Uint<L> {
    let (low, high) = v.as_limbs().split_at(v.limbs().min(L));
    assert!(high.iter().all(|&limb| limb == 0), "wider than {L} limbs");
    let mut limbs = [0 as Limb; L];
    limbs[..low.len()].copy_from_slice(low);
    Uint::from_limbs(limbs)
}

/// `v` as an `L`-limb `BoxedUint`, for the same tests.
#[cfg(test)]
pub(super) fn widen<const L: usize>(v: &Uint<L>) -> BoxedUint {
    BoxedUint::from_slice(v.as_limbs())
}

/// A projective point `(X : Y : Z)` over `L` limbs, coordinates in
/// Montgomery form. The identity is `(0 : R : 0)`.
pub(crate) struct Point<C, const L: usize> {
    x: Field<C, L>,
    y: Field<C, L>,
    z: Field<C, L>,
}

impl<C, const L: usize> Copy for Point<C, L> {}
impl<C, const L: usize> Clone for Point<C, L> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<C, const L: usize> Zeroize for Point<C, L> {
    /// Wipes the coordinates: a scalar-multiplication intermediate is as
    /// secret as the scalar that produced it.
    #[inline]
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
    }
}

impl<C, const L: usize> Point<C, L> {
    /// Constant-time `table[digit]`: every entry is read in a fixed order
    /// and OR-masked into the result with one opaque mask per entry, so
    /// neither the access pattern nor the timing depends on `digit` (the
    /// index test is `ct_eq`, not a `==` the compiler may lower to a
    /// branch). Exactly one entry matches (`digit < 16`), so accumulating
    /// from zero is sound.
    fn ct_lookup(table: &[Point<C, L>; 16], digit: usize) -> Point<C, L> {
        let mut x = [0 as Limb; L];
        let mut y = [0 as Limb; L];
        let mut z = [0 as Limb; L];
        for (j, entry) in table.iter().enumerate() {
            let hit = crate::ct::limb_mask(j.ct_eq(&digit));
            let (ex, ey, ez) = (entry.x.as_limbs(), entry.y.as_limbs(), entry.z.as_limbs());
            for i in 0..L {
                x[i] |= ex[i] & hit.word();
                y[i] |= ey[i] & hit.word();
                z[i] |= ez[i] & hit.word();
            }
        }
        Point {
            x: Field::from_limbs(x),
            y: Field::from_limbs(y),
            z: Field::from_limbs(z),
        }
    }
}

/// Maximum width of a width-5 wNAF recoding (`64·MAX_LIMBS` bits plus the
/// carry digit).
const MAX_NAF: usize = 64 * MAX_LIMBS + 1;

/// Static arithmetic for one named curve.
pub(crate) struct Engine<C, const L: usize> {
    params: core::marker::PhantomData<C>,
}

impl<C: CurveParams<L>, const L: usize> Engine<C, L> {
    /// The engine of curve `C`.
    pub(crate) const fn new() -> Self {
        // The three TLS prime curves all use a = -3 and p = 3 mod 4.
        // Fail at compile time if new parameters need different formulas.
        assert!(C::P.as_limbs()[0] & 3 == 3);
        let a = C::P.wrapping_sub(&Uint::from_u64(3));
        let mut i = 0;
        while i < L {
            assert!(C::A.as_limbs()[i] == a.as_limbs()[i]);
            i += 1;
        }
        Engine {
            params: core::marker::PhantomData,
        }
    }

    // --- field arithmetic (Montgomery form) ---------------------------------

    #[inline(always)]
    pub(crate) fn mul(&self, a: &Field<C, L>, b: &Field<C, L>) -> Field<C, L> {
        Field::encoded(mont_mul(a.raw(), b.raw(), &C::P, C::P_INV))
    }

    #[inline(always)]
    pub(crate) fn add(&self, a: &Field<C, L>, b: &Field<C, L>) -> Field<C, L> {
        Field::encoded(add_mod(a.raw(), b.raw(), &C::P))
    }

    #[inline(always)]
    fn sub(&self, a: &Field<C, L>, b: &Field<C, L>) -> Field<C, L> {
        Field::encoded(sub_mod(a.raw(), b.raw(), &C::P))
    }

    /// Plain residue `x < p` into Montgomery form.
    #[inline]
    fn to_mont(&self, x: &Uint<L>) -> Field<C, L> {
        Field::encoded(mont_mul(x, &C::R2_P, &C::P, C::P_INV))
    }

    /// Montgomery form back to the plain residue.
    #[inline]
    fn to_plain(&self, x: &Field<C, L>) -> Uint<L> {
        mont_mul(x.raw(), &Uint::ONE, &C::P, C::P_INV)
    }

    /// Candidate square root for decompression, using four-bit windows
    /// of the public exponent (p + 1) / 4. The caller checks its square.
    fn sqrt_candidate(&self, base: &Field<C, L>) -> Field<C, L> {
        let mut table = [C::ONE_MONT; 16];
        table[1] = *base;
        for i in 2..16 {
            table[i] = self.mul(&table[i - 1], base);
        }
        let exp = C::SQRT_EXP;
        let mut acc = C::ONE_MONT;
        for w in (0..C::P_BITS.div_ceil(4)).rev() {
            for _ in 0..4 {
                acc = self.mul(&acc, &acc);
            }
            let bit = 4 * w;
            let idx = ((exp.as_limbs()[bit / 64] >> (bit % 64)) & 0xf) as usize;
            acc = self.mul(&acc, &table[idx]);
        }
        table.zeroize();
        acc
    }

    /// Safegcd inverts xR as an integer, giving x⁻¹R⁻¹ (zero for zero).
    /// One Montgomery product with R³ gives x⁻¹R⁻¹ · R³ · R⁻¹ = x⁻¹R.
    fn invert_mont(&self, x: &Field<C, L>) -> Field<C, L> {
        let inverse = Zeroizing::new(C::FIELD_INVERSE.invert(x.raw()));
        Field::encoded(mont_mul(&inverse, &C::R3_P, &C::P, C::P_INV))
    }

    // --- scalar (mod n) arithmetic, plain residues --------------------------

    /// Montgomery multiplication modulo the order.
    #[inline]
    fn mul_n(&self, a: &Uint<L>, b: &Uint<L>) -> Uint<L> {
        mont_mul(a, b, &C::N, C::N_INV)
    }

    /// `a·b mod n` for plain residues `a, b < n`.
    pub(crate) fn mul_mod_n(&self, a: &Order<C, L>, b: &Order<C, L>) -> Order<C, L> {
        // mont_mul(a, b) = ab·R⁻¹; a second multiply by R² restores ab.
        // In r·d the first product is as secret as d, since r is public.
        Order::reduced(self.mul_n(
            &Zeroizing::new(self.mul_n(a.integer(), b.integer())),
            &C::R2_N,
        ))
    }

    /// Safegcd takes and returns plain residues modulo the group order.
    pub(crate) fn invert_mod_n(&self, a: &Order<C, L>) -> Order<C, L> {
        Order::reduced(C::ORDER_INVERSE.invert(a.integer()))
    }

    // --- points --------------------------------------------------------------

    /// The identity `(0 : 1 : 0)`.
    #[inline]
    pub(crate) fn identity(&self) -> Point<C, L> {
        Point {
            x: Field::ZERO,
            y: C::ONE_MONT,
            z: Field::ZERO,
        }
    }

    /// Lifts affine `(x, y)` (plain residues) to projective form.
    #[inline]
    pub(crate) fn lift_affine(&self, point: &super::values::Affine<C, L>) -> Point<C, L> {
        let (x, y) = (point.x(), point.y());
        Point {
            x: self.to_mont(x),
            y: self.to_mont(y),
            z: C::ONE_MONT,
        }
    }

    /// The base point `G`.
    #[inline]
    pub(crate) fn generator(&self) -> Point<C, L> {
        Point {
            x: self.to_mont(&C::GX),
            y: self.to_mont(&C::GY),
            z: C::ONE_MONT,
        }
    }

    /// Affine `(x, y)` as plain residues, or `None` for the identity.
    ///
    /// `z` is secret-derived (the tail of a scalar multiplication), so the
    /// identity test folds every limb before the verdict, which is public in
    /// every caller: on these prime-order curves `[k]P` is the identity iff
    /// `k ≡ 0 (mod n)` or `P` is - a degenerate scalar or peer the caller
    /// rejects as an error. [`Self::invert_mont`] runs a fixed divstep schedule.
    pub(crate) fn to_affine(&self, p: &Point<C, L>) -> Option<(Uint<L>, Uint<L>)> {
        if p.z.is_zero().declassify() {
            return None;
        }
        let mut z_inv = self.invert_mont(&p.z);
        let x = self.to_plain(&self.mul(&p.x, &z_inv));
        let y = self.to_plain(&self.mul(&p.y, &z_inv));
        z_inv.zeroize();
        Some((x, y))
    }

    /// `-p`: `(X : −Y : Z)`.
    #[inline]
    fn negate(&self, p: &Point<C, L>) -> Point<C, L> {
        Point {
            x: p.x,
            y: self.sub(&Field::ZERO, &p.y),
            z: p.z,
        }
    }

    /// RCB Algorithm 4: complete addition for `a = −3`.
    pub(crate) fn point_add(&self, p: &Point<C, L>, q: &Point<C, L>) -> Point<C, L> {
        self.add_complete(p, &q.x, &q.y, Some(&q.z))
    }

    /// RCB Algorithms 4 and 5 differ only in the products involving Z2.
    /// The caller fixes the shape at compile time. An affine operand
    /// already in Montgomery form omits Z2 (implicitly one).
    #[inline(always)]
    fn add_complete(
        &self,
        p: &Point<C, L>,
        x: &Field<C, L>,
        y: &Field<C, L>,
        z: Option<&Field<C, L>>,
    ) -> Point<C, L> {
        let b = &C::B_MONT;
        let m = |x: &Field<C, L>, y: &Field<C, L>| self.mul(x, y);
        let add = |x: &Field<C, L>, y: &Field<C, L>| self.add(x, y);
        let sub = |x: &Field<C, L>, y: &Field<C, L>| self.sub(x, y);

        let t0 = m(&p.x, x);
        let t1 = m(&p.y, y);
        let t3 = sub(&m(&add(&p.x, &p.y), &add(x, y)), &add(&t0, &t1));
        // Z1 Z2, Y1 Z2 + Z1 Y2, X1 Z2 + Z1 X2.
        let (t2, t4, y3) = if let Some(z) = z {
            let t2 = m(&p.z, z);
            let t4 = sub(&m(&add(&p.y, &p.z), &add(y, z)), &add(&t1, &t2));
            let y3 = sub(&m(&add(&p.x, &p.z), &add(x, z)), &add(&t0, &t2));
            (t2, t4, y3)
        } else {
            (p.z, add(&p.y, &m(&p.z, y)), add(&p.x, &m(&p.z, x)))
        };
        let z3 = m(b, &t2);
        let x3 = sub(&y3, &z3);
        let z3 = add(&x3, &x3);
        let x3 = add(&x3, &z3);
        let z3 = sub(&t1, &x3);
        let x3 = add(&t1, &x3);
        let y3 = m(b, &y3);
        let t1 = add(&t2, &t2);
        let t2 = add(&t1, &t2);
        let y3 = sub(&y3, &t2);
        let y3 = sub(&y3, &t0);
        let t1 = add(&y3, &y3);
        let y3 = add(&t1, &y3);
        let t1 = add(&t0, &t0);
        let t0 = add(&t1, &t0);
        let t0 = sub(&t0, &t2);
        let t1 = m(&t4, &y3);
        let t2 = m(&t0, &y3);
        let y3 = m(&x3, &z3);
        let y3 = add(&y3, &t2);
        let x3 = m(&t3, &x3);
        let x3 = sub(&x3, &t1);
        let z3 = m(&t4, &z3);
        let t1 = m(&t3, &t0);
        let z3 = add(&z3, &t1);
        Point {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// RCB Algorithm 6: complete doubling for `a = −3`.
    pub(crate) fn double(&self, p: &Point<C, L>) -> Point<C, L> {
        let b = &C::B_MONT;
        let m = |x: &Field<C, L>, y: &Field<C, L>| self.mul(x, y);
        let add = |x: &Field<C, L>, y: &Field<C, L>| self.add(x, y);
        let sub = |x: &Field<C, L>, y: &Field<C, L>| self.sub(x, y);

        let t0 = m(&p.x, &p.x);
        let t1 = m(&p.y, &p.y);
        let t2 = m(&p.z, &p.z);
        let t3 = m(&p.x, &p.y);
        let t3 = add(&t3, &t3);
        let z3 = m(&p.x, &p.z);
        let z3 = add(&z3, &z3);
        let y3 = m(b, &t2);
        let y3 = sub(&y3, &z3);
        let x3 = add(&y3, &y3);
        let y3 = add(&x3, &y3);
        let x3 = sub(&t1, &y3);
        let y3 = add(&t1, &y3);
        let y3 = m(&x3, &y3);
        let x3 = m(&x3, &t3);
        let t3 = add(&t2, &t2);
        let t2 = add(&t2, &t3);
        let z3 = m(b, &z3);
        let z3 = sub(&z3, &t2);
        let z3 = sub(&z3, &t0);
        let t3 = add(&z3, &z3);
        let z3 = add(&z3, &t3);
        let t3 = add(&t0, &t0);
        let t0 = add(&t3, &t0);
        let t0 = sub(&t0, &t2);
        let t0 = m(&t0, &z3);
        let y3 = add(&y3, &t0);
        let t0 = m(&p.y, &p.z);
        let t0 = add(&t0, &t0);
        let z3 = m(&t0, &z3);
        let x3 = sub(&x3, &z3);
        let z3 = m(&t0, &t1);
        let z3 = add(&z3, &z3);
        let z3 = add(&z3, &z3);
        Point {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Complete projective addition (RCB Algorithm 1), correct for all
    /// inputs and any `a`; also the tests' oracle for the specialised
    /// formulas.
    #[cfg(test)]
    pub(crate) fn add_general(&self, p: &Point<C, L>, q: &Point<C, L>) -> Point<C, L> {
        let a = &C::A_MONT;
        let b3 = &C::B3_MONT;
        let m = |x: &Field<C, L>, y: &Field<C, L>| self.mul(x, y);
        let add = |x: &Field<C, L>, y: &Field<C, L>| self.add(x, y);
        let sub = |x: &Field<C, L>, y: &Field<C, L>| self.sub(x, y);

        // Renes-Costello-Batina "add-2015-rcb", transcribed verbatim.
        let t0 = m(&p.x, &q.x);
        let t1 = m(&p.y, &q.y);
        let t2 = m(&p.z, &q.z);
        let t3 = add(&p.x, &p.y);
        let t4 = add(&q.x, &q.y);
        let t3 = m(&t3, &t4);
        let t4 = add(&t0, &t1);
        let t3 = sub(&t3, &t4);
        let t4 = add(&p.x, &p.z);
        let t5 = add(&q.x, &q.z);
        let t4 = m(&t4, &t5);
        let t5 = add(&t0, &t2);
        let t4 = sub(&t4, &t5);
        let t5 = add(&p.y, &p.z);
        let x3 = add(&q.y, &q.z);
        let t5 = m(&t5, &x3);
        let x3 = add(&t1, &t2);
        let t5 = sub(&t5, &x3);
        let z3 = m(a, &t4);
        let x3 = m(b3, &t2);
        let z3 = add(&x3, &z3);
        let x3 = sub(&t1, &z3);
        let z3 = add(&t1, &z3);
        let y3 = m(&x3, &z3);
        let t1 = add(&t0, &t0);
        let t1 = add(&t1, &t0);
        let t2 = m(a, &t2);
        let t4 = m(b3, &t4);
        let t1 = add(&t1, &t2);
        let t2 = sub(&t0, &t2);
        let t2 = m(a, &t2);
        let t4 = add(&t4, &t2);
        let t0 = m(&t1, &t4);
        let y3 = add(&y3, &t0);
        let t0 = m(&t5, &t4);
        let x3 = m(&t3, &x3);
        let x3 = sub(&x3, &t0);
        let t0 = m(&t3, &t1);
        let z3 = m(&t5, &z3);
        let z3 = add(&z3, &t0);
        Point {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Constant-time `scalar · point` over the full `64·L`-bit scalar
    /// width, via a fixed 4-bit window: 4 doublings and one *unconditional*
    /// addition per nibble, the window value fetched by a masked scan of all
    /// 16 table entries (no secret-indexed memory access). A zero nibble
    /// adds the identity - a no-op with the same operation sequence, since
    /// the RCB formulas are complete - so the schedule depends only on the
    /// public width. Any `scalar < 2^(64·L)` is multiplied exactly (the
    /// result is `[scalar mod n]P`), so nothing is silently truncated.
    pub(crate) fn scalar_mul(
        &self,
        scalar: Multiplier<'_, C, L>,
        point: &Point<C, L>,
    ) -> Point<C, L> {
        // table[j] = [j]P; table[0] is the identity.
        let mut table = [self.identity(); 16];
        table[1] = *point;
        for i in 2..16 {
            table[i] = self.point_add(&table[i - 1], point);
        }

        let limbs = scalar.integer().as_limbs();
        let mut acc = self.identity();
        let mut i = L;
        while i > 0 {
            i -= 1;
            let limb = limbs[i];
            let mut shift = 64;
            while shift > 0 {
                shift -= 4;
                acc = self.double(&acc);
                acc = self.double(&acc);
                acc = self.double(&acc);
                acc = self.double(&acc);

                let digit = ((limb >> shift) & 0xf) as usize;
                let mut sel = Point::ct_lookup(&table, digit);
                acc = self.point_add(&acc, &sel);
                sel.zeroize();
            }
        }
        // The multiples of `P` are secret whenever the scalar is; do not
        // leave them on the stack.
        table.zeroize();
        acc
    }

    /// `scalar · G`.
    #[inline]
    pub(crate) fn mul_generator(&self, scalar: Multiplier<'_, C, L>) -> Point<C, L> {
        C::mul_generator(self, scalar)
    }

    /// The odd multiples `[1]P, [3]P, ..., [15]P` for a width-5 wNAF ladder.
    fn odd_multiples(&self, p: &Point<C, L>) -> [Point<C, L>; 8] {
        let two_p = self.double(p);
        let mut table = [*p; 8];
        for i in 1..8 {
            table[i] = self.point_add(&table[i - 1], &two_p);
        }
        table
    }

    /// Adds the wNAF digit `d` (odd, `|d| ≤ 15`, or zero for a no-op) times
    /// the point whose odd multiples are `odd`. **Variable time.**
    #[inline]
    fn add_naf_digit(&self, acc: &Point<C, L>, d: i8, odd: &[Point<C, L>; 8]) -> Point<C, L> {
        if d > 0 {
            self.point_add(acc, &odd[(d as usize - 1) / 2])
        } else if d < 0 {
            self.point_add(acc, &self.negate(&odd[((-d) as usize - 1) / 2]))
        } else {
            *acc
        }
    }

    /// **VARIABLE-TIME** `u1·G + u2·Q`: width-5 wNAF recodings of both
    /// scalars interleaved over one run of doublings (Straus-Shamir), with
    /// zero digits skipped and the tables indexed directly.
    ///
    /// Only for **public** inputs - signature verification, where the
    /// scalars, the point and the result are all known to (or computable
    /// by) an observer, so timing reveals nothing.
    /// Signing and public-key derivation use [`Self::mul_generator`].
    /// ECDH uses [`Self::scalar_mul`] for the peer point. Both scalars
    /// passed to this verification routine must be `< n`.
    pub(crate) fn mul_double_vartime(
        &self,
        u1: Multiplier<'_, C, L>,
        u2: Multiplier<'_, C, L>,
        q: &Point<C, L>,
    ) -> Point<C, L> {
        let (naf1, len1) = wnaf5(u1.integer());
        let (naf2, len2) = wnaf5(u2.integer());
        let len = len1.max(len2);
        if len == 0 {
            return self.identity();
        }
        let odd_g = self.odd_multiples(&self.generator());
        let odd_q = self.odd_multiples(q);
        let mut acc = self.identity();
        for i in (0..len).rev() {
            acc = self.double(&acc);
            acc = self.add_naf_digit(&acc, naf1[i], &odd_g);
            acc = self.add_naf_digit(&acc, naf2[i], &odd_q);
        }
        acc
    }

    /// **VARIABLE-TIME** test that `point`'s affine x-coordinate is
    /// congruent to `v` modulo the group order (`v < n`), without the field
    /// inversion of [`Self::to_affine`]: `x = X/Z ≡ v (mod n)` with `x < p`
    /// leaves only `v` and `v + n` as candidates since every supported
    /// curve has `p < 2n`. Check `c·Z == X` for each candidate in the field.
    /// The identity never matches. Public verification inputs only.
    pub(crate) fn affine_x_eq_mod_n(&self, point: &Point<C, L>, residue: &Order<C, L>) -> bool {
        let v = residue.integer();
        if point.z.is_zero().declassify() {
            return false;
        }
        let check = |c: &Uint<L>| {
            self.mul(&self.to_mont(c), &point.z)
                .ct_eq(&point.x)
                .declassify()
        };
        if !ct_lt(v, &C::P).declassify() {
            return false;
        }
        if check(v) {
            return true;
        }
        let (next, carry) = v.adc(&C::N, 0);
        carry == 0 && ct_lt(&next, &C::P).declassify() && check(&next)
    }

    /// Whether affine `(x, y)` (plain residues `< p`) satisfies
    /// `y² = x³ + a·x + b (mod p)`.
    pub(crate) fn is_on_curve(&self, x: &Uint<L>, y: &Uint<L>) -> bool {
        if !(ct_lt(x, &C::P) & ct_lt(y, &C::P)).declassify() {
            return false;
        }
        let (xm, ym) = (self.to_mont(x), self.to_mont(y));
        let lhs = self.mul(&ym, &ym);
        lhs.ct_eq(&self.rhs_mont(&xm)).declassify()
    }

    /// `x³ + a·x + b` in Montgomery form.
    fn rhs_mont(&self, xm: &Field<C, L>) -> Field<C, L> {
        let x2 = self.mul(xm, xm);
        let x3 = self.mul(&x2, xm);
        let ax = self.mul(&C::A_MONT, xm);
        self.add(&self.add(&x3, &ax), &C::B_MONT)
    }

    /// Recovers the affine point `(x, y)` with the requested Y parity from a
    /// compressed x-coordinate (`x < p`), or `None` if `x` is not on the
    /// curve. The root of `rhs = x³ + a·x + b` is `rhs^((p+1)/4)` when
    /// the modulus is 3 mod 4. Check `y² == rhs` to reject invalid abscissas,
    /// then choose the requested parity (`p − y` flips it).
    /// The x-coordinate of a public key is not secret, so the variable-time
    /// pieces are fine.
    pub(crate) fn decompress(&self, x: &Uint<L>, y_odd: bool) -> Option<(Uint<L>, Uint<L>)> {
        if !ct_lt(x, &C::P).declassify() {
            return None;
        }
        let xm = self.to_mont(x);
        let rhs = self.rhs_mont(&xm);
        let ym = self.sqrt_candidate(&rhs);
        if !self.mul(&ym, &ym).ct_eq(&rhs).declassify() {
            return None;
        }
        let y = self.to_plain(&ym);
        if y.is_odd().declassify() == y_odd {
            return Some((*x, y));
        }
        // The other root; only `y = 0` has no root of the other parity, and
        // it cannot occur on a curve of odd prime order (no 2-torsion).
        let neg = C::P.wrapping_sub(&y);
        (!y.is_zero().declassify()).then_some((*x, neg))
    }
}

/// Width-5 wNAF recoding of `k`, least-significant digit first: digits in
/// `{0, ±1, ±3, ..., ±15}`, any two nonzero digits at least five positions
/// apart; returns the digits and the position past the last nonzero one.
/// **Variable time** in `k` - public scalars only. `k` must be below
/// `2^(64·L) − 16` (every group order is), so adding `−d` back never wraps.
fn wnaf5<const L: usize>(k: &Uint<L>) -> ([i8; MAX_NAF], usize) {
    let mut naf = [0i8; MAX_NAF];
    let mut k = *k;
    let mut i = 0;
    while !k.is_zero().declassify() {
        if k.is_odd().declassify() {
            let low = (k.as_limbs()[0] & 31) as i8;
            let d = if low > 16 { low - 32 } else { low };
            naf[i] = d;
            // k -= d, making the low five bits zero.
            if d > 0 {
                k = k.wrapping_sub(&Uint::from_u64(d as u64));
            } else {
                k = k.wrapping_add(&Uint::from_u64((-d) as u64));
            }
        }
        k = k.shr1();
        i += 1;
    }
    (naf, i)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bignum::{BoxedMontModulus, PublicExponent};
    use crate::ec::curves::{CurveId, for_each_engine};
    use alloc::vec;
    use alloc::vec::Vec;
    use straumr_test_support::random::Stream;

    /// A random non-zero residue below `m`.
    fn rand_below(m: &BoxedUint, st: &mut Stream) -> BoxedUint {
        loop {
            let limbs = (0..m.limbs()).map(|_| st.word()).collect();
            let v = BoxedUint::from_limbs(limbs).reduce(m);
            if !v.is_zero() {
                return v;
            }
        }
    }

    /// The same point under a random projective scaling `(λX : λY : λZ)`.
    fn rescale<C: CurveParams<L>, const L: usize>(
        c: &Engine<C, L>,
        p: &Point<C, L>,
        st: &mut Stream,
    ) -> Point<C, L> {
        let l = c.to_mont(&narrow(&rand_below(&widen(&C::P), st)));
        Point {
            x: c.mul(&p.x, &l),
            y: c.mul(&p.y, &l),
            z: c.mul(&p.z, &l),
        }
    }

    /// The masked gather returns exactly `table[digit]`.
    #[test]
    fn ct_lookup_selects_the_entry() {
        let f = Engine::<crate::ec::curves::P384Params, 6>::new();
        let mut st = Stream::seeded(0x100c);
        let mut table = [f.identity(); 16];
        let mut acc = f.generator();
        for entry in table.iter_mut().skip(1) {
            acc = f.point_add(&acc, &f.generator());
            let l = Field::from_limbs([st.word(); 6]);
            *entry = Point {
                x: f.mul(&acc.x, &l),
                y: f.mul(&acc.y, &l),
                z: f.mul(&acc.z, &l),
            };
        }
        for (d, e) in table.iter().enumerate() {
            let got = Point::ct_lookup(&table, d);
            assert!(got.x == e.x && got.y == e.y && got.z == e.z, "digit {d}");
        }
    }

    /// The stack arithmetic of the field and of the scalars against the heap
    /// Montgomery arithmetic on every curve: products, sums, differences and
    /// inverses, including the edge residues `0`, `1` and `m − 1`, and for the
    /// field the Montgomery form itself.
    #[test]
    fn field_and_scalar_ops_match_the_heap_arithmetic() {
        let mut st = Stream::seeded(0xf1e1);
        for_each_engine!(check, &mut st);

        fn check<C: CurveParams<L>, const L: usize>(
            id: CurveId,
            c: &Engine<C, L>,
            st: &mut Stream,
        ) {
            let one = BoxedUint::from_u64(1);
            let two = BoxedUint::from_u64(2);
            let mut residues = |m: &BoxedUint| {
                let mut vals = vec![BoxedUint::zero(1), one.clone(), m.sub(&one)];
                vals.extend((0..4).map(|_| rand_below(m, st)));
                vals
            };

            let p = widen(&C::P);
            let fp = BoxedMontModulus::new(&p);
            let vals = residues(&p);
            for a in &vals {
                let am = c.to_mont(&narrow(a));
                assert_eq!(
                    widen(am.raw()),
                    *fp.to_mont(a).stored(),
                    "{id:?} field to_mont"
                );
                assert_eq!(widen(&c.to_plain(&am)), *a, "{id:?} field to_plain");
                for b in &vals {
                    // The edges as the kernel itself gets them, and as residues.
                    let raw = c.mul(&Field::encoded(narrow(a)), &Field::encoded(narrow(b)));
                    assert_eq!(
                        widen(raw.raw()),
                        fp.raw_product_for_test(a, b),
                        "{id:?} field kernel"
                    );
                    let bm = c.to_mont(&narrow(b));
                    for (got, want, op) in [
                        (
                            c.mul(&am, &bm),
                            fp.mul_mod(&fp.reduce(a), &fp.reduce(b)).into_integer(),
                            "mul",
                        ),
                        (
                            c.add(&am, &bm),
                            fp.add_mod(&fp.reduce(a), &fp.reduce(b)).into_integer(),
                            "add",
                        ),
                        (
                            c.sub(&am, &bm),
                            fp.sub_residues(&fp.reduce(a), &fp.reduce(b)).into_integer(),
                            "sub",
                        ),
                    ] {
                        assert_eq!(
                            widen(got.raw()),
                            *fp.to_mont(&want).stored(),
                            "{id:?} field {op}"
                        );
                    }
                }
                // Zero is its own "inverse" on both sides.
                let inv = fp.pow_public(a, PublicExponent(&p.sub(&two)));
                assert_eq!(
                    widen(c.invert_mont(&am).raw()),
                    *fp.to_mont(&inv).stored(),
                    "{id:?} field inverse"
                );
            }

            let n = widen(&C::N);
            let fq = BoxedMontModulus::new(&n);
            let vals = residues(&n);
            for a in &vals {
                for b in &vals {
                    assert_eq!(
                        widen(
                            c.mul_mod_n(&Order::reduced(narrow(a)), &Order::reduced(narrow(b)))
                                .integer()
                        ),
                        fq.mul_mod(&fq.reduce(a), &fq.reduce(b)).into_integer(),
                        "{id:?} mul"
                    );
                    assert_eq!(
                        widen(&add_mod(&narrow(a), &narrow(b), &C::N)),
                        fq.add_mod(&fq.reduce(a), &fq.reduce(b)).into_integer(),
                        "{id:?} add"
                    );
                    assert_eq!(
                        widen(&sub_mod(&narrow(a), &narrow(b), &C::N)),
                        fq.sub_residues(&fq.reduce(a), &fq.reduce(b)).into_integer(),
                        "{id:?} sub"
                    );
                }
                if a.is_zero() {
                    assert_eq!(
                        *c.invert_mod_n(&Order::reduced(Uint::ZERO)).integer(),
                        Uint::ZERO,
                        "{id:?} zero inverse"
                    );
                } else {
                    let want = fq.pow_public(a, PublicExponent(&n.sub(&two)));
                    let a = Order::reduced(narrow(a));
                    let inv = c.invert_mod_n(&a);
                    assert_eq!(widen(inv.integer()), want, "{id:?} inverse");
                    assert_eq!(
                        *c.mul_mod_n(&a, &inv).integer(),
                        Uint::ONE,
                        "{id:?} inverse"
                    );
                }
            }
            // The generator rescaled by a random λ and then normalised is the
            // same affine point.
            let g = c.generator();
            let gl = rescale(c, &g, st);
            assert_eq!(c.to_affine(&gl), c.to_affine(&g), "{id:?} rescale");
            let (gx, gy) = (C::GX, C::GY);
            assert_eq!(c.to_affine(&g), Some((gx, gy)), "{id:?} generator");
        }
    }

    /// The variable-time double-scalar multiplication against the
    /// constant-time ladder, and the inversion-free x-coordinate test
    /// against `to_affine`, on every curve with edge and random scalars.
    #[test]
    fn vartime_double_mul_matches_constant_time() {
        let mut st = Stream::seeded(0xd0b1);
        for_each_engine!(check, &mut st);

        fn check<C: CurveParams<L>, const L: usize>(
            id: CurveId,
            c: &Engine<C, L>,
            st: &mut Stream,
        ) {
            let n = widen(&C::N);
            let one = BoxedUint::from_u64(1);
            let q = c.scalar_mul(
                Multiplier::bits(&narrow(&rand_below(&n, st))),
                &c.generator(),
            );
            let q = rescale(c, &q, st);
            let mut pairs = vec![
                (BoxedUint::zero(1), BoxedUint::zero(1)),
                (one.clone(), BoxedUint::zero(1)),
                (BoxedUint::zero(1), n.sub(&one)),
                (n.sub(&one), n.sub(&one)),
            ];
            pairs.push((rand_below(&n, st), rand_below(&n, st)));
            for (u1, u2) in &pairs {
                let fast = c.mul_double_vartime(
                    Multiplier::bits(&narrow(u1)),
                    Multiplier::bits(&narrow(u2)),
                    &q,
                );
                let slow = c.point_add(
                    &c.mul_generator(Multiplier::bits(&narrow(u1))),
                    &c.scalar_mul(Multiplier::bits(&narrow(u2)), &q),
                );
                let aff = c.to_affine(&slow);
                assert_eq!(c.to_affine(&fast), aff, "{id:?}");
                // x mod n against the affine value, plus a near miss.
                for v in [BoxedUint::zero(1), one.clone(), n.sub(&one)] {
                    let want = aff.as_ref().is_some_and(|(x, _)| widen(x).reduce(&n) == v);
                    assert_eq!(
                        c.affine_x_eq_mod_n(&fast, &Order::reduced(narrow(&v))),
                        want,
                        "{id:?}"
                    );
                }
                if let Some((x, _)) = &aff {
                    let v = widen(x).reduce(&n);
                    assert!(
                        c.affine_x_eq_mod_n(&fast, &Order::reduced(narrow(&v))),
                        "{id:?}"
                    );
                    let off = v.add(&one).reduce(&n);
                    assert!(
                        !c.affine_x_eq_mod_n(&fast, &Order::reduced(narrow(&off))),
                        "{id:?}"
                    );
                }
            }
        }
    }

    /// The ladder and the fixed-base multiplication take any scalar that fits the
    /// limbs, not only those below the order: `[k]P == [k mod n]P` for `k` from
    /// `n` up to all ones, with the reduction done by long division. A value
    /// stored with zero limbs on top is narrowed without loss.
    #[test]
    fn scalars_from_the_order_up_are_multiplied_exactly() {
        let mut st = Stream::seeded(0x5ca1);
        for_each_engine!(check, &mut st);

        fn check<C: CurveParams<L>, const L: usize>(
            id: CurveId,
            c: &Engine<C, L>,
            st: &mut Stream,
        ) {
            let n = widen(&C::N);
            let g = c.generator();
            let q = c.scalar_mul(Multiplier::bits(&narrow(&rand_below(&n, st))), &g);
            let q = rescale(c, &q, st);
            let room = BoxedUint::from_limbs(vec![u64::MAX; L]).sub(&n);
            // Two identities would compare equal whatever the scalar was.
            assert!(c.to_affine(&q).is_some(), "{id:?}");
            let mut above: Vec<_> = [0, 1, 12345].map(BoxedUint::from_u64).into();
            above.push(room.clone());
            above.extend((0..4).map(|_| rand_below(&room, st)));
            for r in &above {
                let k = n.add(r);
                let mut limbs = k.as_limbs().to_vec();
                limbs.resize(L + 3, 0);
                let scalar = narrow::<L>(&BoxedUint::from_limbs(limbs));
                assert_eq!(widen(&scalar), k, "{id:?} narrow");
                let reduced = narrow::<L>(&k.reduce(&n));
                assert_ne!(scalar, reduced, "{id:?}");
                for (got, point) in [
                    (c.mul_generator(Multiplier::bits(&scalar)), &g),
                    (c.scalar_mul(Multiplier::bits(&scalar), &q), &q),
                ] {
                    assert_eq!(
                        c.to_affine(&got),
                        c.to_affine(&c.scalar_mul(Multiplier::bits(&reduced), point)),
                        "{id:?} {:x?}",
                        k.as_limbs()
                    );
                }
            }
        }
    }

    /// wNAF digits reconstruct the scalar and respect the window rules.
    #[test]
    fn wnaf5_reconstructs() {
        let mut st = Stream::seeded(0x7a7a);
        for _ in 0..40 {
            let k = Uint::<9>::from_limbs([
                st.word(),
                st.word(),
                st.word(),
                st.word(),
                st.word(),
                st.word(),
                st.word(),
                st.word(),
                st.word() >> 8,
            ]);
            let (naf, len) = wnaf5(&k);
            assert!(naf[len..].iter().all(|&d| d == 0));
            // Horner from the top digit: acc = 2·acc + d, tracked as
            // (positive part, negative part) to stay unsigned.
            let (mut pos, mut neg) = (Uint::<9>::ZERO, Uint::<9>::ZERO);
            let mut last = None;
            for (i, &d) in naf[..len].iter().enumerate().rev() {
                pos = pos.wrapping_add(&pos);
                neg = neg.wrapping_add(&neg);
                if d != 0 {
                    assert!(d % 2 != 0 && (-15..=15).contains(&d));
                    if let Some(j) = last {
                        assert!(j - i >= 5);
                    }
                    last = Some(i);
                    if d > 0 {
                        pos = pos.wrapping_add(&Uint::from_u64(d as u64));
                    } else {
                        neg = neg.wrapping_add(&Uint::from_u64((-d) as u64));
                    }
                }
            }
            assert_eq!(pos.wrapping_sub(&neg), k);
        }
        assert_eq!(wnaf5(&Uint::<4>::ZERO).1, 0);
    }

    /// The specialised RCB formulas (Algorithms 4/6) against the
    /// general complete addition (Algorithm 1), on every curve: identity,
    /// equal, opposite and unrelated points, each under random projective
    /// representatives.
    #[test]
    fn specialised_formulas_match_general_addition() {
        let mut st = Stream::seeded(0xadd5);
        for_each_engine!(check, &mut st);

        fn check<C: CurveParams<L>, const L: usize>(
            id: CurveId,
            c: &Engine<C, L>,
            st: &mut Stream,
        ) {
            let g = c.generator();
            let mut pts = vec![c.identity(), g];
            let mut acc = g;
            for _ in 0..6 {
                acc = c.add_general(&c.add_general(&acc, &acc), &g);
                pts.push(rescale(c, &acc, st));
            }
            let negs: Vec<Point<C, L>> = pts.iter().map(|p| c.negate(p)).collect();
            pts.extend(negs);
            let aff = |p: &Point<C, L>| c.to_affine(p);
            for p in &pts {
                assert_eq!(
                    aff(&c.double(p)),
                    aff(&c.add_general(p, p)),
                    "{id:?} double"
                );
                for q in &pts {
                    let q = rescale(c, q, st);
                    assert_eq!(
                        aff(&c.point_add(p, &q)),
                        aff(&c.add_general(p, &q)),
                        "{id:?} add"
                    );
                }
            }
        }
    }

    /// Point decompression recovers both parities of every small multiple
    /// of `G` and rejects abscissae off the curve, on every curve
    /// (P-256, P-384 and P-521, whose fields are all `p ≡ 3 mod 4`).
    #[test]
    fn decompress_round_trips() {
        for_each_engine!(check);

        fn check<C: CurveParams<L>, const L: usize>(id: CurveId, c: &Engine<C, L>) {
            let p = C::P;
            let mut acc = c.generator();
            for k in 1..6u64 {
                let (x, y) = c.to_affine(&acc).unwrap();
                let odd = y.is_odd().declassify();
                assert_eq!(c.decompress(&x, odd), Some((x, y)), "{id:?} k={k}");
                let (x2, y2) = c.decompress(&x, !odd).unwrap();
                assert_eq!(x2, x, "{id:?}");
                assert_eq!(widen(&y2), widen(&p).sub(&widen(&y)), "{id:?}");
                acc = c.point_add(&acc, &c.generator());
            }
            // x ≥ p is rejected outright; an x off the curve has no root.
            assert_eq!(c.decompress(&p, false), None, "{id:?} x = p");
            let mut misses = 0;
            for x in 0..20u64 {
                if c.decompress(&Uint::from_u64(x), false).is_none() {
                    misses += 1;
                }
            }
            assert!(misses > 0, "{id:?}: every small x had a root");
        }
    }
}
