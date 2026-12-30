//! NIST P-256 (secp256r1) field and group arithmetic.
//!
//! The base field runs on the native Montgomery backend
//! ([`super::p256_field`]): every coordinate below is a Montgomery residue
//! `a·R mod p`, converted once at the SEC1 boundary ([`P256::lift_affine`]
//! / [`P256::to_affine`]) so the point formulas and the precomputed
//! generator table never convert.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]
#![allow(
    clippy::cast_sign_loss,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]

use super::p256_field as field;
use super::p256_gtable::{P256_GEN_TABLE, P256_GEN_TOP};
use crate::bignum::safegcd::SafegcdModulus;
use crate::bignum::{MontModulus, Uint};
#[cfg(any(test, straumr_bench))]
use crate::ct::ConstantTimeEq;
use crate::ct::barrier::{eq_mask, mask_from_bit};
use crate::ct::{Choice, ConditionallySelectable};
use crate::ec::curves::P256Params;
use crate::ec::values::{Affine, Multiplier, Order};
use crate::zeroize::Zeroize;

use field::Fe;
type Integer = Uint<4>;

// Curve parameters (hex, big-endian), from the one table in `curves`.
const B_HEX: &str = super::CurveId::P256.params().b;
/// The curve coefficient `b`, decoded and converted to Montgomery form at
/// compile time.
const B: Fe = field::to_mont_const(&fe_from_hex(B_HEX));
#[cfg(test)]
const GX_HEX: &str = super::CurveId::P256.params().gx;
#[cfg(test)]
const GY_HEX: &str = super::CurveId::P256.params().gy;
/// The generator's affine coordinates in Montgomery form (compile-time
/// conversion of the FIPS 186 hex) - the same values as
/// `P256_GEN_TABLE[0][0]`.
#[cfg(test)]
const GX: Fe = field::to_mont_const(&fe_from_hex(GX_HEX));
#[cfg(test)]
const GY: Fe = field::to_mont_const(&fe_from_hex(GY_HEX));
const N_HEX: &str = super::CurveId::P256.params().n;
/// The group order `n`, decoded at compile time.
const ORDER: Integer = fe_from_hex(N_HEX);
/// The order-`n` Montgomery context, so ECDSA does not redo the `R² mod n`
/// setup on every sign / verify.
static ORDER_MODULUS: MontModulus<4, Order<P256Params, 4>> = MontModulus::new(ORDER);
/// The order-`n` safegcd inversion context, built at compile time.
static ORDER_SAFEGCD: SafegcdModulus = SafegcdModulus::new(&ORDER);

/// Width in bits of the fixed-base comb's signed windows: each window holds
/// the `2^(COMB_W − 1)` odd multiples `[1, 3, ..., 2^COMB_W − 1]·B^i·G`,
/// `B = 2^COMB_W`. Wider windows mean fewer additions per `[k]G` but larger
/// windows to scan and a larger table. 5 bits (52 windows × 16 entries,
/// 52 KB) takes 12 additions off the 4-bit comb (32 KB) for ~1 µs of
/// signing on x86-64; 6 bits (88 KB) buys only ~0.6 µs more.
pub(crate) const COMB_W: usize = 5;
/// Entries per comb window.
pub(crate) const COMB_ENTRIES: usize = 1 << (COMB_W - 1);
/// Number of comb windows: enough `COMB_W`-bit digits to cover 256 bits.
pub(crate) const COMB_WINDOWS: usize = 256usize.div_ceil(COMB_W);
/// Width of the wNAF recoding of `u1` (the generator's scalar) in
/// verification: the comb's first window holds the odd multiples of `G` up
/// to `2^COMB_W − 1`, exactly a width-`COMB_W + 1` wNAF table.
const G_NAF_W: u32 = COMB_W as u32 + 1;

/// Decodes a 64-character hex string into a [`Fe`] ([`Uint::from_be_hex_const`]
/// at the P-256 width).
pub(crate) const fn fe_from_hex(hex: &str) -> Integer {
    Uint::from_be_hex_const(hex)
}

/// A point in projective coordinates `(X : Y : Z)` with field elements held
/// in Montgomery form. The identity is `(0 : 1 : 0)`.
#[derive(Clone, Copy)]
pub(crate) struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
}

impl ConditionallySelectable for Point {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Point {
            x: Fe::conditional_select(&a.x, &b.x, choice),
            y: Fe::conditional_select(&a.y, &b.y, choice),
            z: Fe::conditional_select(&a.z, &b.z, choice),
        }
    }
}

impl Zeroize for Point {
    /// Wipes the coordinates: a scalar-multiplication intermediate is as
    /// secret as the scalar that produced it.
    #[inline]
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
    }
}

/// The P-256 curve context (the curve coefficient `b`; the field arithmetic
/// itself is the stateless [`super::p256_field`] backend).
pub(crate) struct P256 {
    /// The curve coefficient `b`.
    b: Fe,
}

impl P256 {
    pub(crate) fn new() -> Self {
        P256 { b: B }
    }

    /// The group order `n`.
    pub(crate) const fn order() -> Integer {
        ORDER
    }

    /// The scalar-field (order `n`) Montgomery context, built at compile time.
    #[inline]
    pub(crate) fn order_modulus() -> &'static MontModulus<4, Order<P256Params, 4>> {
        &ORDER_MODULUS
    }

    /// `a⁻¹ mod n` for a scalar `a < n` (`0 ↦ 0`), by the Bernstein-Yang
    /// safegcd: a fixed 590-divstep schedule, constant time in `a` (the
    /// ECDSA nonce on the signing path) and ~6× faster than the constant-time
    /// Fermat ladder it replaced.
    #[inline]
    pub(crate) fn invert_scalar(a: &Order<P256Params, 4>) -> Order<P256Params, 4> {
        Order::reduced(ORDER_SAFEGCD.invert(a.integer()))
    }

    /// The identity point `(0 : 1 : 0)`. The ladders no longer start from
    /// it (their recoding has no zero digit), so it is test-only.
    #[cfg(test)]
    pub(crate) fn identity(&self) -> Point {
        Point {
            x: Fe::ZERO,
            y: field::ONE,
            z: Fe::ZERO,
        }
    }

    /// The base point `G`. Production uses [`Self::mul_generator`].
    #[cfg(test)]
    pub(crate) fn generator(&self) -> Point {
        Point {
            x: GX,
            y: GY,
            z: field::ONE,
        }
    }

    /// Lifts an affine point `(x, y)` - plain residues `< p`, as SEC1
    /// decodes them - to projective form in Montgomery representation.
    pub(crate) fn lift_affine(&self, point: &Affine<P256Params, 4>) -> Point {
        let (x, y) = (point.x(), point.y());
        Point {
            x: field::to_mont(x),
            y: field::to_mont(y),
            z: field::ONE,
        }
    }

    /// Converts a point to affine `(x, y)` as plain residues (the SEC1
    /// encoding's form), or `None` if it is the identity.
    ///
    /// The inversion is the fixed-schedule safegcd [`field::invert`] -
    /// constant time by construction. The coordinate `z` depends on the secret scalar
    /// on every ECDH / ECDSA hot path and a timing leak here would be
    /// exploitable.
    ///
    /// Whether the point is the identity is public in every caller: P-256
    /// has prime order, so `[k]P` is the identity iff `k ≡ 0 (mod n)` or `P`
    /// is - a degenerate scalar or peer the caller rejects as an error.
    pub(crate) fn to_affine(&self, point: &Point) -> Option<(Integer, Integer)> {
        if point.z.is_zero().declassify() {
            return None;
        }
        let mut z_inv = field::invert(&point.z);
        let x = field::from_mont(&field::mul(&point.x, &z_inv));
        let y = field::from_mont(&field::mul(&point.y, &z_inv));
        // With an affine coordinate, `z⁻¹` gives back the projective point
        // the ladder ended on; wipe it, as the generic engine does. (Four
        // limbs, once per conversion - nothing next to the inversion.)
        z_inv.zeroize();
        Some((x, y))
    }

    #[inline]
    fn mul(&self, a: &Fe, b: &Fe) -> Fe {
        field::mul(a, b)
    }
    #[inline]
    fn sqr(&self, a: &Fe) -> Fe {
        field::square(a)
    }
    #[inline]
    fn add(&self, a: &Fe, b: &Fe) -> Fe {
        field::add(a, b)
    }
    #[inline]
    fn sub(&self, a: &Fe, b: &Fe) -> Fe {
        field::sub(a, b)
    }

    /// Complete projective point addition for `a = -3`
    /// (Renes-Costello-Batina, Algorithm 4). Correct for all inputs, including
    /// equal points and the identity.
    pub(crate) fn point_add(&self, p: &Point, q: &Point) -> Point {
        let b = self.b;
        let mut t0 = self.mul(&p.x, &q.x);
        let mut t1 = self.mul(&p.y, &q.y);
        let mut t2 = self.mul(&p.z, &q.z);
        let mut t3 = self.add(&p.x, &p.y);
        let mut t4 = self.add(&q.x, &q.y);
        t3 = self.mul(&t3, &t4);
        t4 = self.add(&t0, &t1);
        t3 = self.sub(&t3, &t4);
        t4 = self.add(&p.y, &p.z);
        let mut x3 = self.add(&q.y, &q.z);
        t4 = self.mul(&t4, &x3);
        x3 = self.add(&t1, &t2);
        t4 = self.sub(&t4, &x3);
        x3 = self.add(&p.x, &p.z);
        let mut y3 = self.add(&q.x, &q.z);
        x3 = self.mul(&x3, &y3);
        y3 = self.add(&t0, &t2);
        y3 = self.sub(&x3, &y3);
        let mut z3 = self.mul(&b, &t2);
        x3 = self.sub(&y3, &z3);
        z3 = self.add(&x3, &x3);
        x3 = self.add(&x3, &z3);
        z3 = self.sub(&t1, &x3);
        x3 = self.add(&t1, &x3);
        y3 = self.mul(&b, &y3);
        t1 = self.add(&t2, &t2);
        t2 = self.add(&t1, &t2);
        y3 = self.sub(&y3, &t2);
        y3 = self.sub(&y3, &t0);
        t1 = self.add(&y3, &y3);
        y3 = self.add(&t1, &y3);
        t1 = self.add(&t0, &t0);
        t0 = self.add(&t1, &t0);
        t0 = self.sub(&t0, &t2);
        t1 = self.mul(&t4, &y3);
        t2 = self.mul(&t0, &y3);
        y3 = self.mul(&x3, &z3);
        y3 = self.add(&y3, &t2);
        x3 = self.mul(&t3, &x3);
        x3 = self.sub(&x3, &t1);
        z3 = self.mul(&t4, &z3);
        t1 = self.mul(&t3, &t0);
        z3 = self.add(&z3, &t1);
        Point {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Complete projective point doubling for `a = -3`
    /// (Renes-Costello-Batina, Algorithm 6). Exception-free for all inputs,
    /// including the identity. Cheaper than `point_add(p, p)` (8M + 3S vs
    /// 12M, and the native field's dedicated squaring makes S < M).
    fn double(&self, p: &Point) -> Point {
        let b = self.b;
        let mut t0 = self.sqr(&p.x);
        let t1 = self.sqr(&p.y);
        let mut t2 = self.sqr(&p.z);
        let mut t3 = self.mul(&p.x, &p.y);
        t3 = self.add(&t3, &t3);
        let mut z3 = self.mul(&p.x, &p.z);
        z3 = self.add(&z3, &z3);
        let mut y3 = self.mul(&b, &t2);
        y3 = self.sub(&y3, &z3);
        let mut x3 = self.add(&y3, &y3);
        y3 = self.add(&x3, &y3);
        x3 = self.sub(&t1, &y3);
        y3 = self.add(&t1, &y3);
        y3 = self.mul(&x3, &y3);
        x3 = self.mul(&x3, &t3);
        t3 = self.add(&t2, &t2);
        t2 = self.add(&t2, &t3);
        z3 = self.mul(&b, &z3);
        z3 = self.sub(&z3, &t2);
        z3 = self.sub(&z3, &t0);
        t3 = self.add(&z3, &z3);
        z3 = self.add(&z3, &t3);
        t3 = self.add(&t0, &t0);
        t0 = self.add(&t3, &t0);
        t0 = self.sub(&t0, &t2);
        t0 = self.mul(&t0, &z3);
        y3 = self.add(&y3, &t0);
        t0 = self.mul(&p.y, &p.z);
        t0 = self.add(&t0, &t0);
        z3 = self.mul(&t0, &z3);
        x3 = self.sub(&x3, &z3);
        z3 = self.mul(&t0, &t1);
        z3 = self.add(&z3, &z3);
        z3 = self.add(&z3, &z3);
        Point {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Complete mixed point addition `p + (x2, y2)` for `a = -3`
    /// (Renes-Costello-Batina, Algorithm 5): `q` is an affine point, never
    /// the identity (`Z2 = 1`), `p` is any projective point including the
    /// identity, and the result is correct for every such pair - equal and
    /// opposite points included. One multiplication and six additions
    /// cheaper than [`Self::point_add`] (11M + 2m_b vs 12M + 2m_b).
    fn add_mixed(&self, p: &Point, x2: &Fe, y2: &Fe) -> Point {
        let b = self.b;
        let mut t0 = self.mul(&p.x, x2);
        let mut t1 = self.mul(&p.y, y2);
        let mut t3 = self.add(x2, y2);
        let mut t4 = self.add(&p.x, &p.y);
        t3 = self.mul(&t3, &t4);
        t4 = self.add(&t0, &t1);
        t3 = self.sub(&t3, &t4);
        t4 = self.mul(y2, &p.z);
        t4 = self.add(&t4, &p.y);
        let mut y3 = self.mul(x2, &p.z);
        y3 = self.add(&y3, &p.x);
        let mut z3 = self.mul(&b, &p.z);
        let mut x3 = self.sub(&y3, &z3);
        z3 = self.add(&x3, &x3);
        x3 = self.add(&x3, &z3);
        z3 = self.sub(&t1, &x3);
        x3 = self.add(&t1, &x3);
        y3 = self.mul(&b, &y3);
        t1 = self.add(&p.z, &p.z);
        let mut t2 = self.add(&t1, &p.z);
        y3 = self.sub(&y3, &t2);
        y3 = self.sub(&y3, &t0);
        t1 = self.add(&y3, &y3);
        y3 = self.add(&t1, &y3);
        t1 = self.add(&t0, &t0);
        t0 = self.add(&t1, &t0);
        t0 = self.sub(&t0, &t2);
        t1 = self.mul(&t4, &y3);
        t2 = self.mul(&t0, &y3);
        y3 = self.mul(&x3, &z3);
        y3 = self.add(&y3, &t2);
        x3 = self.mul(&t3, &x3);
        x3 = self.sub(&x3, &t1);
        z3 = self.mul(&t4, &z3);
        t1 = self.mul(&t3, &t0);
        z3 = self.add(&z3, &t1);
        Point {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Constant-time scalar multiplication `scalar * point` by a fixed
    /// signed base-16 window over the odd recoding of [`OddScalar::new`]:
    /// the accumulator starts at `P` (the recoding's implicit top digit
    /// +1), then each of the 64 windows, most significant first, is 4
    /// doublings and one *unconditional* addition of `[dᵢ]P`, `dᵢ ∈ {±1, ±3,
    /// ..., ±15}`. The operand is fetched by a masked scan of the 8 odd
    /// multiples (one opaque mask per entry, no secret-indexed memory
    /// access) and negated through a mask, so the schedule depends only on
    /// the (public) scalar width. No digit is zero, so no addition is ever a
    /// no-op.
    ///
    /// The odd multiples are normalised to affine with one inversion (the
    /// base point is public in every caller - a peer's public key, the
    /// generator - so the table is too), and the first 63 windows run in
    /// Jacobian coordinates: `dbl-2001-b` doublings (3M + 5S) and
    /// `madd-2007-bl` mixed additions (7M + 4S), against 8M + 3S and
    /// 12M + 2m_b for the complete projective formulas. Those Jacobian
    /// formulas are incomplete, but the odd recoding keeps every one of
    /// these steps away from their exceptional inputs (see
    /// [`Self::jac_madd`]); the last window, the only one that can
    /// meet `acc = ±[d₀]P` (for `k ≡ 0, ±2 mod n`), runs on the complete
    /// mixed addition [`Self::add_mixed`] after a projective conversion.
    ///
    /// Only the scalar is secret; a base point that is the identity (never
    /// produced by SEC1 decoding) maps to the identity.
    pub(crate) fn scalar_mul(&self, scalar: Multiplier<'_, P256Params, 4>, point: &Point) -> Point {
        if point.z.is_zero().declassify() {
            return *point;
        }
        let table = self.odd_multiples_affine(point);
        let mut k = OddScalar::new(scalar);
        let mut acc = Jacobian {
            x: table[0].x,
            y: table[0].y,
            z: field::ONE,
        };
        let mut i = 64;
        while i > 1 {
            i -= 1;
            acc = self.jac_double(&acc);
            acc = self.jac_double(&acc);
            acc = self.jac_double(&acc);
            acc = self.jac_double(&acc);
            let (x, mut y) = gather_affine(&table, k.digit(i));
            acc = self.jac_madd(&acc, &x, &y);
            y.zeroize();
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
    /// exceptional cases the ladders can reach (`k' = n − 2`: `acc = [d₀]P`,
    /// a doubling; `k' = n`: `acc = −[d₀]P`, the identity). Wipes `acc`.
    #[inline]
    fn finish_ladder(&self, acc: &mut Jacobian, table: &[AffineEntry], digit: Digit) -> Point {
        let mut z2 = self.sqr(&acc.z);
        let mut proj = Point {
            x: self.mul(&acc.x, &acc.z),
            y: acc.y,
            z: self.mul(&z2, &acc.z),
        };
        acc.zeroize();
        let (x, mut y) = gather_affine(table, digit);
        let out = self.add_mixed(&proj, &x, &y);
        y.zeroize();
        // `proj` (and `z2`) is `acc` in other coordinates: as secret as
        // the scalar.
        proj.zeroize();
        z2.zeroize();
        out
    }

    /// Constant-time fixed-base multiplication `scalar * G` via the
    /// precomputed comb table [`P256_GEN_TABLE`]: with the odd recoding of
    /// [`OddScalar::new`] in base `B = 2^COMB_W`, `[k]G = [B^W]G +
    /// Σᵢ [dᵢ·Bⁱ]G` over `W = COMB_WINDOWS` odd digits `|dᵢ| < B`, so there
    /// are **no doublings** - just `W` unconditional mixed additions from
    /// the constant `[B^W]G` ([`P256_GEN_TOP`]), each operand fetched by a
    /// masked scan of that window's stored affine points (one opaque mask
    /// per entry, the 8 coordinate limbs only, no secret-indexed memory
    /// access - the same gather discipline as [`Self::scalar_mul`]) and
    /// negated through a mask. The schedule depends only on the (public)
    /// scalar width.
    ///
    /// The windows are added most significant first, which keeps every
    /// window but the last away from the exceptional inputs of the
    /// Jacobian `madd-2007-bl` (7M + 4S, see [`Self::jac_madd`]), used
    /// instead of the complete projective mixed addition (11M + 2m_b);
    /// window 0 goes through the complete formula ([`Self::finish_ladder`]).
    pub(crate) fn mul_generator(&self, scalar: Multiplier<'_, P256Params, 4>) -> Point {
        let mut k = OddScalar::new(scalar);
        let mut acc = Jacobian {
            x: P256_GEN_TOP.x,
            y: P256_GEN_TOP.y,
            z: field::ONE,
        };
        let mut i = COMB_WINDOWS;
        while i > 1 {
            i -= 1;
            let (x, mut y) = gather_affine(&P256_GEN_TABLE[i], k.digit_w(COMB_W, i));
            acc = self.jac_madd(&acc, &x, &y);
            y.zeroize();
        }
        let mut out = self.finish_ladder(&mut acc, &P256_GEN_TABLE[0], k.digit_w(COMB_W, 0));
        out.y = negate_masked(&out.y, k.negate_result);
        k.zeroize();
        out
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
    /// run of doublings; width 5 for `Q`, ~43 additions, and width
    /// [`G_NAF_W`] for `G`, ~37 additions with the comb table) over Jacobian
    /// coordinates - `dbl-2001-b` doublings (3M + 5S, `a = −3`) and
    /// `madd-2007-bl` mixed additions (7M + 4S) with the exceptional cases
    /// handled explicitly. Both operand tables are affine: the odd
    /// multiples of `G` come straight from the comb table's first window,
    /// and the odd multiples of `Q` are batch-normalised with one inversion
    /// (Montgomery's trick).
    pub(crate) fn mul_double_vartime(
        &self,
        u1: Multiplier<'_, P256Params, 4>,
        u2: Multiplier<'_, P256Params, 4>,
        q: &Point,
    ) -> Point {
        let acc = self.straus_vartime(u1, u2, q);
        // Jacobian (X : Y : Z) → projective (X·Z : Y : Z³); the identity
        // (Z = 0) maps to (0 : Y : 0), a valid identity representative.
        let z2 = self.sqr(&acc.z);
        Point {
            x: self.mul(&acc.x, &acc.z),
            y: acc.y,
            z: self.mul(&z2, &acc.z),
        }
    }

    /// The Straus-Shamir ladder behind [`Self::mul_double_vartime`], in
    /// Jacobian coordinates. **Variable-time.**
    fn straus_vartime(
        &self,
        u1: Multiplier<'_, P256Params, 4>,
        u2: Multiplier<'_, P256Params, 4>,
        q: &Point,
    ) -> Jacobian {
        let g_odd: &[AffineEntry] = &P256_GEN_TABLE[0];

        // u2·Q vanishes for the identity (and its odd multiples could not
        // be normalised); `q` is public, so the branch is sound.
        let q_identity = q.z.is_zero().declassify();
        let q_odd = if q_identity {
            [AffineEntry {
                x: Fe::ZERO,
                y: Fe::ZERO,
            }; 8]
        } else {
            self.odd_multiples_affine(q)
        };
        let naf1 = wnaf(u1.integer(), G_NAF_W);
        let naf2 = if q_identity {
            [0i8; 257]
        } else {
            wnaf(u2.integer(), 5)
        };

        let mut acc = Jacobian::IDENTITY;
        let Some(top) = naf1
            .iter()
            .zip(naf2.iter())
            .rposition(|(&a, &b)| a != 0 || b != 0)
        else {
            return acc;
        };
        for i in (0..=top).rev() {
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
    fn jac_add_naf_digit(&self, acc: &Jacobian, d: i8, odd: &[AffineEntry]) -> Jacobian {
        let entry = &odd[(d.unsigned_abs() as usize - 1) / 2];
        let x = entry.x;
        let mut y = entry.y;
        if d < 0 {
            y = field::negate(&y);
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
    fn odd_multiples_affine(&self, point: &Point) -> [AffineEntry; 8] {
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
        let mut inv = field::invert(&prefix[7]);
        let mut out = [AffineEntry {
            x: Fe::ZERO,
            y: Fe::ZERO,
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
            out[i] = AffineEntry { x, y };
        }
        out
    }

    /// Jacobian doubling `dbl-2001-b` for `a = −3` (3M + 5S). The identity
    /// (`Z = 0`) doubles to itself (`Z3 = 2·Y·Z = 0`), and with no point of
    /// order two on P-256 there is no other exceptional input, so the
    /// formula is complete. Branch-free: shared by the verification ladder
    /// and the constant-time [`Self::scalar_mul`].
    fn jac_double(&self, p: &Jacobian) -> Jacobian {
        let delta = self.sqr(&p.z);
        let gamma = self.sqr(&p.y);
        let beta = self.mul(&p.x, &gamma);
        // alpha = 3·(X − delta)·(X + delta)
        let t = self.mul(&self.sub(&p.x, &delta), &self.add(&p.x, &delta));
        let alpha = field::mul_small(&t, 3);
        // X3 = alpha² − 8·beta
        let beta4 = field::mul_small(&beta, 4);
        let beta8 = self.add(&beta4, &beta4);
        let x3 = self.sub(&self.sqr(&alpha), &beta8);
        // Z3 = 2·Y·Z (= (Y + Z)² − gamma − delta; the dedicated squaring
        // is no cheaper than a product here, so the product form saves two
        // subtractions).
        let yz = self.mul(&p.y, &p.z);
        let z3 = self.add(&yz, &yz);
        // Y3 = alpha·(4·beta − X3) − 8·gamma²
        let g8 = field::mul_small(&self.sqr(&gamma), 8);
        let y3 = self.sub(&self.mul(&alpha, &self.sub(&beta4, &x3)), &g8);
        Jacobian {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Mixed Jacobian + affine addition `madd-2007-bl` (7M + 4S) with the
    /// exceptional cases handled explicitly: an identity accumulator
    /// returns the affine point; `H = 0` (same x) is a doubling when the
    /// y's agree and the identity when they are opposite. **Variable-time**
    /// callers only (the branches are on the operands).
    fn jac_add_affine(&self, p: &Jacobian, x2: &Fe, y2: &Fe) -> Jacobian {
        if p.z.is_zero().declassify() {
            return Jacobian {
                x: *x2,
                y: *y2,
                z: field::ONE,
            };
        }
        let z1z1 = self.sqr(&p.z);
        let u2 = self.mul(x2, &z1z1);
        let s2 = self.mul(y2, &self.mul(&p.z, &z1z1));
        let h = self.sub(&u2, &p.x);
        let r = self.sub(&s2, &p.y);
        if h.is_zero().declassify() {
            if r.is_zero().declassify() {
                return self.jac_double(p);
            }
            return Jacobian::IDENTITY;
        }
        self.madd_tail(p, &h, &r)
    }

    /// Branch-free mixed Jacobian + affine addition `madd-2007-bl`
    /// (7M + 4S): `p + (x2, y2)`, constant time in all operands.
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
    /// (`1 ≤ qᵢ < n`), and with P-256's prime order the Jacobian doublings in
    /// between are exception-free too. Only window 0 can collide
    /// (`k' = n − 2`: a doubling; `k' = n`, i.e. `k ≡ 0`: the identity), so
    /// it runs on the complete formula ([`Self::finish_ladder`]).
    #[inline]
    fn jac_madd(&self, p: &Jacobian, x2: &Fe, y2: &Fe) -> Jacobian {
        let z1z1 = self.sqr(&p.z);
        let u2 = self.mul(x2, &z1z1);
        let s2 = self.mul(y2, &self.mul(&p.z, &z1z1));
        let h = self.sub(&u2, &p.x);
        let r = self.sub(&s2, &p.y);
        self.madd_tail(p, &h, &r)
    }

    /// The common tail of `madd-2007-bl` once `H = U2 − X1` and
    /// `r = S2 − Y1` are known (branch-free).
    #[inline(always)]
    fn madd_tail(&self, p: &Jacobian, h: &Fe, r: &Fe) -> Jacobian {
        let r = self.add(r, r);
        let i = field::mul_small(&self.sqr(h), 4);
        let j = self.mul(h, &i);
        let v = self.mul(&p.x, &i);
        // X3 = r² − J − 2V
        let x3 = self.sub(&self.sub(&self.sqr(&r), &j), &self.add(&v, &v));
        // Y3 = r·(V − X3) − 2·Y1·J
        let y1j = self.mul(&p.y, &j);
        let y3 = self.sub(&self.mul(&r, &self.sub(&v, &x3)), &self.add(&y1j, &y1j));
        // Z3 = 2·Z1·H (= (Z1 + H)² − Z1Z1 − HH, but a product costs the
        // same as a square here and saves two subtractions).
        let zh = self.mul(&p.z, h);
        let z3 = self.add(&zh, &zh);
        Jacobian {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    #[cfg(test)]
    /// Tests whether affine `(x, y)` (plain residues `< p`) satisfies the
    /// curve equation `y^2 = x^3 - 3x + b (mod p)`.
    pub(crate) fn is_on_curve(&self, x: &Integer, y: &Integer) -> bool {
        let x = field::to_mont(x);
        let y = field::to_mont(y);
        let lhs = field::square(&y);
        let x3 = field::mul(&field::square(&x), &x);
        let three_x = field::add(&field::add(&x, &x), &x);
        let rhs = field::add(&field::sub(&x3, &three_x), &self.b);
        lhs.ct_eq(&rhs).declassify()
    }
}

/// A point in Jacobian coordinates `(X : Y : Z)` - affine `(X/Z², Y/Z³)`,
/// identity `Z = 0`. Its doubling (3M + 5S) and mixed addition (7M + 4S)
/// are cheaper than the complete projective formulas. The variable-time
/// verification ladder branches on the exceptional cases of the addition.
/// The constant-time ladders never meet them (see [`P256::jac_madd`]).
#[derive(Clone, Copy)]
struct Jacobian {
    x: Fe,
    y: Fe,
    z: Fe,
}

impl Zeroize for Jacobian {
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
/// entry over all 8 limbs, no secret-indexed memory access; the table length
/// is public), with `y` negated through a mask when the digit is negative.
#[inline(always)]
fn gather_affine(window: &[AffineEntry], Digit { index, neg }: Digit) -> (Fe, Fe) {
    let mut x = [0; 4];
    let mut y = [0; 4];
    for (j, entry) in window.iter().enumerate() {
        let mask = eq_mask(j as u64, index);
        for i in 0..4 {
            x[i] |= entry.x.as_limbs()[i] & mask.word();
            y[i] |= entry.y.as_limbs()[i] & mask.word();
        }
    }
    let result = (Fe::from_limbs(x), negate_masked(&Fe::from_limbs(y), neg));
    x.zeroize();
    y.zeroize();
    result
}

#[derive(Clone, Copy)]
pub(super) struct AffineEntry {
    x: Fe,
    y: Fe,
}
impl AffineEntry {
    pub(super) const fn from_limbs(e: [u64; 8]) -> Self {
        Self {
            x: Fe::from_limbs([e[0], e[1], e[2], e[3]]),
            y: Fe::from_limbs([e[4], e[5], e[6], e[7]]),
        }
    }
}
struct Digit {
    index: u64,
    neg: crate::ct::barrier::Mask,
}

impl Jacobian {
    /// The identity `(1 : 1 : 0)`.
    const IDENTITY: Jacobian = Jacobian {
        x: field::ONE,
        y: field::ONE,
        z: Fe::ZERO,
    };
}

/// A scalar recoded for the constant-time ladders.
///
/// `k' = k mod n` made odd: an even `k` is replaced by `n − k` (odd, since
/// `n` is) and the result negated at the end (`[k]P = −[n − k]P`), through
/// a mask. An odd `k' < 2²⁵⁶` has the regular signed representation
/// `k' = 16⁶⁴ + Σᵢ₌₀⁶³ dᵢ·16ⁱ` with every `dᵢ ∈ {±1, ±3, ..., ±15}` (no zero
/// digit): with `eᵢ` the plain base-16 digits, `dᵢ = (eᵢ + 1 − (eᵢ mod 2))
/// − 16·(1 − (eᵢ₊₁ mod 2))`, i.e. each even digit borrows one from the
/// window above and lends 16 to the one below (`e₆₄ = 0`, so `d₆₃` is
/// always negative and the implicit top digit is `+1`). Every digit is a
/// local function of two adjacent windows, so [`Self::digit`] is a few
/// masked operations with no carry chain.
///
/// Reducing mod `n` first gives the documented policy for scalars
/// `>= n` (and `>= 2²⁵⁵`): `[k]P = [k mod n]P`, and the reduction is the
/// crate's constant-time single masked subtraction ([`Uint::reduce_once`]).
struct OddScalar {
    /// The odd representative `k'`.
    k: Integer,
    /// All-ones iff the ladder's result must be negated (`k mod n` even).
    negate_result: crate::ct::barrier::Mask,
}

impl OddScalar {
    fn new(scalar: Multiplier<'_, P256Params, 4>) -> Self {
        let k = scalar.integer().reduce_once(&ORDER);
        let even = !k.is_odd();
        let n_minus_k = ORDER.wrapping_sub(&k);
        OddScalar {
            k: Integer::conditional_select(&n_minus_k, &k, even),
            negate_result: crate::ct::limb_mask(even),
        }
    }

    /// Digit `i` of the base-16 recoding (window `i` of 64); see
    /// [`Self::digit_w`].
    #[inline]
    fn digit(&self, i: usize) -> Digit {
        self.digit_w(4, i)
    }

    /// Digit `i` of the recoding in base `2^w` (`2 <= w <= 8`, window `i`
    /// of `⌈256/w⌉`) as `(table index (|dᵢ| − 1) / 2, mask that is
    /// all-ones iff dᵢ < 0)`: with `eᵢ` the plain base-`2^w` digits of `k'`,
    /// `dᵢ = (eᵢ + 1 − (eᵢ mod 2)) − 2^w·(1 − (eᵢ₊₁ mod 2))`, and
    /// `k' = 2^(w·⌈256/w⌉) + Σ dᵢ·2^(w·i)` (the base-16 description on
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

    /// The `w` bits of `k'` starting at bit `pos` (zero above bit 255).
    /// Branches only on the public `pos` and `w`.
    #[inline(always)]
    fn bits(&self, pos: usize, w: usize) -> u64 {
        if pos >= 256 {
            return 0;
        }
        let limbs = self.k.as_limbs();
        let (idx, sh) = (pos / 64, pos % 64);
        let mut x = limbs[idx] >> sh;
        if sh + w > 64 && idx + 1 < 4 {
            x |= limbs[idx + 1] << (64 - sh);
        }
        x & ((1u64 << w) - 1)
    }
}

impl Zeroize for OddScalar {
    fn zeroize(&mut self) {
        self.k.zeroize();
        self.negate_result.zeroize();
    }
}

/// `−y` when `mask` is all-ones, `y` when it is zero (a masked select over
/// the limbs; the negation itself is always computed).
#[inline]
fn negate_masked(y: &Fe, mask: crate::ct::barrier::Mask) -> Fe {
    let n = field::negate(y);
    let y = y.as_limbs();
    let n = n.as_limbs();
    Fe::from_limbs([
        y[0] ^ ((y[0] ^ n[0]) & mask.word()),
        y[1] ^ ((y[1] ^ n[1]) & mask.word()),
        y[2] ^ ((y[2] ^ n[2]) & mask.word()),
        y[3] ^ ((y[3] ^ n[3]) & mask.word()),
    ])
}

/// Width-`w` wNAF recoding of a 256-bit scalar (`2 <= w <= 7`): digits
/// odd with `|d| < 2^(w−1)`, or zero, with any two nonzero digits at least
/// `w` positions apart. **Variable time** in the scalar - public scalars
/// only.
fn wnaf(k: &Integer, w: u32) -> [i8; 257] {
    let mut naf = [0i8; 257];
    let mut k = *k;
    let mut i = 0;
    let full = 1i16 << w;
    while !k.is_zero().declassify() {
        if k.is_odd().declassify() {
            let low = (k.as_limbs()[0] & (full as u64 - 1)) as i16;
            let d = if low > full / 2 { low - full } else { low };
            naf[i] = d as i8;
            if d > 0 {
                k = k.wrapping_sub(&Integer::from_u64(d as u64));
            } else {
                // k < 2^256 - 63 always holds here (k only shrinks from an
                // initial value < 2^256 - 2^224), so this cannot wrap.
                k = k.wrapping_add(&Integer::from_u64((-d) as u64));
            }
        }
        k = k.shr1();
        i += 1;
    }
    naf
}

#[cfg(any(test, straumr_bench))]
fn opaque<T>(value: T) -> T {
    // opaque: keep repeated public arithmetic inside the measurement window.
    std::hint::black_box(value)
}

/// Fixed public operands for the arithmetic throughput instrument.
#[cfg(any(test, straumr_bench))]
pub struct P256Work {
    curve: P256,
    first: Point,
    second: Point,
}

#[cfg(any(test, straumr_bench))]
impl P256Work {
    /// Cross-check addition, doubling and the fixed-base path outside the window.
    pub fn checked() -> Option<Self> {
        let curve = P256::new();
        let first = curve.mul_generator(Multiplier::bits(&Integer::from_u64(7)));
        let second = curve.double(&first);
        let (x, y) = curve.to_affine(&curve.point_add(&first, &second))?;
        let (u, v) =
            curve.to_affine(&curve.mul_generator(Multiplier::bits(&Integer::from_u64(21))))?;
        if !x.ct_eq(&u).declassify()
            || !y.ct_eq(&v).declassify()
            || !curve
                .mul(&first.x, &first.x)
                .ct_eq(&curve.sqr(&first.x))
                .declassify()
        {
            return None;
        }
        Some(Self {
            curve,
            first,
            second,
        })
    }

    /// The barrier on the input prevents hoisting repeated public operations.
    pub fn multiply(&self) {
        opaque(self.curve.mul(opaque(&self.first.x), &self.second.y));
    }

    /// One field squaring.
    pub fn square(&self) {
        opaque(self.curve.sqr(opaque(&self.first.x)));
    }

    /// One complete projective point addition.
    pub fn add(&self) {
        opaque(self.curve.point_add(opaque(&self.first), &self.second));
    }

    /// One complete projective point doubling.
    pub fn double(&self) {
        opaque(self.curve.double(opaque(&self.first)));
    }
}

#[test]
fn public_arithmetic_operands_agree() {
    let work = P256Work::checked().unwrap();
    work.multiply();
    work.square();
    work.add();
    work.double();
}

#[cfg(test)]
mod tests;
