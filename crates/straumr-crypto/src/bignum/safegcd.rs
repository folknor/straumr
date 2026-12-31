//! Constant-time modular inversion modulo an odd number by Bernstein-Yang
//! "safegcd" divsteps ("Fast constant-time gcd computation and modular
//! inversion", TCHES 2019), in the form of libsecp256k1's `modinv64` (Pieter
//! Wuille's `doc/safegcd_implementation.md`). [`SafegcdModulus`] is for the
//! public moduli of the curves, of up to nine 64-bit limbs, and is made at
//! compile time. [`invert_odd`] is for RSA, at a width known only at run time and
//! with a modulus that may itself be a secret. Both run the same steps.
//!
//! Numbers are held as signed 62-bit limbs (`Σ vᵢ·2⁶²ⁱ`), `⌊64·l/62⌋ + 1`
//! of them for `l` limbs of 64 bits (five for 256 bits). Each round runs 59 divsteps on the low 64
//! bits of `f`, `g` alone, collecting them into a 2×2 transition matrix
//! scaled by 2⁶², then applies that matrix to the full-width `(f, g)`
//! (dividing by 2⁶², exact) and to the Bézout coefficients `(d, e)` (made
//! exactly divisible by adding a multiple of the modulus chosen through
//! `m⁻¹ mod 2⁶²`).
//!
//! **Iteration bound.** This is the "half-delta" divstep (δ starts at ½,
//! tracked as `ζ = −(δ + ½)`), for which `⌊(45907·b + 26313) / 19929⌋`
//! divsteps reach `g = 0` for every `0 ≤ g < f < 2ᵇ` with `f` odd - the
//! bound established by the computer-verified convex-hull analysis of
//! sipa/safegcd-bounds, which libsecp256k1 relies on (after Bernstein-Yang
//! §11, whose closed-form theorem for the original δ = 1 divstep gives the
//! weaker ⌊(49·b + 57)/17⌋). Its `genproofhd.md` proves the closed form for
//! every `b`. For `b = 256` the exact computation gives
//! **590 divsteps, ten rounds** (the closed form, 591, is one step looser);
//! above 256 bits the closed form is used with one extra round of margin:
//! 384 bits need 885 (16 rounds), 448 bits 1033 (19), 521 bits 1201 (22).
//! The round count is derived from the modulus's bit length at construction
//! and is a public constant of the modulus. A debug assertion checks
//! `g = 0` at the end, or in `invert_odd` the result says whether it was, and the tests hunt for 256-bit inputs with long
//! divstep chains (the longest found are ~535 steps).
//!
//! **Constant time.** Every round does the same work. Inside a divstep the
//! two data-dependent conditions (`δ > 0`, `g` odd) become all-ones/all-zero
//! masks that pass through an optimisation barrier (`ct::barrier::opaque`), so
//! LLVM cannot re-materialise them as jumps; no memory index depends on the
//! input. The only branches are on the limbs of a [`SafegcdModulus`], which are
//! public, and on the bit length of a modulus, which is public also where it is an
//! RSA prime (see `BoxedUint::public_bit_len`). The
//! 64×64→128 products are a multiply-instruction pair on 64-bit targets; on
//! 32-bit ones LLVM expands them inline into 32×32 multiplies (no
//! `__multi3` call on thumbv7em) - the same exposure as the crate's other
//! `u128` arithmetic.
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

use super::limbs::Limbs;
use super::{BoxedUint, Uint};
use crate::ct::{Choice, ConstantTimeEq, ConstantTimeLess};
// The asm barrier, not `black_box`: on the serial divstep chain the
// `black_box` memory round-trip nearly doubles the inversion time.
use crate::ct::barrier::{Mask, mask_from_bit};
use straumr_base::wipe::{Zeroize, Zeroizing};

/// The low-62-bit mask.
const M62: u64 = u64::MAX >> 2;

/// Divsteps per round (the matrix is collected over 59 steps so its entries
/// fit `2⁶²`-scaled `i64`s).
const DIVSTEPS_PER_ROUND: usize = 59;

/// The divstep bound for inputs below `2^bits` (see the module docs): the
/// exact, computer-verified 590 up to 256 bits (the closed form gives 591
/// there), the closed form `⌊(45907·bits + 26313) / 19929⌋` above.
const fn divstep_bound(bits: usize) -> usize {
    if bits <= 256 {
        590
    } else {
        // In 64 bits: the numerator outgrows a `usize` of 32 bits at 93,558 bits.
        ((45907 * bits as u64 + 26313) / 19929) as usize
    }
}

/// 59-divstep rounds for a `bits`-bit modulus: the bound rounded up to
/// whole rounds, plus one round of margin above 256 bits, where the bound
/// is the closed form rather than the exact convex-hull computation. That of
/// 256 bits holds for every shorter modulus.
const fn rounds_for(bits: usize) -> usize {
    let rounds = divstep_bound(bits).div_ceil(DIVSTEPS_PER_ROUND);
    if bits <= 256 { rounds } else { rounds + 1 }
}

/// A 2×2 divstep transition matrix `[[u, v], [q, r]]`, scaled by 2⁶².
/// Entries lie in `[−2⁶², 2⁶²]` and `|u| + |v|, |q| + |r| ≤ 2⁶²`.
struct Trans {
    u: i64,
    v: i64,
    q: i64,
    r: i64,
}

/// A public odd modulus `m < 2^(64·LIMBS)`, `LIMBS ≤ 9`, prepared for
/// [`invert`](Self::invert). The default width is the 256-bit curves'.
/// The caller supplies the signed workspace width because stable Rust cannot
/// use `limbs62(LIMBS)` as an array length. Construction checks the capacity.
pub(crate) struct SafegcdModulus<const LIMBS: usize = 4, const S: usize = 5> {
    /// `m` in signed-62 form (limbs `N62..` unused).
    m: [i64; S],
    /// `m⁻¹ mod 2⁶²`.
    m_inv62: u64,
    /// 59-divstep rounds covering the proven bound for `m`'s bit length.
    rounds: usize,
}

/// Scratch for any supported curve. Stable Rust cannot use `limbs62(L)`
/// as a generic array length. Only the active prefix participates in divsteps.
pub(crate) type CurveModulus<const L: usize> = SafegcdModulus<L, { limbs62(9) }>;

/// The signed-62 limbs for numbers of `limbs` 64-bit limbs. That leaves 2 to 62
/// bits above the number (2 for 30 limbs), so a value of the `(−2m, m)` range of the
/// Bézout coefficients has a top limb of at most 2⁶¹ in size.
const fn limbs62(limbs: usize) -> usize {
    64 * limbs / 62 + 1
}

/// `m⁻¹ mod 2⁶²` for an odd `m`, of which this is the lowest limb.
const fn inverse_mod_2_62(m0: u64) -> u64 {
    // Newton's iteration x ← x·(2 − m·x) doubles the correct low bits;
    // x = m is right mod 8 for any odd m, so five steps give 96 ≥ 62.
    let mut x = m0;
    let mut i = 0;
    while i < 5 {
        x = x.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(x)));
        i += 1;
    }
    x & M62
}

/// Splits 64-bit limbs into 62-bit ones (all non-negative), as many as `out` has.
const fn split62(a: &[u64], out: &mut [i64]) {
    let mut i = 0;
    while i < out.len() {
        let bit = 62 * i;
        let (w, sh) = (bit / 64, bit % 64);
        let mut v = if w < a.len() { a[w] >> sh } else { 0 };
        // With `sh ≤ 2` the 62 bits lie within one word.
        if sh > 2 && w + 1 < a.len() {
            v |= a[w + 1] << (64 - sh);
        }
        out[i] = (v & M62) as i64;
        i += 1;
    }
}

/// Joins normalised 62-bit limbs (`vᵢ ∈ [0, 2⁶²)`) into `out`, which is all zero
/// and has room for the value.
#[inline(always)]
fn join62(v: &[i64], out: &mut [u64]) {
    for (i, &x) in v.iter().enumerate() {
        let x = x as u64;
        let bit = 62 * i;
        let (w, sh) = (bit / 64, bit % 64);
        if w < out.len() {
            out[w] |= x << sh;
        }
        if sh > 2 && w + 1 < out.len() {
            out[w + 1] |= x >> (64 - sh);
        }
    }
}

/// `a⁻¹ mod m` for an odd `m ≥ 3` and an `a` below it, either of which may be a
/// secret, and whether there is one: whether `gcd(a, m) = 1`. If not, the value means
/// nothing. It has as many limbs as `m`, the leading zeros included. That the inverse is
/// one follows from `g = 0` and `f = ±1` at the end, which the [`Choice`] is made of, and
/// not from the bound on the number of steps.
pub(crate) fn invert_odd(a: &BoxedUint, m: &BoxedUint) -> (BoxedUint, Choice) {
    let limbs = m.limbs();
    debug_assert!(m.limbs() > 1 || m.as_limbs()[0] > 1);
    debug_assert!(crate::ct::declassify(m.is_odd()) && a.ct_lt(m).declassify());
    let n = limbs62(limbs);
    let mut space = Zeroizing::new(alloc::vec![0i64; 5 * n].into_boxed_slice());
    let (m62, rest) = space.split_at_mut(n);
    let (d, rest) = rest.split_at_mut(n);
    let (e, rest) = rest.split_at_mut(n);
    let (f, g) = rest.split_at_mut(n);
    split62(m.as_limbs(), m62);
    // The input is below m, so any limbs above its width are zero.
    split62(&a.limbs_resized(limbs), g);
    let m_inv62 = Zeroizing::new(inverse_mod_2_62(m.as_limbs()[0]));
    run(m62, *m_inv62, rounds_for(m.public_bit_len()), d, e, f, g);

    let f_top = f[n - 1];
    normalize(m62, d, f_top);
    let neg = Mask::negative(f_top);
    negate_masked(f, neg);
    carry62(f);
    f[0] ^= 1;
    let rest = f.iter().chain(&*g).fold(0, |all, &x| all | x);
    let mut inverse = Limbs::zeroed(limbs);
    join62(d, &mut inverse);
    (BoxedUint { limbs: inverse }, (rest as u64).ct_eq(&0))
}

impl<const LIMBS: usize, const S: usize> SafegcdModulus<LIMBS, S> {
    /// Signed-62 limbs in use.
    const N62: usize = limbs62(LIMBS);

    /// Prepares an odd modulus (compile-time constructible).
    ///
    /// The number of rounds is [`rounds_for`] the modulus's bit length (a public
    /// quantity of a public modulus).
    pub(crate) const fn new(m: &Uint<LIMBS>) -> Self {
        assert!(
            LIMBS >= 1 && LIMBS <= 9,
            "safegcd supports moduli of 1 to 9 limbs"
        );
        assert!(Self::N62 <= S, "signed workspace too small");
        let l = m.as_limbs();
        assert!(l[0] & 1 == 1, "safegcd modulus must be odd");
        let mut top = LIMBS;
        while top > 1 && l[top - 1] == 0 {
            top -= 1;
        }
        let bits = 64 * top - l[top - 1].leading_zeros() as usize;
        let mut m62 = [0; S];
        split62(l, m62.split_at_mut(Self::N62).0);
        SafegcdModulus {
            m: m62,
            m_inv62: inverse_mod_2_62(l[0]),
            rounds: rounds_for(bits),
        }
    }

    /// `a⁻¹ mod m` in `[0, m)`, constant time in `a`; requires `a < m` and
    /// `m` prime (or at least `gcd(a, m) = 1`), and maps `0` to `0`.
    pub(crate) fn invert(&self, a: &Uint<LIMBS>) -> Uint<LIMBS> {
        let n = Self::N62;
        let mut d = [0i64; S];
        let mut e = [0i64; S];
        let mut f = [0i64; S];
        let mut g = [0i64; S];
        split62(a.as_limbs(), &mut g[..n]);
        let m = &self.m[..n];
        run(
            m,
            self.m_inv62,
            self.rounds,
            &mut d[..n],
            &mut e[..n],
            &mut f[..n],
            &mut g[..n],
        );
        // g = 0, f = ±gcd = ±1 and d = ±a⁻¹ (for a = 0: f = m, d = 0).
        debug_assert!(g == [0; S], "safegcd: g did not reach 0 within the bound");
        normalize(m, &mut d[..n], f[n - 1]);
        // The inverse of a nonce gives away the private key, so wipe every
        // copy. Of the rest, g is zero by now and f is 1 or -1.
        let mut joined = Zeroizing::new([0u64; LIMBS]);
        join62(&d[..n], &mut joined[..]);
        d.zeroize();
        e.zeroize();
        Uint::from_limbs(*joined)
    }
}

/// All rounds, for the modulus `m` and the number that is in `g`. `d`, `e` and `f` are
/// zero when it begins. Afterwards `f = ±gcd` and `d ∈ (−2m, m)` is the inverse with the
/// sign of `f`, as far as there is one.
#[inline(always)]
fn run(
    m: &[i64],
    m_inv62: u64,
    rounds: usize,
    d: &mut [i64],
    e: &mut [i64],
    f: &mut [i64],
    g: &mut [i64],
) {
    e[0] = 1;
    f.copy_from_slice(m);
    let mut zeta: i64 = -1; // ζ = −(δ + ½), δ = ½.
    for _ in 0..rounds {
        let (z, t) = divsteps_59(zeta, f[0] as u64, g[0] as u64);
        zeta = z;
        update_de(m, m_inv62, d, e, &t);
        update_fg(f, g, &t);
    }
}

/// `(d, e) ← (t·(d, e) + m·(md, me)) / 2⁶²`, with `md`, `me` chosen to
/// make the division exact and to keep `d`, `e` in `(−2m, m)`.
#[inline(always)]
fn update_de(m: &[i64], m_inv62: u64, d: &mut [i64], e: &mut [i64], t: &Trans) {
    let n = m.len();
    assert!(d.len() == n && e.len() == n);
    let (u, v, q, r) = (t.u as i128, t.v as i128, t.q as i128, t.r as i128);
    // Start (md, me) at [u, q] if d < 0 plus [v, r] if e < 0: this, with
    // the correction below, keeps the outputs in range.
    let sd = Mask::negative(d[n - 1]);
    let se = Mask::negative(e[n - 1]);
    let mut md = (t.u & sd.word().cast_signed()).wrapping_add(t.v & se.word().cast_signed());
    let mut me = (t.q & sd.word().cast_signed()).wrapping_add(t.r & se.word().cast_signed());
    let mut cd = u * d[0] as i128 + v * e[0] as i128;
    let mut ce = q * d[0] as i128 + r * e[0] as i128;
    // Correct md, me so the low 62 bits of cd + m·md vanish.
    md = md.wrapping_sub((m_inv62.wrapping_mul(cd as u64).wrapping_add(md as u64) & M62) as i64);
    me = me.wrapping_sub((m_inv62.wrapping_mul(ce as u64).wrapping_add(me as u64) & M62) as i64);
    cd += m[0] as i128 * md as i128;
    ce += m[0] as i128 * me as i128;
    debug_assert!(cd as u64 & M62 == 0 && ce as u64 & M62 == 0);
    cd >>= 62;
    ce >>= 62;
    for i in 1..n {
        cd += u * d[i] as i128 + v * e[i] as i128;
        ce += q * d[i] as i128 + r * e[i] as i128;
        // Always multiply, even by a zero modulus limb: a "skip zero
        // limbs" branch on the public modulus can be folded by LLVM on
        // 32-bit ARM into a branch on secret-derived halves, and the
        // saved multiplies are noise.
        cd += m[i] as i128 * md as i128;
        ce += m[i] as i128 * me as i128;
        d[i - 1] = (cd as u64 & M62) as i64;
        e[i - 1] = (ce as u64 & M62) as i64;
        cd >>= 62;
        ce >>= 62;
    }
    d[n - 1] = cd as i64;
    e[n - 1] = ce as i64;
}

/// Brings `d ∈ (−2m, m)` to `sign(f)·d mod m ∈ [0, m)` with masked adds.
#[inline(always)]
fn normalize(m: &[i64], d: &mut [i64], f_top: i64) {
    let n = m.len();
    assert!(d.len() == n);
    // Add m if negative: (−2m, m) → (−m, m).
    let add = Mask::negative(d[n - 1]);
    for i in 0..n {
        d[i] += m[i] & add.word().cast_signed();
    }
    // Negate if f = −1.
    let neg = Mask::negative(f_top);
    negate_masked(d, neg);
    carry62(d);
    // Add m again if still negative: (−m, m) → [0, m).
    let add = Mask::negative(d[n - 1]);
    for i in 0..n {
        d[i] += m[i] & add.word().cast_signed();
    }
    carry62(d);
}

/// Negates every limb if `neg` is all ones, and changes nothing if it is zero.
#[inline(always)]
fn negate_masked(d: &mut [i64], neg: Mask) {
    let neg = neg.word().cast_signed();
    for x in d {
        *x = (*x ^ neg).wrapping_sub(neg);
    }
}

/// Propagates carries so that all limbs but the top one lie in `[0, 2⁶²)` (signed
/// arithmetic shifts move each limb's excess, negative or not, upward).
#[inline(always)]
fn carry62(d: &mut [i64]) {
    for i in 0..d.len() - 1 {
        d[i + 1] += d[i] >> 62;
        d[i] &= M62 as i64;
    }
}

/// 59 half-delta divsteps on the low 64 bits of `f` (odd) and `g`, returning
/// the new `ζ` and the transition matrix scaled by 2⁶² (the identity starts
/// at 2³ so the 59 doublings land on 2⁶²). All arithmetic is mod 2⁶⁴; the
/// matrix entries stay within `[−2⁶², 2⁶²]` so the final casts are exact.
#[inline(always)]
fn divsteps_59(mut zeta: i64, f0: u64, g0: u64) -> (i64, Trans) {
    let (mut u, mut v, mut q, mut r) = (8u64, 0u64, 0u64, 8u64);
    let (mut f, mut g) = (f0, g0);
    for _ in 3..62 {
        debug_assert!(f & 1 == 1);
        // c1: δ > 0 (ζ < 0); c2: g odd.
        let c1 = Mask::negative(zeta);
        let c2 = mask_from_bit(g);
        // If g is odd, add (−1)^c1 · (f, u, v) to (g, q, r).
        let x = (f ^ c1.word()).wrapping_sub(c1.word());
        let y = (u ^ c1.word()).wrapping_sub(c1.word());
        let z = (v ^ c1.word()).wrapping_sub(c1.word());
        g = g.wrapping_add(x & c2.word());
        q = q.wrapping_add(y & c2.word());
        r = r.wrapping_add(z & c2.word());
        // If both, swap in the old g: f += (g − f), i.e. f ← g, and
        // δ ← 1 − δ (ζ ← −ζ − 2); otherwise δ ← δ + 1 (ζ ← ζ − 1).
        let c = c1.and(c2).word();
        zeta = (zeta ^ c as i64).wrapping_sub(1);
        f = f.wrapping_add(g & c);
        u = u.wrapping_add(q & c);
        v = v.wrapping_add(r & c);
        // g ← g / 2 (exact: g is now even); scale (u, v) instead of halving
        // (q, r).
        g >>= 1;
        u <<= 1;
        v <<= 1;
    }
    let t = Trans {
        u: u as i64,
        v: v as i64,
        q: q as i64,
        r: r as i64,
    };
    (zeta, t)
}

/// `(f, g) ← t·(f, g) / 2⁶²` (exact by construction of `t`).
#[inline(always)]
fn update_fg(f: &mut [i64], g: &mut [i64], t: &Trans) {
    let n = f.len();
    assert!(g.len() == n);
    let (u, v, q, r) = (t.u as i128, t.v as i128, t.q as i128, t.r as i128);
    let mut cf = u * f[0] as i128 + v * g[0] as i128;
    let mut cg = q * f[0] as i128 + r * g[0] as i128;
    debug_assert!(cf as u64 & M62 == 0 && cg as u64 & M62 == 0);
    cf >>= 62;
    cg >>= 62;
    for i in 1..n {
        cf += u * f[i] as i128 + v * g[i] as i128;
        cg += q * f[i] as i128 + r * g[i] as i128;
        f[i - 1] = (cf as u64 & M62) as i64;
        g[i - 1] = (cg as u64 & M62) as i64;
        cf >>= 62;
        cg >>= 62;
    }
    f[n - 1] = cf as i64;
    g[n - 1] = cg as i64;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bignum::MontModulus;
    use crate::bignum::test_support::inverse_oracle::inv_mod_boxed;
    use alloc::vec::Vec;

    fn round_trip<const L: usize>(a: &[u64; L]) -> [u64; L] {
        let mut split = [0; limbs62(9)];
        let split = &mut split[..limbs62(L)];
        split62(a, split);
        let mut out = [0; L];
        join62(split, &mut out);
        out
    }

    fn check_odd(a: &BoxedUint, m: &BoxedUint) {
        let (value, present) = invert_odd(a, m);
        assert_eq!(value.limbs(), m.limbs());
        let got = present.declassify().then_some(value);
        let (al, ml) = (a.as_limbs(), m.as_limbs());
        assert_eq!(got, inv_mod_boxed(a, m), "a={al:x?} m={ml:x?}");
    }

    /// Against the variable-time Euclid, across widths: moduli with a short top limb, with
    /// leading zero limbs and with a factor of 3, and numbers that share it, 0, 1 and
    /// `m − 1`.
    #[test]
    fn a_run_time_width_matches_euclid() {
        let mut rng = Stream::seeded(0x9E37_79B9_7F4A_7C15);
        for m in (3..200).step_by(2) {
            for a in 0..m {
                check_odd(&BoxedUint::from_u64(a), &BoxedUint::from_u64(m));
            }
        }
        // Thirty limbs leave the least room above the modulus.
        for limbs in (1..=17usize).chain([30, 31, 32]) {
            for k in 0..5 {
                let mut ml: Vec<u64> = (0..limbs).map(|_| rng.word()).collect();
                match k {
                    0 => ml = alloc::vec![u64::MAX; limbs],
                    1 => ml[limbs - 1] = (ml[limbs - 1] >> 37).max(1),
                    2 => ml[limbs - 1] >>= 2,
                    3 => ml.extend([0, 0]),
                    _ => {}
                }
                ml[0] |= 1;
                if ml[0] == 1 {
                    ml[0] = 3;
                }
                let mut m = BoxedUint::from_limbs(ml);
                if k == 2 {
                    m = m.mul(&BoxedUint::from_u64(3));
                }
                let random = |rng: &mut Stream| {
                    BoxedUint::from_limbs((0..limbs).map(|_| rng.word()).collect())
                };
                let small = [0, 1, 2].map(BoxedUint::from_u64);
                for a in small.iter().chain([
                    &m.sub(&small[1]),
                    &m.shr_bits(1),
                    &random(&mut rng).reduce(&m),
                    &random(&mut rng).mul(&BoxedUint::from_u64(3)).reduce(&m),
                ]) {
                    check_odd(a, &m);
                    // The leading zeros of the number say nothing.
                    let mut padded = a.as_limbs().to_vec();
                    padded.extend([0; 3]);
                    check_odd(&BoxedUint::from_limbs(padded), &m);
                }
            }
        }
    }

    /// The widths of RSA moduli and their factors, up to the widest key that is read. The
    /// product with the inverse is 1, and nothing that shares a factor has one.
    #[test]
    fn the_widths_of_rsa_have_inverses() {
        let mut rng = Stream::seeded(0x5a3e_16384);
        for bits in [1024usize, 1025, 1536, 2048, 3072, 4096, 8192, 16384] {
            let mut ml: Vec<u64> = (0..bits.div_ceil(64)).map(|_| rng.word()).collect();
            let top = (bits - 1) % 64;
            let last = ml.len() - 1;
            ml[last] = ml[last] & ((1 << top) - 1) | 1 << top;
            ml[0] |= 1;
            let m = BoxedUint::from_limbs(ml);
            let mont = crate::bignum::BoxedMontModulus::new(&m);
            // A power of two shares no factor with an odd number.
            for shift in [1, bits / 2, bits - 1] {
                let mut a = alloc::vec![0; m.limbs()];
                a[shift / 64] = 1 << (shift % 64);
                let a = BoxedUint::from_limbs(a);
                for a in [m.sub(&a), a] {
                    let (inverse, present) = invert_odd(&a, &m);
                    assert!(present.declassify(), "{bits} {shift}");
                    assert!(inverse.lt(&m), "{bits} {shift}");
                    let product = mont
                        .mul_mod(&mont.reduce(&a), &mont.reduce(&inverse))
                        .into_integer();
                    assert_eq!(product, BoxedUint::from_u64(1), "{bits} {shift}");
                }
            }
            let three_m = m.mul(&BoxedUint::from_u64(3));
            let (_, present) = invert_odd(&m, &three_m);
            assert!(!present.declassify(), "{bits}");
        }
    }

    const MODULI: [(&str, &str); 4] = [
        (
            "secp256k1 p",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
        ),
        (
            "secp256k1 n",
            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
        ),
        (
            "P-256 p",
            "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
        ),
        (
            "P-256 n",
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
        ),
    ];

    fn hex(s: &str) -> Uint<4> {
        crate::bignum::Uint::from_be_hex_const(s)
    }

    use straumr_test_support::random::Stream;

    fn sample_below(rng: &mut Stream, m: &Uint<4>) -> Uint<4> {
        // Uniform-enough draws, plus sparse / run-heavy shapes.
        let mut l = [rng.word(), rng.word(), rng.word(), rng.word()];
        match rng.word() % 4 {
            0 => l = l.map(|x| x & rng.word() & rng.word()),
            1 => l = l.map(|x| x | rng.word() | rng.word()),
            _ => {}
        }
        Uint::from_limbs(l).reduce(m)
    }

    /// Full-precision half-delta divstep count until `g = 0` (320-bit two's
    /// complement), the quantity the 590 bound is about.
    fn divstep_count(m: &Uint<4>, a: &Uint<4>) -> u32 {
        fn add(a: &[u64; 5], b: &[u64; 5]) -> [u64; 5] {
            let mut out = [0; 5];
            let mut c = 0u64;
            for i in 0..5 {
                let (s1, o1) = a[i].overflowing_add(b[i]);
                let (s2, o2) = s1.overflowing_add(c);
                out[i] = s2;
                c = (o1 | o2) as u64;
            }
            out
        }
        fn neg(a: &[u64; 5]) -> [u64; 5] {
            add(&a.map(|x| !x), &[1, 0, 0, 0, 0])
        }
        fn sar1(a: &[u64; 5]) -> [u64; 5] {
            let mut out = [0; 5];
            for i in 0..4 {
                out[i] = a[i] >> 1 | a[i + 1] << 63;
            }
            out[4] = ((a[4] as i64) >> 1) as u64;
            out
        }
        let wide = |x: &Uint<4>| {
            let l = x.as_limbs();
            [l[0], l[1], l[2], l[3], 0]
        };
        let (mut f, mut g) = (wide(m), wide(a));
        let mut delta2: i64 = 1; // 2δ
        let mut n = 0;
        while g != [0; 5] {
            if delta2 > 0 && g[0] & 1 == 1 {
                (f, g) = (g, sar1(&add(&g, &neg(&f))));
                delta2 = 2 - delta2;
            } else if g[0] & 1 == 1 {
                g = sar1(&add(&g, &f));
                delta2 += 2;
            } else {
                g = sar1(&g);
                delta2 += 2;
            }
            n += 1;
        }
        n
    }

    fn check(name: &str, sg: &SafegcdModulus, mm: &MontModulus<4>, a: &Uint<4>) {
        let got = sg.invert(a);
        let want = mm.inv_prime(a);
        assert_eq!(
            got.as_limbs(),
            want.as_limbs(),
            "{name}: a={:x?}",
            a.as_limbs()
        );
    }

    #[test]
    fn modinfo_constants() {
        for (name, h) in MODULI {
            let m = hex(h);
            let sg = SafegcdModulus::<4>::new(&m);
            assert_eq!(round_trip(m.as_limbs()), *m.as_limbs(), "{name}");
            assert_eq!(sg.m_inv62.wrapping_mul(m.as_limbs()[0]) & M62, 1, "{name}");
            assert_eq!(sg.rounds, 10, "{name}: 590 divsteps = 10 rounds");
            assert_eq!(SafegcdModulus::<4>::N62, 5);
        }
        assert_eq!(divstep_bound(256), 590);
        assert_eq!((45907 * 256 + 26313) / 19929, 591);
        assert_eq!(divstep_bound(384), 885);
        assert_eq!(divstep_bound(448), 1033);
        assert_eq!(divstep_bound(521), 1201);
        assert_eq!(rounds_for(255), 10);
        assert_eq!(rounds_for(384), 16);
        assert_eq!(rounds_for(448), 19);
        assert_eq!(rounds_for(521), 22);
        assert_eq!(rounds_for(2), 10);
        assert_eq!((divstep_bound(16384), rounds_for(16384)), (37742, 641));
    }

    fn hex_wide<const L: usize>(s: &str) -> Uint<L> {
        Uint::from_be_bytes(&straumr_test_support::from_hex_vec(s))
    }

    /// Wider moduli: the P-384 and P-521 field primes and group orders,
    /// against Fermat, on edges, powers of two and random residues; the
    /// signed-62 conversions round-trip; the round counts match the bound.
    fn wide_matches_fermat<const L: usize>(name: &str, h: &str, rounds: usize, rng: &mut Stream) {
        let m = hex_wide::<L>(h);
        let sg = CurveModulus::<L>::new(&m);
        assert_eq!(sg.rounds, rounds, "{name}");
        assert_eq!(round_trip(m.as_limbs()), *m.as_limbs());
        let mm = MontModulus::<_>::new(m);
        let one = Uint::ONE;
        let m1 = m.wrapping_sub(&one);
        let chk = |a: &Uint<L>| {
            let got = sg.invert(a);
            let want = mm.inv_prime(a);
            assert_eq!(
                got.as_limbs(),
                want.as_limbs(),
                "{name}: a={:x?}",
                a.as_limbs()
            );
        };
        assert_eq!(sg.invert(&Uint::ZERO), Uint::ZERO, "{name}: 0");
        for a in [one, Uint::from_u64(2), Uint::from_u64(3), m1, m1.shr1()] {
            chk(&a);
        }
        for k in (0..64 * L).step_by(7) {
            let mut l = [0u64; L];
            l[k / 64] = 1 << (k % 64);
            let p2 = Uint::from_limbs(l);
            for x in [p2, p2.wrapping_sub(&one), m.wrapping_sub(&p2)] {
                chk(&x.reduce(&m));
            }
        }
        for _ in 0..300 {
            let mut l = [0u64; L];
            for w in &mut l {
                *w = rng.word();
            }
            chk(&Uint::from_limbs(l).reduce(&m));
        }
    }

    #[test]
    fn matches_fermat_384_and_521() {
        let mut rng = Stream::seeded(0x5a3e_9cd1_0384_0521);
        wide_matches_fermat::<6>(
            "P-384 p",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
            16,
            &mut rng,
        );
        wide_matches_fermat::<6>(
            "P-384 n",
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
            16,
            &mut rng,
        );
        wide_matches_fermat::<9>(
            "P-521 p",
            "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            22,
            &mut rng,
        );
        wide_matches_fermat::<9>(
            "P-521 n",
            "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
            22,
            &mut rng,
        );
        // A 7-limb odd prime (2^448 − 2^224 − 1, curve448's field).
        wide_matches_fermat::<7>(
            "curve448 p",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            19,
            &mut rng,
        );
    }

    #[test]
    fn matches_fermat_on_edges_and_random() {
        let mut rng = Stream::seeded(0x5afe_9cd0);
        for (name, h) in MODULI {
            let m = hex(h);
            let sg = SafegcdModulus::<4>::new(&m);
            let mm = MontModulus::<_>::new(m);
            assert_eq!(sg.invert(&Uint::ZERO).as_limbs(), &[0; 4], "{name}: 0");
            let one = Uint::ONE;
            let m1 = m.wrapping_sub(&one);
            let chk = |a: &Uint<4>| {
                if !bool::from(a.is_zero()) {
                    assert!(divstep_count(&m, a) <= 590, "{name}");
                }
                check(name, &sg, &mm, a);
            };
            for a in [
                one,
                Uint::from_u64(2),
                Uint::from_u64(3),
                m1,
                m.wrapping_sub(&Uint::from_u64(2)),
                m1.shr1(),
                m1.shr1().wrapping_add(&one),
                Uint::from_limbs([u64::MAX; 4]).reduce(&m),
            ] {
                chk(&a);
            }
            for k in 0..256 {
                // 2^k, 2^k − 1, 2^k + 1, m − 2^k (all reduced below m).
                let mut l = [0u64; 4];
                l[k / 64] = 1 << (k % 64);
                let p2 = Uint::from_limbs(l);
                for x in [
                    p2,
                    p2.wrapping_sub(&one),
                    p2.wrapping_add(&one),
                    m.wrapping_sub(&p2),
                ] {
                    chk(&x.reduce(&m));
                }
                // Alternating runs of k + 1 ones / zeros.
                let mut l = [0u64; 4];
                for b in 0..256 {
                    if (b / (k + 1)) % 2 == 0 {
                        l[b / 64] |= 1 << (b % 64);
                    }
                }
                chk(&Uint::from_limbs(l).reduce(&m));
            }
            // The structured inputs above reach every path; random ones
            // are a spot check, and `long_divstep_chains` hunts the worst.
            for _ in 0..2_000 {
                let a = sample_below(&mut rng, &m);
                check(name, &sg, &mm, &a);
            }
        }
    }

    /// Hill-climbs toward inputs with long divstep chains (the regime the
    /// fixed 590 count must cover) and checks they still invert correctly.
    #[test]
    fn long_divstep_chains() {
        let mut rng = Stream::seeded(0xd157_7e95);
        for (name, h) in MODULI {
            let m = hex(h);
            let sg = SafegcdModulus::<4>::new(&m);
            let mm = MontModulus::<_>::new(m);
            for _ in 0..8 {
                let mut a = sample_below(&mut rng, &m);
                let mut best = divstep_count(&m, &a);
                for _ in 0..400 {
                    let mut l = *a.as_limbs();
                    for _ in 0..(1 + rng.word() % 3) {
                        let b = (rng.word() % 256) as usize;
                        l[b / 64] ^= 1 << (b % 64);
                    }
                    let c = Uint::from_limbs(l).reduce(&m);
                    if bool::from(c.is_zero()) {
                        continue;
                    }
                    let n = divstep_count(&m, &c);
                    if n >= best {
                        (a, best) = (c, n);
                    }
                }
                assert!(best <= 590, "{name}: {best} divsteps");
                check(name, &sg, &mm, &a);
            }
        }
    }
}
