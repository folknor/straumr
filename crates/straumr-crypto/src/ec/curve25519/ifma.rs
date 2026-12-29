//! AVX-512 IFMA backend for the X25519 Montgomery ladder: the four ladder
//! coordinates `(x₂, z₂, x₃, z₃)` live one per 64-bit lane of `__m256i`
//! vectors, so every ladder level is a single 4-way field multiplication.
//!
//! # Representation
//!
//! [`F4`] holds four GF(2²⁵⁵−19) elements in the same radix-2⁵¹ five-limb
//! form as the scalar [`Fe`], limb `i` of all four lanes in vector `i`. The
//! multiplier is `vpmadd52luq` / `vpmadd52huq`, which multiply the low 52 bits
//! of each operand, so **every multiplier input must have limbs `< 2^52`**.
//! The multiply's own output satisfies that (limbs `< 2^51 + 2^15`), and
//! every sum or difference goes through [`carry`] (one parallel carry round)
//! before it is multiplied.
//!
//! For a 104-bit product `a_i·b_j` at weight `2^(51(i+j))`, the low half
//! (`madd52lo`) lands at that weight and the high half (`madd52hi`, bits
//! 52..103) at `2^(51(i+j)+52) = 2·2^(51(i+j+1))`, hence the doubled high
//! accumulators below; columns 5..9 fold back with `×19`.
//!
//! # Ladder step (Hisil-Egrice-Wong-style 4-way schedule, three levels)
//!
//! ```text
//! v   = [x2, z2, x3, z3]                    (conditional swap folded into
//! ABCD = [x2+z2, x2−z2, x3+z3, x3−z3]        a secret-indexed lane permute)
//! U   = [A, B, C, D] · [A, B, B, A]  = [AA, BB, CB, DA]
//! W   = [·, E, S, D'] · [·, a24, S, D'] = [·, a24·E, S², D'²]
//!         (E = AA − BB, S = DA + CB, D' = CB − DA)
//! v'  = [AA, E, S², D'²] · [BB, AA + a24·E, 1, x1]
//! ```
//!
//! # Constant time
//!
//! No branches or memory accesses depend on the scalar. The per-step swap
//! is an arithmetic mask (behind the same [`mask_from_bit`] barrier as the
//! scalar ladder) that selects the permutation index vector of
//! `vpermq`, whose timing does not depend on the indices.
#![allow(
    clippy::cast_possible_wrap,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]
#![allow(
    clippy::cast_sign_loss,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]
// Plain indexed loops on purpose: `core::array::from_fn` / iterator
// closures are not compiled with the caller's target features, so the
// intrinsics inside them were emitted out of line (a 12x slowdown).
#![allow(clippy::needless_range_loop)]

use super::field::{Fe, mask_from_bit};
use crate::cpu::{self, Avx512IfmaVl};
use core::arch::x86_64::__m256i;

/// Four field elements, limb `i` of every lane in `self.0[i]`.
#[derive(Clone, Copy)]
struct F4([__m256i; 5]);

const M51: i64 = (1i64 << 51) - 1;

/// `2·p` per limb (the bias added before a lane-wise subtraction).
const TWO_P0: i64 = 0xfffffffffffda;
const TWO_P: i64 = 0xffffffffffffe;

/// `x·19` lane-wise (`x + 2x + 16x`); inputs `< 2^59`.
#[inline(always)]
fn times19(isa: Avx512IfmaVl, x: __m256i) -> __m256i {
    isa._mm256_add_epi64(
        isa._mm256_add_epi64(x, isa._mm256_slli_epi64::<1>(x)),
        isa._mm256_slli_epi64::<4>(x),
    )
}

/// One parallel carry round with the `2^255 ≡ 19` fold. Inputs with limbs
/// `< 2^60` leave with limbs `< 2^51 + 19·2^9 < 2^52` (valid multiplier
/// inputs); inputs `< 2^54` (lazy sums/differences) with limbs
/// `< 2^51 + 19·2^3`.
#[inline(always)]
fn carry(isa: Avx512IfmaVl, r: [__m256i; 5]) -> F4 {
    let m = isa._mm256_set1_epi64x(M51);
    let c0 = isa._mm256_srli_epi64::<51>(r[0]);
    let c1 = isa._mm256_srli_epi64::<51>(r[1]);
    let c2 = isa._mm256_srli_epi64::<51>(r[2]);
    let c3 = isa._mm256_srli_epi64::<51>(r[3]);
    let c4 = isa._mm256_srli_epi64::<51>(r[4]);
    F4([
        isa._mm256_add_epi64(isa._mm256_and_si256(r[0], m), times19(isa, c4)),
        isa._mm256_add_epi64(isa._mm256_and_si256(r[1], m), c0),
        isa._mm256_add_epi64(isa._mm256_and_si256(r[2], m), c1),
        isa._mm256_add_epi64(isa._mm256_and_si256(r[3], m), c2),
        isa._mm256_add_epi64(isa._mm256_and_si256(r[4], m), c3),
    ])
}

/// Lane-wise `a·b`. Both inputs must have limbs `< 2^52`; the output has
/// limbs `< 2^51 + 2^15`.
///
/// Bounds: each low/high accumulator sums at most 5 values `< 2^52`
/// (`< 2^54.4`); a column `l_k + 2·h_{k−1}` is `< 2^56`; the folded column
/// `z_k + 19·z_{k+5}` is `< 2^60.4`, which [`carry`] accepts.
#[inline(always)]
fn mul(isa: Avx512IfmaVl, a: &F4, b: &F4) -> F4 {
    let a = &a.0;
    let b = &b.0;
    let zero = isa._mm256_setzero_si256();
    let mut l = [zero; 9];
    let mut h = [zero; 9];
    for i in 0..5 {
        for j in 0..5 {
            l[i + j] = isa._mm256_madd52lo_epu64(l[i + j], a[i], b[j]);
            h[i + j] = isa._mm256_madd52hi_epu64(h[i + j], a[i], b[j]);
        }
    }
    // Column k (weight 2^(51k)): l_k + 2·h_{k−1}.
    let mut col = [zero; 10];
    col[0] = l[0];
    for k in 1..9 {
        col[k] = isa._mm256_add_epi64(l[k], isa._mm256_add_epi64(h[k - 1], h[k - 1]));
    }
    col[9] = isa._mm256_add_epi64(h[8], h[8]);
    let mut r = [zero; 5];
    for k in 0..5 {
        r[k] = isa._mm256_add_epi64(col[k], times19(isa, col[k + 5]));
    }
    carry(isa, r)
}

#[inline(always)]
fn add(isa: Avx512IfmaVl, a: &F4, b: &F4) -> [__m256i; 5] {
    let mut r = a.0;
    for i in 0..5 {
        r[i] = isa._mm256_add_epi64(a.0[i], b.0[i]);
    }
    r
}

/// `a + 2p − b` lane-wise, unreduced; `b` limbs must be `≤ 2^52 − 38`.
#[inline(always)]
fn sub(isa: Avx512IfmaVl, a: &F4, b: &F4) -> [__m256i; 5] {
    let mut r = a.0;
    for i in 0..5 {
        let bias = isa._mm256_set1_epi64x(if i == 0 { TWO_P0 } else { TWO_P });
        r[i] = isa._mm256_sub_epi64(isa._mm256_add_epi64(a.0[i], bias), b.0[i]);
    }
    r
}

/// Per-lane choice: the 32-bit elements of `b` where `IMM` has bits set
/// (see the `LANE*` immediates), `a` elsewhere.
#[inline(always)]
fn blend<const IMM: i32>(isa: Avx512IfmaVl, a: &[__m256i; 5], b: &[__m256i; 5]) -> [__m256i; 5] {
    let mut r = *a;
    for i in 0..5 {
        r[i] = isa._mm256_blend_epi32::<IMM>(a[i], b[i]);
    }
    r
}

const LANE1: i32 = 0b0000_1100;
const LANE01: i32 = 0b0000_1111;
const LANE2: i32 = 0b0011_0000;
const LANE13: i32 = 0b1100_1100;
const LANE3: i32 = 0b1100_0000;
const LANE23: i32 = 0b1111_0000;

#[inline(always)]
fn permute<const IMM: i32>(isa: Avx512IfmaVl, a: &F4) -> F4 {
    let mut r = a.0;
    for i in 0..5 {
        r[i] = isa._mm256_permute4x64_epi64::<IMM>(a.0[i]);
    }
    F4(r)
}

#[inline(always)]
fn permute_var(isa: Avx512IfmaVl, idx: __m256i, a: &F4) -> F4 {
    let mut r = a.0;
    for i in 0..5 {
        r[i] = isa._mm256_permutexvar_epi64(idx, a.0[i]);
    }
    F4(r)
}

#[inline(always)]
fn splat_lanes(isa: Avx512IfmaVl, v: [&Fe; 4]) -> F4 {
    let mut r = [isa._mm256_setzero_si256(); 5];
    for (i, limb) in r.iter_mut().enumerate() {
        *limb = isa._mm256_setr_epi64x(
            v[0].0[i] as i64,
            v[1].0[i] as i64,
            v[2].0[i] as i64,
            v[3].0[i] as i64,
        );
    }
    F4(r)
}

cpu::entry! { Avx512IfmaVl => @CURVE25519_IFMA_LADDER
    /// The Montgomery ladder over bits 254..0 of the clamped scalar `k` from
    /// the u-coordinate `x1` (limbs `< 2^51`), returning `(x₂, z₂)` - the same
    /// projective result as the scalar ladder in `x25519`. The caller wipes `k`.
    pub(crate) fn ladder(k: &crate::ec::x25519::ClampedScalar, x1: &Fe) -> (Fe, Fe) => ladder_body;
}

#[inline(always)]
fn ladder_body(isa: Avx512IfmaVl, k: &crate::ec::x25519::ClampedScalar, x1: &Fe) -> (Fe, Fe) {
    let a24 = Fe([super::A24, 0, 0, 0, 0]);
    let mut v = splat_lanes(isa, [&Fe::ONE, &Fe::ZERO, x1, &Fe::ONE]);
    // Lanes 2, 3 of the last multiplier operand: [1, x1].
    let one_x1 = splat_lanes(isa, [&Fe::ZERO, &Fe::ZERO, &Fe::ONE, x1]).0;
    let a24v = splat_lanes(isa, [&a24, &a24, &Fe::ZERO, &Fe::ZERO]).0;
    // Index vectors selecting [x2, x2, x3, x3] and [z2, z2, z3, z3];
    // XOR-ing every index with 2 swaps the (x2, z2) and (x3, z3) pairs.
    let idx_p = isa._mm256_setr_epi64x(0, 0, 2, 2);
    let idx_q = isa._mm256_setr_epi64x(1, 1, 3, 3);

    let mut swap = 0u8;
    let mut t = 255;
    while t > 0 {
        t -= 1;
        let kt = (k.bytes()[t / 8] >> (t % 8)) & 1;
        swap ^= kt;
        let s = isa._mm256_set1_epi64x((mask_from_bit(swap as u64) & 2) as i64);
        swap = kt;

        let p = permute_var(isa, isa._mm256_xor_si256(idx_p, s), &v);
        let q = permute_var(isa, isa._mm256_xor_si256(idx_q, s), &v);
        // [A, B, C, D] = [x2+z2, x2−z2, x3+z3, x3−z3].
        let abcd = carry(
            isa,
            blend::<LANE13>(isa, &add(isa, &p, &q), &sub(isa, &p, &q)),
        );
        // U = [AA, BB, CB, DA].
        let u = mul(isa, &abcd, &permute::<0b00_01_01_00>(isa, &abcd));
        let usw = permute::<0b10_11_00_01>(isa, &u); // [BB, AA, DA, CB]
        let sum = add(isa, &u, &usw); // lane 2: S = CB + DA
        // lane 1: E = AA − BB; lane 3: CB − DA = −D' (only squared).
        let dif = sub(isa, &usw, &u);
        // L2 = [·, E, S, −D'].
        let l2 = carry(isa, blend::<LANE2>(isa, &dif, &sum));
        let r2 = F4(blend::<LANE01>(isa, &l2.0, &a24v));
        // W = [·, a24·E, S², D'²].
        let w = mul(isa, &l2, &r2);
        // v' = [AA, E, S², D'²] · [BB, AA + a24·E, 1, x1].
        let l3 = F4(blend::<LANE23>(
            isa,
            &blend::<LANE1>(isa, &u.0, &l2.0),
            &w.0,
        ));
        let r3 = carry(
            isa,
            blend::<LANE23>(
                isa,
                &blend::<LANE1>(isa, &usw.0, &add(isa, &usw, &w)),
                &one_x1,
            ),
        );
        v = mul(isa, &l3, &r3);
    }
    let s = isa._mm256_set1_epi64x((mask_from_bit(swap as u64) & 2) as i64);
    // Lanes 0, 1 after the final conditional swap.
    let mut fin = permute_var(
        isa,
        isa._mm256_xor_si256(isa._mm256_setr_epi64x(0, 1, 2, 3), s),
        &v,
    );
    let mut lanes = [[0u64; 4]; 5];
    for (i, out) in lanes.iter_mut().enumerate() {
        cpu::to_array(out, fin.0[i]);
    }
    let x2 = Fe([
        lanes[0][0],
        lanes[1][0],
        lanes[2][0],
        lanes[3][0],
        lanes[4][0],
    ]);
    let z2 = Fe([
        lanes[0][1],
        lanes[1][1],
        lanes[2][1],
        lanes[3][1],
        lanes[4][1],
    ]);
    // Best-effort wipe of the ladder state left in memory: the stored
    // lanes and the final vector state (lanes 2, 3 hold `(x₃, z₃)`, the
    // other ladder point, which the caller never sees), as
    // the comb does for its accumulator.
    crate::zeroize::Zeroize::zeroize(&mut lanes);
    cpu::wipe(&mut v.0);
    cpu::wipe(&mut fin.0);
    (x2, z2)
}

/// `vpermq` immediate placing source lanes `(a, b, c, d)` into lanes 0..3.
const fn sel(a: i32, b: i32, c: i32, d: i32) -> i32 {
    a | (b << 2) | (c << 4) | (d << 6)
}

/// `a` where the broadcast mask `m` is zero, `b` where it is all-ones.
#[inline(always)]
fn select(isa: Avx512IfmaVl, a: &F4, b: &F4, m: __m256i) -> F4 {
    let mut r = a.0;
    for i in 0..5 {
        r[i] = isa._mm256_xor_si256(
            a.0[i],
            isa._mm256_and_si256(m, isa._mm256_xor_si256(a.0[i], b.0[i])),
        );
    }
    F4(r)
}

/// Edwards points on four lanes: extended `[X, Y, Z, T]`, or cached
/// `[Y − X, Y + X, 2Z, 2dT]` (the addend of [`ext_add`]), dalek-style.
mod edwards {
    use super::*;
    use crate::ec::curve25519::point::Point;

    cpu::entry! { Avx512IfmaVl =>
        /// The constant-time fixed-base comb of `point::mul_base` on four
        /// lanes: 65 unconditional additions of the window entry selected by a
        /// masked scan over all 8 stored points (one barriered equality mask
        /// each) and a masked negation, with the carry digit selecting
        /// `[2^256]B` or the identity. `digits` are secret; the caller wipes them.
        pub(crate) fn mul_base(digits: &[i8; 65]) -> Point => mul_base_body;
    }

    /// `[Y − X, Y + X, Z, T]` of an extended point, carried.
    #[inline(always)]
    fn diff_sum(isa: Avx512IfmaVl, p: &F4) -> F4 {
        let pa = permute::<{ sel(1, 1, 2, 3) }>(isa, p);
        let pb = permute::<{ sel(0, 0, 0, 0) }>(isa, p);
        carry(
            isa,
            blend::<LANE23>(
                isa,
                &blend::<LANE1>(isa, &sub(isa, &pa, &pb), &add(isa, &pa, &pb)),
                &pa.0,
            ),
        )
    }

    /// HWCD addition `p + q` (`p` extended, `q` cached): two 4-way
    /// multiplications. Complete for `a = −1`.
    #[inline(always)]
    fn ext_add(isa: Avx512IfmaVl, p: &F4, q: &F4) -> F4 {
        // [A, B, C, D] = [(Y1−X1)(Y2−X2), (Y1+X1)(Y2+X2), 2·Z1·Z2, 2d·T1·T2].
        let m = mul(isa, &diff_sum(isa, p), q);
        let msw = permute::<{ sel(1, 0, 3, 2) }>(isa, &m);
        // [E, H, F, G] = [B − A, B + A, C − D, C + D].
        let u = carry(
            isa,
            blend::<LANE2>(
                isa,
                &blend::<LANE13>(isa, &sub(isa, &msw, &m), &add(isa, &m, &msw)),
                &sub(isa, &m, &msw),
            ),
        );
        // [EF, GH, FG, EH] = [X3, Y3, Z3, T3].
        mul(
            isa,
            &permute::<{ sel(0, 3, 2, 0) }>(isa, &u),
            &permute::<{ sel(2, 1, 3, 1) }>(isa, &u),
        )
    }

    /// `−c` for a cached `c`: `[Y+X, Y−X, 2Z, −2dT]`. The negated lane is
    /// `2p − x` for a multiplier output `x`, so it stays `< 2^52`.
    #[inline(always)]
    fn neg_cached(isa: Avx512IfmaVl, c: &F4) -> F4 {
        let sw = permute::<{ sel(1, 0, 2, 3) }>(isa, c);
        F4(blend::<LANE3>(
            isa,
            &sw.0,
            &sub(isa, &F4([isa._mm256_setzero_si256(); 5]), &sw),
        ))
    }

    /// The four lanes as a [`Point`], carried to the scalar backend's
    /// reduced-limb invariant.
    #[inline(always)]
    fn to_point(v: &F4) -> Point {
        let mut lanes = [[0u64; 4]; 5];
        for i in 0..5 {
            cpu::to_array(&mut lanes[i], v.0[i]);
        }
        let coord = |l: usize| {
            Fe::weak_reduce([
                lanes[0][l],
                lanes[1][l],
                lanes[2][l],
                lanes[3][l],
                lanes[4][l],
            ])
        };
        let out = Point {
            x: coord(0),
            y: coord(1),
            z: coord(2),
            t: coord(3),
        };
        crate::zeroize::Zeroize::zeroize(&mut lanes);
        out
    }

    /// A stored affine Niels entry (`(y+x)‖(y−x)‖(2dt)`, canonical limbs)
    /// as a cached point `[y−x, y+x, 2, 2dt]` (`Z = 1`).
    #[inline(always)]
    fn niels_cached(isa: Avx512IfmaVl, e: &[u64; 15]) -> F4 {
        let mut r = [isa._mm256_setzero_si256(); 5];
        for l in 0..5 {
            r[l] = isa._mm256_setr_epi64x(
                e[5 + l] as i64,
                e[l] as i64,
                if l == 0 { 2 } else { 0 },
                e[10 + l] as i64,
            );
        }
        F4(r)
    }

    /// The body of [`mul_base`].
    #[inline(always)]
    fn mul_base_body(isa: Avx512IfmaVl, digits: &[i8; 65]) -> Point {
        use crate::ec::curve25519::base_table::{ED25519_BASE_2_256, ED25519_BASE_TABLE};
        use crate::ec::curve25519::field::eq_mask;
        {
            let two = Fe([2, 0, 0, 0, 0]);
            let identity_cached = splat_lanes(isa, [&Fe::ONE, &Fe::ONE, &two, &Fe::ZERO]);
            let mut acc = splat_lanes(isa, [&Fe::ZERO, &Fe::ONE, &Fe::ONE, &Fe::ZERO]);
            for (window, &d) in ED25519_BASE_TABLE.iter().zip(digits.iter()) {
                // `smask` is 0xff iff d < 0; `mag` = |d| ∈ 0..=8, branch-free.
                let smask = (d >> 7) as u8;
                let mag = ((d as u8) ^ smask).wrapping_sub(smask) as u64;
                let mut c = identity_cached;
                for (j, entry) in window.iter().enumerate() {
                    let m = isa._mm256_set1_epi64x(eq_mask(j as u64 + 1, mag) as i64);
                    c = select(isa, &c, &niels_cached(isa, entry), m);
                }
                let mneg = isa._mm256_set1_epi64x(mask_from_bit((smask & 1) as u64) as i64);
                c = select(isa, &c, &neg_cached(isa, &c), mneg);
                acc = ext_add(isa, &acc, &c);
            }
            let m = isa._mm256_set1_epi64x(mask_from_bit(digits[64] as u64) as i64);
            let top = select(
                isa,
                &identity_cached,
                &niels_cached(isa, &ED25519_BASE_2_256),
                m,
            );
            acc = ext_add(isa, &acc, &top);
            let out = to_point(&acc);
            cpu::wipe(&mut acc.0);
            out
        }
    }
}

pub(crate) use edwards::mul_base;
