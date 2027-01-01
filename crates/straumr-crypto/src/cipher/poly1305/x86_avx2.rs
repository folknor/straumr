//! AVX2 multi-block Poly1305 polynomial evaluation (x86_64),
//! Goll-Gueron style. Four consecutive 16-byte blocks
//! are held limb-sliced in `__m256i` vectors (one 26-bit limb per 64-bit
//! lane, so `vpmuludq` produces the full 64-bit partial products); two such
//! stripes advance in lockstep by the parallel-Horner identity
//! `h = (h + m) · r⁸` - the second, independent accumulator hides the latency
//! of the serial carry chain - with a final lane-wise multiply by
//! `[r⁸ ... r¹]` and a horizontal fold. Carries stay lazy exactly as in the
//! scalar path. All arithmetic is multiply/add/shift/mask - no
//! secret-dependent branches or lookups - and the result is pinned to the
//! scalar path by a differential test over every length in `0..=1024` plus
//! large and chunked-streaming cases. The scalar state is radix 2⁴⁴ on this
//! target; `r` and `h` are converted to and from 26-bit limbs at the
//! kernel boundary.
use super::scalar;
use crate::cpu::{self, Avx2};
use core::arch::x86_64::__m256i;
use straumr_base::wipe::Zeroize;

/// Below this many bytes the scalar path wins (power precomputation and
/// vector setup cost more than they save).
pub(super) const MIN_LEN: crate::tuning::MinBytes = crate::tuning::x86::POLY_AVX2;

const MASK26: u64 = 0x03ff_ffff;

cpu::entry! { Avx2 => @POLY_SIMD_BLOCKS
    /// Absorbs `groups` of eight blocks into `st`.
    pub(super) fn blocks(st: &mut scalar::State, groups: &[[u8; 128]]) => absorb_all;
}

/// Scalar `a·b mod 2¹³⁰−5` on 5×26-bit limbs (schoolbook + partial
/// carry), used to precompute the powers of `r`. Output limbs are below
/// `2²⁶ + 2⁹`.
fn mul_mod(a: &[u32; 5], b: &[u32; 5]) -> [u32; 5] {
    let [_, b1, b2, b3, b4] = *b;
    super::limbs26::multiply(a.map(u64::from), *b, [b1 * 5, b2 * 5, b3 * 5, b4 * 5])
}

/// Loads four consecutive 16-byte blocks limb-sliced: element `i` of the
/// result holds limb `i` of blocks 0..4 in its four 64-bit lanes, with the
/// implicit 2¹²⁸ bit set on limb 4 (all blocks here are full blocks).
#[inline(always)]
fn load4(isa: Avx2, m: &[u8; 64]) -> [__m256i; 5] {
    let (pairs, _) = m.as_chunks::<32>();
    let lo = cpu::from_array(&pairs[0]); // blocks 0,1
    let hi = cpu::from_array(&pairs[1]); // blocks 2,3
    let a = isa._mm256_permute2x128_si256::<0x20>(lo, hi); // [block0 | block2]
    let b = isa._mm256_permute2x128_si256::<0x31>(lo, hi); // [block1 | block3]
    // Even/odd 32-bit words of each block, still block-interleaved:
    // e = [b0w0 b1w0 b0w1 b1w1 | b2w0 b3w0 b2w1 b3w1] (as 8×u32).
    let e = isa._mm256_unpacklo_epi32(a, b);
    let o = isa._mm256_unpackhi_epi32(a, b);
    // wN = 32-bit word N of blocks 0..4, zero-extended to u64 lanes.
    let pick = |v: __m256i, idx: i32| {
        let packed = match idx {
            0 => isa._mm256_permute4x64_epi64::<0b1000>(v),
            _ => isa._mm256_permute4x64_epi64::<0b1101>(v),
        };
        isa._mm256_cvtepu32_epi64(isa._mm256_castsi256_si128(packed))
    };
    let w0 = pick(e, 0);
    let w1 = pick(e, 1);
    let w2 = pick(o, 0);
    let w3 = pick(o, 1);

    let mask = isa._mm256_set1_epi64x(MASK26 as i64);
    let or = |a, b| isa._mm256_or_si256(a, b);
    [
        isa._mm256_and_si256(w0, mask),
        isa._mm256_and_si256(
            or(
                isa._mm256_srli_epi64::<26>(w0),
                isa._mm256_slli_epi64::<6>(w1),
            ),
            mask,
        ),
        isa._mm256_and_si256(
            or(
                isa._mm256_srli_epi64::<20>(w1),
                isa._mm256_slli_epi64::<12>(w2),
            ),
            mask,
        ),
        isa._mm256_and_si256(
            or(
                isa._mm256_srli_epi64::<14>(w2),
                isa._mm256_slli_epi64::<18>(w3),
            ),
            mask,
        ),
        or(
            isa._mm256_srli_epi64::<8>(w3),
            isa._mm256_set1_epi64x(1 << 24),
        ),
    ]
}

/// Lane-wise `h·r mod 2¹³⁰−5` with the same lazy carry structure as the
/// scalar path. `r` holds one multiplier per lane (< 2²⁶ + 2⁹ per limb),
/// `s` its wrap-around limbs `5·r[1..=4]`; `h` limbs may reach 2²⁸.
/// Output limbs are below `2²⁶ + 2⁹`.
#[inline(always)]
fn mul_carry(isa: Avx2, h: &[__m256i; 5], r: &[__m256i; 5], s: &[__m256i; 4]) -> [__m256i; 5] {
    let mul = |a, b| isa._mm256_mul_epu32(a, b);
    let add = |a, b| isa._mm256_add_epi64(a, b);

    // Schoolbook with the 5·r wrap-around terms; every product is at
    // most 2²⁸·2²⁹ = 2⁵⁷ and each column sums five of them, well
    // inside the 64-bit lanes.
    let d0 = add(
        add(mul(h[0], r[0]), mul(h[1], s[3])),
        add(mul(h[2], s[2]), add(mul(h[3], s[1]), mul(h[4], s[0]))),
    );
    let d1 = add(
        add(mul(h[0], r[1]), mul(h[1], r[0])),
        add(mul(h[2], s[3]), add(mul(h[3], s[2]), mul(h[4], s[1]))),
    );
    let d2 = add(
        add(mul(h[0], r[2]), mul(h[1], r[1])),
        add(mul(h[2], r[0]), add(mul(h[3], s[3]), mul(h[4], s[2]))),
    );
    let d3 = add(
        add(mul(h[0], r[3]), mul(h[1], r[2])),
        add(mul(h[2], r[1]), add(mul(h[3], r[0]), mul(h[4], s[3]))),
    );
    let d4 = add(
        add(mul(h[0], r[4]), mul(h[1], r[3])),
        add(mul(h[2], r[2]), add(mul(h[3], r[1]), mul(h[4], r[0]))),
    );

    // Partial carry propagation back into (lazy) 26-bit limbs.
    let mask = isa._mm256_set1_epi64x(MASK26 as i64);
    let mut c = isa._mm256_srli_epi64::<26>(d0);
    let h0 = isa._mm256_and_si256(d0, mask);
    let d1 = add(d1, c);
    c = isa._mm256_srli_epi64::<26>(d1);
    let h1 = isa._mm256_and_si256(d1, mask);
    let d2 = add(d2, c);
    c = isa._mm256_srli_epi64::<26>(d2);
    let h2 = isa._mm256_and_si256(d2, mask);
    let d3 = add(d3, c);
    c = isa._mm256_srli_epi64::<26>(d3);
    let h3 = isa._mm256_and_si256(d3, mask);
    let d4 = add(d4, c);
    c = isa._mm256_srli_epi64::<26>(d4);
    let h4 = isa._mm256_and_si256(d4, mask);
    // h0 += c·5, then one more carry into h1.
    let h0 = add(h0, add(c, isa._mm256_slli_epi64::<2>(c)));
    c = isa._mm256_srli_epi64::<26>(h0);
    let h0 = isa._mm256_and_si256(h0, mask);
    let h1 = add(h1, c);
    [h0, h1, h2, h3, h4]
}

/// `5·v` per lane.
#[inline(always)]
fn times5(isa: Avx2, v: __m256i) -> __m256i {
    isa._mm256_add_epi64(v, isa._mm256_slli_epi64::<2>(v))
}

/// The multiplier with `r[k]` in lane `k`, and its wrap-around limbs.
/// Loops and not `array::from_fn`: a closure is not compiled with the
/// kernel's features, and LLVM can leave its intrinsics out of line.
#[inline(always)]
fn multiplier(isa: Avx2, r: [&[u32; 5]; 4]) -> (cpu::Wiped<__m256i, 5>, cpu::Wiped<__m256i, 4>) {
    let mut limbs = [isa._mm256_setzero_si256(); 5];
    for (j, limb) in limbs.iter_mut().enumerate() {
        *limb = isa._mm256_setr_epi64x(
            i64::from(r[0][j]),
            i64::from(r[1][j]),
            i64::from(r[2][j]),
            i64::from(r[3][j]),
        );
    }
    let mut wrapped = [limbs[1]; 4];
    for (w, limb) in wrapped.iter_mut().zip(&limbs[1..]) {
        *w = times5(isa, *limb);
    }
    (cpu::Wiped(limbs), cpu::Wiped(wrapped))
}

#[inline(always)]
fn absorb_all(isa: Avx2, st: &mut scalar::State, groups: &[[u8; 128]]) {
    let Some((first, rest)) = groups.split_first() else {
        return;
    };

    // Powers of the evaluation point: r¹..r⁸. Every one of these is
    // key-derived (r is half the Poly1305 one-time key), so they are
    // wiped at the end of the function, and so are the vectors that
    // `multiplier` makes of them.
    let mut r1 = st.r26();
    let mut r2 = mul_mod(&r1, &r1);
    let mut r3 = mul_mod(&r2, &r1);
    let mut r4 = mul_mod(&r2, &r2);
    let mut r5 = mul_mod(&r4, &r1);
    let mut r6 = mul_mod(&r4, &r2);
    let mut r7 = mul_mod(&r4, &r3);
    let mut r8 = mul_mod(&r4, &r4);

    // r⁸ broadcast to every lane, for the striped Horner loop.
    let (rr, ss) = multiplier(isa, [&r8, &r8, &r8, &r8]);

    // Two independent accumulators, blocks 0..4 and 4..8 of each
    // 128-byte stripe; h_in joins lane 0 of the first (the stream of
    // the oldest block, whose exponent is the highest).
    let mut ha = cpu::Wiped(load4(isa, &first.as_chunks::<64>().0[0]));
    let mut hb = cpu::Wiped(load4(isa, &first.as_chunks::<64>().0[1]));
    let mut h_in = st.h26();
    for (a, &hin) in ha.iter_mut().zip(h_in.iter()) {
        *a = isa._mm256_add_epi64(*a, isa._mm256_setr_epi64x(hin as i64, 0, 0, 0));
    }

    // h = (h · r⁸) + next stripe, for each remaining stripe. The two
    // chains have no data dependency until the fold.
    for group in rest {
        let (halves, _) = group.as_chunks::<64>();
        *ha = mul_carry(isa, &ha, &rr, &ss);
        *hb = mul_carry(isa, &hb, &rr, &ss);
        let ma = load4(isa, &halves[0]);
        let mb = load4(isa, &halves[1]);
        for (i, a) in ha.iter_mut().enumerate() {
            *a = isa._mm256_add_epi64(*a, ma[i]);
            hb[i] = isa._mm256_add_epi64(hb[i], mb[i]);
        }
    }

    // Fold: lane k of the first accumulator still owes a factor
    // r⁸⁻ᵏ, lane k of the second r⁴⁻ᵏ; then sum all eight lanes.
    let (rpa, spa) = multiplier(isa, [&r8, &r7, &r6, &r5]);
    let (rpb, spb) = multiplier(isa, [&r4, &r3, &r2, &r1]);
    *ha = mul_carry(isa, &ha, &rpa, &spa);
    *hb = mul_carry(isa, &hb, &rpb, &spb);

    let mut sum = [0u64; 5];
    for i in 0..5 {
        let mut lanes = [0u64; 4];
        // Limb-wise pair sum first: lanes stay below 2²⁷ + 2¹⁰.
        let h = isa._mm256_add_epi64(ha[i], hb[i]);
        cpu::to_array(&mut lanes, h);
        // Four lanes below 2²⁷ + 2¹⁰ each: the sum stays under 2²⁹.
        sum[i] = lanes[0] + lanes[1] + lanes[2] + lanes[3];
        // Best-effort wipe of the spilled secret lanes.
        lanes.zeroize();
    }

    // Carry back into lazy 26-bit limbs, then into the scalar state.
    st.set_h26(super::limbs26::carry(sum));
    sum.zeroize();
    h_in.zeroize();

    // Best-effort wipe of the key-derived powers.
    for p in [
        &mut r1, &mut r2, &mut r3, &mut r4, &mut r5, &mut r6, &mut r7, &mut r8,
    ] {
        p.zeroize();
    }
}
