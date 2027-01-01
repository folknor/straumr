use crate::cpu::{self, Avx2};
use crate::hash::keccak::RC;
use core::arch::x86_64::__m256i;

cpu::entry! { Avx2 => @KECCAK_BATCH_AVX2_KECCAK_P_X4
    /// Keccak-f[1600] over four interleaved states.
    pub(super) fn keccak_p_x4(state: &mut [u64; 100]) => permute;
}

/// Rotate-left each 64-bit lane by `N` (with `M = 64 - N`).
#[inline(always)]
fn rotl<const N: i32, const M: i32>(isa: Avx2, x: __m256i) -> __m256i {
    isa._mm256_or_si256(isa._mm256_slli_epi64::<N>(x), isa._mm256_srli_epi64::<M>(x))
}
#[inline(always)]
fn xor(isa: Avx2, a: __m256i, b: __m256i) -> __m256i {
    isa._mm256_xor_si256(a, b)
}
/// `!a & b` (the χ nonlinearity), one `vpandn`.
#[inline(always)]
fn andnot(isa: Avx2, a: __m256i, b: __m256i) -> __m256i {
    isa._mm256_andnot_si256(a, b)
}

/// One Keccak-p round, 4-wide. Same θ/ρπ/χ/ι data flow as the scalar
/// round in [`crate::hash::keccak`], but with the standard (plain) χ
/// since `vpandn` computes `!a & b` in one instruction.
#[inline(always)]
fn round(isa: Avx2, v: &mut [__m256i; 25], rc: __m256i) {
    let c0 = xor(
        isa,
        xor(isa, xor(isa, xor(isa, v[0], v[5]), v[10]), v[15]),
        v[20],
    );
    let c1 = xor(
        isa,
        xor(isa, xor(isa, xor(isa, v[1], v[6]), v[11]), v[16]),
        v[21],
    );
    let c2 = xor(
        isa,
        xor(isa, xor(isa, xor(isa, v[2], v[7]), v[12]), v[17]),
        v[22],
    );
    let c3 = xor(
        isa,
        xor(isa, xor(isa, xor(isa, v[3], v[8]), v[13]), v[18]),
        v[23],
    );
    let c4 = xor(
        isa,
        xor(isa, xor(isa, xor(isa, v[4], v[9]), v[14]), v[19]),
        v[24],
    );
    let d0 = xor(isa, c4, rotl::<1, 63>(isa, c1));
    let d1 = xor(isa, c0, rotl::<1, 63>(isa, c2));
    let d2 = xor(isa, c1, rotl::<1, 63>(isa, c3));
    let d3 = xor(isa, c2, rotl::<1, 63>(isa, c4));
    let d4 = xor(isa, c3, rotl::<1, 63>(isa, c0));
    let b0 = xor(isa, v[0], d0);
    let b1 = rotl::<44, 20>(isa, xor(isa, v[6], d1));
    let b2 = rotl::<43, 21>(isa, xor(isa, v[12], d2));
    let b3 = rotl::<21, 43>(isa, xor(isa, v[18], d3));
    let b4 = rotl::<14, 50>(isa, xor(isa, v[24], d4));
    let b5 = rotl::<28, 36>(isa, xor(isa, v[3], d3));
    let b6 = rotl::<20, 44>(isa, xor(isa, v[9], d4));
    let b7 = rotl::<3, 61>(isa, xor(isa, v[10], d0));
    let b8 = rotl::<45, 19>(isa, xor(isa, v[16], d1));
    let b9 = rotl::<61, 3>(isa, xor(isa, v[22], d2));
    let b10 = rotl::<1, 63>(isa, xor(isa, v[1], d1));
    let b11 = rotl::<6, 58>(isa, xor(isa, v[7], d2));
    let b12 = rotl::<25, 39>(isa, xor(isa, v[13], d3));
    let b13 = rotl::<8, 56>(isa, xor(isa, v[19], d4));
    let b14 = rotl::<18, 46>(isa, xor(isa, v[20], d0));
    let b15 = rotl::<27, 37>(isa, xor(isa, v[4], d4));
    let b16 = rotl::<36, 28>(isa, xor(isa, v[5], d0));
    let b17 = rotl::<10, 54>(isa, xor(isa, v[11], d1));
    let b18 = rotl::<15, 49>(isa, xor(isa, v[17], d2));
    let b19 = rotl::<56, 8>(isa, xor(isa, v[23], d3));
    let b20 = rotl::<62, 2>(isa, xor(isa, v[2], d2));
    let b21 = rotl::<55, 9>(isa, xor(isa, v[8], d3));
    let b22 = rotl::<39, 25>(isa, xor(isa, v[14], d4));
    let b23 = rotl::<41, 23>(isa, xor(isa, v[15], d0));
    let b24 = rotl::<2, 62>(isa, xor(isa, v[21], d1));
    v[0] = xor(isa, xor(isa, b0, andnot(isa, b1, b2)), rc);
    v[1] = xor(isa, b1, andnot(isa, b2, b3));
    v[2] = xor(isa, b2, andnot(isa, b3, b4));
    v[3] = xor(isa, b3, andnot(isa, b4, b0));
    v[4] = xor(isa, b4, andnot(isa, b0, b1));
    v[5] = xor(isa, b5, andnot(isa, b6, b7));
    v[6] = xor(isa, b6, andnot(isa, b7, b8));
    v[7] = xor(isa, b7, andnot(isa, b8, b9));
    v[8] = xor(isa, b8, andnot(isa, b9, b5));
    v[9] = xor(isa, b9, andnot(isa, b5, b6));
    v[10] = xor(isa, b10, andnot(isa, b11, b12));
    v[11] = xor(isa, b11, andnot(isa, b12, b13));
    v[12] = xor(isa, b12, andnot(isa, b13, b14));
    v[13] = xor(isa, b13, andnot(isa, b14, b10));
    v[14] = xor(isa, b14, andnot(isa, b10, b11));
    v[15] = xor(isa, b15, andnot(isa, b16, b17));
    v[16] = xor(isa, b16, andnot(isa, b17, b18));
    v[17] = xor(isa, b17, andnot(isa, b18, b19));
    v[18] = xor(isa, b18, andnot(isa, b19, b15));
    v[19] = xor(isa, b19, andnot(isa, b15, b16));
    v[20] = xor(isa, b20, andnot(isa, b21, b22));
    v[21] = xor(isa, b21, andnot(isa, b22, b23));
    v[22] = xor(isa, b22, andnot(isa, b23, b24));
    v[23] = xor(isa, b23, andnot(isa, b24, b20));
    v[24] = xor(isa, b24, andnot(isa, b20, b21));
}

#[inline(always)]
fn permute(isa: Avx2, state: &mut [u64; 100]) {
    let mut v = cpu::Wiped([isa._mm256_setzero_si256(); 25]);
    for (vi, words) in v.iter_mut().zip(state.as_chunks::<4>().0) {
        *vi = cpu::from_array(words);
    }
    for &rc in &RC {
        round(isa, &mut v, isa._mm256_set1_epi64x(rc as i64));
    }
    for (vi, words) in v.iter().copied().zip(state.as_chunks_mut::<4>().0) {
        cpu::to_array(words, vi);
    }
}
