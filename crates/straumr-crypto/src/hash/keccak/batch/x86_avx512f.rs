use crate::cpu::{self, Avx512f};
use crate::hash::keccak::RC;
use core::arch::x86_64::__m512i;

cpu::entry! { Avx512f => @KECCAK_BATCH_AVX512_KECCAK_P_X8
    /// Keccak-f[1600] over eight interleaved states.
    pub(super) fn keccak_p_x8(state: &mut [u64; super::MAX_STATE]) => permute;
}

/// Rotate-left each 64-bit lane by `N` - one `vprolq`, where the AVX2
/// kernel needs a shift/shift/or trio.
#[inline(always)]
fn rotl<const N: i32>(isa: Avx512f, x: __m512i) -> __m512i {
    isa._mm512_rol_epi64::<N>(x)
}
#[inline(always)]
fn xor(isa: Avx512f, a: __m512i, b: __m512i) -> __m512i {
    isa._mm512_xor_si512(a, b)
}
/// `a ^ b ^ c` in one `vpternlogq`.
#[inline(always)]
fn xor3(isa: Avx512f, a: __m512i, b: __m512i, c: __m512i) -> __m512i {
    isa._mm512_ternarylogic_epi64::<0x96>(a, b, c)
}
/// The chi nonlinearity `a ^ (!b & c)` in one `vpternlogq`, replacing the
/// `vpandn` + `vpxor` pair the AVX2 kernel uses.
#[inline(always)]
fn chi(isa: Avx512f, a: __m512i, b: __m512i, c: __m512i) -> __m512i {
    isa._mm512_ternarylogic_epi64::<0xD2>(a, b, c)
}

/// One Keccak-p round, 8-wide. Same theta/rho-pi/chi/iota data flow as the
/// 4-wide kernel; only the instruction selection differs.
#[inline(always)]
fn round(isa: Avx512f, v: &mut [__m512i; 25], rc: __m512i) {
    // Theta parities are 5-term XORs: two 3-input `vpternlogq`s each
    // (the second folds in the running value), rather than four
    // 2-input XORs.
    let c0 = xor3(isa, xor3(isa, v[0], v[5], v[10]), v[15], v[20]);
    let c1 = xor3(isa, xor3(isa, v[1], v[6], v[11]), v[16], v[21]);
    let c2 = xor3(isa, xor3(isa, v[2], v[7], v[12]), v[17], v[22]);
    let c3 = xor3(isa, xor3(isa, v[3], v[8], v[13]), v[18], v[23]);
    let c4 = xor3(isa, xor3(isa, v[4], v[9], v[14]), v[19], v[24]);
    let d0 = xor(isa, c4, rotl::<1>(isa, c1));
    let d1 = xor(isa, c0, rotl::<1>(isa, c2));
    let d2 = xor(isa, c1, rotl::<1>(isa, c3));
    let d3 = xor(isa, c2, rotl::<1>(isa, c4));
    let d4 = xor(isa, c3, rotl::<1>(isa, c0));
    let b0 = xor(isa, v[0], d0);
    let b1 = rotl::<44>(isa, xor(isa, v[6], d1));
    let b2 = rotl::<43>(isa, xor(isa, v[12], d2));
    let b3 = rotl::<21>(isa, xor(isa, v[18], d3));
    let b4 = rotl::<14>(isa, xor(isa, v[24], d4));
    let b5 = rotl::<28>(isa, xor(isa, v[3], d3));
    let b6 = rotl::<20>(isa, xor(isa, v[9], d4));
    let b7 = rotl::<3>(isa, xor(isa, v[10], d0));
    let b8 = rotl::<45>(isa, xor(isa, v[16], d1));
    let b9 = rotl::<61>(isa, xor(isa, v[22], d2));
    let b10 = rotl::<1>(isa, xor(isa, v[1], d1));
    let b11 = rotl::<6>(isa, xor(isa, v[7], d2));
    let b12 = rotl::<25>(isa, xor(isa, v[13], d3));
    let b13 = rotl::<8>(isa, xor(isa, v[19], d4));
    let b14 = rotl::<18>(isa, xor(isa, v[20], d0));
    let b15 = rotl::<27>(isa, xor(isa, v[4], d4));
    let b16 = rotl::<36>(isa, xor(isa, v[5], d0));
    let b17 = rotl::<10>(isa, xor(isa, v[11], d1));
    let b18 = rotl::<15>(isa, xor(isa, v[17], d2));
    let b19 = rotl::<56>(isa, xor(isa, v[23], d3));
    let b20 = rotl::<62>(isa, xor(isa, v[2], d2));
    let b21 = rotl::<55>(isa, xor(isa, v[8], d3));
    let b22 = rotl::<39>(isa, xor(isa, v[14], d4));
    let b23 = rotl::<41>(isa, xor(isa, v[15], d0));
    let b24 = rotl::<2>(isa, xor(isa, v[21], d1));
    v[0] = xor(isa, chi(isa, b0, b1, b2), rc);
    v[1] = chi(isa, b1, b2, b3);
    v[2] = chi(isa, b2, b3, b4);
    v[3] = chi(isa, b3, b4, b0);
    v[4] = chi(isa, b4, b0, b1);
    v[5] = chi(isa, b5, b6, b7);
    v[6] = chi(isa, b6, b7, b8);
    v[7] = chi(isa, b7, b8, b9);
    v[8] = chi(isa, b8, b9, b5);
    v[9] = chi(isa, b9, b5, b6);
    v[10] = chi(isa, b10, b11, b12);
    v[11] = chi(isa, b11, b12, b13);
    v[12] = chi(isa, b12, b13, b14);
    v[13] = chi(isa, b13, b14, b10);
    v[14] = chi(isa, b14, b10, b11);
    v[15] = chi(isa, b15, b16, b17);
    v[16] = chi(isa, b16, b17, b18);
    v[17] = chi(isa, b17, b18, b19);
    v[18] = chi(isa, b18, b19, b15);
    v[19] = chi(isa, b19, b15, b16);
    v[20] = chi(isa, b20, b21, b22);
    v[21] = chi(isa, b21, b22, b23);
    v[22] = chi(isa, b22, b23, b24);
    v[23] = chi(isa, b23, b24, b20);
    v[24] = chi(isa, b24, b20, b21);
}

#[inline(always)]
fn permute(isa: Avx512f, state: &mut [u64; super::MAX_STATE]) {
    let mut v = cpu::Wiped([isa._mm512_setzero_si512(); 25]);
    for (vi, words) in v.iter_mut().zip(state.as_chunks::<8>().0) {
        *vi = cpu::from_array(words);
    }
    for &rc in &RC {
        round(isa, &mut v, isa._mm512_set1_epi64(rc as i64));
    }
    for (vi, words) in v.iter().copied().zip(state.as_chunks_mut::<8>().0) {
        cpu::to_array(words, vi);
    }
}
