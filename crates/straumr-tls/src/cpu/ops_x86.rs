//! The intrinsics the token-passing kernels use, as methods of the tokens.
//!
//! Each line is an intrinsic with its own signature, under the weakest token
//! that covers it; stronger tokens reach it through `Deref`. A line whose
//! intrinsic needs a feature the token does not prove fails to compile, called
//! or not. Only what a kernel uses is listed, and no memory access is: those
//! need no token (see [`super::load`]).
#![allow(
    clippy::too_many_arguments,
    reason = "the signatures are those of the intrinsics"
)]

use super::isa_ops;
use core::arch::x86_64 as arch;
use core::arch::x86_64::*;

isa_ops! { Ssse3:
    fn _mm_setzero_si128() -> __m128i;
    fn _mm_set1_epi32(a: i32) -> __m128i;
    fn _mm_setr_epi32(e0: i32, e1: i32, e2: i32, e3: i32) -> __m128i;
    fn _mm_setr_epi8(e0: i8, e1: i8, e2: i8, e3: i8, e4: i8, e5: i8, e6: i8, e7: i8, e8: i8, e9: i8, e10: i8, e11: i8, e12: i8, e13: i8, e14: i8, e15: i8) -> __m128i;
    fn _mm_set_epi64x(e0: i64, e1: i64) -> __m128i;
    fn _mm_add_epi32(a: __m128i, b: __m128i) -> __m128i;
    fn _mm_xor_si128(a: __m128i, b: __m128i) -> __m128i;
    fn _mm_or_si128(a: __m128i, b: __m128i) -> __m128i;
    fn _mm_shuffle_epi8(a: __m128i, b: __m128i) -> __m128i;
    fn _mm_unpacklo_epi32(a: __m128i, b: __m128i) -> __m128i;
    fn _mm_unpackhi_epi32(a: __m128i, b: __m128i) -> __m128i;
    fn _mm_unpacklo_epi64(a: __m128i, b: __m128i) -> __m128i;
    fn _mm_unpackhi_epi64(a: __m128i, b: __m128i) -> __m128i;
    fn _mm_alignr_epi8<const N: i32>(a: __m128i, b: __m128i) -> __m128i;
    fn _mm_shuffle_epi32<const N: i32>(a: __m128i) -> __m128i;
    fn _mm_slli_epi32<const N: i32>(a: __m128i) -> __m128i;
    fn _mm_srli_epi32<const N: i32>(a: __m128i) -> __m128i;
    fn _mm_srli_epi64<const N: i32>(a: __m128i) -> __m128i;
}

isa_ops! { Avx2:
    fn _mm256_setzero_si256() -> __m256i;
    fn _mm256_set1_epi32(a: i32) -> __m256i;
    fn _mm256_set1_epi64x(a: i64) -> __m256i;
    fn _mm256_setr_epi32(e0: i32, e1: i32, e2: i32, e3: i32, e4: i32, e5: i32, e6: i32, e7: i32) -> __m256i;
    fn _mm256_setr_epi64x(e0: i64, e1: i64, e2: i64, e3: i64) -> __m256i;
    fn _mm256_setr_epi8(e0: i8, e1: i8, e2: i8, e3: i8, e4: i8, e5: i8, e6: i8, e7: i8, e8: i8, e9: i8, e10: i8, e11: i8, e12: i8, e13: i8, e14: i8, e15: i8, e16: i8, e17: i8, e18: i8, e19: i8, e20: i8, e21: i8, e22: i8, e23: i8, e24: i8, e25: i8, e26: i8, e27: i8, e28: i8, e29: i8, e30: i8, e31: i8) -> __m256i;
    fn _mm256_add_epi32(a: __m256i, b: __m256i) -> __m256i;
    fn _mm256_add_epi64(a: __m256i, b: __m256i) -> __m256i;
    fn _mm256_sub_epi64(a: __m256i, b: __m256i) -> __m256i;
    fn _mm256_mul_epu32(a: __m256i, b: __m256i) -> __m256i;
    fn _mm256_xor_si256(a: __m256i, b: __m256i) -> __m256i;
    fn _mm256_or_si256(a: __m256i, b: __m256i) -> __m256i;
    fn _mm256_and_si256(a: __m256i, b: __m256i) -> __m256i;
    fn _mm256_andnot_si256(a: __m256i, b: __m256i) -> __m256i;
    fn _mm256_shuffle_epi8(a: __m256i, b: __m256i) -> __m256i;
    fn _mm256_unpacklo_epi32(a: __m256i, b: __m256i) -> __m256i;
    fn _mm256_unpackhi_epi32(a: __m256i, b: __m256i) -> __m256i;
    fn _mm256_unpacklo_epi64(a: __m256i, b: __m256i) -> __m256i;
    fn _mm256_unpackhi_epi64(a: __m256i, b: __m256i) -> __m256i;
    fn _mm256_permute2x128_si256<const N: i32>(a: __m256i, b: __m256i) -> __m256i;
    fn _mm256_blend_epi32<const N: i32>(a: __m256i, b: __m256i) -> __m256i;
    fn _mm256_slli_epi32<const N: i32>(a: __m256i) -> __m256i;
    fn _mm256_srli_epi32<const N: i32>(a: __m256i) -> __m256i;
    fn _mm256_slli_epi64<const N: i32>(a: __m256i) -> __m256i;
    fn _mm256_srli_epi64<const N: i32>(a: __m256i) -> __m256i;
    fn _mm256_permute4x64_epi64<const N: i32>(a: __m256i) -> __m256i;
    fn _mm256_cvtepu32_epi64(a: __m128i) -> __m256i;
    fn _mm256_castsi256_si128(a: __m256i) -> __m128i;
}

isa_ops! { Avx512f:
    fn _mm512_setzero_si512() -> __m512i;
    fn _mm512_set1_epi32(a: i32) -> __m512i;
    fn _mm512_set1_epi64(a: i64) -> __m512i;
    fn _mm512_setr_epi32(e0: i32, e1: i32, e2: i32, e3: i32, e4: i32, e5: i32, e6: i32, e7: i32, e8: i32, e9: i32, e10: i32, e11: i32, e12: i32, e13: i32, e14: i32, e15: i32) -> __m512i;
    fn _mm512_set_epi64(e0: i64, e1: i64, e2: i64, e3: i64, e4: i64, e5: i64, e6: i64, e7: i64) -> __m512i;
    fn _mm512_add_epi32(a: __m512i, b: __m512i) -> __m512i;
    fn _mm512_add_epi64(a: __m512i, b: __m512i) -> __m512i;
    fn _mm512_xor_si512(a: __m512i, b: __m512i) -> __m512i;
    fn _mm512_or_si512(a: __m512i, b: __m512i) -> __m512i;
    fn _mm512_and_si512(a: __m512i, b: __m512i) -> __m512i;
    fn _mm512_unpacklo_epi32(a: __m512i, b: __m512i) -> __m512i;
    fn _mm512_unpackhi_epi32(a: __m512i, b: __m512i) -> __m512i;
    fn _mm512_unpacklo_epi64(a: __m512i, b: __m512i) -> __m512i;
    fn _mm512_unpackhi_epi64(a: __m512i, b: __m512i) -> __m512i;
    fn _mm512_shuffle_i32x4<const N: i32>(a: __m512i, b: __m512i) -> __m512i;
    fn _mm512_ternarylogic_epi64<const N: i32>(a: __m512i, b: __m512i, c: __m512i) -> __m512i;
    fn _mm512_mask_blend_epi64(k: __mmask8, a: __m512i, b: __m512i) -> __m512i;
    fn _mm512_rol_epi32<const N: i32>(a: __m512i) -> __m512i;
    fn _mm512_rol_epi64<const N: i32>(a: __m512i) -> __m512i;
    fn _mm512_slli_epi64<const N: u32>(a: __m512i) -> __m512i;
    fn _mm512_srli_epi64<const N: u32>(a: __m512i) -> __m512i;
    fn _mm512_reduce_add_epi64(a: __m512i) -> i64;
}

isa_ops! { Avx512Ifma:
    fn _mm512_madd52lo_epu64(a: __m512i, b: __m512i, c: __m512i) -> __m512i;
    fn _mm512_madd52hi_epu64(a: __m512i, b: __m512i, c: __m512i) -> __m512i;
}

isa_ops! { Avx512IfmaVl:
    fn _mm256_madd52lo_epu64(a: __m256i, b: __m256i, c: __m256i) -> __m256i;
    fn _mm256_madd52hi_epu64(a: __m256i, b: __m256i, c: __m256i) -> __m256i;
    fn _mm256_permutexvar_epi64(a: __m256i, b: __m256i) -> __m256i;
}

isa_ops! { WideXmm:
    fn _mm_set_epi8(e0: i8, e1: i8, e2: i8, e3: i8, e4: i8, e5: i8, e6: i8, e7: i8, e8: i8, e9: i8, e10: i8, e11: i8, e12: i8, e13: i8, e14: i8, e15: i8) -> __m128i;
    fn _mm_aesenc_si128(a: __m128i, b: __m128i) -> __m128i;
    fn _mm_aesenclast_si128(a: __m128i, b: __m128i) -> __m128i;
    fn _mm_aesdec_si128(a: __m128i, b: __m128i) -> __m128i;
    fn _mm_aesdeclast_si128(a: __m128i, b: __m128i) -> __m128i;
    fn _mm_aesimc_si128(a: __m128i) -> __m128i;
    fn _mm_clmulepi64_si128<const N: i32>(a: __m128i, b: __m128i) -> __m128i;
}

isa_ops! { WideYmm:
    fn _mm256_setzero_si256() -> __m256i;
    fn _mm256_broadcastsi128_si256(a: __m128i) -> __m256i;
    fn _mm256_zextsi128_si256(a: __m128i) -> __m256i;
    fn _mm256_castsi128_si256(a: __m128i) -> __m256i;
    fn _mm256_castsi256_si128(a: __m256i) -> __m128i;
    fn _mm256_extracti128_si256<const N: i32>(a: __m256i) -> __m128i;
    fn _mm256_permute2x128_si256<const N: i32>(a: __m256i, b: __m256i) -> __m256i;
    fn _mm256_xor_si256(a: __m256i, b: __m256i) -> __m256i;
    fn _mm256_add_epi32(a: __m256i, b: __m256i) -> __m256i;
    fn _mm256_shuffle_epi8(a: __m256i, b: __m256i) -> __m256i;
    fn _mm256_shuffle_epi32<const N: i32>(a: __m256i) -> __m256i;
    fn _mm256_aesenc_epi128(a: __m256i, b: __m256i) -> __m256i;
    fn _mm256_aesenclast_epi128(a: __m256i, b: __m256i) -> __m256i;
    fn _mm256_aesdec_epi128(a: __m256i, b: __m256i) -> __m256i;
    fn _mm256_aesdeclast_epi128(a: __m256i, b: __m256i) -> __m256i;
    fn _mm256_clmulepi64_epi128<const N: i32>(a: __m256i, b: __m256i) -> __m256i;
}

isa_ops! { WideZmm:
    fn _mm512_setzero_si512() -> __m512i;
    fn _mm512_broadcast_i32x4(a: __m128i) -> __m512i;
    fn _mm512_zextsi128_si512(a: __m128i) -> __m512i;
    fn _mm512_castsi512_si128(a: __m512i) -> __m128i;
    fn _mm512_castsi512_si256(a: __m512i) -> __m256i;
    fn _mm512_extracti64x4_epi64<const N: i32>(a: __m512i) -> __m256i;
    fn _mm512_alignr_epi64<const N: i32>(a: __m512i, b: __m512i) -> __m512i;
    fn _mm512_xor_si512(a: __m512i, b: __m512i) -> __m512i;
    fn _mm512_add_epi32(a: __m512i, b: __m512i) -> __m512i;
    fn _mm512_shuffle_epi8(a: __m512i, b: __m512i) -> __m512i;
    fn _mm512_shuffle_epi32<const N: i32>(a: __m512i) -> __m512i;
    fn _mm512_aesenc_epi128(a: __m512i, b: __m512i) -> __m512i;
    fn _mm512_aesenclast_epi128(a: __m512i, b: __m512i) -> __m512i;
    fn _mm512_aesdec_epi128(a: __m512i, b: __m512i) -> __m512i;
    fn _mm512_aesdeclast_epi128(a: __m512i, b: __m512i) -> __m512i;
    fn _mm512_clmulepi64_epi128<const N: i32>(a: __m512i, b: __m512i) -> __m512i;
}
