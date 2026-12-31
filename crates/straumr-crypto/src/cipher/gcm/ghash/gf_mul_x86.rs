//! One GHASH multiply with PCLMULQDQ, for the partial and length blocks that
//! never reach the wide kernels.
//!
//! The bulk kernel of `clmul_x86` could take these too, but it sets up its table
//! and handles a tail each time, and what that costs for one block is not
//! known. The `tls-bulk` bench with an AES-GCM suite and records of a few
//! bytes decides, under the `westmere` and `sandybridge` masks: this kernel can go
//! if small records are no slower without it.
use crate::cpu;
use core::arch::x86_64::*;

cpu::entry! { WideXmm => @GF_MUL_X86_GF_MUL
    /// GCM-convention GF(2¹²⁸) product matching `super::soft::gf_mul`.
    pub(in crate::cipher::gcm) fn gf_mul(x: u128, y: u128) -> u128 = gf_mul_kernel;
}

/// Byte-reverses a 128-bit value. GCM blocks are big-endian; the reflected
/// GHASH reduction works on the byte-swapped representation.
#[inline]
#[target_feature(enable = "sse2,ssse3")]
fn bswap(v: __m128i) -> __m128i {
    let mask = _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    _mm_shuffle_epi8(v, mask)
}

/// Carryless 128×128 multiply on the byte-swapped representation, returning
/// the UNREDUCED 256-bit product as `(lo, hi)` (Intel white-paper Figure 5).
/// Separated from the reduction so several products can be XOR-accumulated
/// and reduced once - the aggregated-reduction trick (the reduction is
/// XOR-linear, so `reduce(Σ pᵢ) = Σ reduce(pᵢ)`).
///
/// Uses Karatsuba: 3 PCLMULQDQ instead of the 4 of the schoolbook form -
/// the two cross terms `a₀b₁ ⊕ a₁b₀` are recovered from one multiply as
/// `(a₀⊕a₁)(b₀⊕b₁) ⊕ a₀b₀ ⊕ a₁b₁` (carryless, so additions are XOR).
#[inline]
#[target_feature(enable = "pclmulqdq,sse2")]
fn clmul_halves(a: __m128i, b: __m128i) -> (__m128i, __m128i) {
    let t3 = _mm_clmulepi64_si128(a, b, 0x00); // a₀·b₀
    let t6 = _mm_clmulepi64_si128(a, b, 0x11); // a₁·b₁
    let ax = _mm_xor_si128(a, _mm_srli_si128(a, 8)); // low 64 = a₀⊕a₁
    let bx = _mm_xor_si128(b, _mm_srli_si128(b, 8)); // low 64 = b₀⊕b₁
    let mid = _mm_clmulepi64_si128(ax, bx, 0x00);
    let mid = _mm_xor_si128(mid, _mm_xor_si128(t3, t6)); // a₀b₁ ⊕ a₁b₀
    let t5 = _mm_slli_si128(mid, 8);
    let t4 = _mm_srli_si128(mid, 8);
    (_mm_xor_si128(t3, t5), _mm_xor_si128(t6, t4))
}

/// Two-phase reduction modulo x¹²⁸ + x⁷ + x² + x + 1 of an unreduced
/// 256-bit product `(lo, hi)` into a 128-bit field element.
#[inline]
#[target_feature(enable = "pclmulqdq,sse2")]
fn reduce(lo: __m128i, hi: __m128i) -> __m128i {
    let mut t3 = lo;
    let mut t6 = hi;
    // First phase: <<1 across the 256-bit product (reflected rep).
    let t7 = _mm_srli_epi32(t3, 31);
    let t8 = _mm_srli_epi32(t6, 31);
    t3 = _mm_slli_epi32(t3, 1);
    t6 = _mm_slli_epi32(t6, 1);
    let t9 = _mm_srli_si128(t7, 12);
    let t8 = _mm_slli_si128(t8, 4);
    let t7 = _mm_slli_si128(t7, 4);
    t3 = _mm_or_si128(t3, t7);
    t6 = _mm_or_si128(t6, t8);
    t6 = _mm_or_si128(t6, t9);

    // Second phase: reduce modulo x¹²⁸ + x⁷ + x² + x + 1.
    let t7 = _mm_slli_epi32(t3, 31);
    let t8 = _mm_slli_epi32(t3, 30);
    let t9 = _mm_slli_epi32(t3, 25);
    let t7 = _mm_xor_si128(t7, t8);
    let t7 = _mm_xor_si128(t7, t9);
    let t8 = _mm_srli_si128(t7, 4);
    let t7 = _mm_slli_si128(t7, 12);
    t3 = _mm_xor_si128(t3, t7);
    let t2 = _mm_srli_epi32(t3, 1);
    let t4 = _mm_srli_epi32(t3, 2);
    let t5 = _mm_srli_epi32(t3, 7);
    let t2 = _mm_xor_si128(t2, t4);
    let t2 = _mm_xor_si128(t2, t5);
    let t2 = _mm_xor_si128(t2, t8);
    t3 = _mm_xor_si128(t3, t2);
    _mm_xor_si128(t6, t3)
}

/// Carryless 128×128 → reduced 128-bit GCM product (multiply then reduce).
#[inline]
#[target_feature(enable = "pclmulqdq,sse2")]
fn gfmul(a: __m128i, b: __m128i) -> __m128i {
    let (lo, hi) = clmul_halves(a, b);
    reduce(lo, hi)
}

/// GCM-convention GF(2¹²⁸) product matching `super::soft::gf_mul`.
#[target_feature(enable = "pclmulqdq,sse2,ssse3")]
fn gf_mul_kernel(x: u128, y: u128) -> u128 {
    let a = bswap(cpu::from_array(&x.to_be_bytes()));
    let b = bswap(cpu::from_array(&y.to_be_bytes()));
    let p = bswap(gfmul(a, b));
    let mut out = [0u8; 16];
    cpu::to_array(&mut out, p);
    u128::from_be_bytes(out)
}
