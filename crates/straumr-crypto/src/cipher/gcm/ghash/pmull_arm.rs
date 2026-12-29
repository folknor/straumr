//! GHASH via Arm PMULL.
use crate::cpu;
use core::arch::aarch64::*;

cpu::entry! { ArmAes =>
    /// The key table for hash subkey `h`.
    pub(super) fn ghash_table(h: u128) -> HTable = ghash_table_kernel;
}
cpu::entry! { ArmAes =>
    /// GCM-convention GF(2¹²⁸) product matching `super::soft::gf_mul`.
    pub(super) fn gf_mul(x: u128, y: u128) -> u128 = gf_mul_kernel;
}
cpu::entry! { ArmAes =>
    /// GHASH of the whole blocks of `blocks` into the accumulator `x`.
    pub(super) fn ghash_blocks(x: u128, hpow: &HTable, blocks: &[u8]) -> u128 = ghash_blocks_kernel;
}

/// The eight powers H through H^8 in GCM order.
#[derive(Clone)]
pub(in crate::cipher) struct HTable([u128; 8]);
impl crate::Zeroize for HTable {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}
impl HTable {
    pub(in crate::cipher::gcm) fn ascending(&self) -> &[u128; 8] {
        &self.0
    }
    #[cfg(test)]
    pub(in crate::cipher::gcm) fn zero() -> Self {
        Self([0; 8])
    }
}

#[target_feature(enable = "aes,neon")]
fn ghash_table_kernel(h: u128) -> HTable {
    let mut table = [h; 8];
    for i in 1..table.len() {
        table[i] = gf_mul_kernel(table[i - 1], h);
    }
    HTable(table)
}

// Byte/lane-shift helpers mirroring the x86 `_mm_*_si128` / `_mm_*_epi32`
// ops used in the reflected GHASH reduction. `_mm_slli_si128(v, n)` (shift
// left n bytes) == `vextq_u8(zero, v, 16 - n)`; `_mm_srli_si128(v, n)` ==
// `vextq_u8(v, zero, n)`.

/// `PMULL` of the low 64-bit lanes: `a₀·b₀` (the x86 `clmulepi64 0x00`).
#[inline]
#[target_feature(enable = "aes,neon")]
fn clmul_lo(a: uint8x16_t, b: uint8x16_t) -> uint8x16_t {
    let au = vreinterpretq_u64_u8(a);
    let bu = vreinterpretq_u64_u8(b);
    vreinterpretq_u8_p128(vmull_p64(vgetq_lane_u64(au, 0), vgetq_lane_u64(bu, 0)))
}

/// `PMULL2` of the high 64-bit lanes: `a₁·b₁` (the x86 `clmulepi64
/// 0x11`), straight from the vector registers.
#[inline]
#[target_feature(enable = "aes,neon")]
fn clmul_hi(a: uint8x16_t, b: uint8x16_t) -> uint8x16_t {
    vreinterpretq_u8_p128(vmull_high_p64(
        vreinterpretq_p64_u8(a),
        vreinterpretq_p64_u8(b),
    ))
}

#[inline]
#[target_feature(enable = "neon")]
fn slli32(v: uint8x16_t, n: i32) -> uint8x16_t {
    vreinterpretq_u8_u32(vshlq_u32(vreinterpretq_u32_u8(v), vdupq_n_s32(n)))
}
#[inline]
#[target_feature(enable = "neon")]
fn srli32(v: uint8x16_t, n: i32) -> uint8x16_t {
    vreinterpretq_u8_u32(vshlq_u32(vreinterpretq_u32_u8(v), vdupq_n_s32(-n)))
}

/// Carryless 128×128 multiply (byte-swapped rep), returning the UNREDUCED
/// 256-bit product `(lo, hi)`. Split from the reduction for aggregation.
///
/// Uses Karatsuba: 3 PMULL instead of the 4 of the schoolbook form - the
/// two cross terms `a₀b₁ ⊕ a₁b₀` are recovered from one multiply as
/// `(a₀⊕a₁)(b₀⊕b₁) ⊕ a₀b₀ ⊕ a₁b₁` (carryless, so additions are XOR).
#[inline]
#[target_feature(enable = "aes,neon")]
pub(in crate::cipher) fn clmul_halves(a: uint8x16_t, b: uint8x16_t) -> (uint8x16_t, uint8x16_t) {
    let zero = vdupq_n_u8(0);
    let t3 = clmul_lo(a, b); // a₀·b₀
    let t6 = clmul_hi(a, b); // a₁·b₁
    let ax = veorq_u8(a, vextq_u8(a, zero, 8)); // low 64 = a₀⊕a₁
    let bx = veorq_u8(b, vextq_u8(b, zero, 8)); // low 64 = b₀⊕b₁
    let mid = clmul_lo(ax, bx);
    let mid = veorq_u8(mid, veorq_u8(t3, t6)); // a₀b₁ ⊕ a₁b₀
    let t5 = vextq_u8(zero, mid, 8); // slli_si128(mid, 8)
    let t4 = vextq_u8(mid, zero, 8); // srli_si128(mid, 8)
    (veorq_u8(t3, t5), veorq_u8(t6, t4))
}

/// Two-phase reduction of an unreduced 256-bit product `(lo, hi)`.
#[inline]
#[target_feature(enable = "aes,neon")]
pub(in crate::cipher) fn reduce(lo: uint8x16_t, hi: uint8x16_t) -> uint8x16_t {
    let zero = vdupq_n_u8(0);
    let mut t3 = lo;
    let mut t6 = hi;
    // First phase: <<1 across the 256-bit product.
    let t7 = srli32(t3, 31);
    let t8 = srli32(t6, 31);
    t3 = slli32(t3, 1);
    t6 = slli32(t6, 1);
    let t9 = vextq_u8(t7, zero, 12); // srli_si128(t7, 12)
    let t8 = vextq_u8(zero, t8, 12); // slli_si128(t8, 4)
    let t7 = vextq_u8(zero, t7, 12); // slli_si128(t7, 4)
    t3 = vorrq_u8(t3, t7);
    t6 = vorrq_u8(t6, t8);
    t6 = vorrq_u8(t6, t9);

    // Second phase: reduce modulo x¹²⁸ + x⁷ + x² + x + 1.
    let t7 = slli32(t3, 31);
    let t8 = slli32(t3, 30);
    let t9 = slli32(t3, 25);
    let t7 = veorq_u8(t7, t8);
    let t7 = veorq_u8(t7, t9);
    let t8 = vextq_u8(t7, zero, 4); // srli_si128(t7, 4)
    let t7 = vextq_u8(zero, t7, 4); // slli_si128(t7, 12)
    t3 = veorq_u8(t3, t7);
    let t2 = srli32(t3, 1);
    let t4 = srli32(t3, 2);
    let t5 = srli32(t3, 7);
    let t2 = veorq_u8(t2, t4);
    let t2 = veorq_u8(t2, t5);
    let t2 = veorq_u8(t2, t8);
    t3 = veorq_u8(t3, t2);
    veorq_u8(t6, t3)
}

/// Carryless 128×128 → reduced 128-bit GCM product (multiply then reduce).
#[inline]
#[target_feature(enable = "aes,neon")]
fn gfmul(a: uint8x16_t, b: uint8x16_t) -> uint8x16_t {
    let (lo, hi) = clmul_halves(a, b);
    reduce(lo, hi)
}

/// GCM-convention GF(2¹²⁸) product matching `super::soft::gf_mul`.
/// `vld1q_u8(x.to_le_bytes())` yields the byte-swapped representation
/// directly (the x86 path achieves the same with an explicit `bswap`).
#[target_feature(enable = "aes,neon")]
fn gf_mul_kernel(x: u128, y: u128) -> u128 {
    let a = cpu::from_array(&x.to_le_bytes());
    let b = cpu::from_array(&y.to_le_bytes());
    let p = gfmul(a, b);
    let mut out = [0u8; 16];
    cpu::to_array(&mut out, p);
    u128::from_le_bytes(out)
}

/// Loads a 16-byte GCM block into the byte-swapped ("reflected")
/// representation `gfmul` expects. A `u128` reaches that form for free via
/// `to_le_bytes` (its little-endian bytes are the big-endian block
/// reversed); a raw block must be reversed explicitly, the NEON equivalent
/// of the x86 path's `bswap`.
#[inline]
#[target_feature(enable = "neon")]
pub(in crate::cipher) fn load_rev(block: &[u8; 16]) -> uint8x16_t {
    let v = vrev64q_u8(cpu::from_array(block));
    vextq_u8(v, v, 8)
}

#[target_feature(enable = "aes,neon")]
pub(in crate::cipher) fn ghash_group8(
    acc: uint8x16_t,
    h: &[uint8x16_t; 8],
    blocks: &[[u8; 16]; 8],
) -> uint8x16_t {
    let d0 = veorq_u8(acc, load_rev(&blocks[0]));
    let (mut lo, mut hi) = clmul_halves(d0, h[7]);
    for j in 1..8 {
        let (l, hh) = clmul_halves(load_rev(&blocks[j]), h[7 - j]);
        lo = veorq_u8(lo, l);
        hi = veorq_u8(hi, hh);
    }
    reduce(lo, hi)
}

/// Aggregated GHASH, the NEON analogue of the x86 kernels: folds
/// whole 16-byte `blocks` (length a multiple of 16) into `x`, eight blocks
/// per reduction using the precomputed powers `hpow[i] = H^{i+1}`; a
/// `≥ 4`-block remainder folds as one four-block group and the final
/// `< 4`-block tail folds serially. Returns the same value as repeated
/// `gf_mul(x ⊕ bᵢ, h)`.
#[target_feature(enable = "aes,neon")]
fn ghash_blocks_kernel(x: u128, hpow: &HTable, blocks: &[u8]) -> u128 {
    // `x` and the powers are `u128`, so their little-endian bytes
    // already are the reflected representation; the message blocks are
    // reversed by `load_rev` when they are big-endian GCM blocks.
    let mut h = [vdupq_n_u8(0); 8];
    for (hv, hp) in h.iter_mut().zip(hpow.ascending()) {
        let b = hp.to_le_bytes();
        *hv = cpu::from_array(&b);
    }

    let xb = x.to_le_bytes();
    let mut acc = cpu::from_array(&xb);
    let (groups, rest) = blocks.as_chunks::<16>().0.as_chunks::<8>();
    for group in groups {
        acc = ghash_group8(acc, &h, group);
    }
    let (fours, rest) = rest.as_chunks::<4>();
    for four in fours {
        let d0 = veorq_u8(acc, load_rev(&four[0]));
        let (mut lo, mut hi) = clmul_halves(d0, h[3]);
        for j in 1..4 {
            let (l, hh) = clmul_halves(load_rev(&four[j]), h[3 - j]);
            lo = veorq_u8(lo, l);
            hi = veorq_u8(hi, hh);
        }
        acc = reduce(lo, hi);
    }
    for block in rest {
        acc = gfmul(veorq_u8(acc, load_rev(block)), h[0]);
    }

    let mut out = [0u8; 16];
    cpu::to_array(&mut out, acc);
    // A second copy of the powers of H, which forge tags.
    cpu::wipe(&mut h);
    u128::from_le_bytes(out)
}
