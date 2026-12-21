//! Counters at the symmetric-crypto and digest dispatch sites: how much work
//! each backend actually processed. Each dispatch call adds the amount it
//! handed to one kernel (bytes, blocks or permutations), so the totals show
//! which kernel did the work, including the scalar tails a wide kernel
//! leaves.

use super::Counter;

/// ChaCha20 keystream bytes through the AVX-512 16-way kernel.
pub static CHACHA20_AVX512_BYTES: Counter = Counter::new();
/// ChaCha20 keystream bytes through the AVX2 8-way kernel.
pub static CHACHA20_AVX2_BYTES: Counter = Counter::new();
/// ChaCha20 keystream bytes through the NEON 4-way kernel.
pub static CHACHA20_NEON_BYTES: Counter = Counter::new();
/// ChaCha20 keystream bytes through the scalar block function.
pub static CHACHA20_SCALAR_BYTES: Counter = Counter::new();
/// ChaCha20-Poly1305 bytes through the stitched AVX-512 IFMA loop (counted
/// in neither the ChaCha20 nor the Poly1305 totals).
pub static CHACHA20POLY1305_STITCHED_BYTES: Counter = Counter::new();

/// Poly1305 bytes through the AVX-512 IFMA kernel.
pub static POLY1305_IFMA_BYTES: Counter = Counter::new();
/// Poly1305 bytes through the AVX2 kernel.
pub static POLY1305_AVX2_BYTES: Counter = Counter::new();
/// Poly1305 bytes through the scalar paths.
pub static POLY1305_SCALAR_BYTES: Counter = Counter::new();

/// AES-GCM bytes through the stitched 128-bit (AES-NI, PCLMULQDQ) kernel.
pub static GCM_FUSED_XMM_BYTES: Counter = Counter::new();
/// AES-GCM bytes through the stitched 256-bit (VAES, VPCLMULQDQ) kernel.
pub static GCM_FUSED_YMM_BYTES: Counter = Counter::new();
/// AES-GCM bytes through the stitched 512-bit kernel.
pub static GCM_FUSED_ZMM_BYTES: Counter = Counter::new();
/// AES-GCM bytes through the stitched aarch64 (AES, PMULL) kernel.
pub static GCM_FUSED_PMULL_BYTES: Counter = Counter::new();
/// AES-GCM bytes through the two-pass path (no carryless multiplier tier).
pub static GCM_TWO_PASS_BYTES: Counter = Counter::new();

/// SHA-1 blocks through the SHA extension.
pub static SHA1_HW_BLOCKS: Counter = Counter::new();
/// SHA-1 blocks through the scalar compression.
pub static SHA1_SCALAR_BLOCKS: Counter = Counter::new();
/// SHA-256 blocks through the SHA extension.
pub static SHA256_HW_BLOCKS: Counter = Counter::new();
/// SHA-256 blocks through the scalar compression.
pub static SHA256_SCALAR_BLOCKS: Counter = Counter::new();
/// SHA-512 and SHA-384 blocks through the aarch64 SHA-512 extension.
pub static SHA512_HW_BLOCKS: Counter = Counter::new();
/// SHA-512 and SHA-384 blocks through the AVX-512VL kernel.
pub static SHA512_AVX512_BLOCKS: Counter = Counter::new();
/// SHA-512 and SHA-384 blocks through the AVX2 kernel.
pub static SHA512_AVX2_BLOCKS: Counter = Counter::new();
/// SHA-512 and SHA-384 blocks through the scalar compression.
pub static SHA512_SCALAR_BLOCKS: Counter = Counter::new();

/// Keccak-f[1600] permutations of eight interleaved states (AVX-512).
pub static KECCAK_X8_PERMUTATIONS: Counter = Counter::new();
/// Keccak-f[1600] permutations of four interleaved states (AVX2).
pub static KECCAK_X4_PERMUTATIONS: Counter = Counter::new();
/// Single-state Keccak-f[1600] permutations (SHA-3, SHAKE and the lanes
/// ML-KEM leaves to the scalar sponge).
pub static KECCAK_SCALAR_PERMUTATIONS: Counter = Counter::new();

/// Every counter, by report name.
#[must_use]
pub fn snapshot() -> [(&'static str, u64); 24] {
    [
        ("chacha20_avx512_bytes", CHACHA20_AVX512_BYTES.get()),
        ("chacha20_avx2_bytes", CHACHA20_AVX2_BYTES.get()),
        ("chacha20_neon_bytes", CHACHA20_NEON_BYTES.get()),
        ("chacha20_scalar_bytes", CHACHA20_SCALAR_BYTES.get()),
        (
            "chacha20poly1305_stitched_bytes",
            CHACHA20POLY1305_STITCHED_BYTES.get(),
        ),
        ("poly1305_ifma_bytes", POLY1305_IFMA_BYTES.get()),
        ("poly1305_avx2_bytes", POLY1305_AVX2_BYTES.get()),
        ("poly1305_scalar_bytes", POLY1305_SCALAR_BYTES.get()),
        ("gcm_fused_xmm_bytes", GCM_FUSED_XMM_BYTES.get()),
        ("gcm_fused_ymm_bytes", GCM_FUSED_YMM_BYTES.get()),
        ("gcm_fused_zmm_bytes", GCM_FUSED_ZMM_BYTES.get()),
        ("gcm_fused_pmull_bytes", GCM_FUSED_PMULL_BYTES.get()),
        ("gcm_two_pass_bytes", GCM_TWO_PASS_BYTES.get()),
        ("sha1_hw_blocks", SHA1_HW_BLOCKS.get()),
        ("sha1_scalar_blocks", SHA1_SCALAR_BLOCKS.get()),
        ("sha256_hw_blocks", SHA256_HW_BLOCKS.get()),
        ("sha256_scalar_blocks", SHA256_SCALAR_BLOCKS.get()),
        ("sha512_hw_blocks", SHA512_HW_BLOCKS.get()),
        ("sha512_avx512_blocks", SHA512_AVX512_BLOCKS.get()),
        ("sha512_avx2_blocks", SHA512_AVX2_BLOCKS.get()),
        ("sha512_scalar_blocks", SHA512_SCALAR_BLOCKS.get()),
        ("keccak_x8_permutations", KECCAK_X8_PERMUTATIONS.get()),
        ("keccak_x4_permutations", KECCAK_X4_PERMUTATIONS.get()),
        ("keccak_scalar_permutations", KECCAK_SCALAR_PERMUTATIONS.get()),
    ]
}
