//! Throughput choices. Compare digest, chacha20poly1305 and tls-bulk
//! with the corresponding CPU masks. Changes here must preserve every
//! backend's output. Structural widths stay with the code they schedule:
//! wide_x86::G (vectors per group), gcm::fused_x86::LAG (groups between
//! AES and GHASH), and the 128-byte Poly1305 SIMD groups.

// Scratch windows in AES blocks. Enough parallel work to fill a pipeline,
// without keeping an entire record on the stack.
pub(crate) const CBC_BLOCKS: usize = 16;
pub(crate) const GCTR_BLOCKS: usize = 64;
const _: () = assert!(CBC_BLOCKS > 0 && GCTR_BLOCKS > 0);

// In bytes. Below the crossover the setup and final fold cost more
// than the extra parallelism. Equal thresholds can be tuned separately.
#[cfg(any(target_arch = "x86_64", target_pointer_width = "64"))]
pub(crate) mod stripes {
    pub(crate) const FOUR: usize = 512;
    pub(crate) const TWO: usize = 64;
    const _: () =
        assert!(FOUR >= 64 && FOUR.is_multiple_of(64) && TWO >= 32 && TWO.is_multiple_of(32));
}
#[cfg(target_arch = "x86_64")]
pub(crate) mod x86 {
    pub(crate) const POLY_IFMA: usize = 384;
    pub(crate) const POLY_AVX2: usize = 256;
    const _: () = assert!(
        POLY_IFMA >= 128
            && POLY_IFMA.is_multiple_of(128)
            && POLY_AVX2 >= 128
            && POLY_AVX2.is_multiple_of(128)
    );
    // Largest suffix left to scalar ChaCha20, in bytes.
    pub(crate) const CHACHA_AVX512: usize = 64;
    pub(crate) const CHACHA_AVX2: usize = 128;
    pub(crate) const CHACHA_XMM: usize = 128;
    // AVX2 schedules a pair of SHA-512 blocks together.
    pub(crate) const SHA512_AVX2_BLOCKS: usize = 2;
    const _: () = assert!(SHA512_AVX2_BLOCKS >= 2);
}
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
pub(crate) const CHACHA_NEON: usize = 128;
