//! Throughput choices. Compare digest, chacha20poly1305 and tls-bulk
//! with the corresponding CPU masks. Changes here must preserve every
//! backend's output. Structural widths stay with the code they schedule:
//! wide_x86::G (vectors per group), gcm::fused::x86::LAG (groups between
//! AES and GHASH), chacha20::PASS_BYTES (what one pass of the stitched
//! ChaCha20-Poly1305 takes, and so its shortest message), and the 128-byte
//! Poly1305 SIMD groups.

#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_pointer_width = "64"
))]
#[derive(Clone, Copy)]
pub(crate) struct MinBytes(usize);
#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_pointer_width = "64"
))]
impl MinBytes {
    pub(crate) const fn admits(self, bytes: usize) -> bool {
        bytes >= self.0
    }
    #[cfg(all(test, any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub(crate) const fn bytes(self) -> usize {
        self.0
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Blocks(usize);
impl Blocks {
    pub(crate) const fn count(self) -> usize {
        self.0
    }
}

#[cfg(target_arch = "x86_64")]
pub(crate) struct MinBlocks(usize);
#[cfg(target_arch = "x86_64")]
impl MinBlocks {
    pub(crate) const fn admits(&self, blocks: usize) -> bool {
        blocks >= self.0
    }
}

// Scratch windows in AES blocks. Enough parallel work to fill a pipeline,
// without keeping an entire record on the stack.
pub(crate) const CBC_BLOCKS: Blocks = Blocks(16);
pub(crate) const GCTR_BLOCKS: Blocks = Blocks(64);
const _: () = assert!(CBC_BLOCKS.0 > 0 && GCTR_BLOCKS.0 > 0);

// In bytes. Below the crossover the setup and final fold cost more
// than the extra parallelism. Equal thresholds can be tuned separately.
#[cfg(any(target_arch = "x86_64", target_pointer_width = "64"))]
pub(crate) mod stripes {
    use super::MinBytes;
    pub(crate) const FOUR: MinBytes = MinBytes(512);
    pub(crate) const TWO: MinBytes = MinBytes(64);
    const _: () = assert!(
        FOUR.0 >= 64 && FOUR.0.is_multiple_of(64) && TWO.0 >= 32 && TWO.0.is_multiple_of(32)
    );
}
#[cfg(target_arch = "x86_64")]
pub(crate) mod x86 {
    use super::{MinBlocks, MinBytes};
    pub(crate) const POLY_IFMA: MinBytes = MinBytes(384);
    pub(crate) const POLY_AVX2: MinBytes = MinBytes(256);
    const _: () = assert!(
        POLY_IFMA.0 >= 128
            && POLY_IFMA.0.is_multiple_of(128)
            && POLY_AVX2.0 >= 128
            && POLY_AVX2.0.is_multiple_of(128)
    );
    // Smallest input for vector ChaCha20, in bytes.
    pub(crate) const CHACHA_AVX512: MinBytes = MinBytes(65);
    pub(crate) const CHACHA_AVX2: MinBytes = MinBytes(129);
    pub(crate) const CHACHA_XMM: MinBytes = MinBytes(129);
    // AVX2 schedules a pair of SHA-512 blocks together.
    pub(crate) const SHA512_AVX2_BLOCKS: MinBlocks = MinBlocks(2);
    const _: () = assert!(SHA512_AVX2_BLOCKS.0 >= 2);
}
#[cfg(target_arch = "aarch64")]
pub(crate) const CHACHA_NEON: MinBytes = MinBytes(129);
