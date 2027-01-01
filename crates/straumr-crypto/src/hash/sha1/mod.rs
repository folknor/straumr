//! SHA-1 (FIPS 180-4).
//!
//! Cryptographically broken for collision resistance (SHAttered); provided for
//! interoperability. Avoid for new signature schemes.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

use super::merkle_damgard::Compress;
use crate::kernels::Selection;

const IV: [u32; 5] = [
    0x6745_2301,
    0xefcd_ab89,
    0x98ba_dcfe,
    0x1032_5476,
    0xc3d2_e1f0,
];

/// SHA-1 round constants, one per 20-round stage. Also used by the aarch64
/// hardware backend (the x86 `sha1rnds4` instruction embeds them itself).
pub(crate) const K1: [u32; 4] = [0x5a82_7999, 0x6ed9_eba1, 0x8f1b_bcdc, 0xca62_c1d6];

mod portable;
use portable::compress_soft;

/// The SHA-1 compression of one CPU.
#[derive(Clone, Copy)]
pub struct Sha1Compression(Kernel);

/// The kernels, best first, each with the proof that it can run.
#[derive(Clone, Copy)]
enum Kernel {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    Hardware(ShaIsa),
    Portable,
}

/// What a state made now runs on.
pub(crate) fn selected() -> Selection {
    match Sha1Compression::detect().0 {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        Kernel::Hardware(isa) => Selection::of(Some(isa)),
        Kernel::Portable => Selection::Portable,
    }
}

impl Compress<64> for Sha1Compression {
    type State = [u32; 5];

    const LENGTH_BYTES: usize = 8;

    fn detect() -> Self {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        if let Some(isa) = ShaIsa::get() {
            return Self(Kernel::Hardware(isa));
        }
        Self(Kernel::Portable)
    }

    /// Gives the whole run to the hardware kernel in a single call. That keeps the
    /// state in registers across all blocks, without the per-block spill and reload of
    /// repeated single-block calls.
    #[inline]
    fn blocks(self, state: &mut Self::State, data: &[[u8; 64]]) {
        match self.0 {
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            Kernel::Hardware(isa) => hardware::compress_sha1_blocks(isa, state, data),
            Kernel::Portable => {
                for block in data {
                    compress_soft(state, block);
                }
            }
        }
    }

    fn output(state: &Self::State, out: &mut [u8]) {
        for (chunk, word) in out.chunks_mut(4).zip(state) {
            chunk.copy_from_slice(&word.to_be_bytes()[..chunk.len()]);
        }
    }
}

#[cfg(target_arch = "x86_64")]
mod x86_sha_ni;
#[cfg(target_arch = "x86_64")]
use x86_sha_ni as hardware;
#[cfg(target_arch = "aarch64")]
mod arm_sha2;
/// The proof the SHA-1 and SHA-256 kernels take. Both extensions bundle the
/// two: x86_64 SHA-NI defines the `sha1rnds4` family under the same `sha` CPUID
/// bit as `sha256rnds2`, and Rust's aarch64 `sha2` target feature covers
/// FEAT_SHA1 as well as FEAT_SHA256.
#[cfg(target_arch = "aarch64")]
use crate::cpu::ArmSha2 as ShaIsa;
#[cfg(target_arch = "x86_64")]
use crate::cpu::ShaNi as ShaIsa;
#[cfg(target_arch = "aarch64")]
use arm_sha2 as hardware;
mod digest;
pub use digest::{Sha1, sha1};
#[cfg(test)]
mod tests;
