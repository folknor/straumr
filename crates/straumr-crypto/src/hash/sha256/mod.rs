//! SHA-256 (FIPS 180-4), built on a shared 32-bit SHA-2 core.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

use super::merkle_damgard::Compress;
use super::rounds::rounds8;
use crate::kernels::Selection;

/// SHA-256 initial hash value.
pub(crate) const H256: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// SHA-256 round constants (first 32 bits of the fractional parts of the cube
/// roots of the first 64 primes).
pub(crate) const K256: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// The SHA-256 compression of one CPU.
#[derive(Clone, Copy)]
pub struct Sha256Compression(Kernel);

/// The kernels, best first, each with the proof that it can run. The order is
/// the same for one block and for many.
#[derive(Clone, Copy)]
enum Kernel {
    /// SHA-NI on x86_64, the `sha2` extension on aarch64.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    Hardware(ShaIsa),
    #[cfg(target_arch = "x86_64")]
    Avx(crate::cpu::Avx),
    #[cfg(target_arch = "x86_64")]
    Ssse3(crate::cpu::Ssse3),
    Portable,
}

/// What a state made now runs on.
pub(crate) fn selected() -> Selection {
    match Sha256Compression::detect().0 {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        Kernel::Hardware(isa) => Selection::of(Some(isa)),
        #[cfg(target_arch = "x86_64")]
        Kernel::Avx(isa) => Selection::of(Some(isa)),
        #[cfg(target_arch = "x86_64")]
        Kernel::Ssse3(isa) => Selection::of(Some(isa)),
        Kernel::Portable => Selection::Portable,
    }
}

impl Compress<64> for Sha256Compression {
    type State = [u32; 8];

    const LENGTH_BYTES: usize = 8;

    fn detect() -> Self {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        if let Some(isa) = ShaIsa::get() {
            return Self(Kernel::Hardware(isa));
        }
        #[cfg(target_arch = "x86_64")]
        if let Some(isa) = crate::cpu::Avx::get() {
            return Self(Kernel::Avx(isa));
        } else if let Some(isa) = crate::cpu::Ssse3::get() {
            return Self(Kernel::Ssse3(isa));
        }
        Self(Kernel::Portable)
    }

    /// Gives the whole run to one kernel, which keeps the state in registers
    /// across blocks: the SHA-256 extension (SHA-NI on x86_64, `sha2` on
    /// aarch64), an x86_64 kernel with a vector message schedule, or the
    /// portable path. All produce identical state and are constant-time.
    #[inline]
    fn blocks(self, state: &mut Self::State, data: &[[u8; 64]]) {
        match self.0 {
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            Kernel::Hardware(isa) => hardware::compress256_blocks(isa, state, data),
            #[cfg(target_arch = "x86_64")]
            Kernel::Avx(isa) => x86_ssse3_avx::compress_blocks_avx(isa, state, data),
            #[cfg(target_arch = "x86_64")]
            Kernel::Ssse3(isa) => x86_ssse3_avx::compress_blocks_ssse3(isa, state, data),
            Kernel::Portable => compress256_soft_blocks(state, data),
        }
    }

    fn output(state: &Self::State, out: &mut [u8]) {
        for (chunk, word) in out.chunks_mut(4).zip(state) {
            chunk.copy_from_slice(&word.to_be_bytes()[..chunk.len()]);
        }
    }
}

super::rounds::define_rotr!(u32);

/// One SHA-256 round on named state variables, with `$wk = K[t] + W[t]`
/// already summed. The caller rotates the variable names (see [`rounds8`]), so
/// only `$d` (the next `e`) and `$h` (the next `a`) are written.
/// `Maj(a,b,c) = ((a ^ b) & (b ^ c)) ^ b`: this round's `a ^ b` is the next
/// round's `b ^ c`, which LLVM reuses.
macro_rules! round {
    ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $wk:expr) => {
        let ch = (($f ^ $g) & $e) ^ $g;
        let s1 = rotr($e, 6) ^ rotr($e, 11) ^ rotr($e, 25);
        let t1 = $h.wrapping_add($wk).wrapping_add(ch).wrapping_add(s1);
        $d = $d.wrapping_add(t1);
        let maj = (($a ^ $b) & ($b ^ $c)) ^ $b;
        $h = t1.wrapping_add((rotr($a, 2) ^ rotr($a, 13) ^ rotr($a, 22)).wrapping_add(maj));
    };
}

mod portable;
use portable::compress256_soft_blocks;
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
#[cfg(target_arch = "x86_64")]
mod x86_ssse3_avx;
pub use digest::{Sha256, sha256};
#[cfg(test)]
mod tests;
