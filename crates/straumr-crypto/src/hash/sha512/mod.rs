//! SHA-384 and SHA-512 (FIPS 180-4), built on a
//! shared 64-bit SHA-2 core.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

use super::merkle_damgard::Compress;
use super::rounds::rounds8;
use crate::kernels::Selection;

/// SHA-512 initial hash value.
pub(crate) const H512: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

/// SHA-384 initial hash value.
const H384: [u64; 8] = [
    0xcbbb_9d5d_c105_9ed8,
    0x629a_292a_367c_d507,
    0x9159_015a_3070_dd17,
    0x152f_ecd8_f70e_5939,
    0x6733_2667_ffc0_0b31,
    0x8eb4_4a87_6858_1511,
    0xdb0c_2e0d_64f9_8fa7,
    0x47b5_481d_befa_4fa4,
];

/// SHA-512 round constants (first 64 bits of the fractional parts of the cube
/// roots of the first 80 primes).
pub(crate) const K512: [u64; 80] = [
    0x428a_2f98_d728_ae22,
    0x7137_4491_23ef_65cd,
    0xb5c0_fbcf_ec4d_3b2f,
    0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538,
    0x59f1_11f1_b605_d019,
    0x923f_82a4_af19_4f9b,
    0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242,
    0x1283_5b01_4570_6fbe,
    0x2431_85be_4ee4_b28c,
    0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f,
    0x80de_b1fe_3b16_96b1,
    0x9bdc_06a7_25c7_1235,
    0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2,
    0xefbe_4786_384f_25e3,
    0x0fc1_9dc6_8b8c_d5b5,
    0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275,
    0x4a74_84aa_6ea6_e483,
    0x5cb0_a9dc_bd41_fbd4,
    0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab,
    0xa831_c66d_2db4_3210,
    0xb003_27c8_98fb_213f,
    0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2,
    0xd5a7_9147_930a_a725,
    0x06ca_6351_e003_826f,
    0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc,
    0x2e1b_2138_5c26_c926,
    0x4d2c_6dfc_5ac4_2aed,
    0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de,
    0x766a_0abb_3c77_b2a8,
    0x81c2_c92e_47ed_aee6,
    0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364,
    0xa81a_664b_bc42_3001,
    0xc24b_8b70_d0f8_9791,
    0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218,
    0xd699_0624_5565_a910,
    0xf40e_3585_5771_202a,
    0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8,
    0x1e37_6c08_5141_ab53,
    0x2748_774c_df8e_eb99,
    0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63,
    0x4ed8_aa4a_e341_8acb,
    0x5b9c_ca4f_7763_e373,
    0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc,
    0x78a5_636f_4317_2f60,
    0x84c8_7814_a1f0_ab72,
    0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28,
    0xa450_6ceb_de82_bde9,
    0xbef9_a3f7_b2c6_7915,
    0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c,
    0xd186_b8c7_21c0_c207,
    0xeada_7dd6_cde0_eb1e,
    0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba,
    0x0a63_7dc5_a2c8_98a6,
    0x113f_9804_bef9_0dae,
    0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84,
    0x32ca_ab7b_40c7_2493,
    0x3c9e_be0a_15c9_bebc,
    0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6,
    0x597f_299c_fc65_7e2a,
    0x5fcb_6fab_3ad6_faec,
    0x6c44_198c_4a47_5817,
];

/// The SHA-512 compression of one CPU, on the best kernel that it has. That proves
/// the weaker ones too, which [`for_blocks`](Self::for_blocks) can prefer.
#[derive(Clone, Copy)]
pub struct Sha512Compression(Kernel);

/// The kernels, best first, each with the proof that it can run.
#[derive(Clone, Copy)]
enum Kernel {
    #[cfg(target_arch = "aarch64")]
    Arm(crate::cpu::ArmSha512),
    #[cfg(target_arch = "x86_64")]
    Avx512(crate::cpu::Avx512VlBmi),
    #[cfg(target_arch = "x86_64")]
    Avx2(crate::cpu::Avx2Bmi),
    #[cfg(target_arch = "x86_64")]
    Avx(crate::cpu::Avx),
    Portable,
}

impl Sha512Compression {
    /// The kernel for `blocks` blocks. The
    /// 256-bit kernels schedule two blocks per pass, so a one-block call gets
    /// nothing from the second lane. There the 128-bit kernel measured faster than
    /// the AVX2 one, and slower than the AVX-512VL one with its shorter rotations
    /// (on Zen 5, the one CPU this order was measured on).
    #[inline]
    fn for_blocks(self, blocks: usize) -> Kernel {
        let _ = blocks; // Only x86_64 selects by it.
        match self.0 {
            #[cfg(target_arch = "x86_64")]
            Kernel::Avx2(isa) if !crate::tuning::x86::SHA512_AVX2_BLOCKS.admits(blocks) => {
                Kernel::Avx(**isa)
            }
            kernel => kernel,
        }
    }
}

/// What calls of `blocks` blocks run on, in a state made now.
pub(crate) fn selected(blocks: usize) -> Selection {
    match Sha512Compression::detect().for_blocks(blocks) {
        #[cfg(target_arch = "aarch64")]
        Kernel::Arm(isa) => Selection::of(Some(isa)),
        #[cfg(target_arch = "x86_64")]
        Kernel::Avx512(isa) => Selection::of(Some(isa)),
        #[cfg(target_arch = "x86_64")]
        Kernel::Avx2(isa) => Selection::of(Some(isa)),
        #[cfg(target_arch = "x86_64")]
        Kernel::Avx(isa) => Selection::of(Some(isa)),
        Kernel::Portable => Selection::Portable,
    }
}

impl Compress<128> for Sha512Compression {
    type State = [u64; 8];

    const LENGTH_BYTES: usize = 16;

    /// The aarch64 `sha512` extension where there is one. x86_64 has no broadly
    /// available SHA-512 instruction, so there it is a kernel with a vector message
    /// schedule.
    fn detect() -> Self {
        #[cfg(target_arch = "aarch64")]
        if let Some(isa) = crate::cpu::ArmSha512::get() {
            return Self(Kernel::Arm(isa));
        }
        #[cfg(target_arch = "x86_64")]
        if let Some(isa) = crate::cpu::Avx512VlBmi::get() {
            return Self(Kernel::Avx512(isa));
        } else if let Some(isa) = crate::cpu::Avx2Bmi::get() {
            return Self(Kernel::Avx2(isa));
        } else if let Some(isa) = crate::cpu::Avx::get() {
            return Self(Kernel::Avx(isa));
        }
        Self(Kernel::Portable)
    }

    /// Taking all blocks at once keeps the state in registers across blocks
    /// and lets the 256-bit kernels schedule two blocks per pass.
    #[inline]
    fn blocks(self, state: &mut Self::State, data: &[[u8; 128]]) {
        match self.for_blocks(data.len()) {
            #[cfg(target_arch = "aarch64")]
            Kernel::Arm(isa) => arm_sha512::compress512_blocks(isa, state, data),
            #[cfg(target_arch = "x86_64")]
            Kernel::Avx512(isa) => {
                x86_avx2_bmi_avx512vl_bmi::compress_blocks_avx512(isa, state, data);
            }
            #[cfg(target_arch = "x86_64")]
            Kernel::Avx2(isa) => x86_avx2_bmi_avx512vl_bmi::compress_blocks_avx2(isa, state, data),
            #[cfg(target_arch = "x86_64")]
            Kernel::Avx(isa) => x86_avx::compress_blocks_avx(isa, state, data),
            Kernel::Portable => compress512_soft_blocks(state, data),
        }
    }

    fn output(state: &Self::State, out: &mut [u8]) {
        for (chunk, word) in out.chunks_mut(8).zip(state) {
            chunk.copy_from_slice(&word.to_be_bytes()[..chunk.len()]);
        }
    }
}

super::rounds::define_rotr!(u64);

/// One SHA-512 round on named state variables, with `$wk = K[t] + W[t]`
/// already summed. Instead of shifting all eight words, the caller rotates the
/// variable names (see [`rounds8`]): only `$d` (the next `e`) and `$h` (the
/// next `a`) are written. `Maj(a,b,c) = ((a ^ b) & (b ^ c)) ^ b`: this
/// round's `a ^ b` is the next round's `b ^ c`, which LLVM reuses.
///
/// This is the form with the fewest operations, used by the portable path;
/// [`round_x86`] trades two more for a shorter dependency chain.
macro_rules! round_portable {
    ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $wk:expr) => {
        let ch = ($e & $f) ^ (!$e & $g);
        let s1 = rotr($e, 14) ^ rotr($e, 18) ^ rotr($e, 41);
        let t1 = $h.wrapping_add($wk).wrapping_add(ch).wrapping_add(s1);
        $d = $d.wrapping_add(t1);
        let maj = (($a ^ $b) & ($b ^ $c)) ^ $b;
        $h = t1.wrapping_add((rotr($a, 28) ^ rotr($a, 34) ^ rotr($a, 39)).wrapping_add(maj));
    };
}

/// [`round_portable`] with the sums arranged for a short dependency chain
/// through `e`, for the wide out-of-order x86_64 cores the BMI2 kernels run
/// on: `new_e = (d + h + K + W) + Ch(e,f,g) + Σ1(e)`, with `d + h + K + W`
/// ready before `e` is. `new_a = T1 + Σ0(a) + Maj(a,b,c)` reuses `new_e`
/// (`T1` is `new_e - d`) and splits `Maj(a,b,c) = (a & (b ^ c)) + (b & c)`
/// (the two terms are bitwise disjoint), leaving only `a & (b ^ c)` and
/// `Σ0(a)` on the path through `a`. (LLVM reassociates the sums as it sees
/// fit; pinning this exact order with an empty `asm!` barrier measured slower
/// with the AVX-512VL kernel.)
#[cfg(target_arch = "x86_64")]
macro_rules! round_x86 {
    ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $wk:expr) => {
        let hk = $h.wrapping_add($wk);
        let ch = (($f ^ $g) & $e) ^ $g;
        let s1 = rotr($e, 14) ^ rotr($e, 18) ^ rotr($e, 41);
        let x = ($b & $c).wrapping_sub($d);
        $d = $d.wrapping_add(hk).wrapping_add(ch).wrapping_add(s1);
        $h = $d
            .wrapping_add(x)
            .wrapping_add($a & ($b ^ $c))
            .wrapping_add(rotr($a, 28) ^ rotr($a, 34) ^ rotr($a, 39));
    };
}

mod portable;
use portable::compress512_soft_blocks;
#[cfg(any(test, target_arch = "aarch64"))]
mod arm_sha512;
mod digest;
#[cfg(target_arch = "x86_64")]
mod x86_avx;
#[cfg(target_arch = "x86_64")]
mod x86_avx2_bmi_avx512vl_bmi;
pub use digest::{Sha384, Sha512, sha384, sha512};
#[cfg(test)]
mod tests;
