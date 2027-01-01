//! SHA256 compression with arm_sha2.
#![allow(
    clippy::cast_possible_wrap,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]
#![allow(
    clippy::cast_sign_loss,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]
use crate::cpu;
use crate::hash::sha256::K256;
use core::arch::aarch64::*;

cpu::entry! { ArmSha2 => @COMPRESS256_BLOCKS
    /// SHA-256 compression of the whole 64-byte blocks of `data`. The
    /// kernel loads the hash state into registers once and keeps it there
    /// across every block, so one call over many blocks avoids the
    /// spill, reload and dispatch that repeated one-block calls incur.
    pub(in crate::hash) fn compress256_blocks(state: &mut [u32; 8], data: &[[u8; 64]]) = compress256;
}
/// The round constants, a vector's worth at a time.
const K: &[[u32; 4]] = K256.as_chunks::<4>().0;

/// SHA-256 multi-block compression using the ARMv8 `sha2` extension. State
/// (`abcd`/`efgh`) is loaded once and kept in registers across every block;
/// messages are byte-reversed per 32-bit word. Each block is 16 straight-line
/// groups of four rounds, evolving the schedule with `sha256su0`/`sha256su1`
/// (the round key uses the pre-update message words); the four message
/// vectors are named registers rotated through the macro arguments rather
/// than a `g % 4`-indexed array.
#[target_feature(enable = "sha2")]
fn compress256(state: &mut [u32; 8], data: &[[u8; 64]]) {
    let mut abcd = cpu::from_array(&state.as_chunks::<4>().0[0]);
    let mut efgh = cpu::from_array(&state.as_chunks::<4>().0[1]);
    for block in data {
        let words = block.as_chunks::<16>().0;
        let abcd0 = abcd;
        let efgh0 = efgh;
        let mut m0 = vreinterpretq_u32_u8(vrev32q_u8(cpu::from_array(&words[0])));
        let mut m1 = vreinterpretq_u32_u8(vrev32q_u8(cpu::from_array(&words[1])));
        let mut m2 = vreinterpretq_u32_u8(vrev32q_u8(cpu::from_array(&words[2])));
        let mut m3 = vreinterpretq_u32_u8(vrev32q_u8(cpu::from_array(&words[3])));
        // Four rounds under `K[k..k + 4]` with message vector `$mi`.
        macro_rules! r4 {
            ($mi:ident, $k:expr) => {{
                let wk = vaddq_u32($mi, cpu::from_array(&K[$k / 4]));
                let tmp = abcd;
                abcd = vsha256hq_u32(abcd, efgh, wk);
                efgh = vsha256h2q_u32(efgh, tmp, wk);
            }};
        }
        // Schedule: `$a` becomes the words four groups ahead (runs for
        // groups 0..12; the words for groups 12..16 then all exist).
        macro_rules! sch {
            ($a:ident, $b:ident, $c:ident, $d:ident) => {
                $a = vsha256su1q_u32(vsha256su0q_u32($a, $b), $c, $d);
            };
        }
        r4!(m0, 0);
        sch!(m0, m1, m2, m3);
        r4!(m1, 4);
        sch!(m1, m2, m3, m0);
        r4!(m2, 8);
        sch!(m2, m3, m0, m1);
        r4!(m3, 12);
        sch!(m3, m0, m1, m2);
        r4!(m0, 16);
        sch!(m0, m1, m2, m3);
        r4!(m1, 20);
        sch!(m1, m2, m3, m0);
        r4!(m2, 24);
        sch!(m2, m3, m0, m1);
        r4!(m3, 28);
        sch!(m3, m0, m1, m2);
        r4!(m0, 32);
        sch!(m0, m1, m2, m3);
        r4!(m1, 36);
        sch!(m1, m2, m3, m0);
        r4!(m2, 40);
        sch!(m2, m3, m0, m1);
        r4!(m3, 44);
        sch!(m3, m0, m1, m2);
        r4!(m0, 48);
        r4!(m1, 52);
        r4!(m2, 56);
        r4!(m3, 60);
        abcd = vaddq_u32(abcd, abcd0);
        efgh = vaddq_u32(efgh, efgh0);
    }
    cpu::to_array(&mut state.as_chunks_mut::<4>().0[0], abcd);
    cpu::to_array(&mut state.as_chunks_mut::<4>().0[1], efgh);
}
