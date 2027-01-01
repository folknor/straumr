//! SHA1 compression with arm_sha2.
#![allow(
    clippy::cast_possible_wrap,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]
#![allow(
    clippy::cast_sign_loss,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]
use crate::cpu;
use crate::hash::sha1::K1;
use core::arch::aarch64::*;

cpu::entry! { ArmSha2 => @COMPRESS_SHA1_BLOCKS
    /// SHA-1 compression of the whole 64-byte blocks of `data`, the state
    /// kept in registers across blocks.
    pub(in crate::hash) fn compress_sha1_blocks(state: &mut [u32; 5], data: &[[u8; 64]]) = compress_sha1;
}
/// SHA-1 multi-block compression using the ARMv8 `sha2` extension (its
/// FEAT_SHA1 half). State (`abcd` vector + scalar `e`) is loaded once and kept
/// in registers across every block; messages are byte-reversed per 32-bit
/// word. Each block is 20 straight-line groups of four rounds, evolving the
/// schedule with `sha1su0`/`sha1su1` (the round key uses the pre-update
/// message words) and picking `sha1c`/`sha1p`/`sha1m` per 20-round stage.
/// The four message vectors are named registers rotated through the macro
/// arguments and the stage constants are splat once per block, so nothing
/// in the round goes through a stack array, a `g % 4` index or a `match`
/// (the loop form cost ~2x: 45 ns/block vs 23 ns).
#[target_feature(enable = "sha2")]
fn compress_sha1(state: &mut [u32; 5], data: &[[u8; 64]]) {
    let mut abcd = cpu::from_array(&state.as_chunks::<4>().0[0]);
    let mut e = state[4];
    let k0 = vdupq_n_u32(K1[0]);
    let k1 = vdupq_n_u32(K1[1]);
    let k2 = vdupq_n_u32(K1[2]);
    let k3 = vdupq_n_u32(K1[3]);
    for block in data {
        let words = block.as_chunks::<16>().0;
        let abcd0 = abcd;
        let e0 = e;
        let mut m0 = vreinterpretq_u32_u8(vrev32q_u8(cpu::from_array(&words[0])));
        let mut m1 = vreinterpretq_u32_u8(vrev32q_u8(cpu::from_array(&words[1])));
        let mut m2 = vreinterpretq_u32_u8(vrev32q_u8(cpu::from_array(&words[2])));
        let mut m3 = vreinterpretq_u32_u8(vrev32q_u8(cpu::from_array(&words[3])));
        // Four rounds with round key `$wk` and stage function `$op`;
        // `sha1h` rotates the pre-round `a` into the next group's `e`.
        macro_rules! rnd {
            ($op:ident, $wk:ident) => {{
                let e_next = vsha1h_u32(vgetq_lane_u32::<0>(abcd));
                abcd = $op(abcd, e, $wk);
                e = e_next;
            }};
        }
        // Group `g` with message vector `$mi` (= `m[g % 4]`); `$mi1`..
        // `$mi3` are the following vectors in rotation. `sha1su0` starts
        // the words for group `g + 4` (groups 0..16), `sha1su1` finishes
        // those for group `g + 3` (groups 1..=16); both stop once the
        // words for group 19 (round 79) exist, which the three tiers
        // below spell out.
        macro_rules! grp {
            // Group 0: `sha1su0` only.
            (su0 $op:ident, $k:ident, $mi:ident, $mi1:ident, $mi2:ident) => {{
                let wk = vaddq_u32($mi, $k);
                $mi = vsha1su0q_u32($mi, $mi1, $mi2);
                rnd!($op, wk);
            }};
            // Group 16: `sha1su1` only.
            (su1 $op:ident, $k:ident, $mi:ident, $mi2:ident, $mi3:ident) => {{
                let wk = vaddq_u32($mi, $k);
                $mi3 = vsha1su1q_u32($mi3, $mi2);
                rnd!($op, wk);
            }};
            // Groups 17..=19: no schedule left.
            (last $op:ident, $k:ident, $mi:ident) => {{
                let wk = vaddq_u32($mi, $k);
                rnd!($op, wk);
            }};
            // Groups 1..=15: both schedule steps.
            ($op:ident, $k:ident, $mi:ident, $mi1:ident, $mi2:ident, $mi3:ident) => {{
                let wk = vaddq_u32($mi, $k);
                $mi = vsha1su0q_u32($mi, $mi1, $mi2);
                $mi3 = vsha1su1q_u32($mi3, $mi2);
                rnd!($op, wk);
            }};
        }
        grp!(su0 vsha1cq_u32, k0, m0, m1, m2); // g0
        grp!(vsha1cq_u32, k0, m1, m2, m3, m0); // g1
        grp!(vsha1cq_u32, k0, m2, m3, m0, m1); // g2
        grp!(vsha1cq_u32, k0, m3, m0, m1, m2); // g3
        grp!(vsha1cq_u32, k0, m0, m1, m2, m3); // g4
        grp!(vsha1pq_u32, k1, m1, m2, m3, m0); // g5
        grp!(vsha1pq_u32, k1, m2, m3, m0, m1); // g6
        grp!(vsha1pq_u32, k1, m3, m0, m1, m2); // g7
        grp!(vsha1pq_u32, k1, m0, m1, m2, m3); // g8
        grp!(vsha1pq_u32, k1, m1, m2, m3, m0); // g9
        grp!(vsha1mq_u32, k2, m2, m3, m0, m1); // g10
        grp!(vsha1mq_u32, k2, m3, m0, m1, m2); // g11
        grp!(vsha1mq_u32, k2, m0, m1, m2, m3); // g12
        grp!(vsha1mq_u32, k2, m1, m2, m3, m0); // g13
        grp!(vsha1mq_u32, k2, m2, m3, m0, m1); // g14
        grp!(vsha1pq_u32, k3, m3, m0, m1, m2); // g15
        grp!(su1 vsha1pq_u32, k3, m0, m2, m3); // g16
        grp!(last vsha1pq_u32, k3, m1); // g17
        grp!(last vsha1pq_u32, k3, m2); // g18
        grp!(last vsha1pq_u32, k3, m3); // g19
        abcd = vaddq_u32(abcd, abcd0);
        e = e.wrapping_add(e0);
    }
    cpu::to_array(&mut state.as_chunks_mut::<4>().0[0], abcd);
    state[4] = e;
}
