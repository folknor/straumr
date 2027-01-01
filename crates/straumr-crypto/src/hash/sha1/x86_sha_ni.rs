//! SHA1 compression with x86_sha_ni.
#![allow(
    clippy::cast_possible_wrap,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]
#![allow(
    clippy::cast_sign_loss,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]
use crate::cpu;
use core::arch::x86_64::*;

cpu::entry! { ShaNi => @COMPRESS_SHA1_BLOCKS
    /// SHA-1 compression of the whole 64-byte blocks of `data`, the state
    /// kept in registers across blocks.
    pub(in crate::hash) fn compress_sha1_blocks(state: &mut [u32; 5], data: &[[u8; 64]]) = compress_sha1;
}
/// SHA-NI SHA-1 multi-block compression. The state is loaded into the
/// reverse-lane `abcd` vector plus the lane-3 `e` term once and kept there
/// across every 64-byte block (only the per-block feed-forward touches it), so
/// an N-block call pays the state load/store exactly once instead of N times.
/// Each block is 20 straight-line groups of four rounds; the four message
/// vectors are named registers rotated through the macro arguments, so the
/// schedule never goes through a stack array or a `g % 4` index.
///
/// Per group, `e` carries the `e` term - it is the pre-round `abcd` of the
/// previous group, from which `sha1nexte` recovers `rotl30(a)` and adds the
/// round's message words. The first group instead adds the message to the
/// incoming `e` (lane 3), which is already un-rotated. The message schedule
/// advances in three independent steps whose write targets are distinct
/// (`m[i+3]`, `m[i+2]`, `m[i+1]`), all reading only `m[i]`: `sha1msg1` feeds
/// groups `g + 3`, the XOR groups `g + 2`, and `sha1msg2` finishes the words
/// consumed by group `g + 1`. They run for groups 1..=16, 2..=17 and 3..=18
/// respectively, stopping once the words for group 19 (round 79) exist.
#[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
fn compress_sha1(state: &mut [u32; 5], data: &[[u8; 64]]) {
    // Whole-vector byte reverse: SHA-1 message words are big-endian and
    // the instructions want them in reverse lane order.
    let mask = _mm_set_epi64x(
        0x0001_0203_0405_0607u64 as i64,
        0x0809_0a0b_0c0d_0e0fu64 as i64,
    );

    // Load the state once; it stays resident across all blocks. `abcd` is
    // d c b a (reverse lane order), `e` sits in lane 3 un-rotated.
    let mut abcd = _mm_shuffle_epi32(cpu::from_array(&state.as_chunks::<4>().0[0]), 0x1B);
    let mut e = _mm_set_epi32(state[4] as i32, 0, 0, 0);
    for block in data {
        let words = block.as_chunks::<16>().0;
        let abcd_save = abcd;
        let e_save = e;

        // Load the four message vectors (16 bytes each), byte-reversed.
        let mut m0 = _mm_shuffle_epi8(cpu::from_array(&words[0]), mask);
        let mut m1 = _mm_shuffle_epi8(cpu::from_array(&words[1]), mask);
        let mut m2 = _mm_shuffle_epi8(cpu::from_array(&words[2]), mask);
        let mut m3 = _mm_shuffle_epi8(cpu::from_array(&words[3]), mask);

        // The four rounds themselves (`$imm` = `g / 5` selects the
        // round function / constant baked into `sha1rnds4`).
        macro_rules! rnds {
            ($imm:literal, $mi:ident) => {{
                let en = _mm_sha1nexte_epu32(e, $mi);
                e = abcd;
                abcd = _mm_sha1rnds4_epu32::<$imm>(abcd, en);
            }};
        }
        macro_rules! msg1 {
            ($mi:ident, $mi3:ident) => {
                $mi3 = _mm_sha1msg1_epu32($mi3, $mi);
            };
        }
        macro_rules! xor {
            ($mi:ident, $mi2:ident) => {
                $mi2 = _mm_xor_si128($mi2, $mi);
            };
        }
        macro_rules! msg2 {
            ($mi:ident, $mi1:ident) => {
                $mi1 = _mm_sha1msg2_epu32($mi1, $mi);
            };
        }
        // Group 0: the incoming `e` is already un-rotated.
        let en = _mm_add_epi32(e, m0);
        e = abcd;
        abcd = _mm_sha1rnds4_epu32::<0>(abcd, en);
        // Group g uses m[g % 4]: m0 m1 m2 m3 m0 ...
        rnds!(0, m1);
        msg1!(m1, m0);
        rnds!(0, m2);
        msg1!(m2, m1);
        xor!(m2, m0);
        rnds!(0, m3);
        msg1!(m3, m2);
        xor!(m3, m1);
        msg2!(m3, m0);
        rnds!(0, m0);
        msg1!(m0, m3);
        xor!(m0, m2);
        msg2!(m0, m1);
        rnds!(1, m1);
        msg1!(m1, m0);
        xor!(m1, m3);
        msg2!(m1, m2);
        rnds!(1, m2);
        msg1!(m2, m1);
        xor!(m2, m0);
        msg2!(m2, m3);
        rnds!(1, m3);
        msg1!(m3, m2);
        xor!(m3, m1);
        msg2!(m3, m0);
        rnds!(1, m0);
        msg1!(m0, m3);
        xor!(m0, m2);
        msg2!(m0, m1);
        rnds!(1, m1);
        msg1!(m1, m0);
        xor!(m1, m3);
        msg2!(m1, m2);
        rnds!(2, m2);
        msg1!(m2, m1);
        xor!(m2, m0);
        msg2!(m2, m3);
        rnds!(2, m3);
        msg1!(m3, m2);
        xor!(m3, m1);
        msg2!(m3, m0);
        rnds!(2, m0);
        msg1!(m0, m3);
        xor!(m0, m2);
        msg2!(m0, m1);
        rnds!(2, m1);
        msg1!(m1, m0);
        xor!(m1, m3);
        msg2!(m1, m2);
        rnds!(2, m2);
        msg1!(m2, m1);
        xor!(m2, m0);
        msg2!(m2, m3);
        rnds!(3, m3);
        msg1!(m3, m2);
        xor!(m3, m1);
        msg2!(m3, m0);
        rnds!(3, m0);
        msg1!(m0, m3);
        xor!(m0, m2);
        msg2!(m0, m1);
        rnds!(3, m1);
        xor!(m1, m3);
        msg2!(m1, m2);
        rnds!(3, m2);
        msg2!(m2, m3);
        rnds!(3, m3);

        // Davies-Meyer feed-forward: `sha1nexte` supplies the rotate the
        // final carry still owes, then adds the saved `e`.
        e = _mm_sha1nexte_epu32(e, e_save);
        abcd = _mm_add_epi32(abcd, abcd_save);
    }

    // Un-reverse the lanes and store a..d, then extract `e` from lane 3.
    cpu::to_array(
        &mut state.as_chunks_mut::<4>().0[0],
        _mm_shuffle_epi32(abcd, 0x1B),
    );
    state[4] = _mm_extract_epi32::<3>(e) as u32;
}
