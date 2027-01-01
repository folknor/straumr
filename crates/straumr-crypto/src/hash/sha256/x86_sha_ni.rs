//! SHA256 compression with x86_sha_ni.
#![allow(
    clippy::cast_possible_wrap,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]
#![allow(
    clippy::cast_sign_loss,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]
use crate::hash::sha256::K256;

use crate::cpu;
use core::arch::x86_64::*;

cpu::entry! { ShaNi => @COMPRESS256_BLOCKS
    /// SHA-256 compression of the whole 64-byte blocks of `data`. The
    /// kernel loads the hash state into registers once and keeps it there
    /// across every block, so one call over many blocks avoids the
    /// spill, reload and dispatch that repeated one-block calls incur.
    pub(in crate::hash) fn compress256_blocks(state: &mut [u32; 8], data: &[[u8; 64]]) = compress256;
}
/// The round constants, a vector's worth at a time.
const K: &[[u32; 4]] = K256.as_chunks::<4>().0;

/// SHA-NI multi-block compression. The state is loaded into the ABEF / CDGH
/// register layout once and kept there across every 64-byte block (only the
/// per-block Davies-Meyer feed-forward touches it), so an N-block call pays
/// the state load/store exactly once instead of N times. Each block runs the
/// standard 16-group `sha256rnds2` / `sha256msg1` / `sha256msg2` sequence as
/// straight-line code: the four message vectors are named registers rotated
/// through the macro arguments, so nothing in the schedule goes through a
/// stack-resident array or a `g % 4` index.
#[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
fn compress256(state: &mut [u32; 8], data: &[[u8; 64]]) {
    // Per-32-bit-word byte-reverse mask (block words are big-endian).
    let mask = _mm_set_epi64x(
        0x0c0d_0e0f_0809_0a0bu64 as i64,
        0x0405_0607_0001_0203u64 as i64,
    );

    // Load and rearrange the state into the SHA-NI ABEF / CDGH layout
    // once; it stays resident in `state0` / `state1` across all blocks.
    let tmp0 = cpu::from_array(&state.as_chunks::<4>().0[0]); // a b c d
    let s1_0 = cpu::from_array(&state.as_chunks::<4>().0[1]); // e f g h
    let tmp = _mm_shuffle_epi32(tmp0, 0xB1); // c d a b
    let s1 = _mm_shuffle_epi32(s1_0, 0x1B); // h g f e
    let mut state0 = _mm_alignr_epi8(tmp, s1, 8); // ABEF
    let mut state1 = _mm_blend_epi16(s1, tmp, 0xF0); // CDGH
    for block in data {
        let words = block.as_chunks::<16>().0;
        let abef_save = state0;
        let cdgh_save = state1;

        // Load the four message vectors (16 bytes each), byte-reversed.
        let mut m0 = _mm_shuffle_epi8(cpu::from_array(&words[0]), mask);
        let mut m1 = _mm_shuffle_epi8(cpu::from_array(&words[1]), mask);
        let mut m2 = _mm_shuffle_epi8(cpu::from_array(&words[2]), mask);
        let mut m3 = _mm_shuffle_epi8(cpu::from_array(&words[3]), mask);

        // Four rounds under `K[k..k + 4]` with message vector `$mi`
        // (round constants line up with the message lanes). Returns the
        // low-half round key for the second `rnds2`.
        macro_rules! rnds4 {
            ($mi:ident, $k:expr) => {{
                let msg = _mm_add_epi32($mi, cpu::from_array(&K[$k / 4]));
                state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
                msg
            }};
        }
        // The `sha256msg2` half of the schedule, between the two
        // `rnds2`s: finishes the words of the next group (`$mi1`).
        macro_rules! msg2 {
            ($mi:ident, $mi1:ident, $mi3:ident) => {{
                let tmp = _mm_alignr_epi8($mi, $mi3, 4);
                $mi1 = _mm_add_epi32($mi1, tmp);
                $mi1 = _mm_sha256msg2_epu32($mi1, $mi);
            }};
        }
        macro_rules! rnds4_hi {
            ($msg:ident) => {{
                let msg = _mm_shuffle_epi32($msg, 0x0E);
                state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
            }};
        }
        // The `sha256msg1` half: starts the words three groups ahead
        // (`$mi3`).
        macro_rules! msg1 {
            ($mi:ident, $mi3:ident) => {
                $mi3 = _mm_sha256msg1_epu32($mi3, $mi);
            };
        }
        // Group `g` uses `m[g % 4]`; `msg2` runs for groups 3..=14 and
        // `msg1` for groups 1..=12, exactly as the loop form did.
        let t = rnds4!(m0, 0);
        rnds4_hi!(t);
        let t = rnds4!(m1, 4);
        rnds4_hi!(t);
        msg1!(m1, m0);
        let t = rnds4!(m2, 8);
        rnds4_hi!(t);
        msg1!(m2, m1);
        let t = rnds4!(m3, 12);
        msg2!(m3, m0, m2);
        rnds4_hi!(t);
        msg1!(m3, m2);
        let t = rnds4!(m0, 16);
        msg2!(m0, m1, m3);
        rnds4_hi!(t);
        msg1!(m0, m3);
        let t = rnds4!(m1, 20);
        msg2!(m1, m2, m0);
        rnds4_hi!(t);
        msg1!(m1, m0);
        let t = rnds4!(m2, 24);
        msg2!(m2, m3, m1);
        rnds4_hi!(t);
        msg1!(m2, m1);
        let t = rnds4!(m3, 28);
        msg2!(m3, m0, m2);
        rnds4_hi!(t);
        msg1!(m3, m2);
        let t = rnds4!(m0, 32);
        msg2!(m0, m1, m3);
        rnds4_hi!(t);
        msg1!(m0, m3);
        let t = rnds4!(m1, 36);
        msg2!(m1, m2, m0);
        rnds4_hi!(t);
        msg1!(m1, m0);
        let t = rnds4!(m2, 40);
        msg2!(m2, m3, m1);
        rnds4_hi!(t);
        msg1!(m2, m1);
        let t = rnds4!(m3, 44);
        msg2!(m3, m0, m2);
        rnds4_hi!(t);
        msg1!(m3, m2);
        let t = rnds4!(m0, 48);
        msg2!(m0, m1, m3);
        rnds4_hi!(t);
        msg1!(m0, m3);
        let t = rnds4!(m1, 52);
        msg2!(m1, m2, m0);
        rnds4_hi!(t);
        let t = rnds4!(m2, 56);
        msg2!(m2, m3, m1);
        rnds4_hi!(t);
        let t = rnds4!(m3, 60);
        rnds4_hi!(t);

        state0 = _mm_add_epi32(state0, abef_save);
        state1 = _mm_add_epi32(state1, cdgh_save);
    }

    // Un-shuffle ABEF / CDGH back to a..h and store once.
    let tmp = _mm_shuffle_epi32(state0, 0x1B); // FEBA
    let s1 = _mm_shuffle_epi32(state1, 0xB1); // DCHG
    let out0 = _mm_blend_epi16(tmp, s1, 0xF0); // DCBA
    let out1 = _mm_alignr_epi8(s1, tmp, 8); // HGFE
    cpu::to_array(&mut state.as_chunks_mut::<4>().0[0], out0);
    cpu::to_array(&mut state.as_chunks_mut::<4>().0[1], out1);
}
