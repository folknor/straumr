//! x86_64 SHA-512 in 128-bit vectors, for CPUs without AVX2 and for one-block
//! calls on those with it: one block at a time, two schedule words per
//! `__m128i`, beside scalar rounds.
//!
//! `K + W` goes to an 80-word stack buffer, 16 rounds ahead of the rounds that
//! read it. Within a block every slot `t` is stored exactly once and before
//! round `t` reads it: slots 0..16 before the first round, then each 16-round
//! pass over `r` stores slots `r + 16 .. r + 24` before rounds `r .. r + 8`
//! and `r + 24 .. r + 32` before rounds `r + 8 .. r + 16`, and the last 16
//! rounds only read.
//!
//! AVX only: an SSSE3 build measured no faster than the portable path, and one
//! with BMI1/2 no faster than this. The rounds are [`round_x86`]: given
//! [`round_portable`], LLVM building for an AVX-512 CPU vectorises the rounds
//! themselves, moving words between register files every round. No
//! data-dependent branches or memory indices: constant-time like the portable
//! path, which it matches word for word (pinned by tests).
use super::{K512, rotr, rounds8};
use crate::cpu;
use core::arch::x86_64::*;

cpu::entry! { Avx => @SHA512_XMM_COMPRESS_BLOCKS_AVX
    /// Compresses the whole 128-byte blocks of `data` into `state`.
    pub(super) fn compress_blocks_avx(state: &mut [u64; 8], data: &[[u8; 128]]) = compress;
}

/// `(K[t], K[t + 1])`.
#[inline]
#[target_feature(enable = "avx")]
fn k2(t: usize) -> __m128i {
    let k = &K512.as_chunks::<2>().0[t / 2];
    cpu::from_array(k)
}

#[inline]
#[target_feature(enable = "avx")]
fn ror<const R: i32, const L: i32>(x: __m128i) -> __m128i {
    _mm_or_si128(_mm_srli_epi64::<R>(x), _mm_slli_epi64::<L>(x))
}

/// `(W[t+16], W[t+17])` from the window `x0 = (W[t], W[t+1])`, ...,
/// `x7 = (W[t+14], W[t+15])`:
/// `W[t+16+j] = σ1(W[t+14+j]) + W[t+9+j] + σ0(W[t+1+j]) + W[t+j]`.
#[inline]
#[target_feature(enable = "avx")]
fn schedule(x0: __m128i, x1: __m128i, x4: __m128i, x5: __m128i, x7: __m128i) -> __m128i {
    // Rotate each 64-bit word right by one byte.
    let rot8 = _mm_setr_epi8(1, 2, 3, 4, 5, 6, 7, 0, 9, 10, 11, 12, 13, 14, 15, 8);
    let w1 = _mm_alignr_epi8::<8>(x1, x0);
    let w9 = _mm_alignr_epi8::<8>(x5, x4);
    // σ0(x) = ror1 ^ ror8 ^ shr7; the byte rotation is one shuffle.
    let s0 = _mm_xor_si128(
        _mm_xor_si128(ror::<1, 63>(w1), _mm_shuffle_epi8(w1, rot8)),
        _mm_srli_epi64::<7>(w1),
    );
    // σ1(x) = ror19 ^ ror61 ^ shr6.
    let s1 = _mm_xor_si128(
        _mm_xor_si128(ror::<19, 45>(x7), ror::<61, 3>(x7)),
        _mm_srli_epi64::<6>(x7),
    );
    _mm_add_epi64(_mm_add_epi64(x0, w9), _mm_add_epi64(s0, s1))
}

#[target_feature(enable = "avx")]
fn compress(state: &mut [u64; 8], data: &[[u8; 128]]) {
    // Byte-reverse each 64-bit word (big-endian load).
    let bswap = _mm_setr_epi8(7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8);
    let mut wk = cpu::WordBuffer::<__m128i, 40>::zeroed();
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    for block in data {
        let mut x = [_mm_setzero_si128(); 8];
        let words = block.as_chunks::<16>().0;
        for (i, xi) in x.iter_mut().enumerate() {
            *xi = _mm_shuffle_epi8(cpu::from_array(&words[i]), bswap);
            wk.put(i, _mm_add_epi64(*xi, k2(2 * i)));
        }
        let (a0, b0, c0, d0, e0, f0, g0, h0) = (a, b, c, d, e, f, g, h);
        for r in (0..64).step_by(16) {
            macro_rules! step {
                ($i:literal) => {{
                    let t = r + 16 + 2 * $i;
                    x[$i] = schedule(
                        x[$i],
                        x[($i + 1) % 8],
                        x[($i + 4) % 8],
                        x[($i + 5) % 8],
                        x[($i + 7) % 8],
                    );
                    wk.put(t / 2, _mm_add_epi64(x[$i], k2(t)));
                }};
            }
            step!(0);
            step!(1);
            step!(2);
            step!(3);
            rounds8!(
                round_x86,
                [a, b, c, d, e, f, g, h],
                |t| wk.word::<u64>(t),
                r
            );
            step!(4);
            step!(5);
            step!(6);
            step!(7);
            rounds8!(
                round_x86,
                [a, b, c, d, e, f, g, h],
                |t| wk.word::<u64>(t),
                r + 8
            );
        }
        rounds8!(
            round_x86,
            [a, b, c, d, e, f, g, h],
            |t| wk.word::<u64>(t),
            64
        );
        rounds8!(
            round_x86,
            [a, b, c, d, e, f, g, h],
            |t| wk.word::<u64>(t),
            72
        );
        a = a.wrapping_add(a0);
        b = b.wrapping_add(b0);
        c = c.wrapping_add(c0);
        d = d.wrapping_add(d0);
        e = e.wrapping_add(e0);
        f = f.wrapping_add(f0);
        g = g.wrapping_add(g0);
        h = h.wrapping_add(h0);
    }
    *state = [a, b, c, d, e, f, g, h];
    // The buffer holds message-derived words (key material under
    // HMAC). As in the 256-bit kernels, the schedule vectors in `x`,
    // register copies and compiler spills are not covered.
}
