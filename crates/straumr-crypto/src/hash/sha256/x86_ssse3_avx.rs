//! x86_64 SHA-256 for CPUs without SHA-NI: the message schedule in `__m128i`,
//! four words at a time, beside scalar rounds.
//!
//! `K + W` goes to a 64-word stack buffer, 16 rounds ahead of the rounds that
//! read it. Within a block every slot `t` is stored exactly once and before
//! round `t` reads it: slots 0..16 before the first round, then each 16-round
//! pass over `r` stores slots `r + 16 .. r + 24` before rounds `r .. r + 8`
//! and `r + 24 .. r + 32` before rounds `r + 8 .. r + 16`, and the last 16
//! rounds only read.
//!
//! One body, two entry points: `ssse3` and `avx` (the same instructions in VEX
//! three-operand form). A third with BMI1/2 (`rorx` and `andn` in the rounds)
//! measured no faster than `avx`.
//!
//! No data-dependent branches or memory indices: constant-time like the
//! portable path, which it matches word for word (pinned by tests).
use super::{K256, rotr, rounds8};
use crate::cpu::{self, Avx, Ssse3};
use core::arch::x86_64::__m128i;

cpu::entry! { Ssse3 => @SHA256_XMM_COMPRESS_BLOCKS_SSSE3
    /// The kernel in the two-operand encoding.
    pub(super) fn compress_blocks_ssse3(state: &mut [u32; 8], data: &[[u8; 64]]) => body;
}
cpu::entry! { Avx => @SHA256_XMM_COMPRESS_BLOCKS_AVX
    /// The kernel in the three-operand encoding.
    pub(super) fn compress_blocks_avx(state: &mut [u32; 8], data: &[[u8; 64]]) => body_avx;
}

#[inline(always)]
fn body_avx(isa: Avx, state: &mut [u32; 8], data: &[[u8; 64]]) {
    body(*isa, state, data);
}

/// `(K[t], .., K[t + 3])`.
#[inline(always)]
fn k4(t: usize) -> __m128i {
    let k = &K256.as_chunks::<4>().0[t / 4];
    cpu::from_array(k)
}

/// `σ1` of the two words of `x` that `DUP` doubles up into the two halves
/// of the 64-bit lanes. A 64-bit shift of a doubled word leaves its 32-bit
/// rotation in the low half; the high halves are garbage for the caller's
/// shuffle to drop.
#[inline(always)]
fn sigma1<const DUP: i32>(isa: Ssse3, x: __m128i) -> __m128i {
    let d = isa._mm_shuffle_epi32::<DUP>(x);
    isa._mm_xor_si128(
        isa._mm_xor_si128(isa._mm_srli_epi64::<17>(d), isa._mm_srli_epi64::<19>(d)),
        isa._mm_srli_epi32::<10>(d),
    )
}

/// `W[t+16 .. t+20]` from the window `x0 = W[t .. t+4]`, ...,
/// `x3 = W[t+12 .. t+16]`:
/// `W[t+16+j] = σ1(W[t+14+j]) + W[t+9+j] + σ0(W[t+1+j]) + W[t+j]`.
/// The upper two words need `σ1` of the lower two, so `σ1` is added in two
/// steps.
#[inline(always)]
fn schedule(isa: Ssse3, x0: __m128i, x1: __m128i, x2: __m128i, x3: __m128i) -> __m128i {
    // The low half of each 64-bit lane, packed into words 0 and 1, or
    // into words 2 and 3; the other two words zero.
    let to_low = isa._mm_setr_epi8(0, 1, 2, 3, 8, 9, 10, 11, -1, -1, -1, -1, -1, -1, -1, -1);
    let to_high = isa._mm_setr_epi8(-1, -1, -1, -1, -1, -1, -1, -1, 0, 1, 2, 3, 8, 9, 10, 11);
    let w1 = isa._mm_alignr_epi8::<4>(x1, x0);
    let w9 = isa._mm_alignr_epi8::<4>(x3, x2);
    // σ0(x) = ror7 ^ ror18 ^ shr3.
    let ror7 = isa._mm_or_si128(isa._mm_srli_epi32::<7>(w1), isa._mm_slli_epi32::<25>(w1));
    let ror18 = isa._mm_or_si128(isa._mm_srli_epi32::<18>(w1), isa._mm_slli_epi32::<14>(w1));
    let s0 = isa._mm_xor_si128(isa._mm_xor_si128(ror7, ror18), isa._mm_srli_epi32::<3>(w1));
    let sum = isa._mm_add_epi32(isa._mm_add_epi32(x0, w9), s0);
    // Words 2 and 3 of `x3` are W[t+14] and W[t+15].
    let low = isa._mm_add_epi32(
        sum,
        isa._mm_shuffle_epi8(sigma1::<0b11_11_10_10>(isa, x3), to_low),
    );
    // Words 0 and 1 of `low` are the finished W[t+16] and W[t+17].
    isa._mm_add_epi32(
        low,
        isa._mm_shuffle_epi8(sigma1::<0b01_01_00_00>(isa, low), to_high),
    )
}

/// Inlined into each entry point, so it is compiled with that entry's
/// features (at least SSSE3).
#[inline(always)]
fn body(isa: Ssse3, state: &mut [u32; 8], data: &[[u8; 64]]) {
    // Byte-reverse each 32-bit word (big-endian load).
    let bswap = isa._mm_setr_epi8(3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12);
    let mut wk = cpu::WordBuffer::<__m128i, 16>::zeroed();
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    for block in data {
        let mut x = [isa._mm_setzero_si128(); 4];
        for (i, (xi, words)) in x.iter_mut().zip(block.as_chunks::<16>().0).enumerate() {
            *xi = isa._mm_shuffle_epi8(cpu::from_array(words), bswap);
            wk.put(i, isa._mm_add_epi32(*xi, k4(4 * i)));
        }
        let (a0, b0, c0, d0, e0, f0, g0, h0) = (a, b, c, d, e, f, g, h);
        for r in (0..48).step_by(16) {
            macro_rules! step {
                ($i:literal) => {{
                    let t = r + 16 + 4 * $i;
                    x[$i] = schedule(
                        isa,
                        x[$i],
                        x[($i + 1) % 4],
                        x[($i + 2) % 4],
                        x[($i + 3) % 4],
                    );
                    wk.put(t / 4, isa._mm_add_epi32(x[$i], k4(t)));
                }};
            }
            step!(0);
            step!(1);
            rounds8!(round, [a, b, c, d, e, f, g, h], |t| wk.word::<u32>(t), r);
            step!(2);
            step!(3);
            rounds8!(
                round,
                [a, b, c, d, e, f, g, h],
                |t| wk.word::<u32>(t),
                r + 8
            );
        }
        rounds8!(round, [a, b, c, d, e, f, g, h], |t| wk.word::<u32>(t), 48);
        rounds8!(round, [a, b, c, d, e, f, g, h], |t| wk.word::<u32>(t), 56);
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
    // HMAC). The four live schedule vectors in `x` count as register
    // copies, which with compiler spills are not covered: wiping
    // them would force them into memory.
}
