//! x86_64 SHA-512: vectorised message schedule, BMI2 (`rorx`) scalar rounds.
//!
//! Blocks go two at a time. Each `__m256i` holds two consecutive
//! schedule words of the first block in its low 128-bit lane and the same two
//! words of the second block in the high lane, so one vector step extends both
//! schedules by two words (`σ1` needs `W[t-2]`, which is never one of the two
//! words being computed). `K + W` for both blocks goes to a stack buffer. The
//! first block's scalar rounds run interleaved with the vector schedule (which
//! they do not depend on, so the two overlap in the out-of-order core); the
//! second block's rounds then just read the buffer. An odd last block is
//! loaded into both lanes and only its first-lane rounds are run.
//!
// purecrypto credits the two-block lane layout to OpenSSL. Comparing
// crypto/sha/asm/sha512-x86_64.pl at 4cb31128b5790819dfeea2739fbde265f71a10a2,
// the shared part is the layout. OpenSSL interleaves generated instructions
// with scalar rounds on a moving stack. This Rust kernel indexes a fixed
// schedule buffer and expresses the rounds separately with intrinsics.
//! Two builds of the same kernel: AVX2 (`σ` rotations as shift pairs) and
//! AVX-512VL (`vprorq` rotations and a three-way `vpternlogq` XOR, still on
//! 256-bit vectors). The shorter schedule is worth about 18% on Zen 5.
//!
//! No data-dependent branches or memory indices: constant-time like the
//! portable path, which it matches word for word (pinned by tests).
use super::{K512, rotr, rounds8};
use crate::cpu;
use core::arch::x86_64::*;

cpu::entry! { Avx2Bmi => @SHA512_X86_COMPRESS_BLOCKS_AVX2
    /// The AVX2 build of the kernel, over whole 128-byte blocks.
    pub(super) fn compress_blocks_avx2(state: &mut [u64; 8], data: &[[u8; 128]]) = blocks_avx2;
}
cpu::entry! { Avx512VlBmi => @SHA512_X86_COMPRESS_BLOCKS_AVX512
    /// The AVX-512VL build of the kernel, over whole 128-byte blocks.
    pub(super) fn compress_blocks_avx512(state: &mut [u64; 8], data: &[[u8; 128]]) = blocks_avx512;
}

/// Index into the `K + W` buffer of round `t` of block `blk` (0 or 1):
/// vector `t / 2`, lane `blk`, word `t % 2`.
#[inline(always)]
const fn idx(t: usize, blk: usize) -> usize {
    (t / 2) * 4 + blk * 2 + (t & 1)
}

/// `(K[t], K[t + 1])` in both 128-bit lanes.
#[inline]
#[target_feature(enable = "avx2")]
fn k2(t: usize) -> __m256i {
    let k = &K512.as_chunks::<2>().0[t / 2];
    _mm256_broadcastsi128_si256(cpu::from_array(k))
}

/// 64-bit right rotation in each lane (AVX2 has no `vprorq`).
#[inline]
#[target_feature(enable = "avx2")]
fn ror<const R: i32, const L: i32>(x: __m256i) -> __m256i {
    _mm256_or_si256(_mm256_srli_epi64::<R>(x), _mm256_slli_epi64::<L>(x))
}

/// The next two schedule words of both blocks, from the window
/// `x0 = (W[t], W[t+1])`, ..., `x7 = (W[t+14], W[t+15])`:
/// `W[t+16+j] = σ1(W[t+14+j]) + W[t+9+j] + σ0(W[t+1+j]) + W[t+j]`.
#[inline]
#[target_feature(enable = "avx2")]
fn schedule_avx2(x0: __m256i, x1: __m256i, x4: __m256i, x5: __m256i, x7: __m256i) -> __m256i {
    // Rotate each 64-bit word right by one byte.
    let rot8 = _mm256_setr_epi8(
        1, 2, 3, 4, 5, 6, 7, 0, 9, 10, 11, 12, 13, 14, 15, 8, 1, 2, 3, 4, 5, 6, 7, 0, 9, 10, 11,
        12, 13, 14, 15, 8,
    );
    // (W[t+1], W[t+2]) and (W[t+9], W[t+10]); `vpalignr` works within
    // each 128-bit lane, i.e. within each block.
    let w1 = _mm256_alignr_epi8::<8>(x1, x0);
    let w9 = _mm256_alignr_epi8::<8>(x5, x4);
    // σ0(x) = ror1 ^ ror8 ^ shr7; the byte rotation is one shuffle.
    let s0 = _mm256_xor_si256(
        _mm256_xor_si256(ror::<1, 63>(w1), _mm256_shuffle_epi8(w1, rot8)),
        _mm256_srli_epi64::<7>(w1),
    );
    // σ1(x) = ror19 ^ ror61 ^ shr6.
    let s1 = _mm256_xor_si256(
        _mm256_xor_si256(ror::<19, 45>(x7), ror::<61, 3>(x7)),
        _mm256_srli_epi64::<6>(x7),
    );
    _mm256_add_epi64(_mm256_add_epi64(x0, w9), _mm256_add_epi64(s0, s1))
}

/// [`schedule_avx2`] with AVX-512VL rotations and three-way XORs.
#[inline]
#[target_feature(enable = "avx2,avx512f,avx512vl")]
fn schedule_avx512(x0: __m256i, x1: __m256i, x4: __m256i, x5: __m256i, x7: __m256i) -> __m256i {
    let w1 = _mm256_alignr_epi8::<8>(x1, x0);
    let w9 = _mm256_alignr_epi8::<8>(x5, x4);
    // 0x96: a ^ b ^ c.
    let s0 = _mm256_ternarylogic_epi64::<0x96>(
        _mm256_ror_epi64::<1>(w1),
        _mm256_ror_epi64::<8>(w1),
        _mm256_srli_epi64::<7>(w1),
    );
    let s1 = _mm256_ternarylogic_epi64::<0x96>(
        _mm256_ror_epi64::<19>(x7),
        _mm256_ror_epi64::<61>(x7),
        _mm256_srli_epi64::<6>(x7),
    );
    _mm256_add_epi64(_mm256_add_epi64(x0, w9), _mm256_add_epi64(s0, s1))
}

/// Defines one build of the kernel: `$name` compresses `data` (a whole
/// number of 128-byte blocks) into `state`, with `$features` enabled and
/// `$schedule` extending the message schedule.
macro_rules! kernel {
    ($(#[$doc:meta])* $name:ident, $features:literal, $schedule:ident) => {
        $(#[$doc])*
        #[target_feature(enable = $features)]
        fn $name(state: &mut [u64; 8], data: &[[u8; 128]]) {
            // Byte-reverse each 64-bit word (big-endian load).
            let bswap = _mm256_setr_epi8(
                7, 6, 5, 4, 3, 2, 1, 0, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0,
                15, 14, 13, 12, 11, 10, 9, 8,
            );
            // K + W for rounds 0..80 of both blocks, laid out as `idx` says.
            let mut wk = cpu::WordBuffer::<__m256i, 40>::zeroed();
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

            let mut blocks = data.iter();
            while let Some(first) = blocks.next() {
                let second = blocks.next();
                let two = second.is_some();
                let other = second.unwrap_or(first);

                let mut x = [_mm256_setzero_si256(); 8];
                let pairs = first
                    .as_chunks::<16>()
                    .0
                    .iter()
                    .zip(other.as_chunks::<16>().0);
                for (i, (xi, (lo, hi))) in x.iter_mut().zip(pairs).enumerate() {
                    let v = _mm256_inserti128_si256::<1>(
                        _mm256_castsi128_si256(cpu::from_array(lo)),
                        cpu::from_array(hi),
                    );
                    *xi = _mm256_shuffle_epi8(v, bswap);
                    wk.put(i, _mm256_add_epi64(*xi, k2(2 * i)));
                }

                let (a0, b0, c0, d0, e0, f0, g0, h0) = (a, b, c, d, e, f, g, h);
                // Rounds 0..64 of the first block; meanwhile extend the
                // schedule by 16 words per 16 rounds (vectors 8..40).
                for r in (0..64).step_by(16) {
                    macro_rules! step {
                        ($i:literal) => {{
                            let v = r / 2 + $i + 8;
                            x[$i] = $schedule(
                                x[$i],
                                x[($i + 1) % 8],
                                x[($i + 4) % 8],
                                x[($i + 5) % 8],
                                x[($i + 7) % 8],
                            );
                            wk.put(v, _mm256_add_epi64(x[$i], k2(2 * v)));

                        }};
                    }
                    step!(0);
                    step!(1);
                    step!(2);
                    step!(3);
                    rounds8!(round_x86, [a, b, c, d, e, f, g, h], |t| wk.word::<u64>(idx(t, 0)), r);
                    step!(4);
                    step!(5);
                    step!(6);
                    step!(7);
                    rounds8!(round_x86, [a, b, c, d, e, f, g, h], |t| wk.word::<u64>(idx(t, 0)), r + 8);
                }
                rounds8!(round_x86, [a, b, c, d, e, f, g, h], |t| wk.word::<u64>(idx(t, 0)), 64);
                rounds8!(round_x86, [a, b, c, d, e, f, g, h], |t| wk.word::<u64>(idx(t, 0)), 72);
                a = a.wrapping_add(a0);
                b = b.wrapping_add(b0);
                c = c.wrapping_add(c0);
                d = d.wrapping_add(d0);
                e = e.wrapping_add(e0);
                f = f.wrapping_add(f0);
                g = g.wrapping_add(g0);
                h = h.wrapping_add(h0);

                if two {
                    let (a0, b0, c0, d0, e0, f0, g0, h0) = (a, b, c, d, e, f, g, h);
                    for r in (0..80).step_by(8) {
                        rounds8!(round_x86, [a, b, c, d, e, f, g, h], |t| wk.word::<u64>(idx(t, 1)), r);
                    }
                    a = a.wrapping_add(a0);
                    b = b.wrapping_add(b0);
                    c = c.wrapping_add(c0);
                    d = d.wrapping_add(d0);
                    e = e.wrapping_add(e0);
                    f = f.wrapping_add(f0);
                    g = g.wrapping_add(g0);
                    h = h.wrapping_add(h0);
                }
            }
            *state = [a, b, c, d, e, f, g, h];
            // WordBuffer wipes the schedule on drop. Live register copies
            // and compiler spills remain outside that guarantee.
        }
    };
}

kernel!(
    /// AVX2 build of the kernel.
    blocks_avx2,
    "avx2,bmi1,bmi2",
    schedule_avx2
);
kernel!(
    /// AVX-512VL build of the kernel.
    blocks_avx512,
    "avx2,avx512f,avx512vl,bmi1,bmi2",
    schedule_avx512
);
