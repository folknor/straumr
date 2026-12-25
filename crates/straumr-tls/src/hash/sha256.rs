//! SHA-256 (FIPS 180-4), built on a shared 32-bit SHA-2 core.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

use super::Digest;
use super::block::{Compress, MdBuffer};
use super::rounds::rounds8;
use crate::zeroize::Zeroize;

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

#[derive(Clone)]
struct Sha256Compression;

impl Compress<64> for Sha256Compression {
    type State = [u32; 8];

    const LENGTH_BYTES: usize = 8;

    fn block(state: &mut Self::State, block: &[u8; 64]) {
        compress256_blocks(state, block);
    }

    fn blocks(state: &mut Self::State, data: &[u8]) {
        compress256_blocks(state, data);
    }

    fn output(state: &Self::State, out: &mut [u8]) {
        for (chunk, word) in out.chunks_mut(4).zip(state) {
            chunk.copy_from_slice(&word.to_be_bytes()[..chunk.len()]);
        }
    }
}

/// `u32` right-rotation as an explicit shift-or rather than
/// [`u32::rotate_right`]. In debug builds `rotate_right` lowers to a real
/// (non-inlined) `core::intrinsics::rotate_right` call, and SHA-256 issues ~440
/// of them per 64-byte block, so in hash-heavy debug runs the intrinsic call
/// dominates. The shift-or inlines in debug; release codegen is identical.
// Intentionally NOT `x.rotate_right(n)`: that lowers to a non-inlined
// `core::intrinsics::rotate_right` call in debug builds (the whole point here).
#[inline(always)]
#[allow(
    clippy::manual_rotate,
    reason = "inline the shift pair in debug builds"
)]
const fn rotr(x: u32, n: u32) -> u32 {
    (x >> n) | (x << (32 - n))
}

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

/// The SHA-256 backends, best first, each with the proof that it can run.
#[derive(Clone, Copy)]
enum Backend {
    /// SHA-NI on x86_64, the `sha2` extension on aarch64.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    Hardware(super::sha_hw::ShaIsa),
    #[cfg(target_arch = "x86_64")]
    Avx(crate::cpu::Avx),
    #[cfg(target_arch = "x86_64")]
    Ssse3(crate::cpu::Ssse3),
    Portable,
}

/// The best backend available. The order is the same for one block and for
/// many.
#[inline]
fn backend() -> Backend {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if let Some(isa) = super::sha_hw::ShaIsa::get() {
        return Backend::Hardware(isa);
    }
    #[cfg(target_arch = "x86_64")]
    if let Some(isa) = crate::cpu::Avx::get() {
        return Backend::Avx(isa);
    } else if let Some(isa) = crate::cpu::Ssse3::get() {
        return Backend::Ssse3(isa);
    }
    Backend::Portable
}

/// The kernel [`compress256_blocks`] picks under the active CPU profile.
#[cfg(straumr_bench)]
pub(super) fn bench_kernel() -> &'static str {
    match backend() {
        #[cfg(target_arch = "x86_64")]
        Backend::Hardware(_) => "sha-ni",
        #[cfg(target_arch = "aarch64")]
        Backend::Hardware(_) => "armv8-sha2",
        #[cfg(target_arch = "x86_64")]
        Backend::Avx(_) => "avx",
        #[cfg(target_arch = "x86_64")]
        Backend::Ssse3(_) => "ssse3",
        Backend::Portable => "scalar",
    }
}

/// Compresses `data` (a whole number of 64-byte blocks) into the state.
///
/// Dispatches the entire run to one backend, which keeps the state in
/// registers across blocks: the SHA-256 extension (SHA-NI on x86_64, `sha2`
/// on aarch64), an x86_64 kernel with a vector message schedule, or the
/// portable path. All produce identical state and are constant-time.
#[inline]
fn compress256_blocks(h: &mut [u32; 8], data: &[u8]) {
    assert!(data.len().is_multiple_of(64));
    match backend() {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        Backend::Hardware(isa) => super::sha_hw::compress256_blocks(isa, h, data),
        #[cfg(target_arch = "x86_64")]
        Backend::Avx(isa) => xmm::compress_blocks_avx(isa, h, data),
        #[cfg(target_arch = "x86_64")]
        Backend::Ssse3(isa) => xmm::compress_blocks_ssse3(isa, h, data),
        Backend::Portable => compress256_soft_blocks(h, data),
    }
}

/// Portable software SHA-256 compression of whole 64-byte blocks (the
/// constant-time fallback): fully unrolled rounds on rotating variable names,
/// with the message schedule kept in a 16-word ring computed just ahead of its
/// use. The ring holds message words (key material under HMAC) and is wiped
/// once per call; register copies and compiler spills are not covered.
fn compress256_soft_blocks(state: &mut [u32; 8], data: &[u8]) {
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    let mut w = [0u32; 16];
    for block in data.as_chunks::<64>().0 {
        for (word, chunk) in w.iter_mut().zip(block.as_chunks::<4>().0) {
            *word = u32::from_be_bytes(*chunk);
        }
        let (a0, b0, c0, d0, e0, f0, g0, h0) = (a, b, c, d, e, f, g, h);

        let kw = |t: usize| K256[t].wrapping_add(w[t]);
        rounds8!(round, [a, b, c, d, e, f, g, h], kw, 0);
        rounds8!(round, [a, b, c, d, e, f, g, h], kw, 8);
        for t in (16..64).step_by(16) {
            // Replaces `w[j]` (= W[t + j - 16]) with W[t + j] and returns
            // K[t + j] + W[t + j].
            let mut next = |j: usize| {
                let w15 = w[(j + 1) % 16];
                let w2 = w[(j + 14) % 16];
                let s0 = rotr(w15, 7) ^ rotr(w15, 18) ^ (w15 >> 3);
                let s1 = rotr(w2, 17) ^ rotr(w2, 19) ^ (w2 >> 10);
                w[j] = w[j]
                    .wrapping_add(s0)
                    .wrapping_add(w[(j + 9) % 16])
                    .wrapping_add(s1);
                K256[t + j].wrapping_add(w[j])
            };
            rounds8!(round, [a, b, c, d, e, f, g, h], next, 0);
            rounds8!(round, [a, b, c, d, e, f, g, h], next, 8);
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
    *state = [a, b, c, d, e, f, g, h];
    w.zeroize();
}

/// x86_64 SHA-256 for CPUs without SHA-NI: the message schedule in `__m128i`,
/// four words at a time, beside scalar rounds.
///
/// `K + W` goes to a 64-word stack buffer, 16 rounds ahead of the rounds that
/// read it. Within a block every slot `t` is stored exactly once and before
/// round `t` reads it: slots 0..16 before the first round, then each 16-round
/// pass over `r` stores slots `r + 16 .. r + 24` before rounds `r .. r + 8`
/// and `r + 24 .. r + 32` before rounds `r + 8 .. r + 16`, and the last 16
/// rounds only read.
///
/// One body, two entry points: `ssse3` and `avx` (the same instructions in VEX
/// three-operand form). A third with BMI1/2 (`rorx` and `andn` in the rounds)
/// measured no faster than `avx`.
///
/// No data-dependent branches or memory indices: constant-time like the
/// portable path, which it matches word for word (pinned by tests).
#[cfg(target_arch = "x86_64")]
mod xmm {
    use super::{K256, rotr, rounds8};
    use crate::cpu::{self, Avx, Ssse3};
    use core::arch::x86_64::__m128i;

    cpu::entry! { Ssse3 =>
        /// The kernel in the two-operand encoding.
        pub(super) fn compress_blocks_ssse3(state: &mut [u32; 8], data: &[u8]) => body;
    }
    cpu::entry! { Avx =>
        /// The kernel in the three-operand encoding.
        pub(super) fn compress_blocks_avx(state: &mut [u32; 8], data: &[u8]) => body_avx;
    }

    #[inline(always)]
    fn body_avx(isa: Avx, state: &mut [u32; 8], data: &[u8]) {
        body(*isa, state, data);
    }

    /// `(K[t], .., K[t + 3])`.
    #[inline(always)]
    fn k4(t: usize) -> __m128i {
        let k: &[u32; 4] = K256[t..t + 4].try_into().unwrap();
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
    fn body(isa: Ssse3, state: &mut [u32; 8], data: &[u8]) {
        // Byte-reverse each 32-bit word (big-endian load).
        let bswap = isa._mm_setr_epi8(3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12);
        let mut wk = cpu::WordBuffer::<__m128i, 16>::zeroed();
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

        for block in data.as_chunks::<64>().0 {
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
        wk.wipe();
    }
}

/// The SHA-256 hash function.
#[derive(Clone)]
pub struct Sha256 {
    state: MdBuffer<64, Sha256Compression>,
}

impl Digest for Sha256 {
    type Output = [u8; 32];
    type Block = [u8; 64];
    const OUTPUT_LEN: usize = 32;
    const BLOCK_LEN: usize = 64;

    #[inline]
    fn new() -> Self {
        Sha256 {
            state: MdBuffer::new(H256),
        }
    }

    #[inline]
    fn zeroed_block() -> [u8; 64] {
        [0u8; 64]
    }

    #[inline]
    fn zeroed_output() -> [u8; 32] {
        [0u8; 32]
    }

    #[inline]
    fn update(&mut self, data: &[u8]) {
        self.state.update(data);
    }

    #[inline]
    fn hmac_iterate(
        inner: &Self,
        outer: &Self,
        u: &mut [u8; 32],
        acc: &mut [u8; 32],
        rounds: u32,
    ) -> bool {
        inner.state.hmac_iterate(&outer.state, u, acc, rounds)
    }
    #[inline]
    fn hmac_short(inner: &Self, outer: &Self, parts: &[&[u8]]) -> Option<[u8; 32]> {
        inner.state.hmac_short(&outer.state, parts)
    }

    #[inline]
    fn finalize(self) -> [u8; 32] {
        self.state.finalize()
    }
    #[inline]
    fn zeroize(&mut self) {
        self.state.zeroize();
    }
}

/// Computes the SHA-256 digest of `data`.
#[inline]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::from_hex;

    /// A level with the SHA-1 and SHA-256 instructions.
    #[cfg(target_arch = "x86_64")]
    const SHA_LEVEL: &str = "alderlake";
    #[cfg(target_arch = "aarch64")]
    const SHA_LEVEL: &str = "armv8-crypto";

    /// FIPS 180-4 section 6.2.2 as written: the whole schedule first, then 64
    /// rounds shifting all eight variables. The reference every compression
    /// path is compared with; it shares nothing with them but `K256`.
    fn textbook(h: &mut [u32; 8], data: &[u8]) {
        for block in data.as_chunks::<64>().0 {
            let mut w = [0u32; 64];
            for (word, chunk) in w.iter_mut().zip(block.as_chunks::<4>().0) {
                *word = u32::from_be_bytes(*chunk);
            }
            for t in 16..64 {
                let (x, y) = (w[t - 15], w[t - 2]);
                let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
                let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
                w[t] = w[t - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[t - 7])
                    .wrapping_add(s1);
            }
            let mut v = *h;
            for t in 0..64 {
                let [a, b, c, d, e, f, g, hh] = v;
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let t1 = hh
                    .wrapping_add(s1)
                    .wrapping_add((e & f) ^ (!e & g))
                    .wrapping_add(K256[t])
                    .wrapping_add(w[t]);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
                v = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
            }
            for (x, y) in h.iter_mut().zip(v) {
                *x = x.wrapping_add(y);
            }
        }
    }

    /// Every compression path this CPU can run (not just the dispatched one)
    /// must equal the textbook loop: random states, 0 to 9 blocks, every
    /// input alignment within a vector. The input ends exactly at the end of
    /// its heap allocation.
    #[test]
    fn every_kernel_matches_the_textbook_loop() {
        type Kernel = fn(&mut [u32; 8], &[u8]);
        /// A kernel behind its token's check.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        macro_rules! kernel {
            ($name:literal, $token:ty, $entry:path) => {
                ($name, <$token>::get().is_some(), |h, data| {
                    $entry(<$token>::get().unwrap(), h, data);
                })
            };
        }
        let kernels: &[(&str, bool, Kernel)] = &[
            ("portable", true, compress256_soft_blocks),
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            kernel!(
                "hardware",
                super::super::sha_hw::ShaIsa,
                super::super::sha_hw::compress256_blocks
            ),
            #[cfg(target_arch = "x86_64")]
            kernel!("ssse3", crate::cpu::Ssse3, xmm::compress_blocks_ssse3),
            #[cfg(target_arch = "x86_64")]
            kernel!("avx", crate::cpu::Avx, xmm::compress_blocks_avx),
        ];
        let mut s = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        for &(name, supported, kernel) in kernels {
            if !crate::cpu::report_kernel(
                "sha256",
                &format_args!("{name} kernel vs textbook"),
                supported,
            ) {
                continue;
            }
            for round in 0..640 {
                let (blocks, offset) = (round % 10, round / 10 % 16);
                let data: alloc::boxed::Box<[u8]> = (0..offset + 64 * blocks)
                    .map(|_| (next() >> 24) as u8)
                    .collect();
                let iv: [u32; 8] = core::array::from_fn(|_| next() as u32);
                let (mut want, mut got) = (iv, iv);
                textbook(&mut want, &data[offset..]);
                kernel(&mut got, &data[offset..]);
                assert_eq!(got, want, "sha256 {name}, {blocks} blocks at {offset}");
            }
        }
    }

    /// The known answers and the textbook comparison at every capability
    /// level.
    #[test]
    fn dispatched_digest_at_every_level() {
        let ran = crate::cpu::levels::at_every_level("sha256", || {
            sha256_vectors();
            streaming_matches_oneshot();
            dispatched_digest_matches_the_textbook_loop();
        });
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        ran.expect(SHA_LEVEL, "compress256_blocks");
        #[cfg(target_arch = "x86_64")]
        ran.expect("westmere", "sha256::xmm::compress_blocks_ssse3")
            .expect("sandybridge", "sha256::xmm::compress_blocks_avx");
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        let _ = ran;
    }

    /// The dispatched digest, one-shot and streamed, equals the textbook loop
    /// over hand-made padding, across the padding boundaries.
    fn dispatched_digest_matches_the_textbook_loop() {
        let data: alloc::vec::Vec<u8> = (0..1000u32).map(|i| (i * 7 + i / 256) as u8).collect();
        for len in (0..300).chain([999, 1000]) {
            let data = &data[..len];
            let mut buf = data.to_vec();
            buf.push(0x80);
            while buf.len() % 64 != 56 {
                buf.push(0);
            }
            buf.extend_from_slice(&(len as u64 * 8).to_be_bytes());
            let mut h = H256;
            textbook(&mut h, &buf);
            let mut want = [0u8; 32];
            for (o, w) in want.as_chunks_mut::<4>().0.iter_mut().zip(h) {
                *o = w.to_be_bytes();
            }
            assert_eq!(sha256(data), want, "one-shot, len {len}");
            for chunk in [1usize, 63, 65, 130] {
                let mut d = Sha256::new();
                data.chunks(chunk).for_each(|c| d.update(c));
                assert_eq!(d.finalize(), want, "chunks of {chunk}, len {len}");
            }
        }
    }

    #[test]
    fn sha256_vectors() {
        assert_eq!(
            sha256(b""),
            from_hex::<32>("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
        assert_eq!(
            sha256(b"abc"),
            from_hex::<32>("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        // 56 bytes: forces a second padding block.
        assert_eq!(
            sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            from_hex::<32>("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
        );
    }

    #[test]
    fn sha256_one_million_a() {
        let mut h = Sha256::new();
        let chunk = [b'a'; 1000];
        for _ in 0..1000 {
            h.update(&chunk);
        }
        assert_eq!(
            h.finalize(),
            from_hex::<32>("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")
        );
    }

    #[test]
    fn streaming_matches_oneshot() {
        let msg: &[u8] = b"The quick brown fox jumps over the lazy dog";
        let one = sha256(msg);
        // Feed one byte at a time.
        let mut h = Sha256::new();
        for &byte in msg {
            h.update(&[byte]);
        }
        assert_eq!(h.finalize(), one);

        // Feed in awkward chunk boundaries around the block size.
        let big = [0x5au8; 200];
        let oneshot = sha256(&big);
        let mut h = Sha256::new();
        h.update(&big[..1]);
        h.update(&big[1..63]);
        h.update(&big[63..130]);
        h.update(&big[130..]);
        assert_eq!(h.finalize(), oneshot);
    }
}
