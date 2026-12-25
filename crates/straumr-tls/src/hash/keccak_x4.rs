//! Four-way AVX2 and eight-way AVX-512 SHAKE sponges for ML-KEM.

#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]
#![allow(
    clippy::cast_possible_wrap,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]
use crate::cpu::{Avx2, Avx512f};

/// ML-KEM can consume both widths in one call, then finish scalar.
/// Probe both independently so an eight-way batch can have a four-way tail.
/// The bench report asks here as well, so it names what the sampling takes.
pub(crate) fn kernels() -> (Option<Avx512f>, Option<Avx2>) {
    (Avx512f::get(), Avx2::get())
}

/// Streams processed in parallel (AVX2 64-bit lane count).
pub(crate) const LANES: usize = 4;

/// Streams processed in parallel by the AVX-512 kernel.
pub(crate) const LANES8: usize = 8;

/// Interleaved state words for the widest kernel (`25 * LANES8`). The generic
/// sponge always carries this array and uses the `25 * L` prefix, because
/// `[u64; 25 * L]` needs unstable generic-const-expressions to spell.
const MAX_STATE: usize = 25 * LANES8;

use super::ExtendableOutput;
pub(crate) use super::keccak::MAX_RATE;

/// A CPU capability that permutes `L` states at a time. The lane count belongs
/// to the capability, so a sponge cannot pair a layout with the other kernel.
pub(crate) trait Permute<const L: usize>: Copy {
    /// Keccak-f[1600] applied to `L` interleaved states: lane `i` of stream
    /// `l` lives at `state[L * i + l]`. Words past `25 * L` are left alone.
    fn permute(self, state: &mut [u64; MAX_STATE]);
}

impl Permute<LANES> for Avx2 {
    #[inline]
    fn permute(self, state: &mut [u64; MAX_STATE]) {
        avx2::keccak_p_x4(
            self,
            state
                .first_chunk_mut()
                .expect("the widest state holds the narrower one"),
        );
    }
}

impl Permute<LANES8> for Avx512f {
    #[inline]
    fn permute(self, state: &mut [u64; MAX_STATE]) {
        avx512::keccak_p_x8(self, state);
    }
}

mod avx512 {
    use crate::cpu::{self, Avx512f};
    use crate::hash::keccak::RC;
    use core::arch::x86_64::__m512i;

    cpu::entry! { Avx512f =>
        /// Keccak-f[1600] over eight interleaved states.
        pub(super) fn keccak_p_x8(state: &mut [u64; super::MAX_STATE]) => permute;
    }

    /// Rotate-left each 64-bit lane by `N` - one `vprolq`, where the AVX2
    /// kernel needs a shift/shift/or trio.
    #[inline(always)]
    fn rotl<const N: i32>(isa: Avx512f, x: __m512i) -> __m512i {
        isa._mm512_rol_epi64::<N>(x)
    }
    #[inline(always)]
    fn xor(isa: Avx512f, a: __m512i, b: __m512i) -> __m512i {
        isa._mm512_xor_si512(a, b)
    }
    /// `a ^ b ^ c` in one `vpternlogq`.
    #[inline(always)]
    fn xor3(isa: Avx512f, a: __m512i, b: __m512i, c: __m512i) -> __m512i {
        isa._mm512_ternarylogic_epi64::<0x96>(a, b, c)
    }
    /// The chi nonlinearity `a ^ (!b & c)` in one `vpternlogq`, replacing the
    /// `vpandn` + `vpxor` pair the AVX2 kernel uses.
    #[inline(always)]
    fn chi(isa: Avx512f, a: __m512i, b: __m512i, c: __m512i) -> __m512i {
        isa._mm512_ternarylogic_epi64::<0xD2>(a, b, c)
    }

    /// One Keccak-p round, 8-wide. Same theta/rho-pi/chi/iota data flow as the
    /// 4-wide kernel; only the instruction selection differs.
    #[inline(always)]
    fn round(isa: Avx512f, v: &mut [__m512i; 25], rc: __m512i) {
        // Theta parities are 5-term XORs: two 3-input `vpternlogq`s each
        // (the second folds in the running value), rather than four
        // 2-input XORs.
        let c0 = xor3(isa, xor3(isa, v[0], v[5], v[10]), v[15], v[20]);
        let c1 = xor3(isa, xor3(isa, v[1], v[6], v[11]), v[16], v[21]);
        let c2 = xor3(isa, xor3(isa, v[2], v[7], v[12]), v[17], v[22]);
        let c3 = xor3(isa, xor3(isa, v[3], v[8], v[13]), v[18], v[23]);
        let c4 = xor3(isa, xor3(isa, v[4], v[9], v[14]), v[19], v[24]);
        let d0 = xor(isa, c4, rotl::<1>(isa, c1));
        let d1 = xor(isa, c0, rotl::<1>(isa, c2));
        let d2 = xor(isa, c1, rotl::<1>(isa, c3));
        let d3 = xor(isa, c2, rotl::<1>(isa, c4));
        let d4 = xor(isa, c3, rotl::<1>(isa, c0));
        let b0 = xor(isa, v[0], d0);
        let b1 = rotl::<44>(isa, xor(isa, v[6], d1));
        let b2 = rotl::<43>(isa, xor(isa, v[12], d2));
        let b3 = rotl::<21>(isa, xor(isa, v[18], d3));
        let b4 = rotl::<14>(isa, xor(isa, v[24], d4));
        let b5 = rotl::<28>(isa, xor(isa, v[3], d3));
        let b6 = rotl::<20>(isa, xor(isa, v[9], d4));
        let b7 = rotl::<3>(isa, xor(isa, v[10], d0));
        let b8 = rotl::<45>(isa, xor(isa, v[16], d1));
        let b9 = rotl::<61>(isa, xor(isa, v[22], d2));
        let b10 = rotl::<1>(isa, xor(isa, v[1], d1));
        let b11 = rotl::<6>(isa, xor(isa, v[7], d2));
        let b12 = rotl::<25>(isa, xor(isa, v[13], d3));
        let b13 = rotl::<8>(isa, xor(isa, v[19], d4));
        let b14 = rotl::<18>(isa, xor(isa, v[20], d0));
        let b15 = rotl::<27>(isa, xor(isa, v[4], d4));
        let b16 = rotl::<36>(isa, xor(isa, v[5], d0));
        let b17 = rotl::<10>(isa, xor(isa, v[11], d1));
        let b18 = rotl::<15>(isa, xor(isa, v[17], d2));
        let b19 = rotl::<56>(isa, xor(isa, v[23], d3));
        let b20 = rotl::<62>(isa, xor(isa, v[2], d2));
        let b21 = rotl::<55>(isa, xor(isa, v[8], d3));
        let b22 = rotl::<39>(isa, xor(isa, v[14], d4));
        let b23 = rotl::<41>(isa, xor(isa, v[15], d0));
        let b24 = rotl::<2>(isa, xor(isa, v[21], d1));
        v[0] = xor(isa, chi(isa, b0, b1, b2), rc);
        v[1] = chi(isa, b1, b2, b3);
        v[2] = chi(isa, b2, b3, b4);
        v[3] = chi(isa, b3, b4, b0);
        v[4] = chi(isa, b4, b0, b1);
        v[5] = chi(isa, b5, b6, b7);
        v[6] = chi(isa, b6, b7, b8);
        v[7] = chi(isa, b7, b8, b9);
        v[8] = chi(isa, b8, b9, b5);
        v[9] = chi(isa, b9, b5, b6);
        v[10] = chi(isa, b10, b11, b12);
        v[11] = chi(isa, b11, b12, b13);
        v[12] = chi(isa, b12, b13, b14);
        v[13] = chi(isa, b13, b14, b10);
        v[14] = chi(isa, b14, b10, b11);
        v[15] = chi(isa, b15, b16, b17);
        v[16] = chi(isa, b16, b17, b18);
        v[17] = chi(isa, b17, b18, b19);
        v[18] = chi(isa, b18, b19, b15);
        v[19] = chi(isa, b19, b15, b16);
        v[20] = chi(isa, b20, b21, b22);
        v[21] = chi(isa, b21, b22, b23);
        v[22] = chi(isa, b22, b23, b24);
        v[23] = chi(isa, b23, b24, b20);
        v[24] = chi(isa, b24, b20, b21);
    }

    #[inline(always)]
    fn permute(isa: Avx512f, state: &mut [u64; super::MAX_STATE]) {
        let mut v = [isa._mm512_setzero_si512(); 25];
        for (vi, words) in v.iter_mut().zip(state.as_chunks::<8>().0) {
            *vi = cpu::from_array(words);
        }
        for &rc in &RC {
            round(isa, &mut v, isa._mm512_set1_epi64(rc as i64));
        }
        for (vi, words) in v.into_iter().zip(state.as_chunks_mut::<8>().0) {
            cpu::to_array(words, vi);
        }
    }
}

mod avx2 {
    use crate::cpu::{self, Avx2};
    use crate::hash::keccak::RC;
    use core::arch::x86_64::__m256i;

    cpu::entry! { Avx2 =>
        /// Keccak-f[1600] over four interleaved states.
        pub(super) fn keccak_p_x4(state: &mut [u64; 100]) => permute;
    }

    /// Rotate-left each 64-bit lane by `N` (with `M = 64 - N`).
    #[inline(always)]
    fn rotl<const N: i32, const M: i32>(isa: Avx2, x: __m256i) -> __m256i {
        isa._mm256_or_si256(isa._mm256_slli_epi64::<N>(x), isa._mm256_srli_epi64::<M>(x))
    }
    #[inline(always)]
    fn xor(isa: Avx2, a: __m256i, b: __m256i) -> __m256i {
        isa._mm256_xor_si256(a, b)
    }
    /// `!a & b` (the χ nonlinearity), one `vpandn`.
    #[inline(always)]
    fn andnot(isa: Avx2, a: __m256i, b: __m256i) -> __m256i {
        isa._mm256_andnot_si256(a, b)
    }

    /// One Keccak-p round, 4-wide. Same θ/ρπ/χ/ι data flow as the scalar
    /// round in [`crate::hash::keccak`], but with the standard (plain) χ
    /// since `vpandn` computes `!a & b` in one instruction.
    #[inline(always)]
    fn round(isa: Avx2, v: &mut [__m256i; 25], rc: __m256i) {
        let c0 = xor(
            isa,
            xor(isa, xor(isa, xor(isa, v[0], v[5]), v[10]), v[15]),
            v[20],
        );
        let c1 = xor(
            isa,
            xor(isa, xor(isa, xor(isa, v[1], v[6]), v[11]), v[16]),
            v[21],
        );
        let c2 = xor(
            isa,
            xor(isa, xor(isa, xor(isa, v[2], v[7]), v[12]), v[17]),
            v[22],
        );
        let c3 = xor(
            isa,
            xor(isa, xor(isa, xor(isa, v[3], v[8]), v[13]), v[18]),
            v[23],
        );
        let c4 = xor(
            isa,
            xor(isa, xor(isa, xor(isa, v[4], v[9]), v[14]), v[19]),
            v[24],
        );
        let d0 = xor(isa, c4, rotl::<1, 63>(isa, c1));
        let d1 = xor(isa, c0, rotl::<1, 63>(isa, c2));
        let d2 = xor(isa, c1, rotl::<1, 63>(isa, c3));
        let d3 = xor(isa, c2, rotl::<1, 63>(isa, c4));
        let d4 = xor(isa, c3, rotl::<1, 63>(isa, c0));
        let b0 = xor(isa, v[0], d0);
        let b1 = rotl::<44, 20>(isa, xor(isa, v[6], d1));
        let b2 = rotl::<43, 21>(isa, xor(isa, v[12], d2));
        let b3 = rotl::<21, 43>(isa, xor(isa, v[18], d3));
        let b4 = rotl::<14, 50>(isa, xor(isa, v[24], d4));
        let b5 = rotl::<28, 36>(isa, xor(isa, v[3], d3));
        let b6 = rotl::<20, 44>(isa, xor(isa, v[9], d4));
        let b7 = rotl::<3, 61>(isa, xor(isa, v[10], d0));
        let b8 = rotl::<45, 19>(isa, xor(isa, v[16], d1));
        let b9 = rotl::<61, 3>(isa, xor(isa, v[22], d2));
        let b10 = rotl::<1, 63>(isa, xor(isa, v[1], d1));
        let b11 = rotl::<6, 58>(isa, xor(isa, v[7], d2));
        let b12 = rotl::<25, 39>(isa, xor(isa, v[13], d3));
        let b13 = rotl::<8, 56>(isa, xor(isa, v[19], d4));
        let b14 = rotl::<18, 46>(isa, xor(isa, v[20], d0));
        let b15 = rotl::<27, 37>(isa, xor(isa, v[4], d4));
        let b16 = rotl::<36, 28>(isa, xor(isa, v[5], d0));
        let b17 = rotl::<10, 54>(isa, xor(isa, v[11], d1));
        let b18 = rotl::<15, 49>(isa, xor(isa, v[17], d2));
        let b19 = rotl::<56, 8>(isa, xor(isa, v[23], d3));
        let b20 = rotl::<62, 2>(isa, xor(isa, v[2], d2));
        let b21 = rotl::<55, 9>(isa, xor(isa, v[8], d3));
        let b22 = rotl::<39, 25>(isa, xor(isa, v[14], d4));
        let b23 = rotl::<41, 23>(isa, xor(isa, v[15], d0));
        let b24 = rotl::<2, 62>(isa, xor(isa, v[21], d1));
        v[0] = xor(isa, xor(isa, b0, andnot(isa, b1, b2)), rc);
        v[1] = xor(isa, b1, andnot(isa, b2, b3));
        v[2] = xor(isa, b2, andnot(isa, b3, b4));
        v[3] = xor(isa, b3, andnot(isa, b4, b0));
        v[4] = xor(isa, b4, andnot(isa, b0, b1));
        v[5] = xor(isa, b5, andnot(isa, b6, b7));
        v[6] = xor(isa, b6, andnot(isa, b7, b8));
        v[7] = xor(isa, b7, andnot(isa, b8, b9));
        v[8] = xor(isa, b8, andnot(isa, b9, b5));
        v[9] = xor(isa, b9, andnot(isa, b5, b6));
        v[10] = xor(isa, b10, andnot(isa, b11, b12));
        v[11] = xor(isa, b11, andnot(isa, b12, b13));
        v[12] = xor(isa, b12, andnot(isa, b13, b14));
        v[13] = xor(isa, b13, andnot(isa, b14, b10));
        v[14] = xor(isa, b14, andnot(isa, b10, b11));
        v[15] = xor(isa, b15, andnot(isa, b16, b17));
        v[16] = xor(isa, b16, andnot(isa, b17, b18));
        v[17] = xor(isa, b17, andnot(isa, b18, b19));
        v[18] = xor(isa, b18, andnot(isa, b19, b15));
        v[19] = xor(isa, b19, andnot(isa, b15, b16));
        v[20] = xor(isa, b20, andnot(isa, b21, b22));
        v[21] = xor(isa, b21, andnot(isa, b22, b23));
        v[22] = xor(isa, b22, andnot(isa, b23, b24));
        v[23] = xor(isa, b23, andnot(isa, b24, b20));
        v[24] = xor(isa, b24, andnot(isa, b20, b21));
    }

    #[inline(always)]
    fn permute(isa: Avx2, state: &mut [u64; 100]) {
        let mut v = [isa._mm256_setzero_si256(); 25];
        for (vi, words) in v.iter_mut().zip(state.as_chunks::<4>().0) {
            *vi = cpu::from_array(words);
        }
        for &rc in &RC {
            round(isa, &mut v, isa._mm256_set1_epi64x(rc as i64));
        }
        for (vi, words) in v.into_iter().zip(state.as_chunks_mut::<4>().0) {
            cpu::to_array(words, vi);
        }
    }
}

/// Parallel one-shot Keccak sponges over short (single-block) inputs, squeezed
/// a rate block at a time - the shape of the FIPS 203/204/205 expansion XOFs
/// (`SHAKE(seed ‖ indices)` squeezed until rejection sampling finishes).
///
/// Generic over the lane count and the capability `K` that permutes that many
/// states, so one implementation serves every kernel. The state array
/// is always sized for the widest kernel and only its `25 * L` prefix is
/// used, because `[u64; 25 * L]` needs unstable generic-const-expressions to
/// spell.
pub(crate) struct KeccakXn<K: Permute<L>, const L: usize> {
    kernel: K,
    /// Interleaved states: lane `i` of stream `l` at `L * i + l`.
    state: [u64; MAX_STATE],
    rate: usize,
    /// Whether the state still holds the first, not-yet-extracted block
    /// (produced by the absorb permutation).
    fresh: bool,
}

impl<K: Permute<L>, const L: usize> KeccakXn<K, L> {
    pub(crate) fn shake128(kernel: K, msgs: [&[u8]; L]) -> Self {
        Self::new(
            kernel,
            super::Shake128::BLOCK_LEN,
            msgs,
            super::shake::DOMAIN,
        )
    }

    pub(crate) fn shake256(kernel: K, msgs: [&[u8]; L]) -> Self {
        Self::new(
            kernel,
            super::Shake256::BLOCK_LEN,
            msgs,
            super::shake::DOMAIN,
        )
    }

    /// Absorbs `msgs[l]` into stream `l` with domain-separation byte `pad`.
    /// Each message must be shorter than `rate` (a single padded block).
    ///
    /// # Panics
    ///
    /// Panics unless `rate` is a multiple of 8 no larger than [`MAX_RATE`] and
    /// every message is shorter than `rate`. These are real assertions, not
    /// `debug_assert!`s: an over-long message would place the domain byte
    /// outside the absorbed `block[..rate]` region, silently producing a sponge
    /// with no domain separation and non-injective padding that diverges from
    /// the scalar [`super::keccak::Keccak`] on AVX2/AVX-512 hosts only. They run
    /// once per sponge, not per block, so the cost is nil.
    fn new(kernel: K, rate: usize, msgs: [&[u8]; L], pad: u8) -> Self {
        assert!(
            rate <= MAX_RATE && rate.is_multiple_of(8),
            "Keccak rate must be a multiple of 8 and at most MAX_RATE"
        );
        // Absorb straight into `me.state` (rather than a local array moved
        // in afterwards) so no stray copy of the un-permuted, secret-bearing
        // state is left behind on the stack; `me` is wiped on drop.
        let mut me = KeccakXn {
            kernel,
            state: [0u64; MAX_STATE],
            rate,
            fresh: true,
        };
        // `block` holds the last padded input in the clear (e.g. ML-KEM's
        // `sigma || nonce`): wiped before returning.
        let mut block = [0u8; MAX_RATE];
        for (l, msg) in msgs.iter().enumerate() {
            assert!(
                msg.len() < rate,
                "each absorbed message must be shorter than the rate"
            );
            block[..rate].fill(0);
            block[..msg.len()].copy_from_slice(msg);
            block[msg.len()] ^= pad;
            block[rate - 1] ^= 0x80;
            for (i, chunk) in block[..rate].as_chunks::<8>().0.iter().enumerate() {
                me.state[L * i + l] = u64::from_le_bytes(*chunk);
            }
        }
        crate::zeroize::Zeroize::zeroize(&mut block[..]);
        me.permute();
        me
    }

    fn permute(&mut self) {
        self.kernel.permute(&mut self.state);
    }

    /// Squeezes the next `rate` bytes of every stream into `out[l][..rate]`.
    pub(crate) fn squeeze_blocks(&mut self, out: &mut [[u8; MAX_RATE]; L]) {
        if self.fresh {
            self.fresh = false;
        } else {
            self.permute();
        }
        for (l, lane_out) in out.iter_mut().enumerate() {
            for (i, chunk) in lane_out[..self.rate]
                .as_chunks_mut::<8>()
                .0
                .iter_mut()
                .enumerate()
            {
                *chunk = self.state[L * i + l].to_le_bytes();
            }
        }
    }

    /// Best-effort wipe of the sponge states (for secret-seeded streams such as
    /// the CBD noise PRF).
    pub(crate) fn zeroize(&mut self) {
        // Only the `25 * L` prefix is ever written; the rest of the
        // widest-kernel-sized array stays at its initial zero.
        crate::zeroize::Zeroize::zeroize(&mut self.state[..25 * L]);
    }
}

/// Sponges seeded with secret material (ML-KEM's CBD noise) must not leave
/// that material in freed stack/heap; ML-KEM calls [`KeccakXn::zeroize`]
/// explicitly, this makes it automatic everywhere.
impl<K: Permute<L>, const L: usize> Drop for KeccakXn<K, L> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::report_kernel;
    use crate::hash::keccak::keccak_p;

    /// A tiny xorshift for reproducible pseudo-random test states.
    fn xorshift(s: &mut u64) -> u64 {
        *s ^= *s << 13;
        *s ^= *s >> 7;
        *s ^= *s << 17;
        *s
    }

    /// Each multi-way kernel must match as many independent scalar
    /// permutations, over random states.
    #[test]
    fn multi_way_permutations_match_scalar() {
        fn check<K: Permute<L>, const L: usize>(kernel: K) {
            let mut seed = 0x1234_5678_9abc_def0u64;
            for trial in 0..50 {
                let mut scalar = [[0u64; 25]; L];
                let mut interleaved = [0u64; MAX_STATE];
                for (l, st) in scalar.iter_mut().enumerate() {
                    for (i, w) in st.iter_mut().enumerate() {
                        *w = xorshift(&mut seed);
                        interleaved[L * i + l] = *w;
                    }
                }
                kernel.permute(&mut interleaved);
                for (l, st) in scalar.iter_mut().enumerate() {
                    keccak_p(st);
                    for (i, w) in st.iter().enumerate() {
                        assert_eq!(
                            interleaved[L * i + l],
                            *w,
                            "trial {trial}: lane {i} stream {l} of {L}"
                        );
                    }
                }
            }
        }
        let (avx2, avx512) = (Avx2::get(), Avx512f::get());
        report_kernel("keccak", &"avx2 4-way kernel vs scalar", avx2.is_some());
        report_kernel("keccak", &"avx512 8-way kernel vs scalar", avx512.is_some());
        avx2.into_iter().for_each(check::<_, LANES>);
        avx512.into_iter().for_each(check::<_, LANES8>);
    }

    /// `KeccakXn` streams must be byte-identical to `L` scalar SHAKE sponges
    /// over the same messages, for every available lane width.
    #[test]
    fn keccak_sponge_matches_scalar_shake() {
        if let Some(kernel) = Avx2::get() {
            sponge_matches_scalar::<_, LANES>(kernel);
        }
        if let Some(kernel) = Avx512f::get() {
            sponge_matches_scalar::<_, LANES8>(kernel);
        }
    }

    /// Stands in for a kernel where the checks before it must fire.
    #[derive(Clone, Copy)]
    struct Unreached;
    impl Permute<LANES> for Unreached {
        fn permute(self, _: &mut [u64; MAX_STATE]) {
            unreachable!("the arguments are checked first");
        }
    }

    /// A message at least as long as the rate would push the domain byte past
    /// `block[..rate]`, dropping domain separation entirely. The check must
    /// fire in release builds too, so it is a real `assert!`.
    #[test]
    #[should_panic(expected = "shorter than the rate")]
    fn absorb_rejects_message_at_or_above_rate() {
        let msg = [0u8; 136];
        let msgs: [&[u8]; LANES] = [&msg[..]; LANES];
        let _ = KeccakXn::shake256(Unreached, msgs);
    }

    /// Likewise for a rate the interleaved block buffer cannot hold.
    #[test]
    #[should_panic(expected = "multiple of 8")]
    fn absorb_rejects_oversized_rate() {
        let msg = [0u8; 4];
        let msgs: [&[u8]; LANES] = [&msg[..]; LANES];
        let _ = KeccakXn::new(Unreached, MAX_RATE + 8, msgs, 0x1F);
    }

    fn sponge_matches_scalar<K: Permute<L>, const L: usize>(kernel: K) {
        for &(rate, pad) in &[(168usize, 0x1Fu8), (136, 0x1F)] {
            let msgs_buf: [[u8; 34]; L] =
                core::array::from_fn(|l| core::array::from_fn(|i| (l * 37 + i) as u8));
            let msgs: [&[u8]; L] = core::array::from_fn(|l| &msgs_buf[l][..]);
            let mut x = if rate == 168 {
                KeccakXn::shake128(kernel, msgs)
            } else {
                KeccakXn::shake256(kernel, msgs)
            };
            let mut blocks = [[0u8; MAX_RATE]; L];
            let mut scalars: [crate::hash::keccak::Keccak; L] = core::array::from_fn(|l| {
                let mut k = crate::hash::keccak::Keccak::new(rate);
                k.update(&msgs_buf[l]);
                k.finalize(pad);
                k
            });
            for block_idx in 0..5 {
                x.squeeze_blocks(&mut blocks);
                for (l, k) in scalars.iter_mut().enumerate() {
                    let mut expect = [0u8; MAX_RATE];
                    k.squeeze(&mut expect[..rate]);
                    assert_eq!(
                        &blocks[l][..rate],
                        &expect[..rate],
                        "lanes {L} rate {rate} stream {l} block {block_idx}"
                    );
                }
            }
        }
    }
}
