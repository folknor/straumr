//! Four-way AVX2 and eight-way AVX-512 SHAKE sponges. `batches` gives them their streams,
//! those of ML-KEM and ML-DSA.

#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]
#![allow(
    clippy::cast_possible_wrap,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]
use crate::cpu::{Avx2, Avx512f};

/// Streams processed in parallel (AVX2 64-bit lane count).
pub(crate) const LANES: usize = 4;

/// Streams processed in parallel by the AVX-512 kernel.
pub(crate) const LANES8: usize = 8;

/// Interleaved state words for the widest kernel (`25 * LANES8`). The generic
/// sponge always carries this array and uses the `25 * L` prefix, because
/// `[u64; 25 * L]` needs unstable generic-const-expressions to spell.
const MAX_STATE: usize = 25 * LANES8;

#[cfg(test)]
use super::sponge::MAX_RATE;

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
        x86_avx2::keccak_p_x4(self, &mut state.as_chunks_mut::<100>().0[0]);
    }
}

impl Permute<LANES8> for Avx512f {
    #[inline]
    fn permute(self, state: &mut [u64; MAX_STATE]) {
        x86_avx512f::keccak_p_x8(self, state);
    }
}

mod x86_avx2;
mod x86_avx512f;

/// Parallel one-shot Keccak sponges over short (single-block) inputs, squeezed
/// a rate block at a time - the shape of the matrix and noise expansions of
/// ML-KEM and ML-DSA (`SHAKE(seed ‖ indices)`).
///
/// Generic over the lane count and the capability `K` that permutes that many
/// states, so one implementation serves every kernel. The state array
/// is always sized for the widest kernel and only its `25 * L` prefix is
/// used, because `[u64; 25 * L]` needs unstable generic-const-expressions to
/// spell.
pub(crate) struct KeccakXn<K: Permute<L>, const L: usize, const RATE: usize> {
    kernel: K,
    /// Interleaved states: lane `i` of stream `l` at `L * i + l`.
    state: [u64; MAX_STATE],
}

impl<K: Permute<L>, const L: usize, const RATE: usize> KeccakXn<K, L, RATE> {
    /// Has absorbed nothing yet.
    pub(crate) fn new(kernel: K) -> Self {
        KeccakXn {
            kernel,
            state: [0u64; MAX_STATE],
        }
    }

    /// Absorb a single padded block per lane, in place of whatever was absorbed
    /// before. The first squeeze performs the first permutation, just like
    /// every subsequent squeeze.
    ///
    /// This is apart from `new` so that the sponge is where it is to stay
    /// before a secret goes into it. A move could leave a copy behind.
    pub(crate) fn absorb<P: super::Parameters<RATE>, const N: usize>(
        &mut self,
        msgs: &[[u8; N]; L],
    ) {
        const { assert!(N < RATE && L <= LANES8) };
        self.state.fill(0);
        // `block` holds the last padded input in the clear (e.g. ML-KEM's
        // `sigma || nonce`): wiped before returning.
        let mut block = straumr_base::wipe::Zeroizing::new([0u8; RATE]);
        for (l, msg) in msgs.iter().enumerate() {
            block[..msg.len()].copy_from_slice(msg);
            super::pad_block::<P, RATE>(&mut block, msg.len());
            for (i, chunk) in block.as_chunks::<8>().0.iter().enumerate() {
                self.state[L * i + l] = u64::from_le_bytes(*chunk);
            }
        }
    }

    fn permute(&mut self) {
        self.kernel.permute(&mut self.state);
    }

    /// Squeezes the next `rate` bytes of every stream into `out[l][..rate]`.
    pub(crate) fn squeeze_blocks(&mut self, out: &mut [[u8; RATE]; L]) {
        self.permute();
        for (l, lane_out) in out.iter_mut().enumerate() {
            for (i, chunk) in lane_out.as_chunks_mut::<8>().0.iter_mut().enumerate() {
                *chunk = self.state[L * i + l].to_le_bytes();
            }
        }
    }
}

/// Sponges seeded with secret material (noise and masks) must not leave
/// that material in freed stack/heap.
impl<K: Permute<L>, const L: usize, const RATE: usize> Drop for KeccakXn<K, L, RATE> {
    fn drop(&mut self) {
        // Only the `25 * L` prefix is ever written; the rest of the
        // widest-kernel-sized array stays at its initial zero.
        straumr_base::wipe::Zeroize::zeroize(&mut self.state[..25 * L]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::granted;
    use crate::hash::keccak::keccak_p;

    /// Each multi-way kernel must match as many independent scalar
    /// permutations, over random states.
    #[test]
    fn multi_way_permutations_match_scalar() {
        fn check<K: Permute<L>, const L: usize>(kernel: K) {
            let mut seed = straumr_test_support::random::Stream::seeded(0x1234_5678_9abc_def0);
            for trial in 0..50 {
                let mut scalar = [[0u64; 25]; L];
                let mut interleaved = [0u64; MAX_STATE];
                for (l, st) in scalar.iter_mut().enumerate() {
                    for (i, w) in st.iter_mut().enumerate() {
                        *w = seed.word();
                        interleaved[L * i + l] = *w;
                    }
                }
                let wiped = crate::cpu::count_wiped(|| kernel.permute(&mut interleaved));
                assert_eq!(wiped, 25);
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
        let avx2 = granted("keccak vs scalar", Avx2::get());
        let avx512 = granted("keccak vs scalar", Avx512f::get());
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

    fn sponge_matches_scalar<K: Permute<L>, const L: usize>(kernel: K) {
        check_rate::<_, L, 168, crate::hash::Shake128>(kernel);
        check_rate::<_, L, 136, crate::hash::Shake256>(kernel);
    }

    fn check_rate<
        K: Permute<L>,
        const L: usize,
        const RATE: usize,
        P: crate::hash::keccak::Parameters<RATE>,
    >(
        kernel: K,
    ) {
        let rate = RATE;
        let msgs_buf: [[u8; 34]; L] =
            core::array::from_fn(|l| core::array::from_fn(|i| (l * 37 + i) as u8));
        let mut x = KeccakXn::<_, L, RATE>::new(kernel);
        x.absorb::<P, _>(&msgs_buf);
        let mut blocks = [[0u8; RATE]; L];
        let mut scalars: [crate::hash::keccak::KeccakReader<RATE>; L] = core::array::from_fn(|l| {
            let mut k = crate::hash::keccak::Keccak::<P, RATE>::new();
            k.update(&msgs_buf[l]);
            k.finalize()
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
