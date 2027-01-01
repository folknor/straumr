//! Shared streaming and padding for Merkle-Damgård digests.

use straumr_base::wipe::{Zeroize, Zeroizing};

// Parts may alias, so their total can exceed usize even though every
// slice is individually addressable (in particular on 32-bit targets).
fn short_len(
    buffered: usize,
    mut lengths: impl Iterator<Item = usize>,
    max: usize,
) -> Option<usize> {
    let total = lengths.try_fold(buffered, usize::checked_add)?;
    (total <= max).then_some(total)
}

/// The compression function on one kernel, with the proof that it can run. Whoever
/// holds a state holds one of these beside it, and asks the CPU nothing more.
pub(super) trait Compress<const B: usize>: Copy {
    type State: Copy + Zeroize;

    const LENGTH_BYTES: usize;
    const LENGTH_BIG_ENDIAN: bool = true;

    /// The best kernel of this CPU.
    fn detect() -> Self;

    fn block(self, state: &mut Self::State, block: &[u8; B]) {
        self.blocks(state, core::slice::from_ref(block));
    }

    fn blocks(self, state: &mut Self::State, data: &[[u8; B]]);

    fn output(state: &Self::State, out: &mut [u8]);
}

/// Only the pad compression can construct this state. Binding D keeps
/// SHA-384 and SHA-512 separate even though they share the same words. What
/// goes on from it does so on the kernel that made it.
#[derive(Clone)]
pub struct Pad<D, T: Zeroize, S> {
    state: Zeroizing<T>,
    compression: S,
    digest: core::marker::PhantomData<fn() -> D>,
}
impl<D, T: Zeroize, S> straumr_base::wipe::ZeroizeOnDrop for Pad<D, T, S> {}

#[derive(Clone)]
pub(super) struct MdBuffer<const B: usize, S: Compress<B>> {
    compression: S,
    state: S::State,
    block: [u8; B],
    block_len: usize,
    msg_len: u128,
}

impl<const B: usize, S: Compress<B>> straumr_base::wipe::ZeroizeOnDrop for MdBuffer<B, S> {}
impl<const B: usize, S: Compress<B>> Drop for MdBuffer<B, S> {
    fn drop(&mut self) {
        self.state.zeroize();
        self.block.zeroize();
    }
}

impl<const B: usize, S: Compress<B>> MdBuffer<B, S> {
    const LENGTH_START: usize = B - S::LENGTH_BYTES;

    /// Starts on the best kernel that there is now.
    pub(super) fn new(state: S::State) -> Self {
        Self::on(S::detect(), state)
    }

    fn on(compression: S, state: S::State) -> Self {
        Self {
            compression,
            state,
            block: [0; B],
            block_len: 0,
            msg_len: 0,
        }
    }

    pub(super) fn update(&mut self, mut data: &[u8]) {
        self.msg_len = self.msg_len.wrapping_add(data.len() as u128);
        if self.block_len != 0 {
            let take = (B - self.block_len).min(data.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len < B {
                return;
            }
            self.compression.block(&mut self.state, &self.block);
        }

        let (full, tail) = data.as_chunks::<B>();
        if !full.is_empty() {
            self.compression.blocks(&mut self.state, full);
        }
        self.block[..tail.len()].copy_from_slice(tail);
        self.block_len = tail.len();
    }

    fn put_length(bits: u128, block: &mut [u8; B]) {
        let tail = &mut block[Self::LENGTH_START..];
        if S::LENGTH_BIG_ENDIAN {
            tail.copy_from_slice(&bits.to_be_bytes()[16 - S::LENGTH_BYTES..]);
        } else {
            tail.copy_from_slice(&bits.to_le_bytes()[..S::LENGTH_BYTES]);
        }
    }

    // On overflow the caller must compress this block and append a length block.
    fn pad(block: &mut [u8; B], tail: usize, bytes: u128) -> bool {
        block[tail] = 0x80;
        block[tail + 1..].fill(0);
        if tail >= Self::LENGTH_START {
            return false;
        }
        Self::put_length(bytes.wrapping_mul(8), block);
        true
    }

    pub(super) fn finalize_into(mut self, out: &mut [u8]) {
        if !Self::pad(&mut self.block, self.block_len, self.msg_len) {
            self.compression.block(&mut self.state, &self.block);
            self.block[..Self::LENGTH_START].fill(0);
            Self::put_length(self.msg_len.wrapping_mul(8), &mut self.block);
        }
        self.compression.block(&mut self.state, &self.block);
        S::output(&self.state, out);
    }

    pub(super) fn absorb_pad<D>(iv: S::State, block: &[u8; B]) -> Pad<D, S::State, S> {
        let compression = S::detect();
        let mut state = Zeroizing::new(iv);
        compression.block(&mut state, block);
        Pad {
            state,
            compression,
            digest: core::marker::PhantomData,
        }
    }

    pub(super) fn resume<D>(key: &Pad<D, S::State, S>) -> Self {
        let mut stream = Self::on(key.compression, *key.state);
        stream.msg_len = B as u128;
        stream
    }

    pub(super) fn iterate<D, const N: usize>(
        inner: &Pad<D, S::State, S>,
        outer: &Pad<D, S::State, S>,
        u: &mut Zeroizing<[u8; N]>,
        acc: &mut Zeroizing<[u8; N]>,
        rounds: u32,
    ) {
        const { assert!(N < Self::LENGTH_START) };
        // Both compressions use the same template for every round.
        let mut block = Zeroizing::new([0; B]);
        block[..N].copy_from_slice(&u[..]);
        Self::pad(&mut block, N, (B + N) as u128);
        let mut state = inner.state.clone();
        for _ in 0..rounds {
            for initial in [inner, outer] {
                *state = *initial.state;
                initial.compression.block(&mut state, &block);
                S::output(&state, &mut block[..N]);
            }
            for (a, b) in acc.iter_mut().zip(&block[..N]) {
                *a ^= *b;
            }
        }
        u.copy_from_slice(&block[..N]);
    }

    pub(super) fn hmac_short<D, const N: usize>(
        &self,
        outer: &Pad<D, S::State, S>,
        parts: &[&[u8]],
        tag: &mut Zeroizing<[u8; N]>,
    ) -> bool {
        let Some(total) = short_len(
            self.block_len,
            parts.iter().map(|p| p.len()),
            Self::LENGTH_START - 1,
        ) else {
            return false;
        };
        const { assert!(N < Self::LENGTH_START) };
        let mut block = Zeroizing::new(self.block);
        let mut off = self.block_len;
        for part in parts {
            block[off..off + part.len()].copy_from_slice(part);
            off += part.len();
        }
        Self::pad(
            &mut block,
            total,
            self.msg_len.wrapping_add((total - self.block_len) as u128),
        );
        let mut state = Zeroizing::new(self.state);
        self.compression.block(&mut state, &block);
        S::output(&state, &mut block[..N]);
        Self::pad(&mut block, N, (B + N) as u128);
        *state = *outer.state;
        outer.compression.block(&mut state, &block);
        S::output(&state, &mut tag[..]);
        true
    }
}

/// Bind the digest to its compression, IV and exact chaining value.
macro_rules! keyed_digest {
    ($name:ident, $compression:ty, $iv:expr, $width:literal, $words:ty, $out:expr) => {
        crate::secret_type!($name, state);
        impl $crate::hash::sealed::Implementation<[u8; $out], [u8; $width]> for $name {
            type Keyed = $crate::hash::merkle_damgard::Pad<Self, $words, $compression>;
            fn absorb_pad(block: &[u8; $width]) -> Self::Keyed {
                MdBuffer::<$width, $compression>::absorb_pad($iv, block)
            }
            fn resume(key: &Self::Keyed) -> Self {
                Self {
                    state: MdBuffer::resume(key),
                }
            }
            fn short(
                &self,
                outer: &Self::Keyed,
                parts: &[&[u8]],
                tag: &mut straumr_base::wipe::Zeroizing<[u8; $out]>,
            ) -> bool {
                self.state.hmac_short(outer, parts, tag)
            }
            fn iterate(
                inner: &Self::Keyed,
                outer: &Self::Keyed,
                u: &mut straumr_base::wipe::Zeroizing<[u8; $out]>,
                acc: &mut straumr_base::wipe::Zeroizing<[u8; $out]>,
                rounds: u32,
            ) {
                MdBuffer::<$width, $compression>::iterate(inner, outer, u, acc, rounds);
            }
        }
    };
}
pub(super) use keyed_digest;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_boundary_oversized_parts_fall_back_to_streaming() {
        let half = usize::MAX / 2;
        assert_eq!(short_len(0, [half, half, 2].into_iter(), 55), None);
        assert_eq!(short_len(2, [half, half].into_iter(), 55), None);
        assert_eq!(short_len(2, [50, 3].into_iter(), 55), Some(55));
    }

    // Return the last padded block so the length field can be observed directly.
    #[derive(Clone, Copy)]
    struct Capture<const N: usize>;

    impl<const N: usize> Compress<128> for Capture<N> {
        type State = [u8; 128];
        const LENGTH_BYTES: usize = N;

        fn detect() -> Self {
            Self
        }

        fn blocks(self, state: &mut Self::State, data: &[[u8; 128]]) {
            *state = *data.last().unwrap();
        }

        fn output(state: &Self::State, out: &mut [u8]) {
            out.copy_from_slice(&state[128 - N..]);
        }
    }

    fn length<const N: usize>(limit: u128) {
        let mut buffer = MdBuffer::<128, Capture<N>>::new([0; 128]);
        buffer.msg_len = limit - 128;
        buffer.update(&[0; 127]);
        let mut last = [0xff; N];
        last[N - 1] = 0xf8;
        let mut out = [0x5a; N];
        buffer.clone().finalize_into(&mut out);
        assert_eq!(out, last);
        buffer.update(&[0]);
        buffer.finalize_into(&mut out);
        assert_eq!(out, [0; N]);
    }

    #[test]
    fn streaming_length_at_encoding_boundary() {
        length::<8>(1 << 61);
        length::<16>(1 << 125);
    }
}
