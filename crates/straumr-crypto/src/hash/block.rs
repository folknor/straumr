//! Shared streaming and padding for Merkle-Damgård digests.

use crate::{Zeroize, Zeroizing};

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

pub(super) trait Compress<const B: usize>: Clone {
    type State: Copy + Zeroize;

    const LENGTH_BYTES: usize;
    const LENGTH_BIG_ENDIAN: bool = true;

    fn block(state: &mut Self::State, block: &[u8; B]) {
        Self::blocks(state, core::slice::from_ref(block));
    }

    fn blocks(state: &mut Self::State, data: &[[u8; B]]);

    fn output(state: &Self::State, out: &mut [u8]);
}

#[derive(Clone)]
pub(super) struct MdBuffer<const B: usize, S: Compress<B>> {
    state: S::State,
    block: [u8; B],
    block_len: usize,
    msg_len: u128,
}

impl<const B: usize, S: Compress<B>> Drop for MdBuffer<B, S> {
    fn drop(&mut self) {
        self.state.zeroize();
        self.block.zeroize();
    }
}

impl<const B: usize, S: Compress<B>> MdBuffer<B, S> {
    const LENGTH_START: usize = B - S::LENGTH_BYTES;

    pub(super) fn new(state: S::State) -> Self {
        Self {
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
            S::block(&mut self.state, &self.block);
        }

        let (full, tail) = data.as_chunks::<B>();
        if !full.is_empty() {
            S::blocks(&mut self.state, full);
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

    pub(super) fn finalize<const N: usize>(self) -> [u8; N] {
        let mut out = [0; N];
        self.finalize_into(&mut out);
        out
    }

    pub(super) fn finalize_into(mut self, out: &mut [u8]) {
        if !Self::pad(&mut self.block, self.block_len, self.msg_len) {
            S::block(&mut self.state, &self.block);
            self.block[..Self::LENGTH_START].fill(0);
            Self::put_length(self.msg_len.wrapping_mul(8), &mut self.block);
        }
        S::block(&mut self.state, &self.block);
        S::output(&self.state, out);
    }

    /// The state has absorbed exactly the HMAC pad block and a buffered tail.
    fn has_pad_and_tail(&self) -> bool {
        self.msg_len == B as u128 + self.block_len as u128
    }

    fn has_pad_only(&self) -> bool {
        self.block_len == 0 && self.has_pad_and_tail()
    }

    pub(super) fn hmac_iterate<const N: usize>(
        &self,
        outer: &Self,
        u: &mut [u8; N],
        acc: &mut [u8; N],
        rounds: u32,
    ) -> bool {
        if !self.has_pad_only() || !outer.has_pad_only() || N >= Self::LENGTH_START {
            return false;
        }
        // Both compressions use the same template for every round.
        let mut block = Zeroizing::new([0; B]);
        block[..N].copy_from_slice(u);
        Self::pad(&mut block, N, (B + N) as u128);
        let mut state = Zeroizing::new(self.state);
        for _ in 0..rounds {
            for initial in [&self.state, &outer.state] {
                *state = *initial;
                S::block(&mut state, &block);
                S::output(&state, &mut block[..N]);
            }
            for (a, b) in acc.iter_mut().zip(&block[..N]) {
                *a ^= *b;
            }
        }
        u.copy_from_slice(&block[..N]);
        true
    }

    pub(super) fn hmac_short<const N: usize>(
        &self,
        outer: &Self,
        parts: &[&[u8]],
    ) -> Option<[u8; N]> {
        if !self.has_pad_and_tail() || !outer.has_pad_only() {
            return None;
        }
        let total = short_len(
            self.block_len,
            parts.iter().map(|p| p.len()),
            Self::LENGTH_START - 1,
        )?;
        if N >= Self::LENGTH_START {
            return None;
        }
        let mut block = Zeroizing::new(self.block);
        let mut off = self.block_len;
        for part in parts {
            block[off..off + part.len()].copy_from_slice(part);
            off += part.len();
        }
        Self::pad(&mut block, total, (B + total) as u128);
        let mut state = Zeroizing::new(self.state);
        S::block(&mut state, &block);
        S::output(&state, &mut block[..N]);
        Self::pad(&mut block, N, (B + N) as u128);
        *state = outer.state;
        S::block(&mut state, &block);
        let mut tag = [0; N];
        S::output(&state, &mut tag);
        Some(tag)
    }
}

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
    #[derive(Clone)]
    struct Capture<const N: usize>;

    impl<const N: usize> Compress<128> for Capture<N> {
        type State = [u8; 128];
        const LENGTH_BYTES: usize = N;

        fn blocks(state: &mut Self::State, data: &[[u8; 128]]) {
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
        assert_eq!(buffer.clone().finalize::<N>(), last);
        buffer.update(&[0]);
        assert_eq!(buffer.finalize::<N>(), [0; N]);
    }

    #[test]
    fn streaming_length_at_encoding_boundary() {
        length::<8>(1 << 61);
        length::<16>(1 << 125);
    }
}
