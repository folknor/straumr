//! Shared streaming and padding for Merkle-Damgård digests.

use crate::zeroize::Zeroize;

pub(super) trait Compress<const B: usize>: Clone {
    type State: Copy + Zeroize;

    const LENGTH_BYTES: usize;
    const LENGTH_BIG_ENDIAN: bool = true;

    fn block(state: &mut Self::State, block: &[u8; B]) {
        Self::blocks(state, block);
    }

    fn blocks(state: &mut Self::State, data: &[u8]);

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

        let full = data.len() - data.len() % B;
        if full != 0 {
            S::blocks(&mut self.state, &data[..full]);
        }
        let tail = &data[full..];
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

    pub(super) fn finalize<const N: usize>(mut self) -> [u8; N] {
        let bits = self.msg_len.wrapping_mul(8);
        let pad_end = self.block_len + 1;
        self.block[self.block_len] = 0x80;
        self.block[pad_end..].fill(0);
        if pad_end > Self::LENGTH_START {
            S::block(&mut self.state, &self.block);
            self.block[..Self::LENGTH_START].fill(0);
        }
        Self::put_length(bits, &mut self.block);
        S::block(&mut self.state, &self.block);
        let mut out = [0; N];
        S::output(&self.state, &mut out);
        out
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
        let mut block = [0; B];
        Self::put_length((B + N) as u128 * 8, &mut block);
        super::hmac::hmac_iterate_with(
            (&self.state, &outer.state),
            &block[Self::LENGTH_START..],
            u,
            acc,
            rounds,
            S::block,
            S::output,
        );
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
        super::hmac::hmac_short_with(
            (&self.state, &outer.state),
            &self.block[..self.block_len],
            parts,
            Self::LENGTH_START - 1,
            S::block,
            S::output,
            |bits, block| Self::put_length(u128::from(bits), block),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Return the last padded block so the length field can be observed directly.
    #[derive(Clone)]
    struct Capture<const N: usize>;

    impl<const N: usize> Compress<128> for Capture<N> {
        type State = [u8; 128];
        const LENGTH_BYTES: usize = N;

        fn blocks(state: &mut Self::State, data: &[u8]) {
            state.copy_from_slice(data.last_chunk::<128>().unwrap());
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
