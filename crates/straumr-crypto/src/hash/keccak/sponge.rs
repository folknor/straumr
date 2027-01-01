use super::keccak_p;
use crate::hash::XofReader;
/// The maximum supported rate (SHAKE128), bounding the absorb buffer.
pub(crate) const MAX_RATE: usize =
    <crate::hash::Shake128 as crate::hash::ExtendableOutput>::BLOCK_LEN;

/// Each algorithm implements this for exactly its rate.
pub(crate) trait Parameters<const RATE: usize> {
    const DOMAIN: u8;
}

#[derive(Clone)]
pub struct SpongePad<P>(
    straumr_base::wipe::Zeroizing<[u64; 25]>,
    core::marker::PhantomData<fn() -> P>,
);
impl<P> straumr_base::wipe::ZeroizeOnDrop for SpongePad<P> {}

/// Absorption owns a single rate block. Finalization consumes it.
#[derive(Clone)]
pub(in crate::hash) struct Keccak<P: Parameters<R>, const R: usize> {
    state: straumr_base::wipe::Zeroizing<[u64; 25]>,
    buf: straumr_base::wipe::Zeroizing<[u8; R]>,
    buf_len: usize,
    algorithm: core::marker::PhantomData<fn() -> P>,
}

pub(in crate::hash) fn pad_block<P: Parameters<R>, const R: usize>(
    block: &mut [u8; R],
    used: usize,
) {
    const { assert!(R > 0 && R <= MAX_RATE && R.is_multiple_of(8)) };
    block[used..].fill(0);
    block[used] = P::DOMAIN;
    block[R - 1] ^= 0x80;
}

impl<P: Parameters<R>, const R: usize> straumr_base::wipe::ZeroizeOnDrop for Keccak<P, R> {}
impl<const R: usize> straumr_base::wipe::ZeroizeOnDrop for KeccakReader<R> {}
impl<P: Parameters<R>, const R: usize> Keccak<P, R> {
    pub(in crate::hash) fn new() -> Self {
        Self::from_state(straumr_base::wipe::Zeroizing::new([0; 25]))
    }

    pub(in crate::hash) fn resume(pad: &SpongePad<P>) -> Self {
        Self::from_state(pad.0.clone())
    }
    fn from_state(state: straumr_base::wipe::Zeroizing<[u64; 25]>) -> Self {
        Self {
            state,
            buf: straumr_base::wipe::Zeroizing::new([0; R]),
            buf_len: 0,
            algorithm: core::marker::PhantomData,
        }
    }

    pub(in crate::hash) fn keyed(block: &[u8; R]) -> SpongePad<P> {
        let mut state = straumr_base::wipe::Zeroizing::new([0; 25]);
        Self::absorb_block(&mut state, block);
        SpongePad(state, core::marker::PhantomData)
    }

    /// XORs one `rate`-byte block into the state and permutes. Every rate is
    /// a whole number of lanes.
    #[inline]
    fn absorb_block(state: &mut [u64; 25], block: &[u8; R]) {
        for (lane, chunk) in state.iter_mut().zip(block.as_chunks::<8>().0) {
            *lane ^= u64::from_le_bytes(*chunk);
        }
        keccak_p(state);
    }

    /// XORs the full `rate`-byte buffer into the state and permutes.
    fn absorb_buf(&mut self) {
        Self::absorb_block(&mut self.state, &self.buf);
    }

    pub(in crate::hash) fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let take = (R - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == R {
                self.absorb_buf();
                self.buf_len = 0;
            }
        }
        // Whole blocks are XORed into the state straight from the input.
        let (blocks, data) = data.as_chunks::<R>();
        for block in blocks {
            Self::absorb_block(&mut self.state, block);
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub(in crate::hash) fn finalize(mut self) -> KeccakReader<R> {
        pad_block::<P, R>(&mut self.buf, self.buf_len);
        self.absorb_buf();
        KeccakReader {
            state: self.state,
            squeeze_offset: 0,
        }
    }
}

/// A finalized sponge can only squeeze.
#[derive(Clone)]
pub struct KeccakReader<const R: usize> {
    state: straumr_base::wipe::Zeroizing<[u64; 25]>,
    squeeze_offset: usize,
}

impl<const R: usize> KeccakReader<R> {
    /// Squeezes `out.len()` bytes, continuing the stream across calls.
    pub(in crate::hash) fn squeeze(&mut self, out: &mut [u8]) {
        let mut p = self.squeeze_offset;
        if out.len() < 8 {
            // Short reads (e.g. 3-byte rejection-sampling draws): the plain
            // byte loop, without the alignment test below.
            for b in out.iter_mut() {
                if p == R {
                    keccak_p(&mut self.state);
                    p = 0;
                }
                *b = (self.state[p / 8] >> (8 * (p % 8))) as u8;
                p += 1;
            }
            self.squeeze_offset = p;
            return;
        }
        let mut i = 0;
        while i < out.len() {
            if p == R {
                keccak_p(&mut self.state);
                p = 0;
            }
            let lane = self.state[p / 8];
            // A whole lane at a time where aligned (the rate is a whole
            // number of lanes, so an aligned lane never crosses it), else a
            // byte (short reads and the unaligned edges).
            if p.is_multiple_of(8) && out.len() - i >= 8 {
                out[i..i + 8].copy_from_slice(&lane.to_le_bytes());
                i += 8;
                p += 8;
            } else {
                out[i] = (lane >> (8 * (p % 8))) as u8;
                i += 1;
                p += 1;
            }
        }
        self.squeeze_offset = p;
    }
}

impl<const R: usize> XofReader for KeccakReader<R> {
    fn read(&mut self, out: &mut [u8]) {
        self.squeeze(out);
    }
}
