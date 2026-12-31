//! Keccak-f[1600] sponge for SHA-3 and SHAKE.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]
use super::XofReader;

/// Keccak-f[1600] round constants.
pub(super) const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// Lanes stored complemented in the in-round state representation (the XKCP
/// "bebigokimisa" pattern, flat indices `x + 5y`). Complementing exactly these
/// lanes lets χ be computed with plain AND/OR for all but 8 of the 25 output
/// lanes per round (instead of a NOT in every one), and the pattern is
/// invariant across rounds so a single unrolled round body serves all rounds.
const COMPLEMENTED: [usize; 6] = [1, 2, 8, 12, 17, 20];

/// One lane-complemented Keccak-p round: θ, fused ρ/π (into fresh `b` lanes,
/// with the θ `d` values folded in), then χ+ι in the complemented
/// representation.
///
/// The straight-line body is machine-derived from the loop formulation
/// by propagating a per-lane complement flag
/// through θ (flags XOR through the column parities) and ρ/π (flags follow
/// the lane permutation), then choosing for each χ output the single AND/OR
/// form that yields the output lane again in the [`COMPLEMENTED`] pattern.
fn round(a: &mut [u64; 25], rc: u64) {
    // θ: column parities and the per-column mixers. Complement flags cancel
    // structurally; no extra NOTs are needed here.
    let c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
    let c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
    let c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
    let c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
    let c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];
    let d0 = c4 ^ c1.rotate_left(1);
    let d1 = c0 ^ c2.rotate_left(1);
    let d2 = c1 ^ c3.rotate_left(1);
    let d3 = c2 ^ c4.rotate_left(1);
    let d4 = c3 ^ c0.rotate_left(1);

    // θ (lane update) fused with ρ/π: b[π(i)] = (a[i] ^ d[i mod 5]) <<< ρ(i).
    let b0 = a[0] ^ d0;
    let b1 = (a[6] ^ d1).rotate_left(44);
    let b2 = (a[12] ^ d2).rotate_left(43);
    let b3 = (a[18] ^ d3).rotate_left(21);
    let b4 = (a[24] ^ d4).rotate_left(14);
    let b5 = (a[3] ^ d3).rotate_left(28);
    let b6 = (a[9] ^ d4).rotate_left(20);
    let b7 = (a[10] ^ d0).rotate_left(3);
    let b8 = (a[16] ^ d1).rotate_left(45);
    let b9 = (a[22] ^ d2).rotate_left(61);
    let b10 = (a[1] ^ d1).rotate_left(1);
    let b11 = (a[7] ^ d2).rotate_left(6);
    let b12 = (a[13] ^ d3).rotate_left(25);
    let b13 = (a[19] ^ d4).rotate_left(8);
    let b14 = (a[20] ^ d0).rotate_left(18);
    let b15 = (a[4] ^ d4).rotate_left(27);
    let b16 = (a[5] ^ d0).rotate_left(36);
    let b17 = (a[11] ^ d1).rotate_left(10);
    let b18 = (a[17] ^ d2).rotate_left(15);
    let b19 = (a[23] ^ d3).rotate_left(56);
    let b20 = (a[2] ^ d2).rotate_left(62);
    let b21 = (a[8] ^ d3).rotate_left(55);
    let b22 = (a[14] ^ d4).rotate_left(39);
    let b23 = (a[15] ^ d0).rotate_left(41);
    let b24 = (a[21] ^ d1).rotate_left(2);

    // χ (complemented form) and ι.
    a[0] = (b0 ^ (b1 | b2)) ^ rc;
    a[1] = b1 ^ (!b2 | b3);
    a[2] = b2 ^ (b3 & b4);
    a[3] = b3 ^ (b4 | b0);
    a[4] = b4 ^ (b0 & b1);
    a[5] = b5 ^ (b6 | b7);
    a[6] = b6 ^ (b7 & b8);
    a[7] = b7 ^ (b8 | !b9);
    a[8] = b8 ^ (b9 | b5);
    a[9] = b9 ^ (b5 & b6);
    a[10] = b10 ^ (b11 | b12);
    a[11] = b11 ^ (b12 & b13);
    a[12] = b12 ^ (!b13 & b14);
    a[13] = b13 ^ !(b14 | b10);
    a[14] = b14 ^ (b10 & b11);
    a[15] = b15 ^ (b16 & b17);
    a[16] = b16 ^ (b17 | b18);
    a[17] = b17 ^ (!b18 | b19);
    a[18] = b18 ^ !(b19 & b15);
    a[19] = b19 ^ (b15 | b16);
    a[20] = b20 ^ (!b21 & b22);
    a[21] = b21 ^ !(b22 | b23);
    a[22] = b22 ^ (b23 & b24);
    a[23] = b23 ^ (b24 | b20);
    a[24] = b24 ^ (b20 & b21);
}

#[inline(never)]
pub(super) fn keccak_p(a: &mut [u64; 25]) {
    // Enter the lane-complemented representation, run the (identical) rounds,
    // and leave it again. The pattern is round-invariant, so the round count
    // does not matter.
    for &i in &COMPLEMENTED {
        a[i] = !a[i];
    }
    for &rc in &RC {
        round(a, rc);
    }
    for &i in &COMPLEMENTED {
        a[i] = !a[i];
    }
}

/// The maximum supported rate (SHAKE128), bounding the absorb buffer.
pub(crate) const MAX_RATE: usize = <super::Shake128 as super::ExtendableOutput>::BLOCK_LEN;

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
pub(super) struct Keccak<P: Parameters<R>, const R: usize> {
    state: straumr_base::wipe::Zeroizing<[u64; 25]>,
    buf: straumr_base::wipe::Zeroizing<[u8; R]>,
    buf_len: usize,
    algorithm: core::marker::PhantomData<fn() -> P>,
}

pub(super) fn pad_block<P: Parameters<R>, const R: usize>(block: &mut [u8; R], used: usize) {
    const { assert!(R > 0 && R <= MAX_RATE && R.is_multiple_of(8)) };
    block[used..].fill(0);
    block[used] = P::DOMAIN;
    block[R - 1] ^= 0x80;
}

impl<P: Parameters<R>, const R: usize> straumr_base::wipe::ZeroizeOnDrop for Keccak<P, R> {}
impl<const R: usize> straumr_base::wipe::ZeroizeOnDrop for KeccakReader<R> {}
impl<P: Parameters<R>, const R: usize> Keccak<P, R> {
    pub(super) fn new() -> Self {
        Self::from_state(straumr_base::wipe::Zeroizing::new([0; 25]))
    }

    pub(super) fn resume(pad: &SpongePad<P>) -> Self {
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

    pub(super) fn keyed(block: &[u8; R]) -> SpongePad<P> {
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

    pub(super) fn update(&mut self, mut data: &[u8]) {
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

    pub(super) fn finalize(mut self) -> KeccakReader<R> {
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
    pub(super) fn squeeze(&mut self, out: &mut [u8]) {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Absorbing and squeezing in arbitrary pieces must match feeding and
    /// reading one byte at a time (the lane-at-a-time paths against the
    /// byte-wise reference), for rates spanning 72 to 168 bytes.
    #[test]
    fn chunked_absorb_and_squeeze_match_bytewise() {
        let input: [u8; 700] = core::array::from_fn(|i| (i as u8).wrapping_mul(29) ^ 0xa5);
        struct Test;
        impl<const R: usize> Parameters<R> for Test {
            const DOMAIN: u8 = 0x1f;
        }
        fn check<const R: usize>(input: &[u8]) {
            let rate = R;
            let mut bytewise = Keccak::<Test, R>::new();
            for b in input {
                bytewise.update(core::slice::from_ref(b));
            }
            let mut bytewise = bytewise.finalize();
            let mut expect = [0u8; 600];
            for b in &mut expect {
                bytewise.squeeze(core::slice::from_mut(b));
            }

            for step in [1usize, 3, 7, 8, 13, 64, 167, 169, 600] {
                let mut k = Keccak::<Test, R>::new();
                for c in input.chunks(step) {
                    k.update(c);
                }
                let mut k = k.finalize();
                let mut got = [0u8; 600];
                let pattern = [step, 5, 8, 1, 200];
                let mut sizes = pattern.iter().cycle();
                let mut rest = &mut got[..];
                while !rest.is_empty() {
                    let n = (*sizes.next().unwrap()).min(rest.len());
                    let (h, t) = rest.split_at_mut(n);
                    k.squeeze(h);
                    rest = t;
                }
                assert_eq!(got, expect, "rate {rate} step {step}");
            }
        }
        check::<72>(&input);
        check::<104>(&input);
        check::<136>(&input);
        check::<144>(&input);
        check::<168>(&input);
    }
}
