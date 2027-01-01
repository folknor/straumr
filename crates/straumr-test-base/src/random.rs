//! Reproducible inputs for workspace tests. Anyone with the seed can predict them.

use std::num::NonZeroUsize;

pub struct Stream {
    state: u64,
}

impl Stream {
    /// SplitMix64 accepts every state, including zero. Its first step is a
    /// permutation, so distinct seeds always give distinct first words.
    pub fn seeded(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn word(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// For test choices. Reduction modulo the bound can introduce bias.
    pub fn below(&mut self, bound: NonZeroUsize) -> usize {
        usize::try_from(self.word() % bound.get() as u64).unwrap()
    }

    pub fn index(&mut self, len: usize) -> usize {
        self.below(NonZeroUsize::new(len).expect("empty choice"))
    }

    pub fn byte(&mut self) -> u8 {
        self.word().to_be_bytes()[0]
    }

    pub fn fill(&mut self, out: &mut [u8]) {
        for byte in out {
            *byte = self.byte();
        }
    }
}

#[cfg(test)]
mod tests;
