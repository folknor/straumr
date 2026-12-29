//! New inputs out of old ones.

use crate::target::Target;

/// Maximum byte length produced by mutation.
pub const MAX_INPUT: usize = 4096;

/// xorshift64*.
pub struct Rng(u64);

impl Rng {
    /// Zero selects the same stream as u64::MAX.
    pub fn from_seed(seed: u64) -> Self {
        // Xorshift has one fewer usable state than there are seeds.
        Self(if seed == 0 { u64::MAX } else { seed })
    }

    fn next_word(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// A number under `n`, or 0 if there is none.
    pub fn below(&mut self, n: usize) -> usize {
        ((self.next_word() >> 33) as usize) % n.max(1)
    }

    pub fn byte(&mut self) -> u8 {
        self.next_word().to_le_bytes()[0]
    }
}

const BYTES: [u8; 16] = [
    0, 1, 2, 8, 9, 10, 125, 126, 127, 128, 0x81, 0x82, 0x88, 0x89, 0xFE, 0xFF,
];

/// Changes `input` byte by byte, without a notion of what it is.
pub fn edit(input: &mut Vec<u8>, other: &[u8], words: &[&[u8]], rng: &mut Rng) {
    for _ in 0..1 + rng.below(6) {
        let at = rng.below(input.len() + 1);
        let here = input.get(at).copied();
        match (rng.below(9), here) {
            (0, Some(b)) => input[at] = b ^ (1 << rng.below(8)),
            (1, Some(_)) => input[at] = BYTES[rng.below(BYTES.len())],
            (2, Some(_)) => input[at] = rng.byte(),
            (3, Some(b)) => {
                // `below(9)` is under 9, so the byte is the whole value.
                input[at] = b
                    .wrapping_add(rng.below(9).to_le_bytes()[0])
                    .wrapping_sub(4);
            }
            (4, Some(_)) => {
                let n = 1 + rng.below((input.len() - at).min(64));
                drop(input.drain(at..at + n));
            }
            (5, Some(_)) => {
                let n = 1 + rng.below((input.len() - at).min(64));
                let piece = input[at..at + n].to_vec();
                let to = rng.below(input.len() + 1);
                drop(input.splice(to..to, piece));
            }
            (6, _) if !words.is_empty() => {
                let word = words[rng.below(words.len())];
                drop(input.splice(at..at, word.iter().copied()));
            }
            (7, _) if !other.is_empty() => {
                let from = rng.below(other.len());
                let n = 1 + rng.below(other.len() - from);
                drop(input.splice(at..at, other[from..from + n].iter().copied()));
            }
            _ => {
                let byte = rng.byte();
                input.insert(at, byte);
            }
        }
    }
    input.truncate(MAX_INPUT);
}

/// One of the corpus, which is not empty. The newer half gets more of the turns.
pub(crate) fn pick<'a>(corpus: &'a [Vec<u8>], rng: &mut Rng) -> &'a [u8] {
    let from = if rng.below(2) == 0 {
        corpus.len() / 2
    } else {
        0
    };
    &corpus[from + rng.below(corpus.len() - from)]
}

/// A new input for `target` out of `input`.
pub(crate) fn mutated(target: &Target, input: &[u8], other: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut new = input.to_vec();
    if let Some(mutate) = target.mutate
        && rng.below(2) == 0
    {
        mutate(&mut new, other, rng);
        // Cut off it would be no better than what comes below.
        if new.len() <= MAX_INPUT && new != input {
            return new;
        }
        new = input.to_vec();
    }
    edit(&mut new, other, target.words, rng);
    // Edits can cancel one another or disappear when the result is truncated.
    // Even a run with time for only one mutation has to change its input.
    if new == input {
        if new.is_empty() {
            new.push(rng.byte());
        } else {
            let at = rng.below(new.len());
            new[at] ^= 1 << rng.below(8);
        }
    }
    new
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn starred_stream_uses_low_bytes() {
        let mut rng = Rng::from_seed(1);
        assert_eq!([rng.byte(), rng.byte(), rng.byte()], [0x1d, 0x1d, 0x57]);
        assert_eq!(
            Rng::from_seed(0).next_word(),
            Rng::from_seed(u64::MAX).next_word()
        );
    }

    #[test]
    fn consecutive_seeds_give_distinct_nonzero_words() {
        let mut words = HashSet::new();
        for seed in 0..=100 {
            let word = Rng::from_seed(seed).next_word();
            assert_ne!(word, 0);
            assert!(words.insert(word), "duplicate at seed {seed}");
        }
    }

    #[test]
    fn even_a_no_op_mutator_changes_the_input() {
        let target = Target {
            name: "t",
            run: |_, _| {},
            words: &[],
            seeds: Vec::new,
            mutate: Some(|_, _, _| {}),
        };
        let mut rng = Rng::from_seed(1);
        for input in [vec![], vec![0], vec![0; MAX_INPUT]] {
            for _ in 0..100 {
                let new = mutated(&target, &input, &input, &mut rng);
                assert_ne!(new, input);
                assert!(new.len() <= MAX_INPUT);
            }
        }
    }

    /// What a mutator of a target makes too long is made by bytes instead, never cut off.
    #[test]
    fn a_mutator_does_not_get_past_the_length_limit() {
        let target = Target {
            name: "t",
            run: |_, _| {},
            words: &[],
            seeds: Vec::new,
            mutate: Some(|input, _, _| input.resize(MAX_INPUT + 1, 7)),
        };
        let mut rng = Rng::from_seed(1);
        for _ in 0..100 {
            let new = mutated(&target, b"input", b"", &mut rng);
            assert!(new.len() < 1000, "{}", new.len());
        }
    }
}
