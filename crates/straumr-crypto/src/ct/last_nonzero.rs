//! The search that strips padding of zeros without showing its length.

use super::barrier::{mask_from_bit, opaque};
use super::declassify;
use crate::zeroize::Zeroize;

/// Released result of scanning for a nonzero byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LastNonzero {
    /// The last nonzero value.
    pub byte: u8,
    /// Its zero-based position in the input.
    pub offset: usize,
}

/// Finds the last non-zero byte of `buf` and returns it with its position,
/// or `None` if every byte is zero or there is none. This strips padding of
/// zeros behind a marker, as in a TLS 1.3 record, where the byte is the
/// content type and its position the length of the content.
///
/// The length of `buf` is public. Until the verdict that there is such a byte,
/// the work and the addresses read depend on that length alone, so the time
/// does not tell how much of `buf` is padding.
///
/// The verdict, the byte and the position are released: call this only where
/// the caller may know them. That does not make a search from the end
/// acceptable, nor one that reads where a part of the answer points. Both would
/// show the padding to whoever measures the time, also of a message the caller
/// goes on to refuse unread.
///
/// One rule applies to blocks of `SCAN_BLOCK` bytes, then to the words of
/// the last block that is not zero, then to the halves of the last word that
/// is not. In order, each unit replaces what is kept if it is not zero:
///
/// ```text
/// mask = all ones if unit != 0, else zero
/// kept = (kept & !mask) | unit
/// ```
///
/// `unit` needs no mask of its own, because where the mask is zero so is the
/// unit. What is kept is thus the last non-zero unit, or zero if all were
/// zero, and at the end it is the byte itself.
pub fn last_nonzero(buf: &[u8]) -> Option<LastNonzero> {
    /// The last non-zero word so far, and the position of its first byte.
    struct Last {
        word: u64,
        at: u64,
    }
    impl Last {
        #[inline(always)]
        fn see(&mut self, word: u64, at: u64) {
            let mask = nonzero_mask(word);
            self.word = (self.word & !mask) | word;
            self.at = (self.at & !mask) | (at & mask);
        }
    }

    let (blocks, rest) = buf.as_chunks::<SCAN_BLOCK>();
    let (words, tail) = rest.as_chunks::<8>();

    let mut last = Last { word: 0, at: 0 };
    if !blocks.is_empty() {
        let (mut block, block_at) = last_nonzero_block(blocks);
        for (i, word) in (0u64..).zip(block.as_chunks::<8>().0) {
            // `block_at` is a multiple of the block, a power of two.
            last.see(u64::from_le_bytes(*word), block_at | (i * 8));
        }
        // It can hold all of a short message.
        block.zeroize();
    }
    let mut at = blocks.as_flattened().len() as u64;
    for word in words {
        last.see(u64::from_le_bytes(*word), at);
        at += 8;
    }
    let mut end = [0u8; 8];
    end[..tail.len()].copy_from_slice(tail);
    last.see(u64::from_le_bytes(end), at);

    let Last { mut word, mut at } = last;
    for bytes in [4u64, 2, 1] {
        let upper = word >> (8 * bytes);
        let mask = nonzero_mask(upper);
        word = (word & !mask) | upper;
        at |= bytes & mask;
    }

    // Public from here: whether there is such a byte, and which and where,
    // is what the caller asked for.
    let byte = declassify(word.to_le_bytes()[0]);
    if byte == 0 {
        return None;
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a position in a slice fits a usize"
    )]
    let at = declassify(at) as usize;
    Some(LastNonzero { byte, offset: at })
}

/// Bytes in a block of [`last_nonzero`], a power of two: what eight
/// SSE2 registers keep. Twice as much was slower, for full records and short.
const SCAN_BLOCK: usize = 128;
const _: () = assert!(SCAN_BLOCK >= 8 && SCAN_BLOCK.is_power_of_two());

/// All ones if `x` is not zero, else zero.
///
/// The barrier stands on both sides of the test. Before it, to keep the
/// compiler from stopping at the first part of `x` that settles the answer,
/// and after it, to keep it from applying the mask with a branch.
#[inline(always)]
fn nonzero_mask(x: u64) -> u64 {
    let x = opaque(x);
    mask_from_bit((x | x.wrapping_neg()) >> 63)
}

/// The block step of [`last_nonzero`]: the last block that is not
/// zero, or a zero one, and the position of its first byte.
///
/// This reads nearly all of every full TLS 1.3 record received, so it counts
/// beside a fast cipher: as a loop over words in general registers it took
/// about 30% of the cycles of the AES-GCM record path on Zen 5, and more when
/// it was inlined into a large caller and spilled what it keeps. Written over
/// bytes, both loops were compiled to vector operations, where the same code
/// over eight words stayed scalar. Look at the machine code before changing
/// their shape. The function is not inlined, to keep its register allocation
/// apart from its caller's.
#[inline(never)]
fn last_nonzero_block(blocks: &[[u8; SCAN_BLOCK]]) -> ([u8; SCAN_BLOCK], u64) {
    let mut kept = [0u8; SCAN_BLOCK];
    let (mut at, mut kept_at) = (0u64, 0u64);
    for block in blocks {
        let any = block.iter().fold(0, |any, byte| any | byte);
        let mask = nonzero_mask(u64::from(any));
        let keep = (!mask).to_le_bytes()[0];
        for (kept, byte) in kept.iter_mut().zip(block) {
            *kept = (*kept & keep) | byte;
        }
        kept_at = (kept_at & !mask) | (at & mask);
        at += SCAN_BLOCK as u64;
    }
    (kept, kept_at)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ct::{Choice, ConditionallySelectable, ConstantTimeEq};
    use alloc::vec::Vec;

    /// The scan a byte at a time, the oracle for the block-at-a-time
    /// [`last_nonzero`].
    fn last_nonzero_bytewise(buf: &[u8]) -> Option<(u8, usize)> {
        if buf.is_empty() {
            return None;
        }
        let mut found_any = Choice::from(0);
        let mut cur_byte: u8 = 0;
        let mut cur_end: usize = 0;
        for (i, &b) in buf.iter().enumerate() {
            let nonzero = !b.ct_eq(&0u8);
            cur_byte = u8::conditional_select(&b, &cur_byte, nonzero);
            cur_end = usize::conditional_select(&(i + 1), &cur_end, nonzero);
            found_any |= nonzero;
        }
        if !found_any.declassify() {
            return None;
        }
        Some((cur_byte, cur_end - 1))
    }

    fn same_result(buf: &[u8]) {
        assert_eq!(
            last_nonzero(buf).map(|found| (found.byte, found.offset)),
            last_nonzero_bytewise(buf),
            "buf = {buf:02x?}"
        );
    }

    /// Every length up to 72, the last nonzero byte at every position, and an
    /// earlier one at every position before it.
    #[test]
    fn last_nonzero_matches_bytewise_on_all_pairs() {
        for len in 1..=72usize {
            for pos in 0..len {
                for v in [0x01u8, 0x7f, 0x80, 0xff, 0x17] {
                    let mut b = alloc::vec![0u8; len];
                    b[pos] = v;
                    same_result(&b);
                    for q in 0..pos {
                        b[q] = 0x80;
                        same_result(&b);
                        b[q] = 0;
                    }
                }
            }
        }
    }

    /// Edge values: the lengths around none, one and two blocks, the last
    /// nonzero byte at every position, and byte values with only the lowest
    /// or the highest bit, with zero and nonzero bytes before them.
    #[test]
    fn last_nonzero_matches_bytewise_on_edges() {
        const B: usize = SCAN_BLOCK;
        for len in (0..=25).chain(B - 9..=B + 17).chain(2 * B - 1..=2 * B + 9) {
            same_result(&alloc::vec![0u8; len]);
            for pos in 0..len {
                for v in [0x01u8, 0x80, 0x17] {
                    let mut b = alloc::vec![0u8; len];
                    b[pos] = v;
                    same_result(&b);
                    // An earlier nonzero byte in the same word, the word
                    // before, the block before, and at the start.
                    for back in [1, 8, B, pos] {
                        if let Some(q) = pos.checked_sub(back)
                            && back > 0
                        {
                            let mut c = b.clone();
                            c[q] = 0xff;
                            same_result(&c);
                        }
                    }
                    // Every earlier byte.
                    b[..pos].fill(0xff);
                    same_result(&b);
                }
            }
        }
    }

    /// Whole records: the type byte at the ends of the largest inner
    /// plaintext, and around the edges of blocks and words inside it.
    #[test]
    fn last_nonzero_in_the_largest_records() {
        const B: usize = SCAN_BLOCK;
        for len in [16384usize, 16385] {
            let mut buf = alloc::vec![0u8; len];
            same_result(&buf);
            for pos in [
                0,
                1,
                B - 1,
                B,
                8191,
                8192,
                16383 - B,
                16384 - B,
                16376,
                16383,
                16384,
            ] {
                if pos < len {
                    buf.fill(0);
                    buf[..pos].fill(0xa5);
                    buf[pos] = 23;
                    same_result(&buf);
                }
            }
        }
    }

    /// Deterministic random sweep over lengths and sparsities.
    #[test]
    fn last_nonzero_matches_bytewise_random() {
        let mut x = straumr_test_support::random::Stream::seeded(0x2545_f491_4f6c_dd1d);
        let mut next = move || x.word();
        for _ in 0..20_000 {
            let len = (next() % 300) as usize;
            let density = next() % 5;
            let buf: Vec<u8> = (0..len)
                .map(|_| {
                    let r = next();
                    if r % 8 < density {
                        r.to_le_bytes()[1]
                    } else {
                        0
                    }
                })
                .collect();
            same_result(&buf);
        }
    }

    // The corners that a stripped record has.

    #[test]
    fn ct_padding_strip_no_padding() {
        // content (3 bytes) || type=Handshake(22) || no padding.
        let buf = alloc::vec![0xAA, 0xBB, 0xCC, 22u8];
        let LastNonzero {
            byte: ty,
            offset: end,
        } = last_nonzero(&buf).expect("nonzero present");
        assert_eq!(ty, 22);
        assert_eq!(end, 3);
    }

    #[test]
    fn ct_padding_strip_with_padding() {
        // content (2 bytes) || type=ApplicationData(23) || 10 zero pad.
        let mut buf = alloc::vec![0x11, 0x22, 23u8];
        buf.extend(core::iter::repeat_n(0u8, 10));
        let LastNonzero {
            byte: ty,
            offset: end,
        } = last_nonzero(&buf).expect("nonzero present");
        assert_eq!(ty, 23);
        assert_eq!(end, 2);
    }

    #[test]
    fn ct_padding_strip_empty_finds_nothing() {
        // Empty buffer: no byte, like one of zeros.
        let buf: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
        assert_eq!(last_nonzero(&buf), None);
    }

    #[test]
    fn ct_padding_strip_zero_byte_in_content_still_finds_last_nonzero() {
        // Content has an internal zero - the helper MUST identify
        // the LAST non-zero byte (the type), not the first. This is
        // the regression a forward-scan with early-exit could break.
        let buf = alloc::vec![0xAA, 0u8, 0xBB, 0u8, 23u8, 0u8, 0u8];
        let LastNonzero {
            byte: ty,
            offset: end,
        } = last_nonzero(&buf).expect("nonzero present");
        assert_eq!(ty, 23);
        assert_eq!(end, 4);
    }
}
