//! The Huffman code of HPACK string literals (RFC 7541 section 5.2 and
//! Appendix B).
//!
//! Decoding takes a word of the input at a time and gives out up to eight
//! symbols of it at once: one table lookup for each code of up to 8 bits
//! (every printable ASCII symbol but a few). A longer code takes a walk over the
//! code lengths, which works because the code is canonical (checked by this
//! module's tests). The padding at the end must be shorter than 8 bits and
//! all ones, and the EOS symbol must not appear; anything else is refused.
//!
//! # Examples
//!
//! ```
//! use straumr_http_core::h2::hpack::huffman;
//!
//! let mut wire = Vec::new();
//! huffman::encode(b"www.example.com", &mut wire);
//! // RFC 7541 C.4.1.
//! assert_eq!(wire, [0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff]);
//! assert_eq!(huffman::encoded_len(b"www.example.com"), wire.len());
//!
//! let mut text = Vec::new();
//! huffman::decode(&wire, &mut text)?;
//! assert_eq!(text, b"www.example.com");
//! # Ok::<(), straumr_http_core::h2::HpackError>(())
//! ```

use super::HpackError;
use super::tables::{CODES, LENGTHS};

const MAX_LEN: u32 = 30;

/// For each code length: the first code of that length, the number of codes
/// of that length, and where its symbols start in `SORTED`.
struct Canonical {
    first: [u32; 31],
    count: [u32; 31],
    offset: [u16; 31],
    sorted: [u16; 257],
}

// Evaluated at compile time only (it initializes a static): an index out
// of range fails the build, so none of these can panic at run time.
#[expect(
    clippy::cast_possible_truncation,
    reason = "Canonical table offsets and symbols are bounded by 257 entries"
)]
const fn canonical() -> Canonical {
    let mut c = Canonical {
        first: [0; 31],
        count: [0; 31],
        offset: [0; 31],
        sorted: [0; 257],
    };
    // Symbols in code order: by length, then by code value (which, for a
    // canonical code, is symbol order within a length).
    let mut n = 0usize;
    let mut next = 0u32;
    let mut len = 1usize;
    while len <= 30 {
        c.offset[len] = n as u16;
        let mut sym = 0usize;
        let mut first = u32::MAX;
        while sym < 257 {
            if LENGTHS[sym] as usize == len {
                if first == u32::MAX {
                    first = CODES[sym];
                }
                assert!(len >= 5 && CODES[sym] == next);
                next += 1;
                c.sorted[n] = sym as u16;
                n += 1;
                c.count[len] += 1;
            }
            sym += 1;
        }
        c.first[len] = if first == u32::MAX { 0 } else { first };
        next <<= 1;
        len += 1;
    }
    assert!(n == LENGTHS.len() && next == 1 << 31);
    assert!(LENGTHS[256] == 30 && CODES[256] == 0x3fff_ffff);
    c
}

static CANON: Canonical = canonical();

/// For each value of the next 8 bits: the symbol and its code length when
/// the code is 8 bits or shorter; length 0 otherwise.
// Evaluated at compile time only (it initializes a static): an index out
// of range fails the build, so none of these can panic at run time.
#[expect(
    clippy::cast_possible_truncation,
    reason = "Short-table symbols are below 256 and code lengths are at most eight bits"
)]
const fn short_table() -> [(u8, u8); 256] {
    let mut t = [(0u8, 0u8); 256];
    let mut sym = 0usize;
    while sym < 256 {
        let len = LENGTHS[sym] as u32;
        if len <= 8 {
            let base = (CODES[sym] << (8 - len)) as usize;
            let mut fill = 0usize;
            while fill < (1usize << (8 - len)) {
                t[base + fill] = (sym as u8, len as u8);
                fill += 1;
            }
        }
        sym += 1;
    }
    t
}

static SHORT: [(u8, u8); 256] = short_table();

/// The length of `src` once encoded.
#[must_use]
pub fn encoded_len(src: &[u8]) -> usize {
    let bits: u64 = src
        .iter()
        .map(|&b| u64::from(LENGTHS.get(usize::from(b)).copied().unwrap_or(30)))
        .sum();
    usize::try_from(bits.div_ceil(8)).unwrap_or(usize::MAX)
}

/// Appends the encoding of `src` to `out`, padded with the most
/// significant bits of EOS (ones).
pub fn encode(src: &[u8], out: &mut Vec<u8>) {
    out.reserve(encoded_len(src));
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    for &b in src {
        let (code, len) = (
            CODES.get(usize::from(b)).copied().unwrap_or(0),
            u32::from(LENGTHS.get(usize::from(b)).copied().unwrap_or(0)),
        );
        acc = (acc << len) | u64::from(code);
        bits += len;
        while bits >= 8 {
            bits -= 8;
            out.push((acc >> bits).to_le_bytes()[0]);
        }
        // Keep only the bits not yet written.
        acc &= (1u64 << bits) - 1;
    }
    if bits > 0 {
        let pad = 8 - bits;
        out.push(((acc << pad) | ((1u64 << pad) - 1)).to_le_bytes()[0]);
    }
}

/// Appends the decoding of `src` to `out`.
///
/// # Errors
///
/// [`HpackError::Huffman`] when `src` contains EOS, padding of 8 bits or
/// more, or padding that is not all ones. `out` may then hold part of the
/// string.
pub fn decode(src: &[u8], out: &mut Vec<u8>) -> Result<(), HpackError> {
    // Each symbol takes at least 5 bits.
    out.reserve(src.len().saturating_mul(8) / 5);
    decode_into(src, |piece| out.extend_from_slice(piece))
}

/// Appends no more than the first `limit` bytes of the decoding of `src` to `out`,
/// whatever `out` holds. Counts and validates the entire string even when only a
/// prefix fits.
pub(super) fn decode_bounded(
    src: &[u8],
    out: &mut Vec<u8>,
    limit: usize,
) -> Result<usize, HpackError> {
    out.reserve(limit.min(src.len().saturating_mul(8) / 5));
    let mut len = 0;
    decode_into(src, |piece| {
        let room = piece.len().min(limit.saturating_sub(len));
        out.extend_from_slice(piece.get(..room).unwrap_or_default());
        len += piece.len();
    })?;
    Ok(len)
}

/// Decodes `src` in pieces of one to eight symbols.
///
/// The next bits of the input are at the top of `acc`. The first `bits` of them count
/// as read, and what is below them is either zero or what comes next in the input, so
/// that reading it again changes nothing. A code found in the table is right whatever
/// is below, as long as all of its bits count: no code begins with another.
fn decode_into(src: &[u8], mut emit: impl FnMut(&[u8])) -> Result<(), HpackError> {
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    let mut input = src;
    loop {
        // At least 56 bits, or all there are. Whether the rest is a long code or
        // padding could be told from 30, the most that a code has. More of them make
        // for more symbols at a time.
        if let Some(word) = input.first_chunk::<8>() {
            acc |= u64::from_be_bytes(*word) >> bits;
            let whole = (63 - bits) / 8;
            input = input.get(whole as usize..).unwrap_or_default();
            bits += whole * 8;
        } else {
            while bits < 56
                && let Some((&byte, rest)) = input.split_first()
            {
                acc |= u64::from(byte) << (56 - bits);
                bits += 8;
                input = rest;
            }
        }
        let mut piece = [0; 8];
        let mut len = 0;
        for symbol in &mut piece {
            let (short, code) = SHORT
                .get(usize::from(acc.to_be_bytes()[0]))
                .copied()
                .unwrap_or_default();
            let code = u32::from(code);
            if code == 0 || code > bits {
                break;
            }
            *symbol = short;
            acc <<= code;
            bits -= code;
            len += 1;
        }
        if len > 0 {
            emit(piece.get(..len).unwrap_or_default());
            continue;
        }
        if bits == 0 {
            return Ok(());
        }
        // A longer code, or the padding.
        let Some((symbol, code)) = long_code(acc, bits) else {
            // No code fits in what is left: it must be padding, under
            // 8 bits of ones (RFC 7541 section 5.2).
            return if bits < 8 && acc.leading_ones() >= bits {
                Ok(())
            } else {
                Err(HpackError::Huffman)
            };
        };
        // EOS is no byte.
        emit(&[u8::try_from(symbol).map_err(|_| HpackError::Huffman)?]);
        acc <<= code;
        bits -= code;
    }
}

/// The symbol whose code of 9 bits or more is at the top of `acc`, of which `bits`
/// count, and the length of the code.
fn long_code(acc: u64, bits: u32) -> Option<(u16, u32)> {
    // No more than 30 bits of it.
    let [.., a, b, c, d] = (acc >> (64 - MAX_LEN)).to_be_bytes();
    let top = u32::from_be_bytes([a, b, c, d]);
    (9..=MAX_LEN.min(bits)).find_map(|len| {
        let at = len as usize;
        let code = top >> (MAX_LEN - len);
        let index = code.checked_sub(*CANON.first.get(at)?)?;
        if index >= *CANON.count.get(at)? {
            return None;
        }
        let place = usize::from(*CANON.offset.get(at)?) + index as usize;
        Some((*CANON.sorted.get(place)?, len))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::collections::HashMap;
    use std::sync::LazyLock;

    #[test]
    fn test_the_code_is_canonical_and_prefix_free() {
        // Within a length, codes are consecutive in symbol order, and each
        // length starts where the previous one ended, shifted left.
        let mut next: u32 = 0;
        let mut seen = 0u32;
        for len in 1..=30usize {
            let count = CANON.count[len];
            if count > 0 {
                assert_eq!(CANON.first[len], next, "length {len}");
                for k in 0..count {
                    let sym =
                        usize::from(CANON.sorted[usize::from(CANON.offset[len]) + k as usize]);
                    assert_eq!(CODES[sym], next + k);
                    assert_eq!(usize::from(LENGTHS[sym]), len);
                }
                seen += count;
            }
            next = (next + count) << 1;
        }
        assert_eq!(seen, 257);
        // Kraft equality: the code is complete.
        let kraft: u64 = LENGTHS.iter().map(|&l| 1u64 << (30 - u32::from(l))).sum();
        assert_eq!(kraft, 1 << 30);
        assert_eq!(CODES[256], 0x3fff_ffff);
        assert_eq!(LENGTHS[256], 30);
        assert_eq!(LENGTHS.iter().copied().min(), Some(5));
    }

    #[test]
    fn test_every_symbol_round_trips_alone_and_together() {
        for b in 0..=255u8 {
            let mut wire = vec![];
            encode(&[b], &mut wire);
            let mut back = vec![];
            decode(&wire, &mut back).unwrap();
            assert_eq!(back, [b]);
        }
        let all: Vec<u8> = (0..=255u8).chain((0..=255u8).rev()).collect();
        let mut wire = vec![];
        encode(&all, &mut wire);
        assert_eq!(wire.len(), encoded_len(&all));
        let mut back = vec![];
        decode(&wire, &mut back).unwrap();
        assert_eq!(back, all);
    }

    /// Bit by bit, by the table of RFC 7541 alone.
    fn by_definition(src: &[u8]) -> Option<Vec<u8>> {
        static SYMBOLS: LazyLock<HashMap<(u8, u32), usize>> =
            LazyLock::new(|| (0..257).map(|s| ((LENGTHS[s], CODES[s]), s)).collect());
        let mut out = vec![];
        let (mut code, mut len) = (0u32, 0u8);
        for byte in src {
            for bit in (0..8).rev() {
                code = code << 1 | u32::from(byte >> bit & 1);
                len += 1;
                if let Some(&symbol) = SYMBOLS.get(&(len, code)) {
                    // EOS is no byte.
                    out.push(u8::try_from(symbol).ok()?);
                    (code, len) = (0, 0);
                }
            }
        }
        (len < 8 && code == (1 << len) - 1).then_some(out)
    }

    fn check(wire: &[u8]) {
        let expected = by_definition(wire).ok_or(HpackError::Huffman);
        let mut out = vec![];
        let result = decode(wire, &mut out).map(|()| out);
        assert_eq!(result, expected, "{wire:02x?}");
        for limit in [0, 1, 3, 7, 8, 9, 12] {
            let mut out = b"name".to_vec();
            let len = decode_bounded(wire, &mut out, limit);
            assert_eq!(len, expected.as_ref().map(Vec::len).map_err(|e| *e));
            if let Ok(text) = &expected {
                assert_eq!(out[..4], *b"name");
                assert_eq!(out[4..], text[..limit.min(text.len())], "{wire:02x?}");
            }
        }
    }

    /// A code of each length at every place in a byte, on both sides of the last word: whole, cut off before
    /// its last byte, and with its first or its last bit changed.
    #[test]
    fn words_and_single_bytes_decode_as_the_definition_does() {
        for symbol in 0..=255u8 {
            let len = LENGTHS[usize::from(symbol)];
            if LENGTHS[..usize::from(symbol)].contains(&len) {
                continue;
            }
            for before in 0..18 {
                // Of 5 bits and of 8.
                for filler in *b"0X" {
                    for after in [0, 1, 9] {
                        let mut text = vec![filler; before];
                        text.push(symbol);
                        text.resize(before + 1 + after, b'a');
                        let mut wire = vec![];
                        encode(&text, &mut wire);
                        assert_eq!(by_definition(&wire).as_deref(), Some(&text[..]));
                        check(&wire);
                        check(&[&wire[..], &[0xff]].concat());
                        let start = before * usize::from(LENGTHS[usize::from(filler)]);
                        let end = start + usize::from(len) - 1;
                        check(&wire[..end / 8]);
                        for bit in [start, end] {
                            let mut wire = wire.clone();
                            wire[bit / 8] ^= 0x80 >> (bit % 8);
                            check(&wire);
                        }
                    }
                }
            }
        }
        // Ones up to and past EOS, behind short codes that end at any bit.
        for zeros in 0..12 {
            for ones in 0..6 {
                check(&[vec![0; zeros], vec![0xff; ones]].concat());
                check(&[vec![0; zeros], vec![0xff; ones], vec![0xf3]].concat());
            }
        }
    }

    proptest! {
        #[test]
        fn any_bytes_decode_as_the_definition_does(
            wire in proptest::collection::vec(prop_oneof![any::<u8>(), Just(0xff)], 0..40),
        ) {
            check(&wire);
        }

        #[test]
        fn any_text_decodes_to_itself(text in proptest::collection::vec(any::<u8>(), 0..60)) {
            let mut wire = vec![];
            encode(&text, &mut wire);
            prop_assert_eq!(by_definition(&wire), Some(text));
            check(&wire);
        }
    }

    #[test]
    fn test_padding_rules() {
        // "a" is 00011 (5 bits); three ones of padding.
        let mut out = vec![];
        decode(&[0b0001_1111], &mut out).unwrap();
        assert_eq!(out, b"a");
        // Padding that is not all ones.
        assert_eq!(
            decode(&[0b0001_1110], &mut vec![]),
            Err(HpackError::Huffman)
        );
        // 8 bits of padding (a whole byte of ones after the symbol).
        assert_eq!(
            decode(&[0b0001_1111, 0xff], &mut vec![]),
            Err(HpackError::Huffman)
        );
        // Only padding: a whole byte of ones is already too much.
        assert_eq!(decode(&[0xff], &mut vec![]), Err(HpackError::Huffman));
        // EOS itself, padded to 32 bits.
        assert_eq!(
            decode(&[0xff, 0xff, 0xff, 0xff], &mut vec![]),
            Err(HpackError::Huffman)
        );
        // The empty string.
        decode(&[], &mut out).unwrap();
    }

    #[test]
    fn test_rfc_7541_c4_and_c6_strings() {
        for (text, hex) in [
            (&b"no-cache"[..], &[0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf][..]),
            (
                b"custom-key",
                &[0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f],
            ),
            (
                b"custom-value",
                &[0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf],
            ),
            (b"302", &[0x64, 0x02]),
            (b"private", &[0xae, 0xc3, 0x77, 0x1a, 0x4b]),
        ] {
            let mut wire = vec![];
            encode(text, &mut wire);
            assert_eq!(wire, hex, "{text:?}");
            let mut back = vec![];
            decode(hex, &mut back).unwrap();
            assert_eq!(back, text);
        }
    }
}
