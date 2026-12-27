//! DEFLATE as RFC 1951 has it, bit by bit, to hold the client's decoder against. It was written from
//! the RFC and shares nothing with a decoder that anybody ships, since those have a fault in common
//! now and then.

/// Why there is no more.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Stop {
    Short,
    Bad(&'static str),
    /// A block that describes 31 or 32 distance codes. RFC 1951 (3.2.7) lets it, though the last two
    /// can never be used. zlib refuses it, and so does the client.
    Distances,
    /// The output is longer than was asked for.
    Large,
}
use Stop::Bad;

pub(super) struct Bits<'a> {
    content: &'a [u8],
    /// In bits.
    at: usize,
}
impl<'a> Bits<'a> {
    pub(super) fn new(content: &'a [u8]) -> Self {
        Self { content, at: 0 }
    }
    /// How many bytes were begun.
    pub(super) fn bytes(&self) -> usize {
        self.at.div_ceil(8)
    }
    fn bit(&mut self) -> Result<usize, Stop> {
        let byte = self.content.get(self.at / 8).ok_or(Stop::Short)?;
        let bit = byte >> (self.at % 8) & 1;
        self.at += 1;
        Ok(bit.into())
    }
    /// The lowest bit comes first.
    fn number(&mut self, bits: usize) -> Result<usize, Stop> {
        let mut number = 0;
        for place in 0..bits {
            number |= self.bit()? << place;
        }
        Ok(number)
    }
}

/// 3.2.2: codes of one length follow each other in the order of their symbols, and a longer code
/// comes behind all that are shorter.
struct Code {
    /// How many codes there are of each length.
    counts: [usize; 16],
    symbols: Vec<usize>,
}
impl Code {
    /// `lone` allows what 3.2.7 has for distances: no code at all, or a single one of one bit. zlib
    /// allows the latter for literals too, where it can only be the end of the block.
    fn new(lengths: &[usize], lone: bool) -> Result<Self, Stop> {
        let mut counts = [0; 16];
        let mut symbols = Vec::new();
        for (length, count) in counts.iter_mut().enumerate().skip(1) {
            let of = (0..lengths.len()).filter(|&symbol| lengths[symbol] == length);
            let before = symbols.len();
            symbols.extend(of);
            *count = symbols.len() - before;
        }
        // The share of all codes that is used, in units of the longest ones.
        let used: usize = (1..16).map(|length| counts[length] << (15 - length)).sum();
        let single = symbols.is_empty() || symbols.len() == 1 && counts[1] == 1;
        if used > 1 << 15 {
            return Err(Bad("too many codes"));
        }
        if used < 1 << 15 && !(lone && single) {
            return Err(Bad("codes that stand for nothing"));
        }
        Ok(Self { counts, symbols })
    }

    /// The first bit of a code is its highest.
    fn read(&self, bits: &mut Bits<'_>) -> Result<usize, Stop> {
        let (mut code, mut first, mut before) = (0, 0, 0);
        for &count in &self.counts[1..] {
            if before == self.symbols.len() {
                break;
            }
            code = code << 1 | bits.bit()?;
            first <<= 1;
            if code < first + count {
                return Ok(self.symbols[before + code - first]);
            }
            first += count;
            before += count;
        }
        Err(Bad("a code that stands for nothing"))
    }
}

/// The lowest value of each symbol, where every symbol goes on from the one before it, and
/// `extra` says how many bits a symbol has behind it.
fn base(symbol: usize, first: usize, extra: fn(usize) -> usize) -> usize {
    first + (0..symbol).map(|symbol| 1 << extra(symbol)).sum::<usize>()
}
fn length_extra(symbol: usize) -> usize {
    (symbol / 4).saturating_sub(1)
}
fn distance_extra(symbol: usize) -> usize {
    (symbol / 2).saturating_sub(1)
}

/// The codes of a block for literals and lengths, and for distances.
fn described(bits: &mut Bits<'_>) -> Result<(Code, Code), Stop> {
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let literals = bits.number(5)? + 257;
    let distances = bits.number(5)? + 1;
    let count = bits.number(4)? + 4;
    if literals > 286 {
        return Err(Bad("more literals and lengths than there are"));
    }
    if distances > 30 {
        return Err(Stop::Distances);
    }
    let mut lengths = [0; 19];
    for &symbol in &ORDER[..count] {
        lengths[symbol] = bits.number(3)?;
    }
    let code = Code::new(&lengths, false)?;
    let all = literals + distances;
    let mut lengths = Vec::new();
    while lengths.len() < all {
        let (length, times) = match code.read(bits)? {
            16 => {
                let last = *lengths.last().ok_or(Bad("a repetition of nothing"))?;
                (last, 3 + bits.number(2)?)
            }
            17 => (0, 3 + bits.number(3)?),
            18 => (0, 11 + bits.number(7)?),
            length => (length, 1),
        };
        lengths.resize(lengths.len() + times, length);
    }
    if lengths.len() > all {
        return Err(Bad("a repetition that is too long"));
    }
    let (literals, distances) = lengths.split_at(literals);
    if literals[256] == 0 {
        return Err(Bad("a block that cannot end"));
    }
    Ok((Code::new(literals, true)?, Code::new(distances, true)?))
}

/// One stream, added to `out`. No match reaches back before that, and `most` is for all of `out`.
pub(super) fn stream(bits: &mut Bits<'_>, out: &mut Vec<u8>, most: usize) -> Result<(), Stop> {
    let start = out.len();
    loop {
        let last = bits.bit()? == 1;
        let (literals, distances) = match bits.number(2)? {
            0 => {
                bits.at = bits.at.next_multiple_of(8);
                let len = bits.number(16)?;
                if bits.number(16)? != !len & 0xffff {
                    return Err(Bad("a stored length that is not confirmed"));
                }
                for _ in 0..len {
                    out.push(bits.number(8)?.to_le_bytes()[0]);
                }
                if out.len() > most {
                    return Err(Stop::Large);
                }
                if last {
                    return Ok(());
                }
                continue;
            }
            1 => {
                let lengths = [[8; 144].as_slice(), &[9; 112], &[7; 24], &[8; 8]].concat();
                (Code::new(&lengths, false)?, Code::new(&[5; 32], false)?)
            }
            2 => described(bits)?,
            _ => return Err(Bad("a kind of block that there is not")),
        };
        loop {
            let length = match literals.read(bits)? {
                256 => break,
                byte @ 0..256 => {
                    out.push(byte.to_le_bytes()[0]);
                    if out.len() > most {
                        return Err(Stop::Large);
                    }
                    continue;
                }
                285 => 258,
                // With all its extra bits set 284 gives 258 as well. RFC 1951 (3.2.5) ends its range at
                // 257, and zlib takes it, as the client does: there is one thing it can mean.
                symbol @ 257..285 => {
                    let symbol = symbol - 257;
                    base(symbol, 3, length_extra) + bits.number(length_extra(symbol))?
                }
                _ => return Err(Bad("a length that there is not")),
            };
            let symbol = distances.read(bits)?;
            if symbol > 29 {
                return Err(Bad("a distance that there is not"));
            }
            let distance = base(symbol, 1, distance_extra) + bits.number(distance_extra(symbol))?;
            if distance > out.len() - start {
                return Err(Bad("a match before the first byte"));
            }
            for _ in 0..length {
                out.push(out[out.len() - distance]);
            }
            if out.len() > most {
                return Err(Stop::Large);
            }
        }
        if last {
            return Ok(());
        }
    }
}

/// A stream without content, in a block that describes so many distance codes, from 11 on, and
/// uses none.
pub(super) fn describes(distances: usize) -> Vec<u8> {
    let mut bits = Vec::new();
    let mut number = |number: usize, len: usize| bits.extend((0..len).map(|at| number >> at & 1));
    number(1, 1);
    number(2, 2);
    number(0, 5);
    number(distances - 1, 5);
    // The lengths 18 and 1 get a code of one bit each: 1 and 0.
    number(18 - 4, 4);
    for place in 0..18 {
        number(usize::from(place == 2 || place == 17), 3);
    }
    // Nothing for 256 literals, one bit for the end of the block, and no distance.
    for zeros in [138, 118] {
        number(1, 1);
        number(zeros - 11, 7);
    }
    number(0, 1);
    number(1, 1);
    number(distances - 11, 7);
    number(0, 1);
    bits.chunks(8)
        .map(|byte| {
            let byte = byte.iter().rev().fold(0, |all, bit| all << 1 | bit);
            byte.to_le_bytes()[0]
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(content: &[u8]) -> (Vec<u8>, Result<(), Stop>, usize) {
        let mut bits = Bits::new(content);
        let mut out = b"before".to_vec();
        let end = stream(&mut bits, &mut out, 1 << 20);
        (out.split_off(6), end, bits.bytes())
    }

    #[test]
    fn the_tables_are_those_of_the_rfc() {
        for (symbol, first) in [(0, 3), (7, 10), (8, 11), (12, 19), (20, 67), (27, 227)] {
            assert_eq!(base(symbol, 3, length_extra), first);
        }
        for (symbol, first) in [(0, 1), (3, 4), (4, 5), (10, 33), (28, 16385), (29, 24577)] {
            assert_eq!(base(symbol, 1, distance_extra), first);
        }
    }

    #[test]
    fn a_match_stays_in_its_stream() {
        let (out, end, _) = all(b"\x03\x02\0");
        assert_eq!(
            (&out[..], end),
            (&b""[..], Err(Bad("a match before the first byte")))
        );
    }

    /// Both take the length that the RFC leaves out of the range of 284.
    #[test]
    fn a_length_of_258_in_two_ways() {
        // The fixed code: a literal zero, a length of 258 at a distance of one, and the end.
        let codes = |length: &[(usize, u32)]| {
            let mut bits = vec![1, 1, 0];
            let all = [&[(0x30, 8)], length, &[(0, 5), (0, 7)]].concat();
            for (code, len) in all {
                bits.extend((0..len).rev().map(|at| code >> at & 1));
            }
            let bytes = bits.chunks(8).map(|byte| {
                let byte = byte.iter().rev().fold(0, |all, bit| all << 1 | bit);
                byte.to_le_bytes()[0]
            });
            bytes.collect::<Vec<_>>()
        };
        for length in [&[(0xc5, 8)][..], &[(0xc4, 8), (31, 5)]] {
            let content = codes(length);
            assert_eq!(all(&content), (vec![0; 259], Ok(()), content.len()));
            let mut inflate = zlib_rs::Inflate::new(false, 15);
            let other = inflate.decompress(&content, &mut [0; 300], zlib_rs::InflateFlush::NoFlush);
            assert_eq!(
                (other, inflate.total_out()),
                (Ok(zlib_rs::Status::StreamEnd), 259)
            );
        }
    }

    /// The client's decoder refuses 31 and 32, which the RFC allows.
    #[test]
    fn how_many_distances_a_block_can_describe() {
        for distances in 11..=32 {
            let content = describes(distances);
            let (out, end, read) = all(&content);
            let mut inflate = zlib_rs::Inflate::new(false, 15);
            let other = inflate.decompress(&content, &mut [0; 8], zlib_rs::InflateFlush::NoFlush);
            assert!(out.is_empty());
            if distances > 30 {
                assert_eq!(end, Err(Stop::Distances));
                assert_eq!(other, Err(zlib_rs::InflateError::DataError));
            } else {
                assert_eq!((end, read), (Ok(()), content.len()));
                assert_eq!(other, Ok(zlib_rs::Status::StreamEnd));
            }
        }
    }
}
