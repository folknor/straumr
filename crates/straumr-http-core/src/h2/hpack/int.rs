//! Prefix integers (RFC 7541 section 5.1).

use super::HpackError;
use crate::tuning::MAX_CONTINUATION;

/// Field representations and size updates (RFC 7541 section 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Representation {
    Indexed,
    Incremental,
    Update,
    Never,
    Without,
}

impl Representation {
    const fn bits(self) -> (u8, u8) {
        match self {
            Self::Indexed => (7, 0x80),
            Self::Incremental => (6, 0x40),
            Self::Update => (5, 0x20),
            Self::Never => (4, 0x10),
            Self::Without => (4, 0),
        }
    }

    pub(super) fn of(first: u8) -> Self {
        for kind in [Self::Indexed, Self::Incremental, Self::Update, Self::Never] {
            let (_, tag) = kind.bits();
            if first & tag != 0 {
                return kind;
            }
        }
        Self::Without
    }

    pub(super) fn write(self, value: usize, out: &mut Vec<u8>) {
        let (prefix, flags) = self.bits();
        encode(value, prefix, flags, out);
    }

    pub(super) fn read(self, bytes: &[u8], pos: &mut usize) -> Result<usize, HpackError> {
        decode(bytes, pos, self.bits().0)
    }
}

/// A size update has a five-bit prefix, and seven bits in each byte after it.
pub(crate) const MAX_TABLE_SIZE: u32 = 31 + ((1 << (7 * MAX_CONTINUATION)) - 1);
pub(crate) const MAX_STRING: usize = 127 + ((1 << (7 * MAX_CONTINUATION)) - 1);

/// Reads an integer with an `n`-bit prefix from `input[*pos..]`, advancing
/// `pos`. The bits above the prefix in the first byte are the caller's.
pub(crate) fn decode(input: &[u8], pos: &mut usize, n: u8) -> Result<usize, HpackError> {
    let mask = (1u16 << n) - 1;
    let first = *input.get(*pos).ok_or(HpackError::Truncated)?;
    *pos += 1;
    let prefix = u16::from(first) & mask;
    if prefix < mask {
        return Ok(usize::from(prefix));
    }
    let mut value = u64::from(mask);
    let mut shift = 0u32;
    loop {
        let b = *input.get(*pos).ok_or(HpackError::Truncated)?;
        *pos += 1;
        value += u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift >= 7 * MAX_CONTINUATION {
            return Err(HpackError::IntegerOverflow);
        }
    }
    u32::try_from(value)
        .ok()
        .and_then(|v| usize::try_from(v).ok())
        .ok_or(HpackError::IntegerOverflow)
}

/// Appends `value` with an `n`-bit prefix; `flags` holds the bits above the
/// prefix in the first byte.
pub(crate) fn encode(value: usize, n: u8, flags: u8, out: &mut Vec<u8>) {
    let mask = (1usize << n) - 1;
    if value < mask {
        out.push(flags | u8::try_from(value).expect("value fits the prefix"));
        return;
    }
    out.push(flags | u8::try_from(mask).expect("prefix is at most eight bits"));
    let mut rest = value - mask;
    while rest >= 0x80 {
        out.push(u8::try_from(rest & 0x7f).expect("masked to seven bits") | 0x80);
        rest >>= 7;
    }
    out.push(u8::try_from(rest).expect("final HPACK integer octet is below 128"));
}

#[cfg(test)]
mod tests {

    use super::*;

    fn read(bytes: &[u8], n: u8) -> Result<(usize, usize), HpackError> {
        let mut pos = 0;
        decode(bytes, &mut pos, n).map(|v| (v, pos))
    }

    #[test]
    fn test_rfc_7541_c1_examples() {
        // C.1.1: 10 with a 5-bit prefix.
        let mut out = vec![];
        encode(10, 5, 0, &mut out);
        assert_eq!(out, [0b0000_1010]);
        assert_eq!(read(&out, 5), Ok((10, 1)));
        // C.1.2: 1337 with a 5-bit prefix.
        out.clear();
        encode(1337, 5, 0, &mut out);
        assert_eq!(out, [0b0001_1111, 0b1001_1010, 0b0000_1010]);
        assert_eq!(read(&out, 5), Ok((1337, 3)));
        // C.1.3: 42 at an octet boundary.
        out.clear();
        encode(42, 8, 0, &mut out);
        assert_eq!(out, [42]);
        assert_eq!(read(&out, 8), Ok((42, 1)));
    }

    #[test]
    fn test_round_trip_at_every_prefix() {
        for n in 1..=8u8 {
            // Four continuation bytes carry 28 bits past the prefix.
            for v in [
                0usize,
                1,
                30,
                31,
                126,
                127,
                128,
                255,
                256,
                16_383,
                1 << 20,
                (1 << 28) - 1,
            ] {
                let mut out = vec![];
                encode(v, n, 0, &mut out);
                assert_eq!(read(&out, n), Ok((v, out.len())), "{v} with {n} bits");
            }
        }
    }

    #[test]
    fn test_the_caller_bits_are_ignored() {
        assert_eq!(read(&[0b1110_0011], 5), Ok((3, 1)));
    }

    #[test]
    fn test_truncated_and_overflowing() {
        assert_eq!(read(&[], 5), Err(HpackError::Truncated));
        assert_eq!(read(&[0x1f], 5), Err(HpackError::Truncated));
        assert_eq!(read(&[0x1f, 0x80], 5), Err(HpackError::Truncated));
        // Five continuation bytes: longer than anything that fits a budget.
        assert_eq!(
            read(&[0x1f, 0x80, 0x80, 0x80, 0x80, 0x01], 5),
            Err(HpackError::IntegerOverflow)
        );
        assert_eq!(
            read(&[0x1f, 0xff, 0xff, 0xff, 0xff, 0x7f], 5),
            Err(HpackError::IntegerOverflow)
        );
        // The largest value four continuation bytes can hold.
        assert_eq!(
            read(&[0x1f, 0xff, 0xff, 0xff, 0x7f], 5),
            Ok((MAX_TABLE_SIZE as usize, 5))
        );
        // Overlong but within four continuation bytes: still the value.
        assert_eq!(read(&[0x1f, 0x80, 0x80, 0x80, 0x00], 5), Ok((31, 5)));
    }
}
