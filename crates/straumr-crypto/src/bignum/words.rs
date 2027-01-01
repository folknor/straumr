//! What [`Uint`](super::Uint) and [`BoxedUint`](super::BoxedUint) do alike, over
//! little-endian limbs that they lend.
//!
//! Nothing here allocates, and nothing releases a secret: the owner of the limbs keeps the
//! memory and says what may show. Except in [`bit_len`] the time depends on the lengths and
//! on the shift, which are public, and never on a limb.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

use super::uint::{LIMB_BITS, Limb, sbb};

/// The position of the highest bit that is set, plus one, and zero for zero. Takes variable
/// time.
pub(super) const fn bit_len(limbs: &[Limb]) -> usize {
    let mut i = limbs.len();
    while i > 0 {
        i -= 1;
        if limbs[i] != 0 {
            return magnitude_bits(i, limbs[i].leading_zeros());
        }
    }
    0
}

/// The bit length of a number with this many limbs below its highest one. Capped at
/// `usize::MAX`, as in `der::unsigned_magnitude`: on 32-bit targets the bytes can fit in
/// memory even when their bit count would wrap into the range of ordinary key sizes.
pub(super) const fn magnitude_bits(lower_limbs: usize, top_zeros: u32) -> usize {
    lower_limbs
        .saturating_mul(LIMB_BITS)
        .saturating_add(LIMB_BITS - top_zeros as usize)
}

/// Writes `limbs >> shift` to `out`, which is as long. The shift is **public**. One of all the
/// bits or more gives zero.
pub(super) fn shr(limbs: &[Limb], shift: usize, out: &mut [Limb]) {
    assert_eq!(limbs.len(), out.len(), "a shift keeps the width");
    let (whole, bits) = (shift / LIMB_BITS, shift % LIMB_BITS);
    let from = &limbs[whole.min(limbs.len())..];
    for (i, slot) in out.iter_mut().enumerate() {
        let low = from.get(i).map_or(0, |limb| limb >> bits);
        // Nothing comes from the next limb if whole limbs are shifted.
        let high = match from.get(i + 1) {
            Some(limb) if bits > 0 => limb << (LIMB_BITS - bits),
            _ => 0,
        };
        *slot = low | high;
    }
}

/// Reads big-endian octets over all of `limbs`, which have room for them. Leading zeros are
/// read like any other octet.
pub(super) const fn read_be(bytes: &[u8], limbs: &mut [Limb]) {
    let len = bytes.len();
    assert!(len.div_ceil(8) <= limbs.len(), "more octets than limbs");
    let mut i = 0;
    while i < limbs.len() {
        limbs[i] = 0;
        i += 1;
    }
    // Octet by octet, because a `const fn` cannot index by a range.
    let mut j = 0;
    while j < len {
        limbs[j / 8] |= (bytes[len - 1 - j] as Limb) << (8 * (j % 8));
        j += 1;
    }
}

/// Writes the lowest octets big-endian, as many as `out` has, with zeros above the limbs. The
/// caller knows that the octets left out are zero, or has checked it.
pub(super) fn write_be(limbs: &[Limb], out: &mut [u8]) {
    for (i, octets) in out.rchunks_mut(8).enumerate() {
        let limb = limbs.get(i).copied().unwrap_or(0).to_be_bytes();
        octets.copy_from_slice(&limb[8 - octets.len()..]);
    }
}

/// What `a - b` borrows: 1 if `a < b`, and 0 if not. Goes through all limbs of the longer one.
/// The shorter one has zeros above it.
pub(super) fn borrow(a: &[Limb], b: &[Limb]) -> Limb {
    let mut borrow = 0;
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i), b.get(i));
        borrow = sbb(x.copied().unwrap_or(0), y.copied().unwrap_or(0), borrow).1;
    }
    borrow
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALUE: u128 = 0x8123_4567_89ab_cdef_fedc_ba98_7654_3211;

    fn limbs(value: u128) -> [Limb; 2] {
        [value as Limb, (value >> 64) as Limb]
    }

    #[test]
    fn bit_lengths_saturate_only_when_the_count_overflows() {
        // Model the top limb without allocating the entire integer.
        let last = usize::MAX / LIMB_BITS;
        assert_eq!(magnitude_bits(last, 2), usize::MAX - 1);
        assert_eq!(magnitude_bits(last, 1), usize::MAX);
        assert_eq!(magnitude_bits(last, 0), usize::MAX);
        assert_eq!(magnitude_bits(last + 1, 63), usize::MAX);

        for (limbs, expected) in [
            (&[][..], 0),
            (&[0, 0, 0], 0),
            (&[1, 0, 0], 1),
            (&[0, 2, 0], 66),
            (&[0, 0, 1 << 63], 192),
        ] {
            assert_eq!(bit_len(limbs), expected);
        }
    }

    /// At every shift, also of whole limbs, of all bits and of more.
    #[test]
    fn shifts_match_u128() {
        for shift in 0..=200 {
            let mut out = [Limb::MAX; 2];
            shr(&limbs(VALUE), shift, &mut out);
            let expected = u32::try_from(shift)
                .ok()
                .and_then(|shift| VALUE.checked_shr(shift))
                .unwrap_or(0);
            assert_eq!(out, limbs(expected), "{shift}");
        }
    }

    /// Of every length, in limbs that had something in them.
    #[test]
    fn octets_match_u128() {
        let octets = VALUE.to_be_bytes();
        for len in 0..=16 {
            let low = &octets[16 - len..];
            let mut read = [Limb::MAX; 3];
            read_be(low, &mut read);
            let mut padded = [0; 16];
            padded[16 - len..].copy_from_slice(low);
            let [a, b] = limbs(u128::from_be_bytes(padded));
            assert_eq!(read, [a, b, 0], "{len}");

            let mut written = [0xaa; 16];
            write_be(&limbs(VALUE), &mut written[..len]);
            assert_eq!(&written[..len], low);
        }
        let mut wide = [0xaa; 21];
        write_be(&limbs(VALUE), &mut wide);
        assert_eq!((&wide[..5], &wide[5..]), (&[0; 5][..], &octets[..]));
    }

    #[test]
    #[should_panic(expected = "more octets than limbs")]
    fn too_many_octets_are_not_read() {
        read_be(&[0; 9], &mut [0]);
    }

    /// Limbs that only one of the two has count, whichever it is.
    #[test]
    fn borrows_compare_numbers_of_different_widths() {
        for (a, b, less) in [
            (&[5][..], &[5, 0, 0][..], 0),
            (&[5, 0, 0], &[5], 0),
            (&[5], &[4, 0, 1], 1),
            (&[4, 0, 1], &[5], 0),
            (&[Limb::MAX], &[0, 1], 1),
            (&[0, 1], &[Limb::MAX], 0),
            (&[], &[1], 1),
            (&[1], &[], 0),
        ] {
            assert_eq!(borrow(a, b), less, "{a:?} {b:?}");
        }
    }
}
