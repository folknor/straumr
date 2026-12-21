/// Finds the first occurrence of `needle` in `hay`, eight bytes at a time.
#[inline]
pub(crate) fn find_byte(needle: u8, hay: &[u8]) -> Option<usize> {
    let pattern = u64::from_le_bytes([needle; 8]);
    let marks = |chunk: &[u8; 8]| {
        let x = u64::from_le_bytes(*chunk) ^ pattern;
        x.wrapping_sub(0x0101_0101_0101_0101) & !x & 0x8080_8080_8080_8080
    };
    // Eight bytes per step. Sixteen (two words, one branch) measured about
    // 12% slower on the head benchmarks: field lines are short (decision
    // D-45).
    let mut base = 0usize;
    let (chunks, rest) = hay.as_chunks::<8>();
    for chunk in chunks {
        let found = marks(chunk);
        if found != 0 {
            // The lowest set marker belongs to the first matching byte; the
            // borrow trick can only produce false markers above a true one.
            return Some(base + (found.trailing_zeros() / 8) as usize);
        }
        base += 8;
    }
    rest.iter().position(|&b| b == needle).map(|i| base + i)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{vec, vec::Vec};

    #[test]
    fn test_find_byte_matches_position() {
        let hay: Vec<u8> = (0..64u8).collect();
        for needle in 0..70u8 {
            assert_eq!(
                find_byte(needle, &hay),
                hay.iter().position(|&b| b == needle)
            );
        }
        assert_eq!(find_byte(b'\n', b"\x0b\x0a"), Some(1));
        assert_eq!(find_byte(1, &[0x81, 0x01]), Some(1));
    }

    #[test]
    fn test_find_byte_at_every_position_among_near_misses() {
        // The bytes next to the needle in value (and with the high bit
        // flipped) are the ones the borrow trick could mistake for it.
        for needle in [0u8, 1, b'\n', b':', b';', 0x7f, 0x80, 0xff] {
            let near = [
                needle.wrapping_sub(1),
                needle.wrapping_add(1),
                needle ^ 0x80,
                needle ^ 0x01,
            ];
            for len in 0..=50usize {
                for filler in near {
                    for at in (0..len).map(Some).chain([None]) {
                        let mut hay = vec![filler; len];
                        if let Some(i) = at {
                            hay[i] = needle;
                            // A second match later must not win.
                            if i + 3 < len {
                                hay[i + 3] = needle;
                            }
                        }
                        assert_eq!(
                            find_byte(needle, &hay),
                            hay.iter().position(|&b| b == needle),
                            "needle {needle:#x} filler {filler:#x} len {len} at {at:?}"
                        );
                    }
                }
            }
        }
    }
}
