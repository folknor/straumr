/// Decodes a hex string into an array of exactly its length.
#[track_caller]
pub fn from_hex<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), 2 * N, "hex string has wrong length");
    let mut out = [0; N];
    for (byte, pair) in out.iter_mut().zip(text.as_bytes().as_chunks().0) {
        *byte = octet(*pair);
    }
    out
}

/// Decodes a hex string of any length and passes over ASCII whitespace in it, for fixtures
/// that are broken into lines.
#[track_caller]
pub fn from_hex_vec(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let (pairs, rest) = digits.as_chunks();
    assert!(rest.is_empty(), "hex string has odd length");
    pairs.iter().map(|pair| octet(*pair)).collect()
}

#[track_caller]
fn octet([high, low]: [u8; 2]) -> u8 {
    digit(high) << 4 | digit(low)
}

#[track_caller]
fn digit(digit: u8) -> u8 {
    match digit {
        b'0'..=b'9' => digit - b'0',
        b'a'..=b'f' => digit - b'a' + 10,
        b'A'..=b'F' => digit - b'A' + 10,
        _ => panic!("invalid hex digit {:?}", char::from(digit)),
    }
}

#[test]
fn hex_of_either_case_is_decoded() {
    assert_eq!(from_hex::<4>("00fFA09b"), [0, 0xff, 0xa0, 0x9b]);
    assert_eq!(from_hex_vec("00 fF\n\tA09b\n"), [0, 0xff, 0xa0, 0x9b]);
    assert!(from_hex_vec(" ").is_empty());
}

#[test]
fn what_is_no_hex_is_refused() {
    use std::panic::catch_unwind;
    for text in ["0", "0g", "é", "+1"] {
        assert!(catch_unwind(|| from_hex_vec(text)).is_err(), "{text}");
        assert!(catch_unwind(|| from_hex::<1>(text)).is_err(), "{text}");
    }
    // An array is written out without gaps, and has its length.
    assert!(catch_unwind(|| from_hex::<1>("0 1")).is_err());
    assert!(catch_unwind(|| from_hex::<2>("01")).is_err());
}
