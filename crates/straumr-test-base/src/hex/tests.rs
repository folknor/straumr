use super::*;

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
