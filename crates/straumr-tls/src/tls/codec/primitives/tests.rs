use super::*;

#[test]
fn only_a_number_with_a_name_makes_an_extension_type() {
    let extension = ExtensionType::from_codepoint;
    assert_eq!(extension(0), Some(ExtensionType::SERVER_NAME));
    assert_eq!(extension(0xff01), Some(ExtensionType::RENEGOTIATION_INFO));
    for unnamed in [1, 0x0a0a, 0xffff] {
        assert_eq!(extension(unnamed), None);
    }
    for number in 0..=u16::MAX {
        assert!(extension(number).is_none_or(|known| known.codepoint() == number));
    }
}
