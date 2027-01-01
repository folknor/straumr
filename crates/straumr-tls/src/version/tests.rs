use super::*;

#[test]
fn wire_decoding_is_canonical() {
    for code in 0..=u8::MAX {
        assert_eq!(AlertDescription::from_u8(code).as_u8(), code);
        assert_eq!(ContentType::from_u8(code).as_u8(), code);
    }
    assert_eq!(
        ProtocolVersion::from_codepoint(0x0304),
        Some(ProtocolVersion::TLSv1_3)
    );
    assert_eq!(AlertDescription::from_u8(48), AlertDescription::UnknownCa);
}
