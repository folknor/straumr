use super::*;

#[test]
fn only_a_number_with_a_name_makes_a_scheme() {
    let scheme = SignatureScheme::from_codepoint;
    assert_eq!(
        scheme(0x0403),
        Some(SignatureScheme::ECDSA_SECP256R1_SHA256)
    );
    // A name is no support.
    assert_eq!(scheme(0x0201), Some(SignatureScheme::RSA_PKCS1_SHA1));
    assert!(!crate::signature_registry::SCHEMES.contains(&SignatureScheme::RSA_PKCS1_SHA1));
    for unnamed in [0, 0x0202, 0x0808, 0xffff] {
        assert_eq!(scheme(unnamed), None);
    }
    for number in 0..=u16::MAX {
        assert!(scheme(number).is_none_or(|known| known.codepoint() == number));
    }
}
