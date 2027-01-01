use straumr_crypto::{
    algorithm_oid,
    der::{encode_null, encode_sequence},
    keys::{AnyPublicKey, PssRule, PublicKeyError},
};

#[test]
fn rsa_pss_spki_rejects_unsupported_and_damaged_parameters() {
    let private = straumr_test_crypto::rsa_test_key_a();
    let key = private.public_key();
    // Hand-built parameter blocks the parser must reject.
    use straumr_test_crypto::pss::{params, spki};
    let spki_with = |fields: Vec<u8>| spki(&key.to_pkcs1_der(), &fields);
    let sha256 = algorithm_oid::ID_SHA256;
    // Empty params = every DEFAULT = SHA-1: unsupported.
    assert_eq!(
        AnyPublicKey::from_spki_der(&spki_with(encode_sequence(&[]))).err(),
        Some(PublicKeyError::PssAlgorithm)
    );
    // SHA-1 named explicitly, or a non-SHA-2 digest: unsupported.
    let sha1 = params(
        algorithm_oid::ID_SHA1,
        Some(algorithm_oid::ID_SHA1),
        None,
        None,
    );
    assert_eq!(
        AnyPublicKey::from_spki_der(&spki_with(sha1)).err(),
        Some(PublicKeyError::PssAlgorithm)
    );
    // Hash present but MGF absent (= MGF1-SHA-1 default): unsupported.
    let no_mgf = params(sha256, None, None, None);
    assert_eq!(
        AnyPublicKey::from_spki_der(&spki_with(no_mgf)).err(),
        Some(PublicKeyError::PssAlgorithm)
    );
    // trailerField 2 is not a value RFC 4055 allows.
    let bad_trailer = params(sha256, Some(sha256), Some(32), Some(2));
    assert_eq!(
        AnyPublicKey::from_spki_der(&spki_with(bad_trailer)).err(),
        Some(PublicKeyError::PssParameters(PssRule::TrailerField))
    );
    // Trailing junk after the params inside the AlgorithmIdentifier.
    let mut junk = params(sha256, Some(sha256), Some(32), None);
    junk.extend_from_slice(&encode_null());
    assert!(AnyPublicKey::from_spki_der(&spki_with(junk)).is_err());
}

#[test]
fn raw_fields_keep_absence_distinct_from_null_and_empty_sequences() {
    use straumr_test_crypto::pss::{Null, hash_field, identifier, mask_field};
    use straumr_test_support_unobserved::from_hex_vec;
    let hash = algorithm_oid::ID_SHA256;
    assert_eq!(identifier(&[]), from_hex_vec("300b 06092a864886f70d01010a"));
    assert_eq!(
        identifier(&encode_sequence(&[])),
        from_hex_vec("300d 06092a864886f70d01010a 3000")
    );
    assert_eq!(
        hash_field(hash, Null::Omitted),
        from_hex_vec("a00d 300b 0609608648016503040201")
    );
    assert_eq!(
        hash_field(hash, Null::Present),
        from_hex_vec("a00f 300d 0609608648016503040201 0500")
    );
    assert_eq!(
        mask_field(hash, Null::Omitted),
        from_hex_vec("a11a 3018 06092a864886f70d010108 300b 0609608648016503040201")
    );
    assert_eq!(
        mask_field(hash, Null::Present),
        from_hex_vec("a11c 301a 06092a864886f70d010108 300d 0609608648016503040201 0500")
    );
}
