use super::*;

#[test]
fn debug_omits_payloads() {
    let bytes = [219; 4096];
    let oid = crate::der::Oid::from_body(&[1; 100]).unwrap();
    let info = SubjectPublicKeyInfo {
        algorithm: AlgorithmIdentifier::new(oid),
        key: &bytes,
        key_position: 0,
    };
    let text = alloc::format!("{info:?} {info:#?}");
    assert!(text.len() < 512 && !text.contains("219"));
}
