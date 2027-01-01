use super::*;

#[test]
fn registered_sha2_identifiers() {
    use crate::hash::{IdentifiedDigest, Sha256, Sha384, Sha512};
    use crate::with_digest;
    let expected = [(Sha256::ID, 1), (Sha384::ID, 2), (Sha512::ID, 3)];
    assert_eq!(expected.len(), HashId::ALL.len());
    for (id, arc) in expected {
        assert_eq!(id.oid().body(), &[96, 134, 72, 1, 101, 3, 4, 2, arc]);
        assert_eq!(HashId::from_oid(id.oid()), Some(id));
        assert_eq!(with_digest!(id, D => D::ID), id);
    }
    assert_eq!(HashId::from_oid(crate::algorithm_oid::ID_SHA1), None);
}
