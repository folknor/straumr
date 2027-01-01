use super::*;

#[test]
fn prefixes_match_der_writer() {
    use crate::algorithm_oid;
    use crate::der::{encode_null, encode_octet_string, encode_oid, encode_sequence};
    use crate::hash::{Sha1, Sha256, Sha384, Sha512};

    fn check<D: Pkcs1Digest>(oid: Oid<'_>) {
        let digest = D::digest(b"message");
        let algorithm = encode_sequence(&[encode_oid(oid), encode_null()].concat());
        let expected = encode_sequence(&[algorithm, encode_octet_string(digest.as_ref())].concat());
        assert_eq!([D::DIGEST_INFO_PREFIX, digest.as_ref()].concat(), expected);
    }

    check::<Sha1>(algorithm_oid::ID_SHA1);
    check::<Sha256>(algorithm_oid::ID_SHA256);
    check::<Sha384>(algorithm_oid::ID_SHA384);
    check::<Sha512>(algorithm_oid::ID_SHA512);
}
