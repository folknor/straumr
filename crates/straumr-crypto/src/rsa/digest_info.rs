//! The `DigestInfo` prefixes that PKCS#1 v1.5 signatures wrap around a hash.

use crate::der::Oid;
use crate::hash::Digest;

/// A hash usable with PKCS#1 v1.5 signatures: it carries the DER-encoded
/// `DigestInfo` prefix that precedes the hash value in the signature encoding.
pub trait Pkcs1Digest: Digest {
    /// The DER `DigestInfo` prefix (algorithm identifier + OCTET STRING header)
    /// for this hash.
    const DIGEST_INFO_PREFIX: &'static [u8];
}

// All supported digest OIDs fit short-form DER lengths. Assert that bound and the
// expected width at compile time.
#[expect(
    clippy::cast_possible_truncation,
    reason = "const assertions bound short lengths"
)]
const fn prefix<const N: usize>(oid: Oid<'_>, len: usize) -> [u8; N] {
    let oid = oid.body();
    assert!(N + len < 128 && oid.len() == N - 10);
    let mut out = [0; N];
    out[0] = 0x30;
    out[1] = (N + len - 2) as u8;
    out[2] = 0x30;
    out[3] = (N - 6) as u8;
    out[4] = 0x06;
    out[5] = (N - 10) as u8;
    let mut i = 0;
    while i < oid.len() {
        out[6 + i] = oid[i];
        i += 1;
    }
    out[N - 4] = 5;
    out[N - 2] = 4;
    out[N - 1] = len as u8;
    out
}

impl Pkcs1Digest for crate::hash::Sha1 {
    const DIGEST_INFO_PREFIX: &'static [u8] =
        &prefix::<15>(crate::algorithm_oid::ID_SHA1, Self::OUTPUT_LEN);
}

impl<D: crate::hash::IdentifiedDigest> Pkcs1Digest for D {
    const DIGEST_INFO_PREFIX: &'static [u8] = &prefix::<19>(D::ID.oid(), D::ID.output_len());
}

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
