//! The `DigestInfo` prefixes that PKCS#1 v1.5 signatures wrap around a hash.

use crate::hash::Digest;

/// A hash usable with PKCS#1 v1.5 signatures: it carries the DER-encoded
/// `DigestInfo` prefix that precedes the hash value in the signature encoding.
pub trait Pkcs1Digest: Digest {
    /// The DER `DigestInfo` prefix (algorithm identifier + OCTET STRING header)
    /// for this hash.
    const DIGEST_INFO_PREFIX: &'static [u8];
}

// All supported digest OIDs fit short-form DER lengths and have arcs
// below 2^14. Assert those bounds and the expected width at compile time.
#[expect(
    clippy::cast_possible_truncation,
    reason = "const assertions bound short lengths and both base-128 digits"
)]
const fn prefix<const N: usize>(oid: &[u64], len: usize) -> [u8; N] {
    assert!(N + len < 128 && oid[0] <= 2 && oid[1] < 40);
    let mut out = [0; N];
    out[0] = 0x30;
    out[1] = (N + len - 2) as u8;
    out[2] = 0x30;
    out[3] = (N - 6) as u8;
    out[4] = 0x06;
    out[5] = (N - 10) as u8;
    out[6] = (40 * oid[0] + oid[1]) as u8;
    let mut i = 2;
    let mut pos = 7;
    while i < oid.len() {
        let arc = oid[i];
        assert!(arc < 1 << 14);
        if arc >= 128 {
            out[pos] = 0x80 | (arc >> 7) as u8;
            pos += 1;
        }
        out[pos] = (arc & 127) as u8;
        pos += 1;
        i += 1;
    }
    assert!(pos == N - 4);
    out[pos] = 5;
    out[pos + 2] = 4;
    out[pos + 3] = len as u8;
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
    use crate::der::{encode_null, encode_octet_string, encode_sequence, oid_tlv};
    use crate::hash::{Sha1, Sha256, Sha384, Sha512};

    fn check<D: Pkcs1Digest>(oid: &[u64]) {
        let digest = D::digest(b"message");
        let algorithm = encode_sequence(&[oid_tlv(oid), encode_null()].concat());
        let expected = encode_sequence(&[algorithm, encode_octet_string(digest.as_ref())].concat());
        assert_eq!([D::DIGEST_INFO_PREFIX, digest.as_ref()].concat(), expected);
    }

    check::<Sha1>(algorithm_oid::ID_SHA1);
    check::<Sha256>(algorithm_oid::ID_SHA256);
    check::<Sha384>(algorithm_oid::ID_SHA384);
    check::<Sha512>(algorithm_oid::ID_SHA512);
}
