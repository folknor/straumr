//! The parameters of RSASSA-PSS (RFC 4055), as a key and a signature state them.

#[cfg(doc)]
use super::AnyPublicKey;
use super::PublicKeyError;
use crate::algorithm_oid;
use crate::der::{
    Reader, encode_context, encode_integer, encode_sequence, oid_tlv, parse_oid, tag,
};
use crate::hash::HashId;
use alloc::vec::Vec;

/// The `RSASSA-PSS-params` (RFC 4055 §3.1) an `id-RSASSA-PSS` SPKI carries
/// when the issuer restricted the key to one parameter set.
///
/// The parser requires `trailer_field` to be 1, as RFC 4055 does, and `hash`
/// and `mgf1_hash` to be SHA-2 digests, not necessarily the same one.
///
/// The same structure describes the parameters of an `id-RSASSA-PSS`
/// *signature* `AlgorithmIdentifier`. There the salt length is the exact one,
/// and in a key it is the least that a signature may have (RFC 4055 §3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PssParams {
    /// `hashAlgorithm`.
    pub hash: HashId,
    /// The digest `maskGenAlgorithm` (always MGF1) is parameterised with.
    pub mgf1_hash: HashId,
    /// `saltLength`, in octets.
    pub salt_len: u32,
    /// `trailerField`: 1 (`0xBC`). RFC 4055 allows no other, and none is read.
    pub trailer_field: u8,
}

impl PssParams {
    /// The TLS 1.3 / X.509 profile for `hash`: MGF1 with the same digest and
    /// a salt as long as the digest output.
    pub fn for_hash(hash: HashId) -> Self {
        PssParams {
            hash,
            mgf1_hash: hash,
            salt_len: u32::try_from(hash.output_len()).expect("SHA-2 digest length fits u32"),
            trailer_field: 1,
        }
    }

    /// Reads one strict `RSASSA-PSS-params` SEQUENCE from the
    /// `AlgorithmIdentifier.parameters` that `algid` is at. The caller checks for
    /// trailing junk, and says before what it means if there are no parameters: an
    /// unrestricted key, or a signature that nobody can verify.
    ///
    /// DER `DEFAULT` handling is load-bearing: an *absent* field encodes the
    /// SHA-1 / MGF1-SHA-1 / saltLength 20 default, so an empty SEQUENCE names
    /// SHA-1 and is rejected as unsupported like any other that does,
    /// and a written saltLength of 20 is not DER. A `trailerField` other
    /// than 1 is malformed. Its default may be written: RFC 4055 §3.1 has
    /// every verifier accept both.
    pub(crate) fn decode(algid: &mut Reader<'_>) -> Result<Self, PublicKeyError> {
        let mut params = algid.read_sequence()?;
        // hashAlgorithm [0] EXPLICIT, DEFAULT sha1 - SHA-1 is unsupported,
        // so the field must be present.
        if params.peek_tag() != Some(tag::context(0)) {
            return Err(PublicKeyError::UnsupportedAlgorithm);
        }
        let hash = decode_hash_algid(params.read_tlv(tag::context(0))?)?;
        // maskGenAlgorithm [1] EXPLICIT, DEFAULT mgf1SHA1 - same reasoning.
        if params.peek_tag() != Some(tag::context(1)) {
            return Err(PublicKeyError::UnsupportedAlgorithm);
        }
        let body = params.read_tlv(tag::context(1))?;
        let mut mgf = Reader::only_sequence(body)?;
        if parse_oid(mgf.read_oid()?)?.as_slice() != algorithm_oid::ID_MGF1 {
            return Err(PublicKeyError::UnsupportedAlgorithm);
        }
        let mgf1_hash = decode_hash_algid(mgf.read_element()?)?;
        mgf.finish()?;
        // saltLength [2] EXPLICIT, DEFAULT 20.
        let salt_len = if params.peek_tag() == Some(tag::context(2)) {
            let body = params.read_tlv(tag::context(2))?;
            let mut r = Reader::new(body);
            let bytes = r.read_integer_bytes()?;
            r.finish()?;
            // No modulus has room for a salt whose length needs more bits.
            match crate::der::unsigned_u32(bytes)? {
                None | Some(20) => return Err(PublicKeyError::Malformed),
                Some(len) => len,
            }
        } else {
            20
        };
        // trailerField [3] EXPLICIT, DEFAULT 1 - the only legal value.
        if params.peek_tag() == Some(tag::context(3)) {
            let body = params.read_tlv(tag::context(3))?;
            let mut r = Reader::new(body);
            let trailer = r.read_integer_bytes()?;
            r.finish()?;
            if trailer != [1] {
                return Err(PublicKeyError::Malformed);
            }
        }
        params.finish()?;
        Ok(PssParams {
            hash,
            mgf1_hash,
            salt_len,
            trailer_field: 1,
        })
    }

    /// Encodes the DER `RSASSA-PSS-params` SEQUENCE (fields equal to their
    /// `DEFAULT` omitted, as DER requires; the digest `AlgorithmIdentifier`s
    /// carry absent parameters per RFC 4055 §2.1). A `trailer_field` other than 1 is
    /// written as it is, and [`decode`](Self::decode) refuses it.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        // hashAlgorithm: a `HashId` is never the SHA-1 default.
        let hash = encode_sequence(&oid_tlv(self.hash.oid()));
        body.extend_from_slice(&encode_context(0, &hash));
        let mgf1_hash = encode_sequence(&oid_tlv(self.mgf1_hash.oid()));
        let mgf = encode_sequence(&[oid_tlv(algorithm_oid::ID_MGF1), mgf1_hash].concat());
        body.extend_from_slice(&encode_context(1, &mgf));
        if self.salt_len != 20 {
            let salt = encode_integer(&self.salt_len.to_be_bytes());
            body.extend_from_slice(&encode_context(2, &salt));
        }
        if self.trailer_field != 1 {
            let trailer = encode_integer(&[self.trailer_field]);
            body.extend_from_slice(&encode_context(3, &trailer));
        }
        encode_sequence(&body)
    }
}

/// The RFC 4055 §1.2 use restriction an `id-RSASSA-PSS` SPKI places on its
/// RSA key: "the key MUST only be used with RSASSA-PSS", and - when
/// `RSASSA-PSS-params` are present - only with parameters compatible with
/// them (§3.3: same digest, MGF1 digest and trailer field, a salt at least
/// as long).
///
/// Carried by [`AnyPublicKey::RsaPss`] so the restriction survives the
/// round trip through [`AnyPublicKey::to_spki_der`]: a PSS-restricted key
/// re-encodes as `id-RSASSA-PSS` (parameters included), never as
/// `rsaEncryption`, and therefore never verifies a PKCS#1 v1.5 signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PssRestriction {
    /// Parameters absent: any RSASSA-PSS parameter set, never PKCS#1 v1.5.
    Unrestricted,
    /// These parameters: the digest, MGF1 digest and trailer field exactly,
    /// and at least this salt length ([`permits_params`](Self::permits_params)).
    Restricted(PssParams),
}

impl PssRestriction {
    /// The restriction that pins the key to the TLS 1.3 / X.509 profile for
    /// `hash` ([`PssParams::for_hash`]).
    pub fn for_hash(hash: HashId) -> Self {
        PssRestriction::Restricted(PssParams::for_hash(hash))
    }

    /// Whether a signature with the parameters [`PssParams::for_hash`] (MGF1
    /// over `hash`, salt = digest length) is permitted under this
    /// restriction, see [`permits_params`](Self::permits_params).
    pub fn permits(&self, hash: HashId) -> bool {
        self.permits_params(&PssParams::for_hash(hash))
    }

    /// Whether a signature made with `params` is compatible with this
    /// restriction, per RFC 4055 §3.3: always for an unrestricted key;
    /// for a restricted one the digest, the MGF1 digest and the trailer
    /// field must be the key's and the signature's salt must be at least as
    /// long as the key's.
    pub fn permits_params(&self, params: &PssParams) -> bool {
        match self {
            PssRestriction::Unrestricted => true,
            PssRestriction::Restricted(k) => {
                k.hash == params.hash
                    && k.mgf1_hash == params.mgf1_hash
                    && k.trailer_field == params.trailer_field
                    && params.salt_len >= k.salt_len
            }
        }
    }
}

/// Decodes one digest `AlgorithmIdentifier` (`SEQUENCE { OID, NULL
/// OPTIONAL }`, both encodings accepted per RFC 4055 §2.1) into a
/// [`HashId`], refusing any other digest as unsupported.
fn decode_hash_algid(der: &[u8]) -> Result<HashId, PublicKeyError> {
    let mut h = Reader::only_sequence(der)?;
    let arcs = parse_oid(h.read_oid()?)?;
    if !h.is_empty() {
        h.read_null()?;
    }
    h.finish()?;
    HashId::from_oid(arcs.as_slice()).ok_or(PublicKeyError::UnsupportedAlgorithm)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der::encode_tlv;

    /// Every salt length has one encoding, also one that is its default, which
    /// is not written.
    #[test]
    fn a_salt_length_is_read_in_its_only_encoding() {
        let hash = encode_sequence(&oid_tlv(algorithm_oid::ID_SHA256));
        let mgf = encode_sequence(&[oid_tlv(algorithm_oid::ID_MGF1), hash.clone()].concat());
        let read = |salt: Option<&[u8]>| {
            let salt = salt.map_or_else(Vec::new, |body| {
                encode_context(2, &encode_tlv(tag::INTEGER, body))
            });
            let params = [encode_context(0, &hash), encode_context(1, &mgf), salt].concat();
            let der = encode_sequence(&params);
            let read = PssParams::decode(&mut Reader::new(&der))?;
            assert_eq!(read.encode(), der);
            Ok::<_, PublicKeyError>(read.salt_len)
        };
        for (salt, len) in [
            (Some(&[0][..]), 0),
            (Some(&[32]), 32),
            (Some(&[0, 0x80]), 128),
            (Some(&[1, 0]), 256),
            (None, 20),
        ] {
            assert_eq!(read(salt), Ok(len), "{salt:?}");
        }
        for salt in [
            &[20][..],
            &[0, 20],
            &[0, 32],
            &[0, 0, 0x80],
            &[0x80],
            &[],
            &[1, 0, 0, 0, 0],
        ] {
            assert!(read(Some(salt)).is_err(), "{salt:?}");
        }
    }
}
