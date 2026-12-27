//! The parameters of RSASSA-PSS (RFC 4055), as a key and a signature state them.

#[cfg(doc)]
use super::AnyPublicKey;
use super::PublicKeyError;
use crate::algorithm_oid;
use crate::der::{
    AlgorithmIdentifier, Error, Oid, Reader, algorithm_identifier, algorithm_identifier_with,
    encode_context, encode_integer, encode_sequence, tag,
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

    /// Reads the strict `RSASSA-PSS-params` that the parameters of `algorithm` are. The
    /// caller says before what it means if there are none: an unrestricted key, or a
    /// signature that nobody can verify.
    ///
    /// DER `DEFAULT` handling is load-bearing: an *absent* field encodes the
    /// SHA-1 / MGF1-SHA-1 / saltLength 20 default, so an empty SEQUENCE names
    /// SHA-1 and is rejected as unsupported like any other that does,
    /// and a written saltLength of 20 is not DER. A `trailerField` other
    /// than 1 is malformed. Its default may be written: RFC 4055 §3.1 has
    /// every verifier accept both.
    pub fn from_algorithm(algorithm: &AlgorithmIdentifier<'_>) -> Result<Self, PublicKeyError> {
        let written = Written::read(algorithm)?;
        let hash = supported_hash(&written.hash)?;
        let mgf1_hash = written
            .mgf1_hash
            .ok_or(PublicKeyError::UnsupportedAlgorithm)?;
        let mgf1_hash = supported_hash(&mgf1_hash)?;
        let salt_len = match written.salt_len {
            None => 20,
            // No modulus has room for a salt whose length needs more bits.
            Some(body) => match crate::der::unsigned_u32(body)? {
                None | Some(20) => return Err(PublicKeyError::Malformed),
                Some(len) => len,
            },
        };
        if !matches!(written.trailer_field, None | Some([1])) {
            return Err(PublicKeyError::Malformed);
        }
        Ok(PssParams {
            hash,
            mgf1_hash,
            salt_len,
            trailer_field: 1,
        })
    }

    /// The digests that the parameters of `algorithm` name, supported or not: the one over
    /// the message, and the one in the mask. There is none in a mask that is not MGF1. What is
    /// left out stands for SHA-1, but there have to be parameters.
    ///
    /// This does not judge the salt length or the trailer field.
    pub fn named_digests<'a>(
        algorithm: &AlgorithmIdentifier<'a>,
    ) -> Result<(Oid<'a>, Option<Oid<'a>>), Error> {
        let written = Written::read(algorithm)?;
        Ok((
            written.hash.oid(),
            written.mgf1_hash.map(|mgf1_hash| mgf1_hash.oid()),
        ))
    }

    /// Encodes the DER `RSASSA-PSS-params` SEQUENCE (fields equal to their
    /// `DEFAULT` omitted, as DER requires; the digest `AlgorithmIdentifier`s
    /// carry absent parameters per RFC 4055 §2.1). A `trailer_field` other than 1 is
    /// written as it is, and [`from_algorithm`](Self::from_algorithm) refuses it.
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        // hashAlgorithm: a `HashId` is never the SHA-1 default.
        let hash = algorithm_identifier(self.hash.oid(), false);
        body.extend_from_slice(&encode_context(0, &hash));
        let mgf1_hash = algorithm_identifier(self.mgf1_hash.oid(), false);
        let mgf = algorithm_identifier_with(algorithm_oid::ID_MGF1, &mgf1_hash);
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

/// `RSASSA-PSS-params` as they are written, with SHA-1 where they leave a digest out. Only the
/// structure has been checked: every field is what its type has it be, in order, and nothing
/// follows.
struct Written<'a> {
    hash: AlgorithmIdentifier<'a>,
    /// `None` if the mask is not MGF1, whose parameters are the only ones known here.
    mgf1_hash: Option<AlgorithmIdentifier<'a>>,
    /// The body of an INTEGER, which nobody has looked at yet.
    salt_len: Option<&'a [u8]>,
    trailer_field: Option<&'a [u8]>,
}

impl<'a> Written<'a> {
    fn read(algorithm: &AlgorithmIdentifier<'a>) -> Result<Self, Error> {
        let mut params = algorithm.parameters().read_sequence()?;
        let mut field = |number| {
            let number = tag::context(number);
            (params.peek_tag() == Some(number))
                .then(|| params.read_tlv(number))
                .transpose()
        };
        let [hash, mask, salt_len, trailer_field] = [field(0)?, field(1)?, field(2)?, field(3)?];
        params.finish()?;

        let sha1 = AlgorithmIdentifier::new(algorithm_oid::ID_SHA1);
        let hash = hash.map_or(Ok(sha1), AlgorithmIdentifier::from_der)?;
        let mgf1_hash = match mask.map(AlgorithmIdentifier::from_der).transpose()? {
            None => Some(sha1),
            Some(mask) if mask.oid() == algorithm_oid::ID_MGF1 => {
                let mut parameters = mask.parameters();
                Some(AlgorithmIdentifier::read(&mut parameters)?)
            }
            Some(_) => None,
        };
        let integer = |body| {
            let mut field = Reader::new(body);
            let integer = field.read_integer_bytes()?;
            field.finish()?;
            Ok::<_, crate::der::Error>(integer)
        };
        Ok(Self {
            hash,
            mgf1_hash,
            salt_len: salt_len.map(integer).transpose()?,
            trailer_field: trailer_field.map(integer).transpose()?,
        })
    }
}

/// The digest that `algorithm` names, with `NULL` or without parameters (RFC 4055 §2.1). What
/// another digest has for parameters is no fault.
fn supported_hash(algorithm: &AlgorithmIdentifier<'_>) -> Result<HashId, PublicKeyError> {
    let hash = HashId::from_oid(algorithm.oid()).ok_or(PublicKeyError::UnsupportedAlgorithm)?;
    algorithm.null_or_nothing()?;
    Ok(hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der::encode_tlv;

    /// Every salt length has one encoding, also one that is its default, which
    /// is not written.
    #[test]
    fn a_salt_length_is_read_in_its_only_encoding() {
        let hash = algorithm_identifier(algorithm_oid::ID_SHA256, false);
        let mgf = algorithm_identifier_with(algorithm_oid::ID_MGF1, &hash);
        let read = |salt: Option<&[u8]>| {
            let salt = salt.map_or_else(Vec::new, |body| {
                encode_context(2, &encode_tlv(tag::INTEGER, body))
            });
            let params = [encode_context(0, &hash), encode_context(1, &mgf), salt].concat();
            let der = encode_sequence(&params);
            let algorithm = algorithm_identifier_with(algorithm_oid::ID_RSASSA_PSS, &der);
            let read = PssParams::from_algorithm(&AlgorithmIdentifier::from_der(&algorithm)?)?;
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
