//! Which certificate a request or a status is about (`CertID`, RFC 6960 §4.1.1).
//!
//! What is read and what is written are two types. An identifier that came over the wire can name a
//! hash that nobody here knows, and is then about no certificate that anybody asks for. One that is
//! written has the certificate itself, and a hash that can be computed.
use crate::x509::{Certificate, EncodedName, Error, SerialNumber};
use alloc::vec::Vec;
use straumr_crypto::algorithm_oid;
use straumr_crypto::der::{
    AlgorithmIdentifier, Oid, OidBuf, Parameters, Reader, algorithm_identifier, encode_integer,
    encode_octet_string, encode_sequence,
};
use straumr_crypto::hash::{Digest, HashId, sha1};

/// The wire CertID. Unknown hash identifiers remain inspectable.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OcspCertId {
    /// OID of the `CertID.hashAlgorithm` (typically `id-sha1`).
    pub hash_alg_oid: OidBuf,
    /// Hash of the certificate's `issuer` **`Name` TLV** - tag and length octets
    /// included (RFC 6960 §4.1.1).
    ///
    /// Hash the complete DER `Name` element, including its tag and length.
    ///
    /// Note that no round-trip test can catch a "fix" in the other direction:
    /// this crate's own [`Response`](crate::issue::Response) would simply hash the shorter
    /// input too and still match itself, while every real responder's
    /// `CertID` would stop matching. Changing the hashed bytes here is an
    /// interop break, not a bug fix.
    pub issuer_name_hash: Vec<u8>,
    /// Hash of the issuer's `subjectPublicKey` BIT STRING value (raw key bits,
    /// no unused-bits octet).
    pub issuer_key_hash: Vec<u8>,
    /// Serial number from the response CertID.
    pub serial: SerialNumber,
}

impl OcspCertId {
    /// `CertID ::= SEQUENCE { hashAlgorithm, issuerNameHash, issuerKeyHash, serialNumber }`
    pub(super) fn read(row: &mut Reader<'_>) -> Result<Self, Error> {
        let mut cert_id = row.read_sequence()?;
        let hash_alg = AlgorithmIdentifier::read(&mut cert_id)?;
        // Tolerate either no parameters or a NULL parameter - RFC 6960 §4.3 picks
        // SHA-1 by default and RFC 5754 §2 says the parameters field MUST be
        // absent for SHA-2 family OIDs but historical responders emit NULL. We
        // accept either form. An algorithm that is not known here can have others. Its row is
        // about no certificate that anybody here asks for, and no fault of the rows beside it.
        if OcspHash::from_oid(hash_alg.oid()).is_some() {
            hash_alg.null_or_nothing()?;
        }
        let issuer_name_hash = cert_id.read_octet_string()?.to_vec();
        let issuer_key_hash = cert_id.read_octet_string()?.to_vec();
        let serial = SerialNumber::read(&mut cert_id)?;
        cert_id.finish()?;
        Ok(Self {
            hash_alg_oid: hash_alg.oid().into(),
            issuer_name_hash,
            issuer_key_hash,
            serial,
        })
    }
}

/// Digest for the two issuer hashes in an OCSP CertID.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum OcspHash {
    /// The default for interoperability: RFC 6960 §4.3 has every client support it, whatever
    /// newer responders prefer.
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

impl OcspHash {
    fn sha2(self) -> Option<HashId> {
        match self {
            Self::Sha1 => None,
            Self::Sha256 => Some(HashId::Sha256),
            Self::Sha384 => Some(HashId::Sha384),
            Self::Sha512 => Some(HashId::Sha512),
        }
    }

    fn oid(self) -> Oid<'static> {
        self.sha2().map_or(algorithm_oid::ID_SHA1, HashId::oid)
    }

    pub(super) fn from_oid(oid: Oid<'_>) -> Option<Self> {
        if oid == algorithm_oid::ID_SHA1 {
            return Some(Self::Sha1);
        }
        Some(match HashId::from_oid(oid)? {
            HashId::Sha256 => Self::Sha256,
            HashId::Sha384 => Self::Sha384,
            HashId::Sha512 => Self::Sha512,
        })
    }

    fn digest(self, bytes: &[u8]) -> Vec<u8> {
        match self.sha2() {
            None => sha1(bytes).to_vec(),
            Some(id) => straumr_crypto::with_digest!(id, D => D::digest(bytes).to_vec()),
        }
    }
}

// RFC 6960 §4.1.1 hashes the leaf's complete issuer Name TLV and the
// original subjectPublicKey bits of the issuer, excluding the unused count.
#[derive(Clone, Copy, Debug)]
pub(crate) struct KeyBits<T>(pub(crate) T);

#[derive(Clone, Debug)]
pub(crate) struct Target<T> {
    pub(crate) issuer: EncodedName<T>,
    pub(crate) key: KeyBits<T>,
    pub(crate) serial: SerialNumber,
}

pub(super) struct IssuerDigests {
    pub(super) name: Vec<u8>,
    pub(super) key: Vec<u8>,
}

impl<'a> Target<&'a [u8]> {
    pub(super) fn from_certificates(leaf: &'a Certificate, issuer: &'a Certificate) -> Self {
        Self {
            issuer: leaf.issuer_der(),
            key: KeyBits(issuer.subject_public_key_bits()),
            serial: leaf.serial_number(),
        }
    }

    fn into_owned(self) -> Target<Vec<u8>> {
        Target {
            issuer: self.issuer.owned(),
            key: KeyBits(self.key.0.to_vec()),
            serial: self.serial,
        }
    }
}

impl<T: AsRef<[u8]>> Target<T> {
    pub(super) fn digests(&self, hash: OcspHash) -> IssuerDigests {
        IssuerDigests {
            name: hash.digest(self.issuer.0.as_ref()),
            key: hash.digest(self.key.0.as_ref()),
        }
    }
}

/// The certificate that a request or a status to write is about.
#[derive(Clone, Debug)]
pub(crate) struct CertId {
    pub(crate) target: Target<Vec<u8>>,
    pub(crate) hash: OcspHash,
}

impl CertId {
    pub(super) fn new(leaf: &Certificate, issuer: &Certificate) -> Self {
        Self {
            target: Target::from_certificates(leaf, issuer).into_owned(),
            hash: OcspHash::Sha1,
        }
    }

    pub(super) fn to_der(&self) -> Vec<u8> {
        let digests = self.target.digests(self.hash);
        // With NULL, the form that historical responders emit.
        let mut body = algorithm_identifier(self.hash.oid(), Parameters::Null);
        body.extend_from_slice(&encode_octet_string(&digests.name));
        body.extend_from_slice(&encode_octet_string(&digests.key));
        body.extend_from_slice(&encode_integer(self.target.serial.magnitude()));
        encode_sequence(&body)
    }
}
