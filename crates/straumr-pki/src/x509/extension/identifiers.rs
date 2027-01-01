//! `subjectKeyIdentifier` and `authorityKeyIdentifier` (RFC 5280 §§4.2.1.1, 4.2.1.2).
//!
//! Nobody here reads the identifier of the authority: issuers are found by their names, so it says
//! nothing that counts.
use super::{Extension, Kind};
use crate::x509::Error;
use alloc::vec::Vec;
use straumr_crypto::der::{OidBuf, Reader, encode_octet_string, encode_sequence, encode_tlv, tag};
use straumr_crypto::hash::{Digest, Sha1};
use straumr_crypto::keys::{AnyPublicKey, SubjectPublicKeyInfo};

/// Nonempty identifier shared by subject and authority extensions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyIdentifier(Vec<u8>);
impl KeyIdentifier {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.is_empty() {
            return Err(straumr_crypto::der::Error::Malformed.into());
        }
        Ok(Self(bytes.to_vec()))
    }
    /// RFC 5280 method 1, over the public key bits alone.
    pub fn of(key: &AnyPublicKey) -> Result<Self, Error> {
        let spki = key.to_spki_der();
        Ok(Self::from_bits(
            SubjectPublicKeyInfo::from_der(&spki)?.key(),
        ))
    }
    pub(crate) fn from_bits(bits: &[u8]) -> Self {
        Self(Sha1::digest(bits).to_vec())
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Non-critical subjectKeyIdentifier (RFC 5280 §4.2.1.2).
pub fn subject_key_identifier(ski: &KeyIdentifier) -> Extension {
    Extension {
        oid: OidBuf::from_static(Kind::SubjectKey.oid()),
        critical: Kind::SubjectKey.write_critical(),
        value: encode_octet_string(ski.as_bytes()),
    }
}

/// `authorityKeyIdentifier` (RFC 5280 §4.2.1.1) carrying just the issuer's
/// keyIdentifier. Non-critical.
pub fn authority_key_identifier(issuer_ski: &KeyIdentifier) -> Extension {
    // AuthorityKeyIdentifier ::= SEQUENCE { keyIdentifier [0] IMPLICIT OCTET STRING OPTIONAL, ... }
    // [0] IMPLICIT OCTET STRING is a primitive context-specific tag 0x80.
    let ki = encode_tlv(tag::context_primitive::<0>(), issuer_ski.as_bytes());
    Extension {
        oid: OidBuf::from_static(Kind::AuthorityKey.oid()),
        critical: Kind::AuthorityKey.write_critical(),
        value: encode_sequence(&ki),
    }
}

pub(super) fn parse_subject_key_identifier(value: &[u8]) -> Result<KeyIdentifier, Error> {
    let mut reader = Reader::new(value);
    let identifier = reader.read_octet_string()?;
    reader.finish()?;
    KeyIdentifier::from_bytes(identifier)
}
