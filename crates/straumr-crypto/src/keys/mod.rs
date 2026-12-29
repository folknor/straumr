//! Keys whose algorithm is known only at run time, and how they are written down:
//! PKIX `SubjectPublicKeyInfo` for a public key, PKCS#8 for a private one.
//!
//! What a key is and what it can do belongs here, the restriction that an
//! `id-RSASSA-PSS` key carries included. Whom to trust with it and what a policy permits
//! does not.

#[cfg(test)]
mod envelope_tests;
mod formats;
pub(crate) use formats::{PrivateFormat, only_private_key};
pub mod pbes2;
pub mod pkcs8;
mod private;
mod pss;
mod public;

pub use private::{
    AnyPrivateKey, KeyOrigin, LoadedPrivateKey, PrivateKeyError, PrivateKeyKind,
    PrivateKeyReadOptions, SigningKeyRef,
};
pub use pss::{PssParams, PssParamsError, PssRestriction, PssRule};
pub use public::{AnyPublicKey, PublicKeyError};

use crate::der::{AlgorithmIdentifier, Error, Reader};

/// A borrowed `SubjectPublicKeyInfo` of a key of any kind. Only its framing has been checked:
/// [`AnyPublicKey::from_spki_der`] reads the key.
#[derive(Clone, Copy)]
pub struct SubjectPublicKeyInfo<'a> {
    /// What kind of key it is.
    pub algorithm: AlgorithmIdentifier<'a>,
    /// The content of the `subjectPublicKey` BIT STRING without its count of unused bits,
    /// which is zero. The `issuerKeyHash` of OCSP (RFC 6960 §4.1.1) and a key identifier by
    /// method 1 (RFC 5280 §4.2.1.2) hash these bytes.
    pub key: &'a [u8],
}

impl core::fmt::Debug for SubjectPublicKeyInfo<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SubjectPublicKeyInfo")
            .field("algorithm", &self.algorithm)
            .field("key_bytes", &self.key.len())
            .finish()
    }
}

impl<'a> SubjectPublicKeyInfo<'a> {
    /// Reads one that is all there is in `der`. Nothing may follow the outer SEQUENCE: a
    /// trailing byte after a well-formed one is not DER (Wycheproof `InvalidAsn`).
    pub fn from_der(der: &'a [u8]) -> Result<Self, Error> {
        let mut spki = Reader::only_sequence(der)?;
        let algorithm = AlgorithmIdentifier::read(&mut spki)?;
        let key = spki.read_bit_string()?;
        spki.finish()?;
        Ok(Self { algorithm, key })
    }
}

#[test]
fn debug_omits_payloads() {
    let bytes = [219; 4096];
    let oid = crate::der::Oid::from_body(&[1; 100]).unwrap();
    let info = SubjectPublicKeyInfo {
        algorithm: AlgorithmIdentifier::new(oid),
        key: &bytes,
    };
    let text = alloc::format!("{info:?} {info:#?}");
    assert!(text.len() < 512 && !text.contains("219"));
}
