//! Keys whose algorithm is known only at run time, and how they are written down:
//! PKIX `SubjectPublicKeyInfo` for a public key, PKCS#8 for a private one.
//!
//! What a key is and what it can do belongs here, the restriction that an
//! `id-RSASSA-PSS` key carries included. Whom to trust with it and what a policy permits
//! does not.

mod private;
mod pss;
mod public;

pub use private::{AnyPrivateKey, Pkcs8ReadOptions, PrivateKeyError};
pub use pss::{PssParams, PssRestriction};
pub use public::{AnyPublicKey, PublicKeyError};

use crate::der::{Error, Reader};

/// The raw `subjectPublicKey` BIT STRING content of a DER
/// `SubjectPublicKeyInfo` TLV - the bytes an OCSP `issuerKeyHash` is computed
/// over (RFC 6960 §4.1.1: excluding the tag, length and unused-bits octets).
/// SKI method 1 hashes the same bytes, including for a newly generated key.
///
/// The algorithm is not looked at, so this reads a key of any kind.
pub(crate) fn spki_key_bits(spki_der: &[u8]) -> Result<&[u8], Error> {
    let mut spki = Reader::only_sequence(spki_der)?;
    spki.read_sequence()?; // AlgorithmIdentifier
    let bits = spki.read_bit_string()?;
    spki.finish()?;
    Ok(bits)
}
