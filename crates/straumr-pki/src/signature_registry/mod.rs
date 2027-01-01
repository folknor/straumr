//! A registry of digital-signature algorithms, and a whitelist policy
//! controlling which algorithms a verifier accepts.
//!
//! [`AlgorithmId`] is a closed list of names with a stable spelling (e.g.
//! `ecdsa-secp256r1-sha256`), by which a policy permits them. What a name stands for is
//! given by its [`SignatureAlgorithm`](straumr_crypto::signature::SignatureAlgorithm) and
//! any curve or certification constraint. Crypto fits the exact algorithm to an
//! already-parsed [`AnyPublicKey`]. Policy and verification use that same pair.
//!
//! The identifier of an X.509 signature does not always name an algorithm by itself.
//! [`resolve()`] finds it for the identifier and the key, and [`verify`] verifies with it.
//!
//!
//! # Whitelist policy
//!
//! `SignaturePolicy` enforces a strict **whitelist**:
//! that an algorithm is in [`AlgorithmId::ALL`] does NOT permit it; the caller
//! has to add the id explicitly. The shipped default
//! `SignaturePolicy::modern` permits the modern IANA-blessed set -
//! RSA-PSS, RSA PKCS#1 and ECDSA, with a floor of 2048 bits for RSA. X.509
//! signature OIDs select the ECDSA hash independently of the curve.
//!
//! # Key admission
//!
//! Which keys are acceptable at all has one owner:
//! [`SignaturePolicy::admit_key`]. [`SignaturePolicy::key_from_spki`] reads an RSA key of any
//! of the [`ModulusSizes::SUPPORTED`](straumr_crypto::rsa::ModulusSizes::SUPPORTED), and then it is
//! judged by the policy: some signature that is permitted for the use can be
//! made with it, and an RSA modulus is within `min_rsa_bits` and
//! [`SignaturePolicy::MAX_RSA_BITS`]. Curves have no floor: they are permitted
//! by name. An Ed25519 key does not even parse: nothing here authenticates with it.

// A new kind of algorithm has to get an answer everywhere here.
#![deny(clippy::wildcard_enum_match_arm)]

#[doc(hidden)]
pub mod algorithm;
#[cfg(test)]
mod ec;
mod limits;
mod resolve;
#[cfg(test)]
mod rsa;
use crate::x509::Error;
#[doc(hidden)]
pub use algorithm::operations;
pub use algorithm::{AlgorithmId, UnknownAlgorithm};
pub use resolve::{resolve, verify};
use straumr_crypto::der::Oid;
use straumr_crypto::ec::CurveId;
use straumr_crypto::keys::AnyPublicKey;
#[cfg(test)]
use straumr_crypto::keys::PssRestriction;
use straumr_crypto::signature::Fitting;

use limits::DEFAULT_MIN_RSA_BITS;

/// Looks up an algorithm by the OID of an X.509 `AlgorithmIdentifier`.
pub fn find_by_oid(oid: Oid<'_>) -> Option<AlgorithmId> {
    let mut all = AlgorithmId::ALL.iter().copied();
    all.find(|id| id.x509_oid() == Some(oid))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum SignatureRefusal {
    Mismatch,
    UnsupportedAlgorithm,
    DisallowedAlgorithm,
    /// The algorithm would do, and the key that signed is not admitted.
    DisallowedKey,
}

impl From<SignatureRefusal> for Error {
    fn from(refusal: SignatureRefusal) -> Self {
        match refusal {
            SignatureRefusal::Mismatch => Self::KeyMismatch,
            SignatureRefusal::UnsupportedAlgorithm => Self::UnsupportedAlgorithm,
            SignatureRefusal::DisallowedAlgorithm => Self::DisallowedAlgorithm,
            SignatureRefusal::DisallowedKey => Self::DisallowedKey,
        }
    }
}

mod policy;

pub use policy::SignaturePolicy;
pub use policy::Use;

#[cfg(test)]
fn verify_named(
    id: AlgorithmId,
    key: &AnyPublicKey,
    message: &[u8],
    signature: straumr_crypto::signature::Signature<'_>,
) -> Result<(), Error> {
    id.with_key(key)
        .ok_or(Error::KeyMismatch)?
        .verify(message, signature)
        .map_err(Error::from)
}

#[cfg(test)]
mod tests;
