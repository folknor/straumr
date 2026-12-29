//! P-256, P-384 and P-521 arithmetic, and X25519 key exchange.
//! Use [EcdsaPrivateKey] and [CurveId] for runtime selection.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]
// Whoever reads a key here hears what was wrong with it.
#![deny(clippy::map_err_ignore)]
mod curve25519;
pub mod curves;
#[cfg(test)]
#[path = "tests/ecdh.rs"]
mod ecdh;
mod ecdsa;
mod key;
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod memcheck;
mod p256;
#[cfg(straumr_bench)]
pub use p256::P256Work;
mod p256_field;
mod p256_gtable;
mod parameters;
mod values;
mod weierstrass;
mod x25519;

pub(crate) use curve25519::selected_kernel as x25519_selected_kernel;
pub use curves::CurveId;
pub use key::{EcPublicKey, EcdhPrivateKey, EcdsaPrivateKey, EcdsaSignature, Prehash};
pub use parameters::EcParameterFormat;
pub use x25519::{X25519Error, X25519PrivateKey, X25519PublicKey};

/// Errors from elliptic-curve operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The coordinates of a public key are no point of its curve.
    InvalidPoint,
    /// The private scalar is zero or outside the curve order.
    InvalidKey,
    /// The embedded public point disagrees with the private scalar.
    PublicKeyMismatch,
    /// SEC 1 requires version 1.
    Sec1Version,
    /// Neither the outer container nor the SEC 1 key names a curve.
    MissingCurve,
    /// Inner and outer curve identifiers disagree.
    ConflictingCurves,
    /// The two keys of an agreement are on different curves.
    CurveMismatch,
    /// A signature failed verification.
    Verification,
    /// A signature or key has invalid DER, or a key has invalid PEM or PKCS#8 (see
    /// [`keys::pkcs8`](crate::keys::pkcs8)).
    Der(crate::der::Error),
    /// The structure of a key is valid DER and breaks another rule, or a point has the wrong
    /// length or an unknown form.
    Malformed,
    /// The parameters of a key are of a curve that this crate does not have, or do not say
    /// which one it is.
    UnsupportedCurve,
    /// The algorithm that a PKCS#8 structure names is not `id-ecPublicKey`. The file can be
    /// a sound key for something else, RSA or X25519, say.
    UnexpectedAlgorithm,
    /// An encrypted PKCS#8 key was not decrypted, for the reason given.
    Decryption(crate::keys::pbes2::Error),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::InvalidPoint => f.write_str("the point is not on the elliptic curve"),
            Error::InvalidKey => f.write_str("invalid elliptic-curve private key"),
            Error::PublicKeyMismatch => {
                f.write_str("embedded EC public key does not match the private scalar")
            }
            Error::Sec1Version => f.write_str("SEC 1 private key version must be 1"),
            Error::MissingCurve => f.write_str("EC private key has no curve parameters"),
            Error::ConflictingCurves => f.write_str("SEC 1 and PKCS#8 name different curves"),
            Error::CurveMismatch => f.write_str("the keys are on different elliptic curves"),
            Error::Der(_) => f.write_str("the elliptic-curve key or signature cannot be read"),
            Error::Verification => f.write_str("ECDSA signature verification failed"),
            Error::Malformed => f.write_str("malformed elliptic-curve encoding"),
            Error::UnsupportedCurve => f.write_str("elliptic curve not supported"),
            Error::UnexpectedAlgorithm => {
                f.write_str("the algorithm of the private key is not id-ecPublicKey")
            }
            Error::Decryption(_) => f.write_str("the encrypted EC key was not decrypted"),
        }
    }
}

impl core::error::Error for Error
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Der(cause) => Some(cause),
            Self::Decryption(cause) => Some(cause),
            Self::InvalidPoint
            | Self::InvalidKey
            | Self::Sec1Version
            | Self::MissingCurve
            | Self::ConflictingCurves
            | Self::PublicKeyMismatch
            | Self::CurveMismatch
            | Self::Verification
            | Self::Malformed
            | Self::UnsupportedCurve
            | Self::UnexpectedAlgorithm => None,
        }
    }
}

impl From<crate::der::Error> for Error {
    fn from(cause: crate::der::Error) -> Self {
        Self::Der(cause)
    }
}
