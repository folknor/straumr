//! P-256, P-384 and P-521 arithmetic, and X25519 key exchange.
//! Use [BoxedEcdsaPrivateKey] and [CurveId] for runtime selection.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]
pub mod boxed;
mod curve25519;
pub mod curves;
#[cfg(test)]
mod ecdh;
mod ecdsa;
mod p256;
mod p256_field;
mod p256_gtable;
mod parameters;
mod weierstrass;
pub mod x25519;

pub use boxed::{BoxedEcPublicKey, BoxedEcdhPrivateKey, BoxedEcdsaPrivateKey, BoxedEcdsaSignature};
pub use curves::CurveId;
/// Limbs of the widest prime field any curve here uses (P-521), the bound
/// every fixed-size curve buffer and the field inversion are sized by.
pub(crate) use weierstrass::MAX_LIMBS as MAX_FIELD_LIMBS;
pub use x25519::{X25519PrivateKey, X25519PublicKey};

/// Errors from elliptic-curve operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A scalar or coordinate was out of range, or a point was invalid / the
    /// identity where it must not be.
    InvalidInput,
    /// A signature failed verification.
    Verification,
    /// An encoded point or signature was malformed.
    Malformed,
    /// An encrypted PKCS#8 key was not decrypted, for the reason given.
    Decryption(crate::der::pkcs8::pbes2::Error),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::InvalidInput => f.write_str("invalid elliptic-curve input"),
            Error::Verification => f.write_str("ECDSA signature verification failed"),
            Error::Malformed => f.write_str("malformed elliptic-curve encoding"),
            Error::Decryption(_) => f.write_str("the encrypted EC key was not decrypted"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Decryption(cause) => Some(cause),
            Self::InvalidInput | Self::Verification | Self::Malformed => None,
        }
    }
}
