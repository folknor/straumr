//! P-256, P-384 and P-521 arithmetic, Ed25519 signatures and X25519 key exchange.
//! Use [BoxedEcdsaPrivateKey] and [CurveId] for runtime selection.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]
pub mod boxed;
mod boxed_curve;
mod curve25519;
pub mod curves;
#[cfg(test)]
mod ecdh;
mod ecdsa;
pub mod ed25519;
mod p256;
mod p256_field;
mod p256_gtable;
pub(crate) mod registry;
mod weierstrass;
pub mod x25519;

pub use boxed::{
    BoxedEcdhPrivateKey, BoxedEcdsaPrivateKey, BoxedEcdsaPublicKey, BoxedEcdsaSignature,
};
pub use boxed_curve::BoxedCurve;
pub use curves::CurveId;
pub use ed25519::{Ed25519PrivateKey, Ed25519PublicKey, Ed25519Signature};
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
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::InvalidInput => f.write_str("invalid elliptic-curve input"),
            Error::Verification => f.write_str("ECDSA signature verification failed"),
            Error::Malformed => f.write_str("malformed elliptic-curve encoding"),
        }
    }
}

impl core::error::Error for Error {}
