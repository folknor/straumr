//! P-256, P-384 and P-521 arithmetic, and X25519 key exchange.
//!
//! [`EcdsaPrivateKey`] and [`EcPublicKey`] are on a curve that the key or the certificate names,
//! as a [`CurveId`]. Those for key agreement, [`EcdhPrivateKey`] and [`EcdhPublicKey`], have it
//! in their type, since both sides have to be on the same one.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]
// Whoever reads a key here hears what was wrong with it.
#![deny(clippy::map_err_ignore)]
pub(crate) mod agreement;
mod curve25519;
mod curves;
#[cfg(test)]
#[path = "tests/ecdh.rs"]
mod ecdh_tests;
mod ecdsa;
mod key;
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
#[path = "memcheck_tests.rs"]
mod memcheck;
#[cfg(straumr_bench)]
pub use weierstrass::bench::P256Work;
mod parameters;
mod values;
mod weierstrass;
mod x25519;

pub use agreement::{Curve, EcdhPrivateKey, EcdhPublicKey, P256, P384, P521};
pub(crate) use curve25519::selected as x25519_selected;
pub use curves::CurveId;
pub use key::{EcPublicKey, EcdsaPrivateKey, EcdsaSignature, Prehash};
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
    /// A SEC 1 point has the wrong length.
    PointLength,
    /// Unknown SEC 1 point tag.
    PointTag,
    /// Invalid key DER.
    Der(crate::der::Error),
    /// Malformed curve parameters.
    Malformed,
    /// The parameters of a key are of a curve that this crate does not have, or do not say
    /// which one it is.
    UnsupportedCurve,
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
            Error::ConflictingCurves => {
                f.write_str("SEC 1 names a different curve from the one supplied")
            }
            Error::Der(_) => f.write_str("the elliptic-curve key cannot be read"),
            Self::PointLength => f.write_str("wrong SEC 1 point length"),
            Self::PointTag => f.write_str("unknown SEC 1 point tag"),
            Error::Malformed => f.write_str("malformed elliptic-curve encoding"),
            Error::UnsupportedCurve => f.write_str("elliptic curve not supported"),
        }
    }
}

impl core::error::Error for Error
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Der(cause) => Some(cause),
            _ => None,
        }
    }
}
impl straumr_base::QuotesNobody for Error {}

impl From<crate::der::Error> for Error {
    fn from(cause: crate::der::Error) -> Self {
        Self::Der(cause)
    }
}

/// The key is on another elliptic curve than the one asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CurveMismatch;
impl core::fmt::Display for CurveMismatch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the key is on another elliptic curve")
    }
}
impl core::error::Error for CurveMismatch
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for CurveMismatch {}

/// ECDSA signature verification failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerificationFailed;
impl core::fmt::Display for VerificationFailed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ECDSA signature verification failed")
    }
}
impl core::error::Error for VerificationFailed
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for VerificationFailed {}

/// ECDSA signature decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureError {
    Der(crate::der::Error),
    ComponentRange,
}
impl core::fmt::Display for SignatureError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Der(_) => "malformed ECDSA signature",
            Self::ComponentRange => "ECDSA component outside the scalar range",
        })
    }
}
impl core::error::Error for SignatureError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Der(cause) => Some(cause),
            Self::ComponentRange => None,
        }
    }
}
impl straumr_base::QuotesNobody for SignatureError {}
impl From<crate::der::Error> for SignatureError {
    fn from(e: crate::der::Error) -> Self {
        Self::Der(e)
    }
}
