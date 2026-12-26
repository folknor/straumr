//! P-256, P-384 and P-521 arithmetic, and X25519 key exchange.
//! Use [BoxedEcdsaPrivateKey] and [CurveId] for runtime selection.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]
// Whoever reads a key here hears what was wrong with it.
#![deny(clippy::map_err_ignore)]
pub mod boxed;
mod curve25519;
pub mod curves;
#[cfg(test)]
#[path = "tests/ecdh.rs"]
mod ecdh;
mod ecdsa;
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod memcheck;
mod p256;
mod p256_field;
mod p256_gtable;
mod parameters;
mod weierstrass;
pub mod x25519;

pub use boxed::{BoxedEcPublicKey, BoxedEcdhPrivateKey, BoxedEcdsaPrivateKey, BoxedEcdsaSignature};
#[cfg(straumr_bench)]
pub(crate) use curve25519::bench_kernel as x25519_bench_kernel;
pub use curves::CurveId;
/// Limbs of the widest prime field any curve here uses (P-521), the bound
/// every fixed-size curve buffer and the field inversion are sized by.
pub(crate) use weierstrass::MAX_LIMBS as MAX_FIELD_LIMBS;
pub use x25519::{X25519PrivateKey, X25519PublicKey};

/// Errors from elliptic-curve operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The coordinates of a public key are no point of its curve.
    InvalidInput,
    /// The scalar of a private key is zero or not below the order of the curve, or a
    /// public key beside it in the file is not its own.
    InvalidKey,
    /// The two keys of an agreement are on different curves.
    CurveMismatch,
    /// A signature failed verification.
    Verification,
    /// The encoding of a key is not valid DER or PEM, or not a PKCS#8 structure (see
    /// [`der::pkcs8`](crate::der::pkcs8)).
    Der(crate::der::Error),
    /// The structure of a key is valid DER and breaks another rule, a point has the wrong
    /// length or an unknown form, or a signature is not valid DER.
    Malformed,
    /// The deterministic generator (RFC 6979) gave no nonce for a signature.
    Entropy(crate::rng::RngError),
    /// The parameters of a key are of a curve that this crate does not have, or do not say
    /// which one it is.
    UnsupportedCurve,
    /// The algorithm that a PKCS#8 structure names is not `id-ecPublicKey`. The file can be
    /// a sound key for something else, RSA or X25519, say.
    UnexpectedAlgorithm,
    /// An encrypted PKCS#8 key was not decrypted, for the reason given.
    Decryption(crate::der::pkcs8::pbes2::Error),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::InvalidInput => f.write_str("the point is not on the elliptic curve"),
            Error::InvalidKey => f.write_str("invalid elliptic-curve private key"),
            Error::CurveMismatch => f.write_str("the keys are on different elliptic curves"),
            Error::Der(_) => f.write_str("the encoding of the elliptic-curve key is invalid"),
            Error::Entropy(_) => f.write_str("no nonce for the ECDSA signature"),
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

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Der(cause) => Some(cause),
            Self::Entropy(cause) => Some(cause),
            Self::Decryption(cause) => Some(cause),
            Self::InvalidInput
            | Self::InvalidKey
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

/// Evaluate both scalar bounds before revealing the import, retry or verification verdict.
fn scalar_in_range(is_zero: crate::ct::Choice, below_order: crate::ct::Choice) -> bool {
    (!is_zero & below_order).declassify()
}

#[cfg(test)]
mod secret_debug {
    use super::{BoxedEcdhPrivateKey, BoxedEcdsaPrivateKey, X25519PrivateKey};
    use crate::mldsa::PrivateKey;
    use crate::mlkem::{MlKem768DecapsKey, MlKem1024DecapsKey};

    // A Debug implementation would give the compiler two possible markers.
    trait Check<Marker> {
        const OK: ();
    }
    impl<T> Check<()> for T {
        const OK: () = ();
    }
    impl<T: core::fmt::Debug> Check<u8> for T {
        const OK: () = ();
    }

    const _: () = <BoxedEcdsaPrivateKey as Check<_>>::OK;
    const _: () = <BoxedEcdhPrivateKey as Check<_>>::OK;
    const _: () = <X25519PrivateKey as Check<_>>::OK;
    const _: () = <PrivateKey as Check<_>>::OK;
    const _: () = <MlKem768DecapsKey as Check<_>>::OK;
    const _: () = <MlKem1024DecapsKey as Check<_>>::OK;
}
