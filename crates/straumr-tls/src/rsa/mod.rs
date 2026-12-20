//! RSA keys and PKCS#1 v1.5 and PSS signatures. Key generation is for fixtures.
mod keys;
#[cfg(test)]
mod prime;

mod blinding;
mod boxed;
mod digest_info;
// Allocation-free: works entirely in caller-supplied buffers.
mod emsa;
mod encoding;
mod pkcs1;
#[cfg(test)]
mod pss;
pub(crate) mod registry;

pub use boxed::{BoxedRsaPrivateKey, BoxedRsaPublicKey, MIN_RSA_INSECURE_BITS};
pub use keys::{RsaPrivateKey, RsaPublicKey};
#[cfg(test)]
pub use prime::{is_prime, random_prime};

pub use digest_info::Pkcs1Digest;
pub use emsa::PssShake;

/// Upper bound on the public exponent accepted by the parse paths (and by
/// key generation): `e < 2^256`, the FIPS 186-5 §A.1.1 limit. The public
/// operation costs one squaring per bit of `e`, so without a cap an SPKI or
/// certificate carrying `e ≈ n` makes every signature *verification* as
/// expensive as a private operation - a cheap CPU-exhaustion lever against
/// anything that validates attacker-supplied certificates. Real-world
/// exponents are 3, 17, or 65537; 256 bits is far above anything legitimate.
pub(crate) const MAX_RSA_EXPONENT_BITS: usize = 256;

/// Best-effort wipe of a buffer that held secret material (a decrypted
/// encoded message, a blinder, a raw private-op output) before it is
/// dropped, via [`crate::zeroize::Zeroize`] (volatile stores plus a compiler
/// fence, so LLVM cannot elide the stores as dead).
#[inline]
pub(crate) fn wipe(buf: &mut [u8]) {
    crate::zeroize::Zeroize::zeroize(buf);
}

/// Errors produced by RSA operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The signing salt could not be obtained.
    Entropy(crate::rng::RngError),
    /// The message (or encoded digest) is too long for the modulus.
    MessageTooLong,
    /// A signature length does not match the modulus size.
    InvalidLength,
    /// Signature verification failed.
    Verification,
    /// The key's component values are not a well-formed RSA public/private key
    /// (e.g. `e = 0`, `e` even, `e ≥ n`).
    InvalidKey,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msg = match self {
            Error::Entropy(error) => return error.fmt(f),
            Error::MessageTooLong => "message too long for RSA modulus",
            Error::InvalidLength => "signature length mismatch",
            Error::Verification => "RSA signature verification failed",
            Error::InvalidKey => "RSA key components are malformed",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for Error {}
