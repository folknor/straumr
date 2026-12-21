//! RSA keys and PKCS#1 v1.5 and PSS signatures. Key generation is for fixtures.
mod keys;
#[cfg(test)]
mod prime;

mod codec;
mod digest_info;
#[cfg(test)]
pub(crate) mod fixtures;
mod key;
mod private_op;
// Allocation-free: works entirely in caller-supplied buffers.
mod emsa;
mod encoding;
mod pkcs1;
#[cfg(test)]
mod pss;

pub use key::{BoxedRsaPrivateKey, BoxedRsaPublicKey};
pub use keys::{RsaPrivateKey, RsaPublicKey};
pub use private_op::REFRESH_INTERVAL as BLINDING_REFRESH_INTERVAL;

pub use digest_info::Pkcs1Digest;
pub use emsa::PssShake;

/// The structural bounds every RSA key parser and checked constructor
/// applies: one value, passed to the `*_with_policy` form of each parser,
/// instead of a separate entry point per floor.
///
/// These are sanity bounds on the key itself, not a signature policy: what
/// a TLS peer's or a certificate's key must reach is
/// [`SignaturePolicy`](crate::signature_registry::SignaturePolicy)'s job,
/// and its default floor (2048 bits) is above [`RsaPolicy::DEFAULT`]'s.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RsaPolicy {
    /// Smallest modulus accepted, in bits.
    pub min_bits: usize,
    /// Largest modulus accepted, in bits. Every Montgomery multiplication
    /// is quadratic in the modulus width, so an unbounded modulus is a
    /// CPU-exhaustion lever on anything that parses peer-supplied keys.
    pub max_bits: usize,
    /// Largest public exponent accepted, in bits. The public operation
    /// costs one squaring per bit of `e`, so without a cap an SPKI carrying
    /// `e ≈ n` makes every verification as expensive as a private
    /// operation. FIPS 186-5 §A.1.1 bounds `e` below `2^256`; real
    /// exponents are 3, 17 or 65537.
    pub max_exponent_bits: usize,
    /// Most prime factors a multi-prime private key may carry (RFC 8017
    /// §3.2 `u`, counting `p` and `q`). The RFC sets no limit; OpenSSL
    /// generates at most five. Each prime costs a Montgomery context.
    pub max_primes: usize,
}

impl RsaPolicy {
    /// The default parsers' bounds: 1024 to 16384 bits, `e < 2^256`, at
    /// most eight primes. The 1024-bit floor keeps PKCS#1 v1.5 padding
    /// arithmetic far from its `k < 11` edge and refuses obviously broken
    /// moduli from a hostile SPKI.
    pub const DEFAULT: Self = Self {
        min_bits: 1024,
        max_bits: 16384,
        max_exponent_bits: 256,
        max_primes: 8,
    };

    /// **Insecure.** [`DEFAULT`](Self::DEFAULT) with the modulus floor at
    /// 256 bits, the smallest size key generation produces, so every key
    /// this crate can generate can be read back. For interop with legacy
    /// stacks and test suites (PHP's ext/openssl tests use 512-bit keys):
    /// a key this small factors in hours or less.
    pub const LEGACY: Self = Self {
        min_bits: 256,
        ..Self::DEFAULT
    };
}

impl Default for RsaPolicy {
    fn default() -> Self {
        Self::DEFAULT
    }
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
