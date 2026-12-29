//! RSA keys, their generation, and PKCS#1 v1.5 and PSS signatures.

mod codec;
mod digest_info;
mod emsa;
#[cfg(test)]
#[path = "tests/encoding.rs"]
mod encoding_tests;
#[cfg(test)]
#[path = "tests/fixtures.rs"]
pub(crate) mod fixtures;
mod key;
mod keygen;
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod memcheck;
#[cfg(test)]
#[path = "tests/pkcs1.rs"]
mod pkcs1;
mod pkcs1v15;
mod private_op;
mod pss;
mod work;
pub use pss::{DigestPss, PssSalt, PssSpec};

pub use key::{ExtraCrt, Factors, PrivateComponents, RsaPrivateKey, RsaPublicKey, SuppliedCrt};
#[cfg(any(test, straumr_probe))]
pub use private_op::assert_fresh_blinding;

pub use digest_info::Pkcs1Digest;
pub use emsa::{Mgf1Scheme, PssHasher, PssShake, ShakeScheme};

/// The structural bounds every RSA key parser and checked constructor
/// applies: one value, passed to the `*_with_policy` form of each parser,
/// instead of a separate entry point per floor.
///
/// These are sanity bounds on the key itself, not a signature policy: whoever
/// decides which signatures to trust sets a floor of their own, which can well
/// be above that of [`RsaPolicy::DEFAULT`].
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

// Each limit is an independent rejection rule. An empty interval denies
// all RSA keys, and max_primes < 2 denies private key parsing but allows
// public verification. Preserve these fail-closed policy intersections.
impl RsaPolicy {
    /// The sizes that [`RsaPrivateKey::try_generate`] makes, 2048 to 8192 bits.
    /// `max_exponent_bits` and `max_primes` are those of [`DEFAULT`](Self::DEFAULT) and
    /// say nothing of a generated key, which has two primes.
    pub const GENERATION: Self = Self {
        min_bits: 2048,
        max_bits: 8192,
        ..Self::DEFAULT
    };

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
    /// 256 bits. For interop with legacy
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

/// The local search that did not produce a usable result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Search {
    Prime,
    Pair,
    Witness,
    Blinder,
}

/// Errors produced by RSA operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Key encoding error.
    Der(crate::der::Error),
    /// The algorithm that a PKCS#8 structure names is not `rsaEncryption`. The file can be
    /// a sound key for something else, an elliptic curve or RSASSA-PSS alone, say.
    UnexpectedAlgorithm,
    /// Modulus size outside the requested policy, in bits.
    ModulusBits { bits: usize, policy: RsaPolicy },
    /// The modulus is even.
    EvenModulus,
    /// Public exponent exceeds the policy bit limit.
    ExponentBits { bits: usize, max: usize },
    /// Invalid public exponent shape or range.
    Exponent,
    /// More factors than permitted by the private key policy.
    PrimeCount { observed: usize, max: usize },
    /// No suitable value was found within the operation's bounds.
    Search(Search),
    /// The random source failed.
    Entropy(crate::rng::RngError),
    /// PKCS#1 v1.5 encoding capacity and minimum length, in bytes.
    Pkcs1Capacity { available: usize, required: usize },
    /// PSS encoding capacity and requested lengths in bytes. The encoding
    /// also needs two fixed bytes. The sum need not fit in a usize.
    PssCapacity {
        available: usize,
        digest: usize,
        salt: usize,
    },
    #[cfg(test)]
    RawInputTooWide,
    #[cfg(test)]
    RawInputOutOfRange,
    /// A signature length does not match the modulus size.
    InvalidLength,
    /// Signature verification failed.
    Verification,
    /// The components of a private key do not fit together, or the public key
    /// beside it in a PKCS#8 structure is not its own.
    InvalidKey,
    /// The result of a private operation failed its check with the public exponent, so
    /// no signature came out, or no new key. Why is not known. The computation can have
    /// gone wrong, or a factor of the key is not prime, which nobody tests as a key is read.
    SelfCheck,
    /// An encrypted PKCS#8 key was not decrypted, for the reason given.
    Decryption(crate::keys::pbes2::Error),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msg = match self {
            Error::Der(_) => "the RSA key cannot be read",
            Error::UnexpectedAlgorithm => "the algorithm of the private key is not rsaEncryption",
            Error::Entropy(_) => "no usable randomness for the RSA operation",
            Error::Search(stage) => return write!(f, "RSA search failed at {stage:?}"),
            Error::Pkcs1Capacity {
                available,
                required,
            } => {
                return write!(
                    f,
                    "RSA modulus allows {available} bytes for PKCS#1 v1.5 encoding, need {required}"
                );
            }
            Error::PssCapacity {
                available,
                digest,
                salt,
            } => {
                return write!(
                    f,
                    "RSA modulus allows {available} bytes for PSS encoding, need a {digest}-byte digest, a {salt}-byte salt and 2 fixed bytes"
                );
            }
            #[cfg(test)]
            Error::RawInputTooWide => "raw RSA input wider than modulus",
            #[cfg(test)]
            Error::RawInputOutOfRange => "raw RSA input outside modulus",
            Error::InvalidLength => "signature length mismatch",
            Error::Verification => "RSA signature verification failed",
            Error::ModulusBits { bits, policy } => {
                return write!(
                    f,
                    "RSA modulus has {bits} bits, expected {}..={}",
                    policy.min_bits, policy.max_bits
                );
            }
            Error::EvenModulus => "even RSA modulus",
            Error::Exponent => "invalid RSA public exponent",
            Error::PrimeCount { observed, max } => {
                return write!(f, "RSA key needs at least {observed} factors, limit {max}");
            }
            Error::ExponentBits { bits, max } => {
                return write!(f, "RSA exponent has {bits} bits, limit {max}");
            }
            Error::InvalidKey => "the components of the RSA key do not fit together",
            Error::SelfCheck => "the result of the RSA private operation failed its check",
            Error::Decryption(_) => "the encrypted RSA key was not decrypted",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for Error
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Der(cause) => Some(cause),
            Self::Entropy(cause) => Some(cause),
            Self::Decryption(cause) => Some(cause),
            _ => None,
        }
    }
}

impl From<crate::der::Error> for Error {
    fn from(value: crate::der::Error) -> Self {
        Self::Der(value)
    }
}
