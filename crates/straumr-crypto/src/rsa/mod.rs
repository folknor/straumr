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
pub use pss::{DigestPss, ExactSalt, MinimumSalt, PssParams, PssSalt, PssSpec};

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
    fn check_prime_count(&self, observed: usize) -> Result<(), Error> {
        if observed > self.max_primes {
            return Err(Error::PrimeCount {
                observed,
                max: self.max_primes,
            });
        }
        Ok(())
    }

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

/// Why private RSA components cannot be assembled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyFault {
    /// Private exponent out of range.
    PrivateExponent,
    /// Factor too small or wider than the modulus.
    FactorSize,
    /// Combined factor widths exceed the modulus bound.
    FactorWidths,
    /// Even factor.
    EvenFactor,
    /// Repeated factor.
    RepeatedFactor,
    /// Factor product differs from the modulus.
    Product,
    /// Private exponent does not invert the public exponent.
    Inverse,
    /// Factors have a common divisor.
    CommonDivisor,
    /// Supplied crt values disagree with the factors.
    CrtMismatch,
    /// Private component wider than the modulus encoding.
    ComponentWidth,
}
impl core::fmt::Display for KeyFault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::PrivateExponent => "RSA private exponent out of range",
            Self::FactorSize => "RSA factor too small or wider than the modulus",
            Self::FactorWidths => "RSA combined factor widths exceed the modulus bound",
            Self::EvenFactor => "RSA even factor",
            Self::RepeatedFactor => "RSA repeated factor",
            Self::Product => "RSA factor product differs from the modulus",
            Self::Inverse => "RSA private exponent does not invert the public exponent",
            Self::CommonDivisor => "RSA factors have a common divisor",
            Self::CrtMismatch => "RSA supplied CRT values disagree with the factors",
            Self::ComponentWidth => "RSA private component wider than the modulus encoding",
        })
    }
}
/// RSA key construction and PKCS#1 decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Key encoding error.
    Der(crate::der::Error),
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
    /// The private components do not fit together.
    InvalidKey(KeyFault),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msg = match self {
            Self::Der(_) => "the RSA key cannot be read",
            Self::ModulusBits { bits, policy } => {
                return write!(
                    f,
                    "RSA modulus has {bits} bits, expected {}..={}",
                    policy.min_bits, policy.max_bits
                );
            }
            Self::EvenModulus => "even RSA modulus",
            Self::Exponent => "invalid RSA public exponent",
            Self::PrimeCount { observed, max } => {
                return write!(f, "RSA key needs at least {observed} factors, limit {max}");
            }
            Self::ExponentBits { bits, max } => {
                return write!(f, "RSA exponent has {bits} bits, limit {max}");
            }
            Self::InvalidKey(fault) => return fault.fmt(f),
        };
        f.write_str(msg)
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
    fn from(value: crate::der::Error) -> Self {
        Self::Der(value)
    }
}

/// RSA signature generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignError {
    /// The blinding search exhausted its attempt limit.
    BlindingExhausted,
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
    /// The result of a private operation failed its check with the public exponent, so
    /// no signature came out. Why is not known. The computation can have
    /// gone wrong, or a factor of the key is not prime, which nobody tests as a key is read.
    SelfCheck,
}

impl core::fmt::Display for SignError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msg = match self {
            Self::Entropy(_) => "no usable randomness for the RSA operation",
            Self::BlindingExhausted => "RSA blinding search exhausted",
            Self::Pkcs1Capacity {
                available,
                required,
            } => {
                return write!(
                    f,
                    "RSA modulus allows {available} bytes for PKCS#1 v1.5 encoding, need {required}"
                );
            }
            Self::PssCapacity {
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
            Self::RawInputTooWide => "raw RSA input wider than modulus",
            #[cfg(test)]
            Self::RawInputOutOfRange => "raw RSA input outside modulus",
            Self::SelfCheck => "the result of the RSA private operation failed its check",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for SignError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Entropy(cause) => Some(cause),
            _ => None,
        }
    }
}
impl straumr_base::QuotesNobody for SignError {}

/// Signature checks, including the length and capacity of the modulus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum VerifyError {
    /// A signature length does not match the modulus size.
    InvalidLength,
    /// Signature verification failed.
    Verification,
}

impl core::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msg = match self {
            Self::InvalidLength => "signature length mismatch",
            Self::Verification => "RSA signature verification failed",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for VerifyError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for VerifyError {}

/// RSA key generation, including the pairwise consistency check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GenerationError {
    /// Modulus size outside the requested policy, in bits.
    ModulusBits { bits: usize, policy: RsaPolicy },
    /// No suitable value was found within the operation's bounds.
    Search(Search),
    /// The random source failed.
    Entropy(crate::rng::RngError),
    /// The new key did not pass the checks of its parts or a private operation with it, so
    /// it is not handed out. Why is not known.
    SelfCheck,
    #[cfg(test)]
    InvalidExponent,
}

impl core::fmt::Display for GenerationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msg = match self {
            Self::ModulusBits { bits, policy } => {
                return write!(
                    f,
                    "RSA modulus has {bits} bits, expected {}..={}",
                    policy.min_bits, policy.max_bits
                );
            }
            Self::Entropy(_) => "no usable randomness for the RSA operation",
            Self::Search(stage) => return write!(f, "RSA search failed at {stage:?}"),
            Self::SelfCheck => "the result of the RSA private operation failed its check",
            #[cfg(test)]
            Self::InvalidExponent => "invalid test exponent",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for GenerationError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Entropy(cause) => Some(cause),
            _ => None,
        }
    }
}
impl straumr_base::QuotesNobody for GenerationError {}
