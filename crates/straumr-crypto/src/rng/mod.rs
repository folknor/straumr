//! Random number generation.
//!
//! [`RngCore`] is the byte-source interface; [`CryptoRng`] marks generators
//! that are cryptographically secure. [`HmacDrbg`] is a deterministic
//! SP 800-90A generator built on our HMAC, and [`OsRng`] draws directly from
//! the operating system. [`EntropySource`] lets callers share [`OsRng`] or
//! an application-provided source. [`SecureDrbg`] instantiates and reseeds from such a source. Sharing a [`SecureDrbg`] requires an
//! adapter that synchronizes access to its mutable state.

mod hmac_drbg;
pub(crate) mod sample;
// NIST PQCgenKAT AES-256 CTR_DRBG, for reproducing official PQC `.rsp` KATs.
#[cfg(test)]
pub(crate) mod nist_kat;

use std::sync::Arc;

pub(crate) use hmac_drbg::rfc6979;
pub use hmac_drbg::{DrbgInput, HmacDrbg, SecureDrbg, TrustedSeed};

/// The requested random output could not be produced.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum RngError {
    /// The operating system refused, with this error number.
    Os(i32),
    /// The operating system's generator failed without an error number. What there is to
    /// say is in `source()`.
    System(SystemFailure),
    /// The entropy provider failed without a more specific diagnostic.
    Unavailable,
    /// Instantiation or reseeding received no entropy.
    EmptyEntropy,
    /// The deterministic generator must be reseeded before it can generate more bytes.
    ReseedRequired,
    /// Rejection sampling exhausted its retry limit.
    RetryLimitExceeded,
}

/// What [`RngError::System`] is about: that the target has no generator, for one.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct SystemFailure(getrandom::Error);

impl core::fmt::Debug for SystemFailure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

/// All of them have one hash. The error inside has none, and gives nothing else to tell
/// two of them apart by but its text.
impl core::hash::Hash for SystemFailure {
    fn hash<H: core::hash::Hasher>(&self, _: &mut H) {}
}

impl From<getrandom::Error> for RngError {
    fn from(error: getrandom::Error) -> Self {
        error
            .raw_os_error()
            .map_or(Self::System(SystemFailure(error)), Self::Os)
    }
}

impl core::fmt::Display for RngError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Os(code) => {
                let error = std::io::Error::from_raw_os_error(*code);
                write!(f, "OS entropy failed: {error}")
            }
            Self::System(_) => f.write_str("OS entropy failed"),
            Self::Unavailable => f.write_str("entropy source unavailable"),
            Self::EmptyEntropy => f.write_str("HMAC-DRBG requires non-empty entropy"),
            Self::ReseedRequired => f.write_str("random generator requires reseeding"),
            Self::RetryLimitExceeded => f.write_str("random sampling retry limit exceeded"),
        }
    }
}

impl core::error::Error for RngError
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::System(failure) => Some(&failure.0),
            _ => None,
        }
    }
}

/// A source of random bytes.
///
/// There is one way to draw, and it can fail, so a source that fails has to say
/// so. Whoever has no use for the error unwraps it.
pub trait RngCore {
    /// Fills all of `dest` with random bytes.
    ///
    /// An implementation returns `Ok` only once every byte is written. If it
    /// cannot do that, it returns an error, and does not panic or pass off
    /// other bytes as random. After an error `dest` can hold anything, and the
    /// caller discards it.
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError>;
}

/// Marker for generators that are cryptographically secure - suitable for keys,
/// nonces, and other secret material.
///
/// This is a promise about the implementation, not something the type system
/// can verify; do not implement it for non-CSPRNGs.
pub trait CryptoRng: RngCore {}

// Forwarding impls so a `&mut R` (and therefore a `&mut dyn RngCore`) can be
// used anywhere an `R: RngCore` is expected by value. Generic primitives in the
// crate take a sized RNG, including a mutable reference to a trait object.
impl<R: RngCore + ?Sized> RngCore for &mut R {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        (**self).try_fill_bytes(dest)
    }
}

impl<R: CryptoRng + ?Sized> CryptoRng for &mut R {}

/// A shared source of cryptographically secure bytes: [`OsRng`], or one that the
/// application brings, such as the generator of a TPM or HSM. [`entropy_source`] makes
/// one of a function.
///
/// Implementations MUST be cryptographically secure - the bytes seed keys,
/// nonces, and signature salts. There is one way to draw, and it can fail, so a
/// source that fails has to say so. It takes `&self` (not `&mut self` as
/// [`RngCore`] does) so whoever draws can share one source behind an `Arc`.
///
/// Every crate of the family that takes a source takes this one. The connection, session or
/// request that uses it reports a failed draw as the event `EntropyUnavailable` of
/// `straumr-diagnostics`, so the source need not. Cryptographic operations that take an
/// [`RngCore`] pass a failed draw on to their caller and report no event of their own.
///
/// A shared reference to a source is an [`RngCore`], for those operations:
///
/// ```
/// use straumr_crypto::rng::{EntropySource, RngError};
/// use straumr_crypto::rsa::{RsaPrivateKey, GenerationError};
///
/// fn make(mut source: &dyn EntropySource) -> Result<RsaPrivateKey, GenerationError> {
///     RsaPrivateKey::try_generate(3072, &mut source)
/// }
/// # let dry = straumr_crypto::rng::entropy_source(|_| Err(RngError::Unavailable));
/// # assert_eq!(make(&*dry).err(), Some(GenerationError::Entropy(RngError::Unavailable)));
/// ```
pub trait EntropySource: Send + Sync {
    /// Fills all of `dest` with cryptographically secure random bytes.
    ///
    /// An implementation returns `Ok` only once every byte is written. If it
    /// cannot do that, it returns an error, and does not panic or pass off
    /// other bytes as random. After an error `dest` can hold anything, and the
    /// caller discards it.
    ///
    /// Calls can come from several threads at once. The implementation owns
    /// any synchronization that its source needs.
    fn try_fill(&self, dest: &mut [u8]) -> Result<(), RngError>;
}

/// Draws from the source, also where `S` is an [`RngCore`] of its own that would give
/// something else.
impl<S: EntropySource + ?Sized> RngCore for &S {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        EntropySource::try_fill(*self, dest)
    }
}

// What an `EntropySource` promises.
impl<S: EntropySource + ?Sized> CryptoRng for &S {}

/// `fill` as an [`EntropySource`]. To call this is to promise what that trait asks of an
/// implementation: secure bytes, all of them, or an error.
///
/// ```
/// use straumr_crypto::rng::{EntropySource, OsRng, entropy_source};
///
/// let counted = std::sync::atomic::AtomicUsize::new(0);
/// let source = entropy_source(move |dest| {
///     counted.fetch_add(dest.len(), std::sync::atomic::Ordering::Relaxed);
///     OsRng.try_fill(dest)
/// });
/// source.try_fill(&mut [0; 32])?;
/// # Ok::<(), straumr_crypto::rng::RngError>(())
/// ```
// No implementation for every function of this shape: `|_| Ok(())` would be a source of
// entropy then, and nobody would have said so.
pub fn entropy_source(
    fill: impl Fn(&mut [u8]) -> Result<(), RngError> + Send + Sync + 'static,
) -> Arc<dyn EntropySource> {
    struct Function<F>(F);

    impl<F: Fn(&mut [u8]) -> Result<(), RngError> + Send + Sync> EntropySource for Function<F> {
        fn try_fill(&self, dest: &mut [u8]) -> Result<(), RngError> {
            (self.0)(dest)
        }
    }

    Arc::new(Function(fill))
}

/// The random bytes of the operating system, on every target that this crate compiles
/// for. The crate [`getrandom`] knows how to ask each one, and what a system promises is
/// told there. This much of it can be a matter for the program:
///
/// * A draw waits until the system has gathered entropy after a start, where the system
///   can tell. On NetBSD it does so with the `getrandom` of the C library, which came
///   with NetBSD 10. Without that one nothing waits. Early after a start, see to it that
///   such a system has been seeded, or hand in an [`EntropySource`] where one is taken.
/// * Some systems are read through `/dev/urandom`: a Linux or Android whose kernel or C
///   library has no `getrandom`, a Linux where a filter forbids that call, and a few that
///   have nothing else. The file stays open for the life of the process. A program that
///   closes every descriptor, as one that becomes a daemon does, has to do that before
///   anything in the process first draws from `getrandom`, also before a `fork`. The
///   file is not opened again, and whatever gets its number next would be read as random.
/// * `wasm32-unknown-unknown` names no host, so the application chooses for all crates
///   that it is made of: `wasm_js`, a Cargo feature of `getrandom`, for a browser or Node,
///   or a backend of its own. Without a choice nothing compiles.
///
/// [`getrandom`]: https://docs.rs/getrandom
// The descriptor is the business of that crate. To check here what it reads, or to open
// the file for each draw, would take a second implementation beside it, which is what was
// here before: system calls for systems that nobody ran it on.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsRng;

impl EntropySource for OsRng {
    fn try_fill(&self, dest: &mut [u8]) -> Result<(), RngError> {
        Ok(getrandom::fill(dest)?)
    }
}

impl RngCore for OsRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.try_fill(dest)
    }
}

impl CryptoRng for OsRng {}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{format, string::ToString};
    use core::error::Error as _;

    #[test]
    fn os_rng_fills_and_varies() {
        let mut rng = OsRng;
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        rng.try_fill_bytes(&mut a).unwrap();
        rng.try_fill_bytes(&mut b).unwrap();
        // Astronomically unlikely to be all-zero or identical.
        assert_ne!(a, [0u8; 32]);
        assert_ne!(a, b);
    }

    /// What a source says reaches a generic caller through a trait object.
    #[test]
    fn a_borrowed_source_passes_its_error_on() {
        struct Dry(usize);
        impl RngCore for Dry {
            fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), RngError> {
                self.0 += 1;
                Err(RngError::Os(5))
            }
        }
        fn draw<R: RngCore>(mut source: R) -> Result<(), RngError> {
            source.try_fill_bytes(&mut [0; 4])
        }

        let mut dry = Dry(0);
        let source: &mut dyn RngCore = &mut dry;
        assert_eq!(draw(source), Err(RngError::Os(5)));
        assert_eq!(dry.0, 1);
    }

    #[test]
    fn a_function_is_a_source_with_its_own_error() {
        let source = entropy_source(|dest| {
            dest.fill(7);
            if dest.len() > 2 {
                return Err(RngError::Os(5));
            }
            Ok(())
        });
        let mut dest = [0; 2];
        assert_eq!(source.try_fill(&mut dest), Ok(()));
        assert_eq!(dest, [7; 2]);
        assert_eq!(source.try_fill(&mut [0; 3]), Err(RngError::Os(5)));
    }

    /// A number says all there is. What comes without one is kept, and printed once.
    #[test]
    fn a_failure_of_the_system_keeps_its_cause() {
        let code = 5;
        let known = std::io::Error::from_raw_os_error(code);
        let number = RngError::Os(code);
        assert_eq!(number.to_string(), format!("OS entropy failed: {known}"));
        assert!(number.source().is_none());

        let causes = [
            getrandom::Error::UNSUPPORTED,
            getrandom::Error::UNEXPECTED,
            getrandom::Error::new_custom(7),
        ];
        for cause in causes {
            let error = RngError::from(cause);
            assert_eq!(error, RngError::System(SystemFailure(cause)));
            assert_eq!(error.source().unwrap().downcast_ref(), Some(&cause));
            assert_eq!(
                crate::WithCauses(&error).to_string(),
                format!("{error}: {cause}")
            );
            assert_eq!(format!("{error:?}"), format!("System({cause:?})"));
        }
        assert_ne!(RngError::from(causes[0]), RngError::from(causes[1]));
    }
}
