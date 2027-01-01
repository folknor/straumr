//! Fallible, shareable sources of cryptographically secure bytes.
use std::sync::Arc;

/// The requested random output could not be produced.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum EntropyError {
    /// The operating system refused, with this error number.
    Os(i32),
    /// The operating system's generator failed without an error number. What there is to
    /// say is in `source()`.
    System(SystemFailure),
    /// The entropy provider failed without a more specific diagnostic.
    Unavailable,
}

/// What [`EntropyError::System`] is about: that the target has no generator, for one.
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

impl From<getrandom::Error> for EntropyError {
    fn from(error: getrandom::Error) -> Self {
        error
            .raw_os_error()
            .map_or(Self::System(SystemFailure(error)), Self::Os)
    }
}

impl core::fmt::Display for EntropyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Os(code) => {
                let error = std::io::Error::from_raw_os_error(*code);
                write!(f, "OS entropy failed: {error}")
            }
            Self::System(_) => f.write_str("OS entropy failed"),
            Self::Unavailable => f.write_str("entropy source unavailable"),
        }
    }
}

impl core::error::Error for EntropyError
where
    Self: Send + Sync + 'static,
{
    crate::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::System(failure) => Some(&failure.0),
            _ => None,
        }
    }
}
impl crate::QuotesNobody for EntropyError {}

/// A shared source of cryptographically secure bytes: [`OsRng`], or one that the
/// application brings, such as the generator of a TPM or HSM. [`entropy_source`] makes
/// one of a function.
///
/// Implementations MUST be cryptographically secure - the bytes seed keys,
/// nonces, and signature salts. There is one way to draw, and it can fail, so a
/// source that fails has to say so. Shared access lets callers use one source
/// behind an `Arc`. The caller handles reporting failures.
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
    fn try_fill(&self, dest: &mut [u8]) -> Result<(), EntropyError>;
}

/// An owned source. Clones share the same generator and compare by identity.
/// A panic from the last reference's destructor is contained, including
/// during unwinding. Draws and their diagnostics remain the caller's business.
#[derive(Clone)]
pub struct SharedEntropy(crate::panics::Contained<Arc<dyn EntropySource>>);

impl SharedEntropy {
    /// Share a new generator.
    pub fn new(source: impl EntropySource + 'static) -> Self {
        Self::from_arc(Arc::new(source))
    }

    /// Take an existing shared reference.
    pub fn from_arc(source: Arc<dyn EntropySource>) -> Self {
        Self(crate::panics::Contained::new(source))
    }
}

impl Default for SharedEntropy {
    fn default() -> Self {
        Self::new(OsRng)
    }
}

impl PartialEq for SharedEntropy {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for SharedEntropy {}

impl AsRef<dyn EntropySource> for SharedEntropy {
    fn as_ref(&self) -> &(dyn EntropySource + 'static) {
        self.0.as_ref()
    }
}

impl EntropySource for SharedEntropy {
    fn try_fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        self.as_ref().try_fill(dest)
    }
}

/// `fill` as an [`EntropySource`]. To call this is to promise what that trait asks of an
/// implementation: secure bytes, all of them, or an error.
///
/// ```
/// use straumr_base::entropy::{EntropySource, OsRng, entropy_source};
///
/// let counted = std::sync::atomic::AtomicUsize::new(0);
/// let source = entropy_source(move |dest| {
///     counted.fetch_add(dest.len(), std::sync::atomic::Ordering::Relaxed);
///     OsRng.try_fill(dest)
/// });
/// source.try_fill(&mut [0; 32])?;
/// # Ok::<(), straumr_base::entropy::EntropyError>(())
/// ```
// No implementation for every function of this shape: `|_| Ok(())` would be a source of
// entropy then, and nobody would have said so.
pub fn entropy_source(
    fill: impl Fn(&mut [u8]) -> Result<(), EntropyError> + Send + Sync + 'static,
) -> SharedEntropy {
    struct Function<F>(F);

    impl<F: Fn(&mut [u8]) -> Result<(), EntropyError> + Send + Sync> EntropySource for Function<F> {
        fn try_fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
            (self.0)(dest)
        }
    }

    SharedEntropy::new(Function(fill))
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
    fn try_fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        Ok(getrandom::fill(dest)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::error::Error as _;

    #[test]
    fn os_rng_fills_and_varies() {
        let rng = OsRng;
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        rng.try_fill(&mut a).unwrap();
        rng.try_fill(&mut b).unwrap();
        // Astronomically unlikely to be all-zero or identical.
        assert_ne!(a, [0u8; 32]);
        assert_ne!(a, b);
    }

    #[test]
    fn a_function_is_a_source_with_its_own_error() {
        let source = entropy_source(|dest| {
            dest.fill(7);
            if dest.len() > 2 {
                return Err(EntropyError::Os(5));
            }
            Ok(())
        });
        let mut dest = [0; 2];
        assert_eq!(source.try_fill(&mut dest), Ok(()));
        assert_eq!(dest, [7; 2]);
        assert_eq!(source.try_fill(&mut [0; 3]), Err(EntropyError::Os(5)));
    }

    /// A number says all there is. What comes without one is kept, and printed once.
    #[test]
    fn a_failure_of_the_system_keeps_its_cause() {
        let code = 5;
        let known = std::io::Error::from_raw_os_error(code);
        let number = EntropyError::Os(code);
        assert_eq!(number.to_string(), format!("OS entropy failed: {known}"));
        assert!(number.source().is_none());

        let causes = [
            getrandom::Error::UNSUPPORTED,
            getrandom::Error::UNEXPECTED,
            getrandom::Error::new_custom(7),
        ];
        for cause in causes {
            let error = EntropyError::from(cause);
            assert_eq!(error, EntropyError::System(SystemFailure(cause)));
            assert_eq!(error.source().unwrap().downcast_ref(), Some(&cause));
            assert_eq!(
                crate::WithCauses(&error).to_string(),
                format!("{error}: {cause}")
            );
            assert_eq!(format!("{error:?}"), format!("System({cause:?})"));
        }
        assert_ne!(EntropyError::from(causes[0]), EntropyError::from(causes[1]));
    }
}
