//! Random number generation.
//!
//! [`RngCore`] is the byte-source interface; [`CryptoRng`] marks generators
//! that are cryptographically secure. [`HmacDrbg`] is a deterministic
//! SP 800-90A generator built on our HMAC, and [`OsRng`] draws directly from
//! the operating system. [`EntropySource`] lets callers share [`OsRng`] or
//! an application-provided source. [`SecureDrbg`] instantiates and reseeds from such a source. Sharing a [`SecureDrbg`] requires an
//! adapter that synchronizes access to its mutable state. A shared source
//! only reports entropy failures. A mutable generator may also need reseeding.
//! Rejection limits belong to the sampler, which reports [`DrawError`].

mod hmac_drbg;
pub(crate) mod sample;
// NIST PQCgenKAT AES-256 CTR_DRBG, for reproducing official PQC `.rsp` KATs.
#[cfg(test)]
pub(crate) mod nist_kat;

use straumr_base::entropy::{EntropyError, EntropySource, OsRng};

pub(crate) use hmac_drbg::rfc6979;
pub use hmac_drbg::{DrbgInput, HmacDrbg, NonceExhausted, SecureDrbg, TrustedSeed};

pub use sample::DrawError;

/// HMAC-DRBG requires non-empty entropy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmptySeed;
impl core::fmt::Display for EmptySeed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("HMAC-DRBG requires non-empty entropy")
    }
}
impl core::error::Error for EmptySeed
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for EmptySeed {}

/// The generator needs a fresh seed before another request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReseedRequired;
impl core::fmt::Display for ReseedRequired {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("random generator requires reseeding")
    }
}
impl core::error::Error for ReseedRequired
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for ReseedRequired {}

impl From<ReseedRequired> for RngError {
    fn from(_: ReseedRequired) -> Self {
        Self::ReseedRequired
    }
}

/// The requested random output could not be produced.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum RngError {
    /// The underlying source could not fill the request.
    Entropy(EntropyError),
    /// The deterministic generator must be reseeded before it can generate more bytes.
    ReseedRequired,
}

impl From<EntropyError> for RngError {
    fn from(error: EntropyError) -> Self {
        Self::Entropy(error)
    }
}

impl core::fmt::Display for RngError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Entropy(_) => f.write_str("random generation failed"),
            Self::ReseedRequired => f.write_str("random generator requires reseeding"),
        }
    }
}

impl core::error::Error for RngError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Entropy(error) => Some(error),
            _ => None,
        }
    }
}
impl straumr_base::QuotesNobody for RngError {}

/// A source of random bytes.
///
/// There is one way to draw, and it can fail, so a source that fails has to say
/// so. Whoever has no use for the error unwraps it.
///
/// A shared reference to a source is an [`RngCore`], for those operations:
///
/// ```
/// use straumr_base::entropy::{EntropySource, EntropyError};
/// use straumr_crypto::rsa::{RsaPrivateKey, GenerationError};
///
/// fn make(mut source: &dyn EntropySource) -> Result<RsaPrivateKey, GenerationError> {
///     RsaPrivateKey::try_generate(3072, &mut source)
/// }
/// # let dry = straumr_base::entropy::entropy_source(|_| Err(EntropyError::Unavailable));
/// # assert_eq!(make(&*dry).err(), Some(GenerationError::Entropy(EntropyError::Unavailable.into())));
/// ```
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

/// Draws from the source, also where `S` is an [`RngCore`] of its own that would give
/// something else.
impl<S: EntropySource + ?Sized> RngCore for &S {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        EntropySource::try_fill(*self, dest).map_err(Into::into)
    }
}

// What an `EntropySource` promises.
impl<S: EntropySource + ?Sized> CryptoRng for &S {}

impl RngCore for OsRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.try_fill(dest).map_err(Into::into)
    }
}

impl CryptoRng for OsRng {}

#[cfg(test)]
mod tests {
    use super::*;

    /// What a source says reaches a generic caller through a trait object.
    #[test]
    fn a_borrowed_source_passes_its_error_on() {
        struct Dry(usize);
        impl RngCore for Dry {
            fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), RngError> {
                self.0 += 1;
                Err(RngError::Entropy(EntropyError::Os(5)))
            }
        }
        fn draw<R: RngCore>(mut source: R) -> Result<(), RngError> {
            source.try_fill_bytes(&mut [0; 4])
        }

        let mut dry = Dry(0);
        let source: &mut dyn RngCore = &mut dry;
        assert_eq!(draw(source), Err(RngError::Entropy(EntropyError::Os(5))));
        assert_eq!(dry.0, 1);
    }
}
