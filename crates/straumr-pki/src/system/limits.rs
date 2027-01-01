//! Limits beside those of the verifier of the system itself.
#[cfg(windows)]
use core::time::Duration;

/// The time that Windows has for fetching revocation data, for all certificates together. It
/// is not one for the whole verification.
#[cfg(windows)]
pub(super) const REVOCATION_FETCH: Duration = Duration::from_secs(5);

/// Bound the input iterator even if every certificate is a duplicate.
pub(super) const EXTRA_ROOTS: usize = 4096;
