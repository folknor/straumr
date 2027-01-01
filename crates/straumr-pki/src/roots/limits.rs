//! What is read of the roots that are installed on a machine.

/// A bundle of roots. The roots that a caller adds to those of the system have as much in all.
pub(crate) const ROOT_BUNDLE_BYTES: u64 = 16 * 1024 * 1024;
/// One file in a directory of roots that are named by their hash.
pub(super) const HASHED_ROOT_BYTES: u64 = 1024 * 1024;

/// Aggregate work across the bundle and every selected directory.
pub(super) const ROOT_LOAD_BYTES: u64 = 64 * 1024 * 1024;
pub(super) const ROOT_LOAD_ENTRIES: usize = 65_536;
pub(super) const ROOT_LOAD_CERTIFICATES: usize = 16_384;
pub(super) const ROOT_LOAD_DETAILS: usize = 64;
