//! The sizes of RSA keys that a signature policy permits.

/// Default verification profile. CT logs and key generation have their own floors.
pub(super) const DEFAULT_MIN_RSA_BITS: u32 = 2048;
/// All generated key sizes must fit this verification ceiling.
pub(super) const MAX_RSA_BITS: u32 = 8192;
