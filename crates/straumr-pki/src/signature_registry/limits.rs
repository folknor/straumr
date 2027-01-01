//! The sizes of RSA keys that a signature policy permits.

/// Default verification profile. CT logs and key generation have their own floors.
pub(super) const DEFAULT_MIN_RSA_BITS: u32 = 2048;
/// All generated key sizes must fit this verification ceiling.
impl super::SignaturePolicy {
    /// The largest RSA modulus, in bits, any policy admits. This caps the
    /// cost of verification below the largest size the reader supports.
    pub const MAX_RSA_BITS: u32 = 8192;
}

// Every generated key fits the verification ceiling.
const _: () = assert!(
    straumr_crypto::rsa::ModulusSizes::GENERATION.max() == super::SignaturePolicy::MAX_RSA_BITS
);
