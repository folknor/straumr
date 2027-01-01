//! Authenticated encryption with AES-GCM and ChaCha20-Poly1305.

mod aead;
mod aes;
mod ctr;
pub use ctr::aes256_ctr;
mod cbc;
mod chacha20;
mod chacha20poly1305;
mod gcm;
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod memcheck_tests;
mod open_guard;
mod poly1305;
#[cfg(target_arch = "x86_64")]
mod wide_x86;
#[cfg(test)]
pub(crate) use aes::AesKey;
pub(crate) use aes::{Aes128, Aes256};
mod tag;
#[cfg(all(test, target_arch = "x86_64"))]
use cbc::Cbc;
pub(crate) use cbc::{CBC_BLOCK_LEN, cbc_decrypt_unpad, cbc_pad_encrypt, valid_cbc_ciphertext_len};
pub(crate) use chacha20poly1305::ChaCha20Poly1305;
#[cfg(straumr_bench)]
pub use chacha20poly1305::ChaChaPoly1305Parts;
pub(crate) use gcm::Gcm;
#[cfg(test)]
pub(crate) use gcm::VariableNonce;
#[cfg(all(straumr_probe, target_arch = "x86_64"))]
pub use gcm::{GcmBlocks, gcm_at_every_level};
pub use tag::AeadTag;
use tag::TagMismatch;
// What other crates use: the operation on the types below, and the question
// that follows. The ciphers themselves are for this crate alone.
pub use aead::{Aead, AeadAlgorithm, AeadKey, KeyLengthError};

/// Whether AES-GCM with a key expanded now would run on the CPU's AES and
/// carry-less multiply instructions, asked of the function that picks the
/// engine of each GCM key. Without them it is many times slower than
/// ChaCha20-Poly1305, which a caller with a choice between the two wants to
/// know. It promises no speed and no particular kernel.
pub fn aes_gcm_accelerated() -> bool {
    gcm::accelerated()
}

/// What the ciphers run on, for [`kernels`](crate::kernels): each from the dispatcher
/// that decides it.
pub(crate) mod selected {
    pub(crate) use super::aes::selected as aes;
    pub(crate) use super::chacha20::selected as chacha20;
    pub(crate) use super::chacha20poly1305::selected as chacha20poly1305;
    pub(crate) use super::gcm::selected as gcm;
    pub(crate) use super::poly1305::selected as poly1305;
}

/// A nonce read from a message or used to derive a cipher input.
#[derive(Clone, Copy)]
pub struct Nonce96(pub [u8; Self::LEN]);

/// A nonce reserved for one seal under a particular key.
///
/// The call consumes this value. Whoever constructs it must ensure the
/// same bytes are never reserved twice under the same key, even if the
/// key is imported again. Reuse reveals the XOR of the plaintexts and
/// can allow forgery. TLS counts records and PBES2 derives a fresh key
/// for each envelope.
///
/// ```compile_fail,E0382
/// use straumr_crypto::cipher::{Aead, SealNonce};
/// fn twice(cipher: &Aead, nonce: SealNonce, message: &mut [u8]) {
///     cipher.seal_with_nonce(nonce, &[], message).unwrap();
///     cipher.seal_with_nonce(nonce, &[], message).unwrap();
/// }
/// ```
pub struct SealNonce(pub [u8; Nonce96::LEN]);

impl SealNonce {
    fn into_nonce(self) -> Nonce96 {
        Nonce96(self.0)
    }
}

impl Nonce96 {
    /// The encoded nonce length in bytes.
    pub const LEN: usize = 12;
}

/// A public mode limit in bytes. No contents or key material are included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadLengthError {
    /// The associated data exceeds this many bytes.
    AssociatedData(u64),
    /// The plaintext or ciphertext exceeds this many bytes.
    Payload(u64),
}

impl core::fmt::Display for AeadLengthError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (field, limit) = match self {
            Self::AssociatedData(limit) => ("associated data", limit),
            Self::Payload(limit) => ("payload", limit),
        };
        write!(f, "AEAD {field} exceeds {limit} bytes")
    }
}

impl core::error::Error for AeadLengthError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for AeadLengthError {}

/// Opening failed before the transform or during authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AeadError {
    /// A public mode limit was exceeded.
    InputTooLong(AeadLengthError),
    /// The authentication tag did not verify.
    TagMismatch,
}

impl core::fmt::Display for AeadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InputTooLong(cause) => cause.fmt(f),
            Self::TagMismatch => f.write_str("AEAD authentication tag mismatch"),
        }
    }
}

impl core::error::Error for AeadError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::InputTooLong(cause) => Some(cause),
            Self::TagMismatch => None,
        }
    }
}
impl straumr_base::QuotesNobody for AeadError {}

impl From<AeadLengthError> for AeadError {
    fn from(cause: AeadLengthError) -> Self {
        Self::InputTooLong(cause)
    }
}

impl From<TagMismatch> for AeadError {
    fn from(_: TagMismatch) -> Self {
        AeadError::TagMismatch
    }
}
