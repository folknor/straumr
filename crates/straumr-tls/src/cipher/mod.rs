//! Record protection and key storage primitives.

pub(crate) mod aes;
mod cbc;
mod chacha20;
mod chacha20poly1305;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) mod clmul;
mod ctr;
mod gcm;
mod poly1305;
pub use aes::{Aes128, Aes192, Aes256};
pub use cbc::Cbc;
pub use chacha20::{ChaCha20, XChaCha20, hchacha20};
pub use chacha20poly1305::ChaCha20Poly1305;
pub use ctr::Ctr;
pub use gcm::{Aes128Gcm, Aes256Gcm, Gcm};
pub use poly1305::Poly1305;
/// A block cipher: a keyed, invertible permutation on fixed-size blocks.
pub trait BlockCipher {
    /// Block size in bytes.
    const BLOCK_SIZE: usize;
    /// Key size in bytes.
    const KEY_SIZE: usize;

    /// Encrypts one block in place.
    fn encrypt_block(&self, block: &mut [u8; 16]);

    /// Decrypts one block in place.
    fn decrypt_block(&self, block: &mut [u8; 16]);

    /// Applies the forward permutation to each consecutive 16-byte block of
    /// `blocks`, treating the blocks as independent (no chaining). `blocks.len()`
    /// must be a multiple of 16.
    ///
    /// The default loops over [`encrypt_block`](Self::encrypt_block); hardware
    /// backends (e.g. AES-NI / ARMv8-AES) override this to pipeline several
    /// blocks at once. This is the batched primitive that counter-style modes
    /// (CTR, GCM, GCM-SIV, OFB) build on - they prepare the counter blocks and
    /// XOR the result, so all counter arithmetic stays in the mode. Like the
    /// single-block path it is constant-time.
    ///
    /// # Panics
    /// If `blocks.len()` is not a multiple of 16. (A trailing partial block
    /// would otherwise be skipped and handed back as plaintext - a silent
    /// failure in release builds, so the precondition is checked
    /// unconditionally.)
    fn encrypt_blocks(&self, blocks: &mut [u8]) {
        assert!(
            blocks.len().is_multiple_of(16),
            "encrypt_blocks needs whole blocks"
        );
        for chunk in blocks.chunks_exact_mut(16) {
            let block: &mut [u8; 16] = chunk.try_into().expect("16-byte chunk");
            self.encrypt_block(block);
        }
    }

    /// Applies the inverse permutation to each consecutive 16-byte block of
    /// `blocks` independently (no chaining). `blocks.len()` must be a multiple
    /// of 16. Default loops over [`decrypt_block`](Self::decrypt_block);
    /// hardware backends override to pipeline. Constant-time.
    ///
    /// # Panics
    /// If `blocks.len()` is not a multiple of 16 (see
    /// [`encrypt_blocks`](Self::encrypt_blocks)).
    fn decrypt_blocks(&self, blocks: &mut [u8]) {
        assert!(
            blocks.len().is_multiple_of(16),
            "decrypt_blocks needs whole blocks"
        );
        for chunk in blocks.chunks_exact_mut(16) {
            let block: &mut [u8; 16] = chunk.try_into().expect("16-byte chunk");
            self.decrypt_block(block);
        }
    }

    /// Internal hook for the stitched AES-CTR ⊕ GHASH bulk path in GCM: when
    /// the cipher is AES running on a hardware backend, returns the FIPS-197
    /// round-key schedule bytes and the round count so the mode can drive the
    /// AES pipeline and the carryless multiplier in a single fused loop.
    /// `None` (the default, and the only sensible answer for anything that is
    /// not hardware-backed AES) selects the generic two-pass path.
    ///
    /// The answer is *not* trusted: the mode validates that the round count is
    /// one of AES's 10/12/14 and that the slice really holds
    /// `16 * (nr + 1)` bytes, and independently re-checks that the CPU
    /// implements the AES instruction-set extension, falling back to the
    /// generic path otherwise. Overriding this with anything but a genuine
    /// FIPS-197 schedule therefore cannot cause unsoundness - it just yields
    /// wrong ciphertext, or is ignored.
    #[doc(hidden)]
    fn hw_aes_schedule(&self) -> Option<(&[u8], usize)> {
        None
    }

    /// Internal hook for [`Ctr`]: XORs the CTR keystream (big-endian 128-bit
    /// counter starting at `counter`) into `blocks` (whole blocks) in one
    /// fused pass and advances `counter` past them. Returns `false`, touching
    /// nothing, when the cipher has no such kernel (the default); the mode
    /// then runs its generic windowed loop.
    #[doc(hidden)]
    fn ctr128_hook(&self, counter: &mut [u8; 16], blocks: &mut [u8]) -> bool {
        let _ = (counter, blocks);
        false
    }

    /// Internal hook for [`Cbc`] encryption of whole `blocks` in place with
    /// chaining block `chain` (updated to the last ciphertext block).
    /// Returns `false`, touching nothing, without a dedicated kernel.
    #[doc(hidden)]
    fn cbc_encrypt_hook(&self, chain: &mut [u8; 16], blocks: &mut [u8]) -> bool {
        let _ = (chain, blocks);
        false
    }

    /// Internal hook for [`Cbc`] decryption; as
    /// [`cbc_encrypt_hook`](Self::cbc_encrypt_hook).
    #[doc(hidden)]
    fn cbc_decrypt_hook(&self, chain: &mut [u8; 16], blocks: &mut [u8]) -> bool {
        let _ = (chain, blocks);
        false
    }
}

/// A 64-bit-block cipher: parallel to [`BlockCipher`] but for legacy
/// 8-byte-block primitives (DES, 3-DES, and behind `legacy-ciphers`
/// Blowfish, CAST5, IDEA, RC2, TEA/XTEA). Wire this up via [`Cbc64`],
/// [`Cfb64`] or [`Ofb64`] for interop (ECB is just
/// [`encrypt_block`](Self::encrypt_block) per block); new code should use
/// the 128-bit `BlockCipher` and its modes instead.
pub trait BlockCipher64 {
    /// Key size in bytes. For ciphers with a variable-length key this is
    /// the default length (the one OpenSSL's `EVP_CIPHER` reports).
    const KEY_SIZE: usize;

    /// Encrypts one 8-byte block in place.
    fn encrypt_block(&self, block: &mut [u8; 8]);

    /// Decrypts one 8-byte block in place.
    fn decrypt_block(&self, block: &mut [u8; 8]);
}

/// Error returned by block-oriented modes (e.g. CBC) when the input length is
/// not a whole number of blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidLength;

impl core::fmt::Display for InvalidLength {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("input length is not a multiple of the block size")
    }
}

impl core::error::Error for InvalidLength {}

/// Error returned by the fallible constructors of variable-key-length block
/// ciphers (e.g. `Blowfish::try_new`) when the key length, or another key
/// parameter such as RC2's effective key bits, is outside the accepted range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidKeyLength;

impl core::fmt::Display for InvalidKeyLength {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("key length not supported by this cipher")
    }
}

impl core::error::Error for InvalidKeyLength {}

/// Error returned by AEAD decryption when the authentication tag does not
/// match - the ciphertext is inauthentic and the plaintext must be discarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TagMismatch;

impl core::fmt::Display for TagMismatch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AEAD authentication tag mismatch")
    }
}

impl core::error::Error for TagMismatch {}

/// Error returned by the fallible AEAD entry points (`try_new`,
/// `try_encrypt`, `try_decrypt`, `try_seal`, `try_open`) when a
/// caller-supplied parameter is outside what the mode accepts.
///
/// The infallible forms (`new`, `encrypt`, `decrypt`, ...) panic on the same
/// conditions; the fallible twins exist so callers that take key, nonce or
/// input lengths from untrusted input can reject them without a panic guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AeadError {
    /// The key length does not select any variant of the mode (e.g. AES-SIV
    /// needs 32, 48 or 64 bytes, AES-GCM-SIV 16, 24 or 32).
    InvalidKeyLength,
    /// The nonce length is outside the mode's permitted range (e.g. empty
    /// for AES-GCM, outside `7..=13` bytes for AES-CCM).
    InvalidNonceLength,
    /// The tag length is not one the mode defines (AES-CCM: 4, 6, 8, 10,
    /// 12, 14 or 16 bytes).
    InvalidTagLength,
    /// The plaintext / ciphertext or associated data exceeds the mode's
    /// standardised maximum (e.g. the per-nonce CCM payload cap, or GCM's
    /// `2^39 − 256` bits).
    InputTooLong,
    /// More associated-data components than the mode can bind (AES-SIV:
    /// `AesSiv::MAX_ASSOCIATED_DATA`).
    TooManyAssociatedData,
    /// The authentication tag did not verify; the ciphertext is inauthentic.
    TagMismatch,
}

impl core::fmt::Display for AeadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            AeadError::InvalidKeyLength => f.write_str("AEAD key length not supported"),
            AeadError::InvalidNonceLength => f.write_str("AEAD nonce length not supported"),
            AeadError::InvalidTagLength => f.write_str("AEAD tag length not supported"),
            AeadError::InputTooLong => f.write_str("AEAD input exceeds the mode's length limit"),
            AeadError::TooManyAssociatedData => {
                f.write_str("AEAD associated-data component count exceeds the mode's limit")
            }
            AeadError::TagMismatch => f.write_str("AEAD authentication tag mismatch"),
        }
    }
}

impl core::error::Error for AeadError {}

impl From<TagMismatch> for AeadError {
    fn from(_: TagMismatch) -> Self {
        AeadError::TagMismatch
    }
}

/// Error returned by the fallible stream-cipher entry points
/// ([`ChaCha20::try_apply_keystream`], [`ChaCha20::apply_keystream_djb`],
/// [`Salsa20::apply_keystream`], ...) when the request would run the block
/// counter past the end of its range.
///
/// Wrapping the counter would repeat keystream already used under the same
/// (key, nonce) - a two-time pad - so these functions refuse instead and leave
/// the buffer untouched: the check happens before any byte is processed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CounterOverflow;

impl core::fmt::Display for CounterOverflow {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("stream cipher block counter would overflow")
    }
}

impl core::error::Error for CounterOverflow {}
