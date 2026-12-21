//! Record protection and key storage primitives.

pub(crate) mod aes;
mod cbc;
mod chacha20;
mod chacha20poly1305;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) mod clmul;
mod gcm;
mod poly1305;
pub use aes::{Aes128, Aes256};
pub use cbc::Cbc;
pub use chacha20poly1305::ChaCha20Poly1305;
pub use gcm::{Aes256Gcm, Gcm};
/// A block cipher: a keyed, invertible permutation on fixed-size blocks.
pub trait BlockCipher {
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
    /// one of AES's 10/14 and that the slice really holds
    /// `16 * (nr + 1)` bytes, and independently re-checks that the CPU
    /// implements the AES instruction-set extension, falling back to the
    /// generic path otherwise. Overriding this with anything but a genuine
    /// FIPS-197 schedule therefore cannot cause unsoundness - it just yields
    /// wrong ciphertext, or is ignored.
    #[doc(hidden)]
    fn hw_aes_schedule(&self) -> Option<(&[u8], usize)> {
        None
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

/// A 96-bit nonce for AES-GCM and ChaCha20-Poly1305.
#[derive(Clone, Copy)]
pub struct Nonce96(pub [u8; 12]);

/// A full-width authentication tag for AES-GCM and ChaCha20-Poly1305.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AeadTag(pub [u8; Self::LEN]);

impl AeadTag {
    /// The encoded tag length in bytes.
    pub const LEN: usize = 16;
}

#[cold]
#[track_caller]
fn reject_aead(error: AeadError) -> ! {
    panic!("{error}")
}

/// A length or authentication error from a fallible AEAD operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AeadError {
    /// The nonce is outside the range accepted by the GCM vector harness.
    #[cfg(test)]
    InvalidNonceLength,
    /// The plaintext / ciphertext or associated data exceeds the mode's
    /// standardised maximum (e.g. the per-nonce CCM payload cap, or GCM's
    /// `2^39 − 256` bits).
    InputTooLong,
    /// The authentication tag did not verify; the ciphertext is inauthentic.
    TagMismatch,
}

impl core::fmt::Display for AeadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            #[cfg(test)]
            AeadError::InvalidNonceLength => f.write_str("AEAD nonce length not supported"),
            AeadError::InputTooLong => f.write_str("AEAD input exceeds the mode's length limit"),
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

#[test]
#[ignore = "release CPU measurement"]
fn cpu_seals() {
    use core::hint::black_box;
    use std::time::{Duration, Instant};
    fn time(name: &str, seal: impl Fn(&[u8; 12], &[u8], &mut [u8]) -> AeadTag) {
        let mut buf = [0; 16384];
        let mut count = 0u64;
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(2) {
            let mut nonce = [0; 12];
            nonce[4..].copy_from_slice(&count.to_be_bytes());
            black_box(seal(&nonce, &[23, 3, 3, 64, 16], black_box(&mut buf)));
            count += 1;
        }
        std::eprintln!(
            "{name} 16 KiB seal {:.1} MiB/s",
            count as f64 / 64.0 / start.elapsed().as_secs_f64()
        );
    }
    let aes = Gcm::new(Aes128::new(&[1; 16]));
    time("AES-128-GCM", |n, a, b| aes.encrypt(Nonce96(*n), a, b));
    let chacha = ChaCha20Poly1305::new(&[2; 32]);
    time("ChaCha20-Poly1305", |n, a, b| {
        chacha.encrypt(Nonce96(*n), a, b)
    });
}
