//! AES-GCM - Galois/Counter Mode authenticated encryption (NIST SP 800-38D).
//!
//! GCM combines CTR-mode confidentiality with a GHASH authenticator over the
//! GF(2¹²⁸) field. The portable multiplier separates coefficients with zero bits.
//!
//! A given (key, nonce) pair must **never** be reused: nonce reuse in GCM is
//! catastrophic, revealing the hash subkey and breaking authenticity.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

mod engine;
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
mod fused;
mod ghash;
#[cfg(all(any(test, straumr_probe), target_arch = "x86_64"))]
mod observe;
use super::open_guard::{Open, Progress, Seal};
use super::{AeadError, AeadLengthError, AeadTag, Nonce96, aes::AesKey};
use engine::{Accumulator, Engine};
#[cfg(all(straumr_probe, target_arch = "x86_64"))]
pub use observe::{GcmBlocks, gcm_at_every_level};

/// Whether a key made now would run on the CPU's instructions for both halves.
pub(super) fn accelerated() -> bool {
    engine::accelerator(super::aes::Backend::detect()).is_some()
}

pub(crate) use engine::selected;

#[derive(Clone, Copy)]
struct Initial(u128);
impl Initial {
    fn payload(self) -> GcmCounter {
        GcmCounter(self.0).advance(1)
    }
}
struct Mask(straumr_base::wipe::Zeroizing<u128>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LengthBlock(u128);

/// A GCM counter block whose low word advances without carrying into the nonce.
#[derive(Clone, Copy)]
struct GcmCounter(u128);

impl GcmCounter {
    #[inline]
    fn advance(self, blocks: usize) -> Self {
        let low = (self.0 as u32).wrapping_add(blocks as u32);
        Self((self.0 & !0xffff_ffff) | u128::from(low))
    }
}

/// AES-GCM with a fixed AES schedule and its derived hash key, on the engine
/// that was chosen when it was made.
#[derive(Clone)]
pub struct Gcm {
    engine: Engine,
}

impl Gcm {
    pub fn new(cipher: impl Into<AesKey>) -> Self {
        Self {
            engine: Engine::new(cipher.into()),
        }
    }

    fn j0_96(nonce: Nonce96) -> Initial {
        let mut block = [0u8; 16];
        block[..Nonce96::LEN].copy_from_slice(&nonce.0);
        block[15] = 1;
        Initial(u128::from_be_bytes(block))
    }

    /// Finish the ciphertext field after zero or more fused blocks.
    fn finish_tag(
        &self,
        mask: &Mask,
        x: Accumulator,
        tail: &[u8],
        lengths: LengthBlock,
    ) -> [u8; 16] {
        let x = self.engine.padded_field(x, tail);
        let digest = self.engine.mul_h(x.0 ^ lengths.0);
        (*mask.0 ^ digest).to_be_bytes()
    }

    /// NIST SP 800-38D §5.2.1.1 limits AAD and IV to 2^64 − 1 bits.
    /// Use byte counts in u64 so the bound also works on 32-bit targets.
    const MAX_AAD_LEN: u64 = u64::MAX / 8;

    /// NIST SP 800-38D §5.2.1.1 limits the payload to 2^39 − 256 bits.
    pub const MAX_PLAINTEXT_LEN: u64 = (1u64 << 36) - 32;

    fn validate_lengths(aad_len: u64, payload_len: u64) -> Result<LengthBlock, AeadLengthError> {
        if aad_len > Self::MAX_AAD_LEN {
            return Err(AeadLengthError::AssociatedData(Self::MAX_AAD_LEN));
        }
        if payload_len > Self::MAX_PLAINTEXT_LEN {
            return Err(AeadLengthError::Payload(Self::MAX_PLAINTEXT_LEN));
        }
        Ok(LengthBlock(
            ((u128::from(aad_len) * 8) << 64) | (u128::from(payload_len) * 8),
        ))
    }

    /// Encrypts `buffer` in place and returns the 16-byte authentication tag,
    /// binding the optional `aad`. [`AeadLengthError`] if the payload
    /// exceeds `2^39 − 256` bits or the associated data `2^64 − 1` bits, with
    /// `buffer` untouched.
    pub fn try_encrypt(
        &self,
        nonce: Nonce96,
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<AeadTag, AeadLengthError> {
        self.encrypt_j0(Self::j0_96(nonce), aad, buffer)
    }

    fn encrypt_j0(
        &self,
        j0: Initial,
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<AeadTag, AeadLengthError> {
        let lengths = Self::validate_lengths(aad.len() as u64, buffer.len() as u64)?;
        let mask = self.engine.mask(j0);
        let x = self.engine.padded_field(Accumulator::default(), aad);
        let (x, Progress { tail, next, .. }) = self.engine.bulk(j0.payload(), x, buffer, Seal);
        self.engine.gctr(next, tail);
        Ok(AeadTag(self.finish_tag(&mask, x, tail, lengths)))
    }

    /// Verifies `tag` and, only if it matches, decrypts `buffer` in place.
    ///
    /// The tag is checked in constant time. On mismatch [`AeadError::TagMismatch`] is
    /// returned and `buffer` holds the original ciphertext on return.
    ///
    /// How that is achieved depends on the code path. The portable two-pass
    /// implementation hashes first and never touches `buffer` unless the tag
    /// matched. The fused AES + carryless-multiply path (the default on
    /// x86_64 with AES-NI/PCLMULQDQ and on aarch64 with FEAT_AES/PMULL)
    /// decrypts *while* it hashes, so all but a short tail is decrypted in
    /// place first and a second CTR pass re-encrypts it when the tag turns out
    /// to be wrong; the tail is decrypted only after the tag matched.
    ///
    /// The second pass is a drop guard, so it also runs if a panic unwinds
    /// out of the open. Unauthenticated plaintext still genuinely exists in
    /// `buffer` between those two passes. That is invisible to a caller that
    /// owns the buffer, but it is observable - and therefore a real leak - if
    /// `buffer` aliases memory another party can read concurrently (a
    /// `MAP_SHARED` mapping, an `io_uring`/DMA region). Decrypt into private
    /// memory and copy out after `Ok`.
    ///
    /// Oversized inputs return [`AeadLengthError`] before any
    /// bytes are modified.
    pub fn try_decrypt(
        &self,
        nonce: Nonce96,
        aad: &[u8],
        buffer: &mut [u8],
        tag: &AeadTag,
    ) -> Result<(), AeadError> {
        self.decrypt_j0(Self::j0_96(nonce), aad, buffer, tag)
    }

    fn decrypt_j0(
        &self,
        j0: Initial,
        aad: &[u8],
        buffer: &mut [u8],
        tag: &AeadTag,
    ) -> Result<(), AeadError> {
        let lengths = Self::validate_lengths(aad.len() as u64, buffer.len() as u64)?;
        // The bulk may decrypt while it hashes, and then holds unauthenticated
        // plaintext before the verdict. It is guarded by a `Rollback` that is
        // armed the moment the kernel returns, which a mismatch or an unwind
        // fires and only a matching tag commits. The mask and the associated
        // data come before the kernel, and the tail stays ciphertext until the
        // tag matched.
        let mask = self.engine.mask(j0);
        let counter = j0.payload();
        let x = self.engine.padded_field(Accumulator::default(), aad);
        let restore = |bulk: &mut [u8]| self.engine.gctr(counter, bulk);
        let (
            x,
            Progress {
                prefix: rollback,
                tail,
                next,
            },
        ) = self.engine.bulk(counter, x, buffer, Open(restore));
        let expected = self.finish_tag(&mask, x, tail, lengths);
        rollback.verify(tag, &expected)?;
        self.engine.gctr(next, tail);
        Ok(())
    }
}

crate::secret_type!(Gcm, engine);

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::VariableNonce;
