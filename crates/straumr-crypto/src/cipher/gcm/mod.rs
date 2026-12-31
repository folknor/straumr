//! AES-GCM - Galois/Counter Mode authenticated encryption (NIST SP 800-38D).
//!
//! GCM combines CTR-mode confidentiality with a GHASH authenticator over the
//! GF(2¹²⁸) field. The portable multiplier uses a fixed 128 masked steps.
//!
//! A given (key, nonce) pair must **never** be reused: nonce reuse in GCM is
//! catastrophic, revealing the hash subkey and breaking authenticity.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

#[cfg(target_arch = "aarch64")]
mod fused_arm;
#[cfg(target_arch = "x86_64")]
mod fused_x86;
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
use super::aead::{Direction, Open, Progress, Seal};
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
use super::aes::with_schedule;
use super::{AeadError, AeadLengthError, AeadTag, Nonce96, aes::AesKey};
mod ghash;
#[cfg(all(straumr_probe, target_arch = "x86_64"))]
pub use fused_x86::{GcmBlocks, gcm_at_every_level};
use ghash::{Accumulator, Ghash};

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

#[cfg(target_arch = "x86_64")]
use super::wide_x86::Tier;

/// Chosen once at key expansion, even when the key is later wrapped
/// under a different test capability mask.
#[derive(Clone, Copy)]
pub(super) enum Plan {
    Software,
    #[cfg(target_arch = "x86_64")]
    AesOnly,
    #[cfg(target_arch = "x86_64")]
    Clmul(Tier),
    #[cfg(target_arch = "aarch64")]
    Pmull(crate::cpu::ArmAes),
}
impl Plan {
    #[cfg(target_arch = "x86_64")]
    pub(super) fn hardware(_: crate::cpu::AesNi) -> Self {
        Tier::get().map_or(Self::AesOnly, Self::Clmul)
    }
    #[cfg(target_arch = "aarch64")]
    pub(super) fn hardware(isa: crate::cpu::ArmAes) -> Self {
        Self::Pmull(isa)
    }

    pub(super) fn accelerated(self) -> bool {
        match self {
            Self::Software => false,
            #[cfg(target_arch = "x86_64")]
            Self::AesOnly => false,
            #[cfg(target_arch = "x86_64")]
            Self::Clmul(_) => true,
            #[cfg(target_arch = "aarch64")]
            Self::Pmull(_) => true,
        }
    }

    pub(super) fn kernels(self) -> [(&'static str, &'static str); 3] {
        let (aes, ghash, gcm) = match self {
            Self::Software => ("soft", "soft", "two-pass"),
            #[cfg(target_arch = "x86_64")]
            Self::AesOnly => ("aesni", "soft", "two-pass"),
            #[cfg(target_arch = "x86_64")]
            Self::Clmul(Tier::Xmm(_)) => ("aesni", "clmul-xmm", "fused-xmm"),
            #[cfg(target_arch = "x86_64")]
            Self::Clmul(Tier::Ymm(_)) => ("aesni", "vpclmul-ymm", "fused-ymm"),
            #[cfg(target_arch = "x86_64")]
            Self::Clmul(Tier::Zmm(_)) => ("aesni", "vpclmul-zmm", "fused-zmm"),
            #[cfg(target_arch = "aarch64")]
            Self::Pmull(_) => ("armv8-aes", "pmull", "fused-pmull"),
        };
        [("aes", aes), ("ghash", ghash), ("gcm", gcm)]
    }
}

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

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VectorError {
    InvalidNonceLength,
    Operation(AeadError),
}

/// AES-GCM with a fixed AES schedule and its derived hash key.
#[derive(Clone)]
pub struct Gcm {
    cipher: AesKey,
    ghash: Ghash,
}

impl Gcm {
    pub fn new(cipher: impl Into<AesKey>) -> Self {
        let cipher = cipher.into();
        let ghash = Ghash::new(&cipher);
        Self { cipher, ghash }
    }

    fn j0_96(nonce: Nonce96) -> Initial {
        let mut block = [0u8; 16];
        block[..Nonce96::LEN].copy_from_slice(&nonce.0);
        block[15] = 1;
        Initial(u128::from_be_bytes(block))
    }

    /// Computes the pre-counter block `J0` for a nonce of any length.
    #[cfg(test)]
    fn j0(&self, nonce: &[u8]) -> Initial {
        if let Ok(bytes) = nonce.try_into() {
            Self::j0_96(Nonce96(bytes))
        } else {
            // J0 = GHASH_H(IV padded ‖ 0⁶⁴ ‖ [len(IV)]₆₄).
            let x = self.ghash.padded_field(Accumulator::default(), nonce);
            Initial(self.ghash.mul_h(x.0 ^ (nonce.len() as u128 * 8)))
        }
    }

    /// Finish the ciphertext field after zero or more fused blocks.
    fn finish_tag(
        &self,
        mask: &Mask,
        x: Accumulator,
        tail: &[u8],
        lengths: LengthBlock,
    ) -> [u8; 16] {
        let x = self.ghash.padded_field(x, tail);
        let digest = self.ghash.mul_h(x.0 ^ lengths.0);
        (*mask.0 ^ digest).to_be_bytes()
    }

    /// XORs the GCTR keystream (counter increments only its low 32 bits) into
    /// `buf`, starting from `counter`.
    ///
    /// Keystream blocks are generated a window at a time and permuted with the
    /// batched [`encrypt_blocks`](AesKey::encrypt_blocks), so a
    /// hardware AES backend pipelines them; the per-block counter sequence is
    /// identical to the scalar form.
    fn gctr(&self, mut counter: GcmCounter, buf: &mut [u8]) {
        use straumr_base::wipe::Zeroize;
        const WINDOW: usize = 16 * crate::tuning::GCTR_BLOCKS.count();
        let mut ks = [[0u8; 16]; crate::tuning::GCTR_BLOCKS.count()];
        for chunk in buf.chunks_mut(WINDOW) {
            let window = &mut ks[..chunk.len().div_ceil(16)];
            for block in &mut *window {
                *block = counter.0.to_be_bytes();
                counter = counter.advance(1);
            }
            self.cipher.encrypt_blocks(window);
            for (byte, key) in chunk.iter_mut().zip(window.as_flattened()) {
                *byte ^= *key;
            }
            window.as_flattened_mut().zeroize();
        }
        counter.0.zeroize();
    }

    /// Computes the authentication tag `E_K(J0) ⊕ GHASH(aad, ct)`.
    fn tag(&self, j0: Initial, lengths: LengthBlock, aad: &[u8], ct: &[u8]) -> [u8; 16] {
        self.finish_tag(
            &self.tag_mask(j0),
            self.ghash.padded_field(Accumulator::default(), aad),
            ct,
            lengths,
        )
    }

    /// Single-pass AES-CTR ⊕ GHASH ("stitched") implementation of the GCM
    /// bulk work, used when both a hardware AES schedule and the carryless
    /// multiplier are available. Interleaving the two dependency chains in one
    /// loop lets the CPU's AES units and carryless multiplier run
    /// concurrently, where the generic path makes two serial passes over the
    /// buffer.
    ///
    /// Only returns `None` before writing anything. The prefix comprises
    /// whole blocks, and any opening prefix is guarded before returning.
    ///
    /// Invariant the open's [`Rollback`](super::aead::Rollback) rests on: nothing
    /// here can unwind from the kernel's first store until this returns. The
    /// only indices are bounded by the fixed schedule and whole groups.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn fused_bulk<'a, D: Direction<'a>>(
        &self,
        ctr0: GcmCounter,
        aad: &[u8],
        buffer: &'a mut [u8],
        direction: D,
    ) -> Option<(Accumulator, Progress<'a, D::Prefix, GcmCounter>)> {
        #[cfg(target_arch = "x86_64")]
        let (x, progress) = {
            let (tier, table) = self.ghash.clmul()?;
            let x = self.ghash.padded_field(Accumulator::default(), aad);
            let (bulk, tail) = buffer.as_chunks_mut::<16>();
            let next = ctr0.advance(bulk.len());
            let x = with_schedule!(&self.cipher, |s| fused_x86::gcm_crypt::<_, D>(
                tier, s, ctr0, table, x.0, bulk
            ));
            let prefix = direction.completed(bulk.as_flattened_mut());
            (Accumulator(x), Progress { prefix, tail, next })
        };
        #[cfg(target_arch = "aarch64")]
        let (x, progress) = {
            let (isa, table) = self.ghash.pmull()?;
            let x = self.ghash.padded_field(Accumulator::default(), aad);
            let (bulk, tail) = buffer.as_chunks_mut::<128>();
            let next = ctr0.advance(bulk.len() * 8);
            let x = with_schedule!(&self.cipher, |s| fused_arm::ctr_ghash_fused::<_, D>(
                isa, s, ctr0, table, x.0, bulk
            ));
            let prefix = direction.completed(bulk.as_flattened_mut());
            (Accumulator(x), Progress { prefix, tail, next })
        };
        Some((x, progress))
    }

    /// The tag mask `E_K(J0)`. With the tag it gives the GHASH of the message,
    /// an equation in `H`, so its buffer is wiped like other keystream.
    fn tag_mask(&self, j0: Initial) -> Mask {
        let mut ej0 = j0.0.to_be_bytes();
        self.cipher.encrypt_block(&mut ej0);
        let mask = Mask(straumr_base::wipe::Zeroizing::new(u128::from_be_bytes(ej0)));
        straumr_base::wipe::Zeroize::zeroize(&mut ej0);
        mask
    }

    /// Fused seal: the stitched bulk, then the tail (aarch64: < 8 blocks;
    /// x86_64: the final partial block, if any) by generic windowed CTR and
    /// aggregated GHASH. `None` means no fused backend.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn seal_fused(
        &self,
        j0: Initial,
        lengths: LengthBlock,
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Option<[u8; 16]> {
        let ctr0 = j0.payload();
        let (x, Progress { tail, next, .. }) = self.fused_bulk(ctr0, aad, buffer, Seal)?;
        self.gctr(next, tail);
        Some(self.finish_tag(&self.tag_mask(j0), x, tail, lengths))
    }

    /// Fused open. The stitched bulk decrypts while it hashes, so the bulk
    /// holds unauthenticated plaintext before the verdict: it is guarded by
    /// a [`Rollback`](super::aead::Rollback) armed the moment the kernel returns,
    /// which a mismatch or an unwind fires and only a matching tag commits.
    /// Everything else that could reach code with checks of its own -
    /// `E_K(J0)` - runs before the kernel, and the tail stays ciphertext
    /// until the tag matched. `None` means no fused backend, buffer
    /// untouched.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn open_fused(
        &self,
        lengths: LengthBlock,
        j0: Initial,
        aad: &[u8],
        buffer: &mut [u8],
        tag: &AeadTag,
    ) -> Option<Result<(), AeadError>> {
        let mask = self.tag_mask(j0);
        let ctr0 = j0.payload();
        let restore = |b: &mut [u8]| self.gctr(ctr0, b);
        let (
            x,
            Progress {
                prefix: rollback,
                tail,
                next,
            },
        ) = self.fused_bulk(ctr0, aad, buffer, Open(restore))?;
        let expected = self.finish_tag(&mask, x, tail, lengths);
        if let Err(mismatch) = rollback.verify(tag, &expected) {
            return Some(Err(mismatch.into()));
        }
        self.gctr(next, tail);
        Some(Ok(()))
    }

    /// NIST SP 800-38D §5.2.1.1 limits AAD and IV to 2^64 − 1 bits.
    /// Use byte counts in u64 so the bound also works on 32-bit targets.
    const MAX_AAD_LEN: u64 = u64::MAX / 8;

    /// NIST SP 800-38D §5.2.1.1 limits the payload to 2^39 − 256 bits.
    pub const MAX_PLAINTEXT_LEN: u64 = (1u64 << 36) - 32;

    #[cfg(test)]
    fn validate_nonce(nonce: &[u8]) -> Result<(), VectorError> {
        if nonce.is_empty() || nonce.len() as u64 > Self::MAX_AAD_LEN {
            return Err(VectorError::InvalidNonceLength);
        }
        Ok(())
    }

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

    /// Encrypts in place with a variable-length nonce.
    /// An invalid nonce length or oversized input leaves the buffer untouched.
    #[cfg(test)]
    pub fn encrypt_with_variable_nonce(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<AeadTag, VectorError> {
        Self::validate_nonce(nonce)?;
        self.encrypt_j0(self.j0(nonce), aad, buffer)
            .map_err(|e| VectorError::Operation(e.into()))
    }

    fn encrypt_j0(
        &self,
        j0: Initial,
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<AeadTag, AeadLengthError> {
        let lengths = Self::validate_lengths(aad.len() as u64, buffer.len() as u64)?;
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        if let Some(tag) = self.seal_fused(j0, lengths, aad, buffer) {
            return Ok(AeadTag(tag));
        }
        self.gctr(j0.payload(), buffer);
        Ok(AeadTag(self.tag(j0, lengths, aad, buffer)))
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

    /// Decrypts in place with a variable-length nonce.
    /// An invalid nonce length or oversized input leaves the buffer untouched.
    #[cfg(test)]
    pub fn decrypt_with_variable_nonce(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &AeadTag,
    ) -> Result<(), VectorError> {
        Self::validate_nonce(nonce)?;
        self.decrypt_j0(self.j0(nonce), aad, buffer, tag)
            .map_err(VectorError::Operation)
    }

    fn decrypt_j0(
        &self,
        j0: Initial,
        aad: &[u8],
        buffer: &mut [u8],
        tag: &AeadTag,
    ) -> Result<(), AeadError> {
        let lengths = Self::validate_lengths(aad.len() as u64, buffer.len() as u64)?;
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        if let Some(verdict) = self.open_fused(lengths, j0, aad, buffer, tag) {
            return verdict;
        }
        // GHASH is computed over the ciphertext, which is still in `buffer`.
        let expected = self.tag(j0, lengths, aad, buffer);
        tag.verify(&expected)?;
        self.gctr(j0.payload(), buffer);
        Ok(())
    }
}

crate::secret_type!(Gcm, cipher, ghash);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::Aes128;
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    use crate::cipher::gcm::ghash::{load_block, soft::gf_mul};
    // Only the x86 wide-kernel tests name it unqualified.
    #[cfg(target_arch = "x86_64")]
    use crate::cipher::Aes256;
    use straumr_test_support::from_hex;

    // Exercise the byte limits without constructing outsize slices.
    #[test]
    fn gcm_input_length_limits() {
        let aad = (1_u64 << 61) - 1;
        let payload = (1_u64 << 36) - 32;
        assert_eq!(
            Gcm::validate_lengths(aad, payload),
            Ok(LengthBlock(
                ((u128::from(aad) * 8) << 64) | (u128::from(payload) * 8)
            ))
        );
        assert_eq!(Gcm::validate_lengths(0, 0), Ok(LengthBlock(0)));
        for (a, p) in [(aad + 1, 0), (0, payload + 1), (u64::MAX, 0), (0, u64::MAX)] {
            let expected = if a > aad {
                AeadLengthError::AssociatedData(aad)
            } else {
                AeadLengthError::Payload(payload)
            };
            assert_eq!(Gcm::validate_lengths(a, p), Err(expected));
            let open = AeadError::from(expected);
            assert_eq!(
                core::error::Error::source(&open).unwrap().downcast_ref(),
                Some(&expected)
            );
        }
    }

    #[test]
    fn counter_wrap_keeps_nonce_bytes() {
        let counter = GcmCounter(0x0123_4567_89ab_cdef_0123_4567_ffff_fffe);
        assert_eq!(counter.advance(0).0, counter.0);
        assert_eq!(counter.advance(1).0, counter.0 + 1);
        assert_eq!(
            counter.advance(3).0,
            0x0123_4567_89ab_cdef_0123_4567_0000_0001
        );
    }

    fn gcm128(key_hex: &str) -> Gcm {
        Gcm::new(Aes128::new(&straumr_base::wipe::Zeroizing::new(
            from_hex::<16>(key_hex),
        )))
    }

    /// Independent serial-software GHASH reference: `X = 0`, then fold each
    /// 16-byte (zero-padded) block of `aad`, then each block of `ct`, then the
    /// length block. Each step uses a single software `gf_mul` by `h`,
    /// independent of how the hardware groups blocks.
    ///
    /// Gated like its only caller below: without the carryless-multiply
    /// backend there is no aggregated path to cross-check.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn ghash_serial_ref(h: u128, aad: &[u8], ct: &[u8]) -> u128 {
        let mut x = 0u128;
        for chunk in aad.chunks(16) {
            x = gf_mul(x ^ load_block(chunk), h);
        }
        for chunk in ct.chunks(16) {
            x = gf_mul(x ^ load_block(chunk), h);
        }
        let len_block = ((aad.len() as u128 * 8) << 64) | (ct.len() as u128 * 8);
        gf_mul(x ^ len_block, h)
    }

    /// Compare the tag from `Gcm::try_encrypt` on hardware with serial GHASH.
    /// Vary both lengths to cover partial groups and the transition from
    /// associated data to ciphertext.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn aggregated_ghash_matches_serial_reference() {
        use std::vec::Vec;
        if !crate::cpu::report_kernel(
            "ghash",
            &"aggregated carryless-multiply GHASH vs serial reference",
            {
                #[cfg(target_arch = "x86_64")]
                {
                    crate::cpu::WideXmm::get().is_some()
                }
                #[cfg(target_arch = "aarch64")]
                {
                    crate::cpu::ArmAes::get().is_some()
                }
            },
        ) {
            return;
        }
        let key = from_hex::<16>("feffe9928665731c6d6a8f9467308308");
        let g = Gcm::new(Aes128::new(&straumr_base::wipe::Zeroizing::new(key)));
        // H = E_K(0¹²⁸) and J0 for a 12-byte nonce, reconstructed as the code does.
        let mut h = [0u8; 16];
        AesKey::from(Aes128::new(&straumr_base::wipe::Zeroizing::new(key))).encrypt_block(&mut h);
        let h = u128::from_be_bytes(h);
        let nonce = from_hex::<12>("cafebabefacedbaddecaf888");
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(&nonce);
        j0[15] = 1;
        let mut ej0 = j0;
        AesKey::from(Aes128::new(&straumr_base::wipe::Zeroizing::new(key))).encrypt_block(&mut ej0);
        let ej0 = u128::from_be_bytes(ej0);

        // msg lengths 0..=200 span 0..12+ blocks → every group/remainder residue
        // and several full groups; AAD lengths probe the AAD→CT handoff.
        for &aad_len in &[0usize, 1, 16, 17, 31, 48, 63] {
            let aad: Vec<u8> = (0..aad_len).map(|i| (i as u8).wrapping_mul(31)).collect();
            for msg_len in 0..=200usize {
                let mut buf: Vec<u8> = (0..msg_len)
                    .map(|i| (i as u8).wrapping_mul(37).wrapping_add(13))
                    .collect();
                let tag = g.try_encrypt(Nonce96(nonce), &aad, &mut buf).unwrap();
                // buf now holds the ciphertext GHASH actually ran over.
                let expected = (ej0 ^ ghash_serial_ref(h, &aad, &buf)).to_be_bytes();
                assert_eq!(
                    tag.0, expected,
                    "tag mismatch at aad_len={aad_len} msg_len={msg_len}"
                );
            }
        }
    }

    /// Differential guard for the fused (stitched AES-CTR ⊕ GHASH) bulk path:
    /// on hardware with AES-NI + PCLMULQDQ the default context takes the fused
    /// path, while a context built on the software AES backend takes the generic two-pass path. Ciphertext and tag
    /// must be byte-identical across a length sweep covering every block,
    /// 4-block, 8-block-group and partial-block residue, with several AAD
    /// lengths, for encrypt AND decrypt - including tag rejection leaving the
    /// buffer untouched (the fused decrypt must restore the ciphertext).
    /// Without the hardware features both sides take the generic path and the
    /// test still holds trivially.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn fused_matches_two_pass() {
        use std::vec::Vec;
        let key128 = from_hex::<16>("feffe9928665731c6d6a8f9467308308");
        let key256 =
            from_hex::<32>("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
        let fused128 = Gcm::new(Aes128::new(&straumr_base::wipe::Zeroizing::new(key128)));
        let plain128 = Gcm::new(Aes128::new_software(&straumr_base::wipe::Zeroizing::new(
            key128,
        )));
        let fused256 = Gcm::new(crate::cipher::Aes256::new(
            &straumr_base::wipe::Zeroizing::new(key256),
        ));
        let plain256 = Gcm::new(crate::cipher::Aes256::new_software(
            &straumr_base::wipe::Zeroizing::new(key256),
        ));
        let nonce = from_hex::<12>("cafebabefacedbaddecaf888");

        let mut lens: Vec<usize> = (0..=300).collect();
        lens.extend([511, 512, 513, 1023, 1024, 1025, 4096, 8191]);
        let window = 16 * crate::tuning::GCTR_BLOCKS.count();
        lens.extend([window - 1, window, window + 1, 2 * window + 7]);

        fn check(fused: &Gcm, plain: &Gcm, nonce: &[u8; 12], aad: &[u8], len: usize) {
            use std::vec::Vec;
            let pt: Vec<u8> = (0..len)
                .map(|i| (i as u8).wrapping_mul(41).wrapping_add(7))
                .collect();
            let mut a = pt.clone();
            let mut b = pt.clone();
            let ta = fused.try_encrypt(Nonce96(*nonce), aad, &mut a).unwrap();
            let tb = plain.try_encrypt(Nonce96(*nonce), aad, &mut b).unwrap();
            #[cfg(target_arch = "aarch64")]
            if matches!(len, 0 | 127 | 128 | 129) {
                let mut partial = pt.clone();
                let ctr = Gcm::j0_96(Nonce96(*nonce)).payload();
                let done = fused
                    .fused_bulk(ctr, aad, &mut partial, Seal)
                    .map(|(_, progress)| len - progress.tail.len());
                assert_eq!(done, fused.ghash.pmull().map(|_| len / 128 * 128));
                let done = done.unwrap_or(0);
                assert_eq!(partial[..done], b[..done]);
                assert_eq!(partial[done..], pt[done..]);
            }
            assert_eq!(a, b, "ciphertext len={len} aad={}", aad.len());
            assert_eq!(ta.0, tb.0, "tag len={len} aad={}", aad.len());

            // Fused decrypt round-trips.
            fused
                .try_decrypt(Nonce96(*nonce), aad, &mut a, &ta)
                .unwrap();
            assert_eq!(a, pt, "roundtrip len={len} aad={}", aad.len());

            // Rejection restores the ciphertext byte-for-byte.
            let ct = b.clone();
            let mut bad = ta;
            bad.0[15] ^= 1;
            assert_eq!(
                fused.try_decrypt(Nonce96(*nonce), aad, &mut b, &bad),
                Err(AeadError::TagMismatch)
            );
            assert_eq!(b, ct, "restore on mismatch len={len} aad={}", aad.len());
        }

        for &aad_len in &[0usize, 5, 16, 37] {
            let aad: Vec<u8> = (0..aad_len).map(|i| (i as u8) ^ 0xa5).collect();
            for &len in &lens {
                check(&fused128, &plain128, &nonce, &aad, len);
            }
            // AES-256 exercises the 14-round schedule in the fused kernel.
            for &len in &[0usize, 96, 127, 128, 129, 1024, 4096] {
                check(&fused256, &plain256, &nonce, &aad, len);
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    use crate::cipher::wide_x86::{Stream, Tier};

    /// The level changes between expansion, mode construction and use.
    /// Only the selection at expansion may affect the keyed context.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn gcm_keeps_key_tier() {
        use crate::cpu::levels::with_level;
        for level in [
            crate::cpu::levels::Level::PORTABLE,
            crate::cpu::levels::Level::WESTMERE,
            crate::cpu::levels::Level::ALDERLAKE,
            crate::cpu::levels::Level::HOST,
        ] {
            let (tier, key) = with_level(level, || {
                (
                    Tier::get(),
                    Aes256::new(&straumr_base::wipe::Zeroizing::new([42; 32])),
                )
            });
            let gcm = with_level(crate::cpu::levels::Level::PORTABLE, || Gcm::new(key));
            assert_eq!(
                match gcm.cipher.plan() {
                    Plan::Clmul(t) => Some(t),
                    _ => None,
                },
                tier
            );
            assert_eq!(gcm.ghash.clmul().map(|(t, _)| t), tier);
            let mut data = [0; 128];
            let result = gcm.fused_bulk(GcmCounter(2), &[], &mut data, Seal);
            assert_eq!(
                result.map(|(_, progress)| progress.tail.len()),
                tier.map(|_| 0)
            );
        }
    }

    /// The stitched GCM kernel of every tier against a from-scratch
    /// reference (AES on each `inc32` counter, serial software GHASH of the
    /// ciphertext), with the counter's low 32 bits starting just below the
    /// wrap so it rolls over inside groups, tails and single blocks.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn wide_gcm_kernel_counter_wrap() {
        use crate::cipher::gcm::ghash::clmul_x86;
        // `aes` is hardware-backed (for its schedule); its single-block path
        // is checked against the portable AES elsewhere.
        fn run(aes: &AesKey, t: Tier) {
            let mut hb = [0u8; 16];
            aes.encrypt_block(&mut hb);
            let h = u128::from_be_bytes(hb);
            let table = clmul_x86::ghash_table(t.xmm(), h);
            for &lo in &[0xffff_ffffu32, 0xffff_fffe, 0xffff_fff0, 0xffff_ff00, 7] {
                let ctr = 0x1111_2222_3333_4444_5555_6666_0000_0000u128 | lo as u128;
                for &n in &[1usize, 3, 15, 16, 17, 31, 32, 33, 63, 64, 65, 300] {
                    for encrypt in [true, false] {
                        let mut buf = std::vec![0u8; 16 * n];
                        Stream::seeded(n as u64 ^ lo as u64).fill(&mut buf);
                        let input = buf.clone();
                        let mut want = input.clone();
                        for (i, blk) in want.as_chunks_mut::<16>().0.iter_mut().enumerate() {
                            let c = (ctr & !0xffff_ffff) | (lo.wrapping_add(i as u32) as u128);
                            let mut ks = c.to_be_bytes();
                            aes.encrypt_block(&mut ks);
                            blk.iter_mut().zip(ks).for_each(|(b, k)| *b ^= k);
                        }
                        let ct = if encrypt { &want } else { &input };
                        let x0 = 0x5a5a_u128;
                        let want_x = ct
                            .as_chunks::<16>()
                            .0
                            .iter()
                            .fold(x0, |x, b| gf_mul(x ^ load_block(b), h));
                        macro_rules! run_kernel {
                            ($op:ty) => {
                                with_schedule!(aes, |rk| fused_x86::gcm_crypt::<_, $op>(
                                    t,
                                    rk,
                                    super::GcmCounter(ctr),
                                    &table,
                                    x0,
                                    buf.as_chunks_mut().0,
                                ))
                            };
                        }
                        let x = if encrypt {
                            run_kernel!(super::Seal)
                        } else {
                            run_kernel!(super::Open<()>)
                        };
                        assert_eq!(buf, want, "{t:?} lo={lo:x} n={n} enc={encrypt}");
                        assert_eq!(x, want_x, "{t:?} lo={lo:x} n={n} enc={encrypt}");
                    }
                }
            }
        }
        let mut k = [0u8; 32];
        Stream::seeded(9).fill(&mut k);
        for t in Tier::all("gcm kernel") {
            run(
                &AesKey::from(Aes128::new(&straumr_base::wipe::Zeroizing::new(
                    k[..16].try_into().unwrap(),
                ))),
                t,
            );
            run(
                &AesKey::from(Aes256::new(&straumr_base::wipe::Zeroizing::new(k))),
                t,
            );
        }
    }

    /// End-to-end `Gcm` under every tier (and the portable path) against a
    /// fully portable context: every byte length 0..=600, large buffers,
    /// AAD lengths that are not multiples of 16, non-96-bit nonces, an
    /// unaligned buffer, both key sizes, and decrypt /
    /// reject-and-restore.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn wide_gcm_tiers_match_portable() {
        fn run(hw: &Gcm, sw: &Gcm, name: &str) {
            let nonce = from_hex::<12>("cafebabefacedbaddecaf888");
            let long_nonce = [0x42u8; 20];
            let mut lens: std::vec::Vec<usize> = (0..=600).collect();
            lens.extend([16 * 1024 + 5, 65536 + 16 * 3]);
            for &len in &lens {
                let aad_len = [0usize, 1, 13, 16, 31, 33, 100][len % 7];
                let mut aad = std::vec![0u8; aad_len];
                Stream::seeded(aad_len as u64 + 1000).fill(&mut aad);
                let n: &[u8] = if len % 5 == 4 { &long_nonce } else { &nonce };
                let mut buf = std::vec![0u8; len + 7];
                Stream::seeded(len as u64).fill(&mut buf);
                let pt = buf[7..].to_vec();
                let mut want = pt.clone();
                let want_tag = sw.encrypt_with_variable_nonce(n, &aad, &mut want).unwrap();
                let tag = hw
                    .encrypt_with_variable_nonce(n, &aad, &mut buf[7..])
                    .unwrap();
                assert_eq!(&buf[7..], &want[..], "{name} ct len={len} aad={aad_len}");
                assert_eq!(tag.0, want_tag.0, "{name} tag len={len} aad={aad_len}");
                let mut bad = tag;
                bad.0[0] ^= 0x80;
                assert!(
                    hw.decrypt_with_variable_nonce(n, &aad, &mut buf[7..], &bad)
                        .is_err()
                );
                assert_eq!(&buf[7..], &want[..], "{name} restore len={len}");
                hw.decrypt_with_variable_nonce(n, &aad, &mut buf[7..], &tag)
                    .unwrap();
                assert_eq!(&buf[7..], &pt[..], "{name} pt len={len} aad={aad_len}");
            }
        }
        let mut k = [0u8; 32];
        Stream::seeded(11).fill(&mut k);
        let k16: [u8; 16] = k[..16].try_into().unwrap();
        // The reference is portable end to end (software AES and GHASH).
        let s128 = Gcm::new(Aes128::new_software(&straumr_base::wipe::Zeroizing::new(
            k16,
        )));
        let s256 = Gcm::new(Aes256::new_software(&straumr_base::wipe::Zeroizing::new(k)));
        let ran = crate::cpu::levels::at_every_level("gcm", || {
            run(
                &Gcm::new(Aes128::new(&straumr_base::wipe::Zeroizing::new(k16))),
                &s128,
                "AES-128",
            );
            run(
                &Gcm::new(Aes256::new(&straumr_base::wipe::Zeroizing::new(k))),
                &s256,
                "AES-256",
            );
        });
        ran.expect(
            crate::cpu::levels::Level::WESTMERE,
            crate::cpu::levels::Kernel::GCM_XMM,
        )
        .expect(
            crate::cpu::levels::Level::ALDERLAKE,
            crate::cpu::levels::Kernel::GCM_YMM,
        )
        .expect(
            crate::cpu::levels::Level::ICELAKE,
            crate::cpu::levels::Kernel::GCM_ZMM,
        )
        // The associated data and the tails.
        .expect(
            crate::cpu::levels::Level::WESTMERE,
            crate::cpu::levels::Kernel::GHASH_XMM,
        )
        .expect(
            crate::cpu::levels::Level::ALDERLAKE,
            crate::cpu::levels::Kernel::GHASH_YMM,
        )
        .expect(
            crate::cpu::levels::Level::ICELAKE,
            crate::cpu::levels::Kernel::GHASH_ZMM,
        )
        .expect(
            crate::cpu::levels::Level::WESTMERE,
            crate::cpu::levels::Kernel::CLMUL_X86_GHASH_TABLE,
        )
        .expect(
            crate::cpu::levels::Level::WESTMERE,
            crate::cpu::levels::Kernel::GF_MUL_X86_GF_MUL,
        );
    }

    /// The published answers at every capability level.
    #[test]
    fn known_answers_at_every_level() {
        let ran = crate::cpu::levels::at_every_level("gcm vectors", || {
            tc1_empty();
            tc2_one_block();
            tc3_multiblock();
            tc4_with_aad();
            tc5_iv_8_bytes();
            tc6_iv_60_bytes();
            tc15_tc16_aes256();
            decrypt_roundtrip_and_reject();
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            fused_matches_two_pass();
        });
        #[cfg(target_arch = "aarch64")]
        ran.expect(
            crate::cpu::levels::Level::ARMV8_CRYPTO,
            crate::cpu::levels::Kernel::FUSED_ARM_CTR_GHASH_FUSED,
        );
        #[cfg(not(target_arch = "aarch64"))]
        let _ = ran;
    }

    // McGrew & Viega GCM test vectors (AES-128).

    #[test]
    fn tc1_empty() {
        let g = gcm128("00000000000000000000000000000000");
        let nonce = from_hex::<12>("000000000000000000000000");
        let mut buf: [u8; 0] = [];
        let tag = g.try_encrypt(Nonce96(nonce), &[], &mut buf).unwrap();
        assert_eq!(tag.0, from_hex::<16>("58e2fccefa7e3061367f1d57a4e7455a"));
    }

    #[test]
    fn tc2_one_block() {
        let g = gcm128("00000000000000000000000000000000");
        let nonce = from_hex::<12>("000000000000000000000000");
        let mut buf = from_hex::<16>("00000000000000000000000000000000");
        let tag = g.try_encrypt(Nonce96(nonce), &[], &mut buf).unwrap();
        assert_eq!(buf, from_hex::<16>("0388dace60b6a392f328c2b971b2fe78"));
        assert_eq!(tag.0, from_hex::<16>("ab6e47d42cec13bdf53a67b21257bddf"));
    }

    #[test]
    fn tc3_multiblock() {
        let g = gcm128("feffe9928665731c6d6a8f9467308308");
        let nonce = from_hex::<12>("cafebabefacedbaddecaf888");
        let mut buf = from_hex::<64>(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
        );
        let tag = g.try_encrypt(Nonce96(nonce), &[], &mut buf).unwrap();
        assert_eq!(
            buf,
            from_hex::<64>(
                "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
                 21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985"
            )
        );
        assert_eq!(tag.0, from_hex::<16>("4d5c2af327cd64a62cf35abd2ba6fab4"));
    }

    #[test]
    fn tc4_with_aad() {
        let g = gcm128("feffe9928665731c6d6a8f9467308308");
        let nonce = from_hex::<12>("cafebabefacedbaddecaf888");
        let aad = from_hex::<20>("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let mut buf = from_hex::<60>(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let tag = g.try_encrypt(Nonce96(nonce), &aad, &mut buf).unwrap();
        assert_eq!(
            buf,
            from_hex::<60>(
                "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e\
                 21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"
            )
        );
        assert_eq!(tag.0, from_hex::<16>("5bc94fbc3221a5db94fae95ae7121a47"));
    }

    /// McGrew-Viega GCM spec Test Case 5: the same key/AAD/plaintext as TC4
    /// with a 64-bit IV, so J0 goes through the GHASH derivation rather than
    /// the `IV ‖ 0³¹ ‖ 1` shortcut.
    #[test]
    fn tc5_iv_8_bytes() {
        let g = gcm128("feffe9928665731c6d6a8f9467308308");
        let nonce = from_hex::<8>("cafebabefacedbad");
        let aad = from_hex::<20>("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let plaintext = from_hex::<60>(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let mut buf = plaintext;
        let tag = g
            .encrypt_with_variable_nonce(&nonce, &aad, &mut buf)
            .unwrap();
        assert_eq!(
            buf,
            from_hex::<60>(
                "61353b4c2806934a777ff51fa22a4755699b2a714fcdc6f83766e5f97b6c7423\
                 73806900e49f24b22b097544d4896b424989b5e1ebac0f07c23f4598"
            )
        );
        assert_eq!(tag.0, from_hex::<16>("3612d2e79e3b0785561be14aaca2fccb"));
        g.decrypt_with_variable_nonce(&nonce, &aad, &mut buf, &tag)
            .unwrap();
        assert_eq!(buf, plaintext);
    }

    /// McGrew-Viega GCM spec Test Case 6: a 480-bit IV - several full GHASH
    /// blocks plus a partial one in the J0 derivation.
    #[test]
    fn tc6_iv_60_bytes() {
        let g = gcm128("feffe9928665731c6d6a8f9467308308");
        let nonce = from_hex::<60>(
            "9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728\
             c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b",
        );
        let aad = from_hex::<20>("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let plaintext = from_hex::<60>(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let mut buf = plaintext;
        let tag = g
            .encrypt_with_variable_nonce(&nonce, &aad, &mut buf)
            .unwrap();
        assert_eq!(
            buf,
            from_hex::<60>(
                "8ce24998625615b603a033aca13fb894be9112a5c3a211a8ba262a3cca7e2ca7\
                 01e4a9a4fba43c90ccdcb281d48c7c6fd62875d2aca417034c34aee5"
            )
        );
        assert_eq!(tag.0, from_hex::<16>("619cc5aefffe0bfa462af43c1699d050"));
        g.decrypt_with_variable_nonce(&nonce, &aad, &mut buf, &tag)
            .unwrap();
        assert_eq!(buf, plaintext);
    }

    /// McGrew-Viega GCM spec Test Cases 15 and 16: AES-256 (the 14-round
    /// schedule) with a 96-bit IV, without and with AAD.
    #[test]
    fn tc15_tc16_aes256() {
        let g = Gcm::new(crate::cipher::Aes256::new(
            &straumr_base::wipe::Zeroizing::new(from_hex::<32>(
                "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
            )),
        ));
        let nonce = from_hex::<12>("cafebabefacedbaddecaf888");

        // TC15: 64-byte plaintext, no AAD.
        let plaintext = from_hex::<64>(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
        );
        let mut buf = plaintext;
        let tag = g.try_encrypt(Nonce96(nonce), &[], &mut buf).unwrap();
        assert_eq!(
            buf,
            from_hex::<64>(
                "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
                 8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad"
            )
        );
        assert_eq!(tag.0, from_hex::<16>("b094dac5d93471bdec1a502270e3cc6c"));
        g.try_decrypt(Nonce96(nonce), &[], &mut buf, &tag).unwrap();
        assert_eq!(buf, plaintext);

        // TC16: 60-byte plaintext with 20 bytes of AAD.
        let aad = from_hex::<20>("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let plaintext = from_hex::<60>(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let mut buf = plaintext;
        let tag = g.try_encrypt(Nonce96(nonce), &aad, &mut buf).unwrap();
        assert_eq!(
            buf,
            from_hex::<60>(
                "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
                 8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
            )
        );
        assert_eq!(tag.0, from_hex::<16>("76fc6ece0f4e1768cddf8853bb2d551b"));
        g.try_decrypt(Nonce96(nonce), &aad, &mut buf, &tag).unwrap();
        assert_eq!(buf, plaintext);
    }

    #[test]
    fn decrypt_roundtrip_and_reject() {
        let g = gcm128("feffe9928665731c6d6a8f9467308308");
        let nonce = from_hex::<12>("cafebabefacedbaddecaf888");
        let aad = from_hex::<20>("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let plaintext = from_hex::<60>(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );

        let mut buf = plaintext;
        let tag = g.try_encrypt(Nonce96(nonce), &aad, &mut buf).unwrap();
        // Correct tag decrypts back to the plaintext.
        g.try_decrypt(Nonce96(nonce), &aad, &mut buf, &tag).unwrap();
        assert_eq!(buf, plaintext);

        // A corrupted tag is rejected, and the buffer is left as ciphertext.
        let mut ct = plaintext;
        let tag = g.try_encrypt(Nonce96(nonce), &aad, &mut ct).unwrap();
        let ciphertext = ct;
        let mut bad_tag = tag;
        bad_tag.0[0] ^= 1;
        assert_eq!(
            g.try_decrypt(Nonce96(nonce), &aad, &mut ct, &bad_tag),
            Err(AeadError::TagMismatch)
        );
        assert_eq!(ct, ciphertext, "buffer must be unchanged on auth failure");

        // Tampered AAD is also rejected.
        let mut ct = ciphertext;
        let mut bad_aad = aad;
        bad_aad[0] ^= 1;
        assert_eq!(
            g.try_decrypt(Nonce96(nonce), &bad_aad, &mut ct, &tag),
            Err(AeadError::TagMismatch)
        );
    }

    /// The vector harness rejects an empty nonce without changing the buffer.
    /// With a 96-bit nonce it agrees with the fixed-nonce API in both directions.
    #[test]
    fn variable_nonce_rejects_empty_and_matches_fixed_nonce() {
        let g = gcm128("00000000000000000000000000000000");
        let mut buf = *b"twelve bytes";
        assert_eq!(
            g.encrypt_with_variable_nonce(&[], b"", &mut buf)
                .unwrap_err(),
            VectorError::InvalidNonceLength
        );
        assert_eq!(&buf, b"twelve bytes", "buffer untouched on error");
        assert_eq!(
            g.decrypt_with_variable_nonce(&[], b"", &mut buf, &AeadTag([0; 16])),
            Err(VectorError::InvalidNonceLength)
        );
        assert_eq!(&buf, b"twelve bytes");

        let nonce = [7u8; 12];
        let mut a = *b"twelve bytes";
        let mut b = *b"twelve bytes";
        let tag_a = g.try_encrypt(Nonce96(nonce), b"aad", &mut a).unwrap();
        let tag_b = g
            .encrypt_with_variable_nonce(&nonce, b"aad", &mut b)
            .unwrap();
        assert_eq!(a, b);
        assert_eq!(tag_a.0, tag_b.0);

        let ciphertext = a;
        let mut bad = tag_b;
        bad.0[3] ^= 1;
        assert_eq!(
            g.decrypt_with_variable_nonce(&nonce, b"aad", &mut a, &bad),
            Err(VectorError::Operation(AeadError::TagMismatch))
        );
        assert_eq!(a, ciphertext, "variable nonce restored ciphertext");
        assert_eq!(
            g.try_decrypt(Nonce96(nonce), b"aad", &mut b, &bad),
            Err(AeadError::TagMismatch)
        );
        assert_eq!(b, ciphertext, "fixed nonce restored ciphertext");
        assert_eq!(
            g.decrypt_with_variable_nonce(&nonce, b"aad", &mut a, &tag_a),
            Ok(())
        );
        assert_eq!(&a, b"twelve bytes");
        assert_eq!(
            g.try_decrypt(Nonce96(nonce), b"aad", &mut b, &tag_b),
            Ok(())
        );
        assert_eq!(&b, b"twelve bytes");
    }
}
