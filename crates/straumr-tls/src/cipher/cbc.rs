//! Cipher Block Chaining (CBC) mode.
//!
//! `C_j = E(P_j ⊕ C_{j-1})` with `C_{-1} = IV`. CBC operates on whole blocks
//! only; callers must pad the plaintext (e.g. PKCS#7) so its length is a
//! multiple of 16. It provides confidentiality only - it is unauthenticated.
//! A (key, IV) pair must never be reused, and the IV must be unpredictable.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

#[cfg(target_arch = "x86_64")]
use super::aes::{with_schedule, x86};
use super::{InvalidLength, aes::AesKey};
use crate::zeroize::{Zeroize, ZeroizeOnDrop};

/// AES-CBC with a running chaining value.
#[derive(Clone)]
pub struct Cbc {
    cipher: AesKey,
    /// Chaining value: the previous ciphertext block (IV initially).
    chain: [u8; 16],
}

impl Cbc {
    /// Creates a CBC context from `cipher` and a 16-byte IV.
    #[inline]
    pub fn new(cipher: impl Into<AesKey>, iv: &[u8; 16]) -> Self {
        Cbc {
            cipher: cipher.into(),
            chain: *iv,
        }
    }

    /// Encrypts `data` in place. May be called repeatedly to continue the
    /// chain, but every call's length must be a multiple of 16 bytes.
    ///
    /// # Errors
    /// Returns [`InvalidLength`] (without modifying `data`) if the length is
    /// not a whole number of blocks.
    pub fn encrypt(&mut self, data: &mut [u8]) -> Result<(), InvalidLength> {
        if !data.len().is_multiple_of(16) {
            return Err(InvalidLength);
        }
        #[cfg(target_arch = "x86_64")]
        #[allow(unsafe_code)]
        if self.cipher.wide_tier().is_some() {
            // SAFETY: the key captured a supported tier and data consists of whole blocks.
            with_schedule!(&self.cipher, |s| unsafe {
                x86::cbc_encrypt(s, &mut self.chain, data);
            });
            return Ok(());
        }
        let (blocks, _) = data.as_chunks_mut::<16>();
        for block in blocks {
            for (b, c) in block.iter_mut().zip(self.chain.iter()) {
                *b ^= *c;
            }
            self.cipher.encrypt_block(block);
            self.chain = *block;
        }
        Ok(())
    }

    /// Decrypts `data` in place. May be called repeatedly to continue the
    /// chain, but every call's length must be a multiple of 16 bytes.
    ///
    /// # Errors
    /// Returns [`InvalidLength`] (without modifying `data`) if the length is
    /// not a whole number of blocks.
    pub fn decrypt(&mut self, data: &mut [u8]) -> Result<(), InvalidLength> {
        if !data.len().is_multiple_of(16) {
            return Err(InvalidLength);
        }
        #[cfg(target_arch = "x86_64")]
        #[allow(unsafe_code)]
        if let Some(t) = self.cipher.wide_tier() {
            // SAFETY: the key captured a supported tier and data consists of whole blocks.
            with_schedule!(&self.cipher, |s| unsafe {
                x86::cbc_decrypt(t, s, &mut self.chain, data);
            });
            return Ok(());
        }
        // Unlike encryption, CBC decryption is parallel: every block's
        // inverse permutation is independent, so a window of blocks goes
        // through the batched `decrypt_blocks` (the hardware pipeline), after
        // which each is XORed with the ciphertext block before it. The window
        // keeps a copy of that (public) ciphertext, since decryption is in
        // place.
        const W: usize = 16;
        let mut prev = [0u8; 16 * W];
        for window in data.chunks_mut(16 * W) {
            let n = window.len();
            prev[..16].copy_from_slice(&self.chain);
            prev[16..n].copy_from_slice(&window[..n - 16]);
            self.chain.copy_from_slice(&window[n - 16..]);
            self.cipher.decrypt_blocks(window);
            for (b, c) in window.iter_mut().zip(prev.iter()) {
                *b ^= *c;
            }
        }
        Ok(())
    }
}

impl Drop for Cbc {
    fn drop(&mut self) {
        // Best-effort wipe of the residual chaining block, through
        // `Zeroize` (volatile stores plus a compiler fence, so LLVM cannot
        // elide them as dead stores). The key itself lives in `cipher`,
        // whose own `Drop` wipes it.
        self.chain.zeroize();
    }
}

impl ZeroizeOnDrop for Cbc {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::Aes128;
    use crate::test_util::from_hex;

    const PLAINTEXT: &str = "6bc1bee22e409f96e93d7e117393172a\
                             ae2d8a571e03ac9c9eb76fac45af8e51\
                             30c81c46a35ce411e5fbc1191a0a52ef\
                             f69f2445df4f9b17ad2b417be66c3710";
    const KEY: &str = "2b7e151628aed2a6abf7158809cf4f3c";
    const IV: &str = "000102030405060708090a0b0c0d0e0f";
    // NIST SP 800-38A F.2.1 (CBC-AES128).
    const CIPHERTEXT: &str = "7649abac8119b246cee98e9b12e9197d\
                              5086cb9b507219ee95db113a917678b2\
                              73bed6b8e3c1743b7116e69e22229516\
                              3ff1caa1681fac09120eca307586e1a7";

    #[test]
    fn cbc_aes128() {
        let key = from_hex::<16>(KEY);
        let iv = from_hex::<16>(IV);
        let mut buf = from_hex::<64>(PLAINTEXT);

        Cbc::new(Aes128::new(&crate::Zeroizing::new(key)), &iv)
            .encrypt(&mut buf)
            .unwrap();
        assert_eq!(buf, from_hex::<64>(CIPHERTEXT));

        Cbc::new(Aes128::new(&crate::Zeroizing::new(key)), &iv)
            .decrypt(&mut buf)
            .unwrap();
        assert_eq!(buf, from_hex::<64>(PLAINTEXT));
    }

    /// The windowed decryptor must invert the (serial) encryptor for every
    /// block count across the window boundary, also when the chain is
    /// continued over several calls of uneven length.
    #[test]
    fn windowed_decrypt_roundtrips_across_calls() {
        let key = from_hex::<16>(KEY);
        let iv = from_hex::<16>(IV);
        let pt: [u8; 16 * 40] = core::array::from_fn(|i| (i as u8).wrapping_mul(13) ^ 0x3c);
        for blocks in 0..=40 {
            let mut buf = pt;
            let data = &mut buf[..16 * blocks];
            Cbc::new(Aes128::new(&crate::Zeroizing::new(key)), &iv)
                .encrypt(data)
                .unwrap();
            let mut ct = [0u8; 16 * 40];
            ct[..16 * blocks].copy_from_slice(data);
            Cbc::new(Aes128::new(&crate::Zeroizing::new(key)), &iv)
                .decrypt(data)
                .unwrap();
            assert_eq!(data, &pt[..16 * blocks], "{blocks} blocks");

            // The same ciphertext decrypted in pieces of 1, 17 and the rest.
            data.copy_from_slice(&ct[..16 * blocks]);
            let mut dec = Cbc::new(Aes128::new(&crate::Zeroizing::new(key)), &iv);
            let (a, rest) = data.split_at_mut(16 * blocks.min(1));
            let (b, c) = rest.split_at_mut(16 * (blocks.saturating_sub(1)).min(17));
            for part in [a, b, c] {
                dec.decrypt(part).unwrap();
            }
            assert_eq!(data, &pt[..16 * blocks], "{blocks} blocks, split");
        }
    }

    #[test]
    fn rejects_partial_block() {
        let key = from_hex::<16>(KEY);
        let iv = from_hex::<16>(IV);
        let mut buf = [0u8; 20];
        assert_eq!(
            Cbc::new(Aes128::new(&crate::Zeroizing::new(key)), &iv).encrypt(&mut buf),
            Err(InvalidLength)
        );
    }
}
