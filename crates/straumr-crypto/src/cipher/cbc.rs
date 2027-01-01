//! Cipher Block Chaining (CBC) mode.
//!
//! `C_j = E(P_j ⊕ C_{j-1})` with `C_{-1} = IV`. CBC operates on whole blocks
//! only; callers must pad the plaintext (e.g. PKCS#7) so its length is a
//! multiple of 16. It provides confidentiality only - it is unauthenticated.
//! A (key, IV) pair must never be reused, and the IV must be unpredictable.

mod pkcs7;
pub(super) use pkcs7::pkcs7_unpad;

use super::aes::{AesKey, InvalidLength};
use straumr_base::wipe::Zeroize;

use alloc::vec::Vec;
use straumr_base::wipe::Zeroizing;

pub(crate) const CBC_BLOCK_LEN: usize = Cbc::BLOCK_LEN;

pub(crate) fn valid_cbc_ciphertext_len(len: usize) -> bool {
    len != 0 && len.is_multiple_of(CBC_BLOCK_LEN)
}

/// Reserve once before copying any plaintext. Growing a secret Vec could
/// release the old allocation without wiping it.
pub(crate) fn cbc_pad_encrypt(
    key: impl Into<AesKey>,
    iv: &[u8; CBC_BLOCK_LEN],
    msg: &[u8],
) -> Result<Zeroizing<Vec<u8>>, alloc::collections::TryReserveError> {
    let pad = CBC_BLOCK_LEN - msg.len() % CBC_BLOCK_LEN;
    let mut buf = Zeroizing::new(Vec::new());
    // A byte slice is at most isize::MAX bytes long.
    buf.try_reserve_exact(msg.len() + pad)?;
    buf.extend_from_slice(msg);
    Cbc::new(key, iv).finish_padded(&mut buf, pad);
    Ok(buf)
}

pub(crate) fn cbc_decrypt_unpad(
    key: impl Into<AesKey>,
    iv: &[u8; CBC_BLOCK_LEN],
    mut buf: Zeroizing<Vec<u8>>,
) -> Option<Zeroizing<Vec<u8>>> {
    Cbc::new(key, iv).decrypt(&mut buf).ok()?;
    let len = pkcs7_unpad(&buf)?;
    buf[len..].zeroize();
    buf.truncate(len);
    Some(buf)
}

/// AES-CBC with a running chaining value.
#[derive(Clone)]
pub(super) struct Cbc {
    cipher: AesKey,
    /// Chaining value: the previous ciphertext block (IV initially).
    chain: [u8; Cbc::BLOCK_LEN],
}

impl Cbc {
    /// Width of an AES block and of the CBC initialization vector.
    pub const BLOCK_LEN: usize = 16;

    /// Creates a CBC context from `cipher` and a 16-byte IV.
    #[inline]
    pub fn new(cipher: impl Into<AesKey>, iv: &[u8; Cbc::BLOCK_LEN]) -> Self {
        Cbc {
            cipher: cipher.into(),
            chain: *iv,
        }
    }

    fn finish_padded(&mut self, buf: &mut Vec<u8>, pad: usize) {
        let value = u8::try_from(pad).expect("at most one AES block");
        buf.extend(core::iter::repeat_n(value, pad));
        self.encrypt(buf).expect("PKCS#7 pads to whole blocks");
    }

    /// Encrypts `data` in place. May be called repeatedly to continue the
    /// chain, but every call's length must be a multiple of 16 bytes.
    ///
    /// # Errors
    /// Returns [`InvalidLength`] (without modifying `data`) if the length is
    /// not a whole number of blocks.
    pub fn encrypt(&mut self, data: &mut [u8]) -> Result<(), InvalidLength> {
        let blocks = super::aes::whole_blocks(data)?;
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
        let blocks = super::aes::whole_blocks(data)?;
        // Unlike encryption, CBC decryption is parallel: every block's
        // inverse permutation is independent, so a window of blocks goes
        // through the batched `decrypt_blocks` (the hardware pipeline), after
        // which each is XORed with the ciphertext block before it. The window
        // keeps a copy of that (public) ciphertext, since decryption is in
        // place.
        use crate::tuning::CBC_BLOCKS;
        let mut prev = [[0u8; Cbc::BLOCK_LEN]; CBC_BLOCKS.count()];
        for window in blocks.chunks_mut(CBC_BLOCKS.count()) {
            let last = window.len() - 1;
            prev[0] = self.chain;
            prev[1..=last].copy_from_slice(&window[..last]);
            self.chain = window[last];
            self.cipher.decrypt_blocks(window);
            for (b, c) in window
                .as_flattened_mut()
                .iter_mut()
                .zip(prev.as_flattened())
            {
                *b ^= *c;
            }
        }
        Ok(())
    }
}

crate::secret_type!(drop Cbc, |self| {
        // Best-effort wipe of the residual chaining block, through
        // `Zeroize` (whose stores LLVM cannot elide as dead). The key itself lives in `cipher`,
        // whose own `Drop` wipes it.
        self.chain.zeroize();
});

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::Aes128;
    use straumr_test_support::from_hex;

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

        Cbc::new(Aes128::new(&straumr_base::wipe::Zeroizing::new(key)), &iv)
            .encrypt(&mut buf)
            .unwrap();
        assert_eq!(buf, from_hex::<64>(CIPHERTEXT));

        Cbc::new(Aes128::new(&straumr_base::wipe::Zeroizing::new(key)), &iv)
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
        use crate::tuning::CBC_BLOCKS;
        const END: usize = 2 * CBC_BLOCKS.count() + 8;
        let pt: [u8; 16 * END] =
            core::array::from_fn(|i| i.to_le_bytes()[0].wrapping_mul(13) ^ 0x3c);
        for blocks in 0..=END {
            let mut buf = pt;
            let data = &mut buf[..16 * blocks];
            Cbc::new(Aes128::new(&straumr_base::wipe::Zeroizing::new(key)), &iv)
                .encrypt(data)
                .unwrap();
            let mut ct = [0u8; 16 * END];
            ct[..16 * blocks].copy_from_slice(data);
            Cbc::new(Aes128::new(&straumr_base::wipe::Zeroizing::new(key)), &iv)
                .decrypt(data)
                .unwrap();
            assert_eq!(data, &pt[..16 * blocks], "{blocks} blocks");

            // The same ciphertext decrypted split after one block and again one block past a window.
            data.copy_from_slice(&ct[..16 * blocks]);
            let mut dec = Cbc::new(Aes128::new(&straumr_base::wipe::Zeroizing::new(key)), &iv);
            let (a, rest) = data.split_at_mut(16 * blocks.min(1));
            let (b, c) =
                rest.split_at_mut(16 * (blocks.saturating_sub(1)).min(CBC_BLOCKS.count() + 1));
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
            Cbc::new(Aes128::new(&straumr_base::wipe::Zeroizing::new(key)), &iv).encrypt(&mut buf),
            Err(InvalidLength)
        );
    }
}
