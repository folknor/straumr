//! Authenticated encryption with an algorithm chosen at run time.
//!
//! [`Aead`] is what a protocol above uses: a key of a known algorithm, a 96-bit
//! nonce, associated data and a detached tag. Which cipher object and which
//! kernel serve it is not part of the interface.

use super::{AeadError, AeadTag, Aes128, Aes256, ChaCha20Poly1305, Gcm, Nonce96};
use crate::zeroize::Zeroizing;

/// The algorithms of [`Aead`]. The length of a key does not identify one:
/// AES-256-GCM and ChaCha20-Poly1305 both take 32 bytes.
///
/// It is closed, so that a caller who assigns limits or identifiers to the
/// algorithms has to decide about a new one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AeadAlgorithm {
    /// AES-128 in GCM.
    Aes128Gcm,
    /// AES-256 in GCM.
    Aes256Gcm,
    /// ChaCha20-Poly1305 (RFC 8439).
    ChaCha20Poly1305,
}

/// An unexpanded key together with its algorithm, wiped when it is dropped.
pub struct AeadKey(KeyBytes);

enum KeyBytes {
    Aes128(Zeroizing<[u8; 16]>),
    Aes256(Zeroizing<[u8; 32]>),
    ChaCha20Poly1305(Zeroizing<[u8; 32]>),
}

impl AeadKey {
    /// For [`AeadAlgorithm::Aes128Gcm`].
    pub fn aes_128_gcm(key: Zeroizing<[u8; 16]>) -> Self {
        Self(KeyBytes::Aes128(key))
    }

    /// For [`AeadAlgorithm::Aes256Gcm`].
    pub fn aes_256_gcm(key: Zeroizing<[u8; 32]>) -> Self {
        Self(KeyBytes::Aes256(key))
    }

    /// For [`AeadAlgorithm::ChaCha20Poly1305`].
    pub fn chacha20_poly1305(key: Zeroizing<[u8; 32]>) -> Self {
        Self(KeyBytes::ChaCha20Poly1305(key))
    }

    /// A key of zeros, to derive or copy the real one into through
    /// [`bytes_mut`](Self::bytes_mut).
    ///
    /// Nothing notices a key that was never filled, and one of zeros protects
    /// nothing.
    pub fn zeroed(algorithm: AeadAlgorithm) -> Self {
        Self(match algorithm {
            AeadAlgorithm::Aes128Gcm => KeyBytes::Aes128(Zeroizing::new([0; 16])),
            AeadAlgorithm::Aes256Gcm => KeyBytes::Aes256(Zeroizing::new([0; 32])),
            AeadAlgorithm::ChaCha20Poly1305 => KeyBytes::ChaCha20Poly1305(Zeroizing::new([0; 32])),
        })
    }

    /// The whole key, as long as its algorithm wants it.
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        match &mut self.0 {
            KeyBytes::Aes128(key) => &mut key[..],
            KeyBytes::Aes256(key) | KeyBytes::ChaCha20Poly1305(key) => &mut key[..],
        }
    }

    /// The algorithm the key was made for.
    pub fn algorithm(&self) -> AeadAlgorithm {
        match &self.0 {
            KeyBytes::Aes128(_) => AeadAlgorithm::Aes128Gcm,
            KeyBytes::Aes256(_) => AeadAlgorithm::Aes256Gcm,
            KeyBytes::ChaCha20Poly1305(_) => AeadAlgorithm::ChaCha20Poly1305,
        }
    }
}

/// An expanded key, ready to seal and open messages in place.
///
/// It counts neither nonces nor messages. That a nonce is used once, and how
/// much one key may protect, is for the caller to see to.
pub struct Aead(Cipher);

#[allow(
    clippy::large_enum_variant,
    reason = "keep the expanded schedule inline and avoid another allocation per key"
)]
enum Cipher {
    AesGcm(Gcm),
    ChaCha20Poly1305(ChaCha20Poly1305),
}

impl Aead {
    /// Expands `key`, which stays the caller's to drop. The expanded key is
    /// wiped with the `Aead`.
    pub fn new(key: &AeadKey) -> Self {
        Self(match &key.0 {
            KeyBytes::Aes128(key) => Cipher::AesGcm(Gcm::new(Aes128::new(key))),
            KeyBytes::Aes256(key) => Cipher::AesGcm(Gcm::new(Aes256::new(key))),
            KeyBytes::ChaCha20Poly1305(key) => Cipher::ChaCha20Poly1305(ChaCha20Poly1305::new(key)),
        })
    }

    /// Encrypts `buffer` in place and returns the tag over it and `aad`.
    ///
    /// `nonce` must never have sealed another message under this key: see
    /// [`Nonce96`] for what a repeat gives away.
    ///
    /// # Errors
    /// [`AeadError::InputTooLong`] and nothing else, if `buffer` or `aad` is
    /// longer than the algorithm allows. `buffer` is unchanged then.
    pub fn seal(
        &self,
        nonce: Nonce96,
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<AeadTag, AeadError> {
        match &self.0 {
            Cipher::AesGcm(gcm) => gcm.try_encrypt(nonce, aad, buffer),
            Cipher::ChaCha20Poly1305(chacha) => chacha.try_encrypt(nonce, aad, buffer),
        }
    }

    /// Decrypts `buffer` in place if `tag` is right for it and `aad`. The tag
    /// is compared in constant time.
    ///
    /// Nobody else may be able to read `buffer` while this runs, such as
    /// through a shared mapping or a device. The fast paths decrypt while they
    /// authenticate, and encrypt again what they wrote if the tag is wrong, so
    /// for a time it can hold plaintext that nothing vouches for. In doubt,
    /// open in private memory and copy the result out.
    ///
    /// # Errors
    /// [`AeadError::TagMismatch`] if the tag is wrong and
    /// [`AeadError::InputTooLong`] if `buffer` or `aad` is longer than the
    /// algorithm allows. With either, `buffer` holds what it was given.
    pub fn open(
        &self,
        nonce: Nonce96,
        aad: &[u8],
        buffer: &mut [u8],
        tag: &AeadTag,
    ) -> Result<(), AeadError> {
        match &self.0 {
            Cipher::AesGcm(gcm) => gcm.try_decrypt(nonce, aad, buffer, tag),
            Cipher::ChaCha20Poly1305(chacha) => chacha.try_decrypt(nonce, aad, buffer, tag),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// The constructors of whole keys name the algorithm that they say.
    #[test]
    fn a_whole_key_is_for_the_algorithm_it_names() {
        for (mut key, algorithm, bytes) in [
            (
                AeadKey::aes_128_gcm([1; 16].into()),
                AeadAlgorithm::Aes128Gcm,
                &[1; 16][..],
            ),
            (
                AeadKey::aes_256_gcm([2; 32].into()),
                AeadAlgorithm::Aes256Gcm,
                &[2; 32],
            ),
            (
                AeadKey::chacha20_poly1305([3; 32].into()),
                AeadAlgorithm::ChaCha20Poly1305,
                &[3; 32],
            ),
        ] {
            assert_eq!(key.algorithm(), algorithm);
            assert_eq!(key.bytes_mut(), bytes);
        }
    }

    /// Each algorithm is the cipher of its name. The three ciphers here are
    /// chosen without asking the key, since two of the algorithms take keys of
    /// the same length and could change places unnoticed. A message that is
    /// refused comes back as it was, and opens with the right tag.
    #[test]
    fn each_algorithm_is_its_cipher_and_a_refused_message_is_restored() {
        type Seal<'a> = &'a dyn Fn(Nonce96, &[u8], &mut [u8]) -> Result<AeadTag, AeadError>;
        let bytes: [u8; 32] = core::array::from_fn(|i| u8::try_from(i * 7 + 1).unwrap());
        let half = Zeroizing::new(*bytes.first_chunk::<16>().unwrap());
        let whole = Zeroizing::new(bytes);
        let aes128 = Gcm::new(Aes128::new(&half));
        let aes256 = Gcm::new(Aes256::new(&whole));
        let chacha = ChaCha20Poly1305::new(&whole);
        let cases: [(AeadAlgorithm, usize, Seal<'_>); 3] = [
            (AeadAlgorithm::Aes128Gcm, 16, &|n, a, b| {
                aes128.try_encrypt(n, a, b)
            }),
            (AeadAlgorithm::Aes256Gcm, 32, &|n, a, b| {
                aes256.try_encrypt(n, a, b)
            }),
            (AeadAlgorithm::ChaCha20Poly1305, 32, &|n, a, b| {
                chacha.try_encrypt(n, a, b)
            }),
        ];
        let nonce = Nonce96([9; 12]);
        let aad = b"header";
        for (algorithm, key_len, reference) in cases {
            let mut key = AeadKey::zeroed(algorithm);
            assert_eq!(key.bytes_mut().len(), key_len);
            key.bytes_mut().copy_from_slice(&bytes[..key_len]);
            assert_eq!(key.algorithm(), algorithm);
            let aead = Aead::new(&key);

            for len in [0, 1, 16, 100, 1024, 1024 + 33, 16384, 16385] {
                let plain: Vec<u8> = (0..=u8::MAX).cycle().take(len).collect();
                let mut sealed = plain.clone();
                let tag = reference(nonce, aad, &mut sealed).unwrap();

                let mut buffer = plain.clone();
                assert_eq!(aead.seal(nonce, aad, &mut buffer), Ok(tag));
                assert!(buffer == sealed, "{algorithm:?} {len}");

                let mut wrong = tag;
                wrong.0[15] ^= 1;
                for (aad, tag) in [(&aad[..], wrong), (b"heater", tag)] {
                    let mut buffer = sealed.clone();
                    assert_eq!(
                        aead.open(nonce, aad, &mut buffer, &tag),
                        Err(AeadError::TagMismatch)
                    );
                    assert!(buffer == sealed, "{algorithm:?} {len}");
                }
                let mut buffer = sealed;
                assert_eq!(aead.open(nonce, aad, &mut buffer, &tag), Ok(()));
                assert!(buffer == plain, "{algorithm:?} {len}");
            }
        }
    }
}
