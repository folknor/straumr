//! Authenticated encryption with an algorithm chosen at run time.
//!
//! [`Aead`] is what a protocol above uses: a key of a known algorithm, a 96-bit
//! nonce, associated data and a detached tag. Which cipher object and which
//! kernel serve it is not part of the interface.

use super::{
    AeadError, AeadLengthError, AeadTag, Aes128, Aes256, ChaCha20Poly1305, Gcm, Nonce96,
    TagMismatch,
};
use straumr_base::wipe::Zeroizing;

/// An exact-length key import was given the wrong number of bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyLengthError {
    /// Required size in bytes.
    pub expected: usize,
    /// Supplied size in bytes.
    pub actual: usize,
}

impl core::fmt::Display for KeyLengthError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "expected {} AEAD key bytes, got {}",
            self.expected, self.actual
        )
    }
}

impl core::error::Error for KeyLengthError where Self: Send + Sync + 'static {}

/// A complete unexpanded key, wiped on drop.
pub struct AeadKey(KeyBytes);

macro_rules! algorithms {
    ($($alg:ident, $ctor:ident, $n:literal, |$key:ident| $expand:expr;)+) => {
        /// The closed set of authenticated ciphers. Equal lengths need not mean equal algorithms.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum AeadAlgorithm {
            $(#[doc = stringify!($alg)] $alg,)+
        }

        enum KeyBytes {
            $($alg(Zeroizing<[u8; $n]>),)+
        }

        crate::secret_type!(AeadKey => |key, wipes| {
            match &key.0 { $(KeyBytes::$alg(k)=>wipes(k),)+ }
        });

        impl AeadAlgorithm {
            /// All algorithms supported by this crate.
            pub const ALL: &'static [Self] = &[$(Self::$alg,)+];

            /// Required key length in bytes.
            pub const fn key_len(self) -> usize {
                match self { $(Self::$alg => $n,)+ }
            }

            /// Copies a complete key or rejects the length before copying.
            pub fn import_key(self, bytes: &[u8]) -> Result<AeadKey, KeyLengthError> {
                if bytes.len() != self.key_len() {
                    return Err(KeyLengthError { expected: self.key_len(), actual: bytes.len() });
                }
                self.derive_key(|out| {
                    out.copy_from_slice(bytes);
                    Ok(())
                })
            }

            /// Derives directly into guarded storage. The producer must fill
            /// the entire destination before returning success. On error the
            /// buffer is wiped and no key is returned.
            pub fn derive_key<E>(self, fill: impl FnOnce(&mut [u8]) -> Result<(), E>) -> Result<AeadKey, E> {
                match self {
                    $(Self::$alg => {
                        let mut bytes = Zeroizing::new([0; $n]);
                        fill(&mut bytes[..])?;
                        Ok(AeadKey::$ctor(bytes))
                    },)+
                }
            }
        }

        impl AeadKey {
            $(
                #[doc = concat!("A whole key for ", stringify!($alg), ".")]
                pub fn $ctor(key: Zeroizing<[u8; $n]>) -> Self {
                    Self(KeyBytes::$alg(key))
                }
            )+

            /// Algorithm this key belongs to.
            pub fn algorithm(&self) -> AeadAlgorithm {
                match &self.0 { $(KeyBytes::$alg(_) => AeadAlgorithm::$alg,)+ }
            }

            /// Borrows the secret bytes without allowing mutation.
            pub fn as_bytes(&self) -> &[u8] {
                match &self.0 { $(KeyBytes::$alg(bytes) => &bytes[..],)+ }
            }
        }

        impl Aead {
            /// Expands a complete key. Both keys wipe their storage on drop.
            pub fn new(key: &AeadKey) -> Self {
                Self(match &key.0 { $(KeyBytes::$alg($key) => $expand,)+ })
            }
        }
    };
}

algorithms! {
    Aes128Gcm, aes_128_gcm, 16, |k| Cipher::AesGcm(Gcm::new(Aes128::new(k)));
    Aes256Gcm, aes_256_gcm, 32, |k| Cipher::AesGcm(Gcm::new(Aes256::new(k)));
    ChaCha20Poly1305, chacha20_poly1305, 32, |k| Cipher::ChaCha20Poly1305(ChaCha20Poly1305::new(k));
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

crate::secret_type!(Aead => |aead, wipes| {
    match &aead.0 {
        Cipher::AesGcm(key)=>wipes(key),
        Cipher::ChaCha20Poly1305(key)=>wipes(key),
    }
});

impl Aead {
    /// Encrypts `buffer` in place and returns the tag over it and `aad`.
    ///
    /// `nonce` must never have sealed another message under this key: see
    /// [`Nonce96`] for what a repeat gives away.
    ///
    /// # Errors
    /// [`AeadLengthError`] and nothing else, if `buffer` or `aad` is
    /// longer than the algorithm allows. `buffer` is unchanged then.
    pub fn seal(
        &self,
        nonce: Nonce96,
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<AeadTag, AeadLengthError> {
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
    /// [`AeadLengthError`] if `buffer` or `aad` is longer than the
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
        for (key, algorithm, bytes) in [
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
            assert_eq!(key.as_bytes(), bytes);
        }
    }

    /// Each algorithm is the cipher of its name. The three ciphers here are
    /// chosen without asking the key, since two of the algorithms take keys of
    /// the same length and could change places unnoticed. A message that is
    /// refused comes back as it was, and opens with the right tag.
    #[test]
    fn each_algorithm_is_its_cipher_and_a_refused_message_is_restored() {
        crate::cpu::levels::at_every_level("public AEAD", public_mapping);
    }

    fn public_mapping() {
        type Seal<'a> = &'a dyn Fn(Nonce96, &[u8], &mut [u8]) -> Result<AeadTag, AeadLengthError>;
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
        assert_eq!(cases.len(), AeadAlgorithm::ALL.len());
        for alg in AeadAlgorithm::ALL {
            assert_eq!(
                cases
                    .iter()
                    .filter(|(candidate, ..)| candidate == alg)
                    .count(),
                1
            );
        }
        let nonce = Nonce96([9; 12]);
        let aad = b"header";
        for (algorithm, key_len, reference) in cases {
            assert_eq!(algorithm.key_len(), key_len);
            let key = algorithm.import_key(&bytes[..key_len]).unwrap();
            for actual in [key_len - 1, key_len + 1] {
                assert_eq!(
                    algorithm.import_key(&[0; 33][..actual]).err(),
                    Some(KeyLengthError {
                        expected: key_len,
                        actual
                    })
                );
            }
            assert_eq!(
                algorithm
                    .derive_key(|out| {
                        out[0] = 1;
                        Err("incomplete")
                    })
                    .err(),
                Some("incomplete")
            );
            assert_eq!(key.algorithm(), algorithm);
            let aead = Aead::new(&key);

            for len in [0, 1, 16, 100, 1024, 1024 + 33, 16384, 16385] {
                let plain: Vec<u8> = (0..=u8::MAX).cycle().take(len).collect();
                let mut sealed = plain.clone();
                let tag = reference(nonce, aad, &mut sealed).unwrap();

                let mut buffer = plain.clone();
                assert_eq!(aead.seal(nonce, aad, &mut buffer).unwrap().0, tag.0);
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

/// Each kernel returns its untouched suffix and a continuation counter.
/// Opening also returns a guard over exactly the bytes just transformed.
pub(super) struct Progress<'a, P, C> {
    pub prefix: P,
    pub tail: &'a mut [u8],
    pub next: C,
}

pub(super) trait Operation {
    const OPEN: bool;
}
impl Operation for Seal {
    const OPEN: bool = false;
}
impl<F> Operation for Open<F> {
    const OPEN: bool = true;
}

pub(super) trait Direction<'a>: Operation {
    type Prefix;
    fn completed(self, region: &'a mut [u8]) -> Self::Prefix;
}

pub(super) struct Seal;
pub(super) struct Open<F>(pub F);

impl<'a> Direction<'a> for Seal {
    type Prefix = ();
    fn completed(self, _: &'a mut [u8]) {}
}

impl<'a, F: FnMut(&mut [u8])> Direction<'a> for Open<F> {
    type Prefix = Rollback<'a, F>;
    fn completed(self, region: &'a mut [u8]) -> Self::Prefix {
        Rollback::new(region, self.0)
    }
}

/// Undoes the in-place transform unless [`verify`](Self::verify) succeeds.
///
/// A stitched open decrypts while it authenticates, so before the verdict
/// the region holds unauthenticated plaintext. The open arms this guard on
/// exactly the bytes its kernel wrote, as soon as the kernel returns, and
/// commits only once the tag matched. A mismatch is just an early return,
/// and so is a panic unwinding through the open: either way `Drop`
/// re-applies the keystream and the caller sees the ciphertext again.
///
/// `restore` must not unwind. It runs on unwind paths, so a panic in it
/// would abort; the opens pass only in-crate keystream code (AES CTR,
/// ChaCha20) whose checks hold by construction for a length the open already
/// validated.
pub(super) struct Rollback<'a, F: FnMut(&mut [u8])> {
    region: &'a mut [u8],
    restore: F,
    armed: bool,
}

impl<'a, F: FnMut(&mut [u8])> Rollback<'a, F> {
    /// Arms the guard over `region`, which already holds the transformed
    /// (unauthenticated) bytes.
    fn new(region: &'a mut [u8], restore: F) -> Self {
        Rollback {
            region,
            restore,
            armed: true,
        }
    }

    /// Only a verified tag can disarm restoration.
    pub(super) fn verify(
        mut self,
        tag: &AeadTag,
        expected: &[u8; AeadTag::LEN],
    ) -> Result<(), TagMismatch> {
        tag.verify(expected)?;
        self.armed = false;
        Ok(())
    }
}

impl<F: FnMut(&mut [u8])> Drop for Rollback<'_, F> {
    fn drop(&mut self) {
        if self.armed {
            (self.restore)(self.region);
        }
    }
}

#[cfg(test)]
mod rollback_tests {
    use super::{AeadTag, Rollback, TagMismatch};

    fn flip(b: &mut [u8]) {
        for x in b {
            *x ^= 0xa5;
        }
    }

    /// An uncommitted guard undoes the transform on drop, a committed one
    /// keeps it, and a panic unwinding past an armed guard still undoes it
    /// exactly once.
    #[test]
    fn restores_unless_committed_and_on_unwind() {
        let orig = [1u8, 2, 3, 4];
        let mut buf = orig;
        flip(&mut buf);
        drop(Rollback::new(&mut buf, flip));
        assert_eq!(buf, orig, "dropped guard restores");

        flip(&mut buf);
        let tag = AeadTag([1; 16]);
        assert_eq!(
            Rollback::new(&mut buf, flip).verify(&tag, &[2; 16]),
            Err(TagMismatch)
        );
        assert_eq!(buf, orig, "mismatch restores");
        flip(&mut buf);
        Rollback::new(&mut buf, flip)
            .verify(&tag, &[1; 16])
            .unwrap();
        assert_ne!(buf, orig, "committed guard keeps the transform");
        flip(&mut buf);

        let mut shared = orig;
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            flip(&mut shared);
            let _guard = Rollback::new(&mut shared, flip);
            panic!("unwind between the passes");
        }));
        assert!(caught.is_err());
        assert_eq!(shared, orig, "unwind restores");
    }
}
