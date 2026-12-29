//! Authenticated encryption with AES-GCM and ChaCha20-Poly1305.

mod aead;
mod aes;
mod cbc;
mod chacha20;
mod chacha20poly1305;
mod gcm;
mod ghash;
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod memcheck;
mod poly1305;
#[cfg(target_arch = "x86_64")]
mod wide_x86;
#[cfg(test)]
pub(crate) use aes::AesKey;
pub(crate) use aes::{Aes128, Aes256};
pub(crate) use cbc::{Cbc, pkcs7_unpad};
pub(crate) use chacha20poly1305::ChaCha20Poly1305;
#[cfg(straumr_bench)]
pub use chacha20poly1305::ChaChaPoly1305Parts;
pub(crate) use gcm::Gcm;
#[cfg(all(straumr_probe, target_arch = "x86_64"))]
pub use gcm::{GcmBlocks, gcm_at_every_level};
// What other crates use: the operation on the types below, and the question
// that follows. The ciphers themselves are for this crate alone.
pub use aead::{Aead, AeadAlgorithm, AeadKey, KeyLengthError};

/// Whether AES-GCM with a key expanded now would run on the CPU's AES and
/// carry-less multiply instructions, asked of the dispatcher that picks each
/// key's backend. Without them it is many times slower than
/// ChaCha20-Poly1305, which a caller with a choice between the two wants to
/// know. It promises no speed and no particular kernel.
pub fn aes_gcm_accelerated() -> bool {
    aes::gcm_accelerated()
}

/// The symmetric kernels this process dispatches to for long messages, as
/// (primitive, kernel) pairs, under the active CPU profile (including any
/// `STRAUMR_TEST_CPU` mask). Each name comes from the dispatcher's own
/// probe, so it cannot drift from what the dispatch selects.
pub(crate) fn selected_kernels() -> [(&'static str, &'static str); 6] {
    let [aes, ghash, gcm] = aes::selected_kernels();
    #[cfg(target_arch = "x86_64")]
    let stitched = poly1305::Backend::detect().stitching().is_some();
    #[cfg(not(target_arch = "x86_64"))]
    let stitched = false;
    [
        aes,
        ghash,
        gcm,
        ("chacha20", chacha20::selected_kernel(usize::MAX)),
        ("poly1305", poly1305::Poly1305::selected_kernel(usize::MAX)),
        (
            "chacha20poly1305",
            // The stitched loop takes the same token as Poly1305's IFMA
            // kernel, for messages of 1 KiB and more.
            if stitched {
                "stitched-avx512ifma"
            } else {
                "two-pass"
            },
        ),
    ]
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
pub(crate) struct Rollback<'a, F: FnMut(&mut [u8])> {
    region: &'a mut [u8],
    restore: F,
    armed: bool,
}

impl<'a, F: FnMut(&mut [u8])> Rollback<'a, F> {
    /// Arms the guard over `region`, which already holds the transformed
    /// (unauthenticated) bytes.
    pub(crate) fn new(region: &'a mut [u8], restore: F) -> Self {
        Rollback {
            region,
            restore,
            armed: true,
        }
    }

    /// Only a verified tag can disarm restoration.
    fn verify(mut self, tag: &AeadTag, expected: &[u8; AeadTag::LEN]) -> Result<(), TagMismatch> {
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

/// Error returned by block-oriented modes (e.g. CBC) when the input length is
/// not a whole number of blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InvalidLength;

/// Error returned by AEAD decryption when the authentication tag does not
/// match - the ciphertext is inauthentic and the plaintext must be discarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TagMismatch;

/// A 96-bit nonce for AES-GCM and ChaCha20-Poly1305.
///
/// Whoever makes one guarantees that it seals at most one message under its
/// key. The ciphers keep no record and cannot notice a repeat, which shows
/// the XOR of the two plaintexts and lets an attacker forge. The TLS record
/// layer counts records and refuses to pass the last sequence number, and
/// PBES2 derives a key from a fresh random salt for every envelope.
#[derive(Clone, Copy)]
pub struct Nonce96(pub [u8; Self::LEN]);

impl Nonce96 {
    /// The encoded nonce length in bytes.
    pub const LEN: usize = 12;
}

/// A full-width authentication tag for AES-GCM and ChaCha20-Poly1305.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AeadTag(pub [u8; Self::LEN]);

impl AeadTag {
    /// The encoded tag length in bytes.
    pub const LEN: usize = 16;

    fn verify(&self, expected: &[u8; Self::LEN]) -> Result<(), TagMismatch> {
        use crate::ct::ConstantTimeEq;
        if expected.ct_eq(&self.0).declassify() {
            Ok(())
        } else {
            Err(TagMismatch)
        }
    }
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

impl core::error::Error for AeadLengthError {}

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

impl core::error::Error for AeadError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::InputTooLong(cause) => Some(cause),
            Self::TagMismatch => None,
        }
    }
}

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

/// Error returned by [`ChaCha20::try_apply_keystream`] when the request would
/// run the block counter past the end of its range.
///
/// Wrapping the counter would repeat keystream already used under the same
/// (key, nonce) - a two-time pad - so these functions refuse instead and leave
/// the buffer untouched: the check happens before any byte is processed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CounterOverflow;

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
