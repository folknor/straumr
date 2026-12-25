//! Record protection and key storage primitives.

mod aes;
mod cbc;
mod chacha20;
mod chacha20poly1305;
mod gcm;
mod ghash;
mod poly1305;
#[cfg(target_arch = "x86_64")]
mod wide_x86;
#[cfg(test)]
pub(crate) use aes::AesKey;
pub(crate) use aes::{Aes128, Aes256};
pub use cbc::Cbc;
pub use chacha20poly1305::ChaCha20Poly1305;
pub use gcm::Gcm;

/// Whether AES-GCM runs on hardware AES and carry-less multiplies here,
/// asked of the dispatcher that picks each key's backend.
pub(crate) fn aes_gcm_accelerated() -> bool {
    aes::gcm_accelerated()
}

/// The symmetric kernels this process dispatches to for long messages, as
/// (primitive, kernel) pairs, under the active CPU profile (including any
/// `STRAUMR_TEST_CPU` mask). Each name comes from the dispatcher's own
/// probe, so it cannot drift from what the dispatch selects.
#[cfg(straumr_bench)]
pub(crate) fn bench_kernels() -> [(&'static str, &'static str); 6] {
    let [aes, ghash, gcm] = aes::bench_kernels();
    let poly1305 = poly1305::Poly1305::bench_kernel();
    [
        aes,
        ghash,
        gcm,
        ("chacha20", chacha20::bench_kernel()),
        ("poly1305", poly1305),
        (
            "chacha20poly1305",
            // The stitched loop takes the same token as Poly1305's IFMA
            // kernel, for messages of 1 KiB and more.
            if poly1305 == "avx512ifma" {
                "stitched-avx512ifma"
            } else {
                "two-pass"
            },
        ),
    ]
}

/// Undoes an in-place transform of `region` unless [`commit`](Self::commit)
/// is called: the one rule every stitched AEAD open follows.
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

    /// The tag matched: keep the transformed bytes.
    pub(crate) fn commit(mut self) {
        self.armed = false;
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
    use super::Rollback;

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
        Rollback::new(&mut buf, flip).commit();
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
///
/// Whoever makes one guarantees that it seals at most one message under its
/// key. The ciphers keep no record and cannot notice a repeat, which shows
/// the XOR of the two plaintexts and lets an attacker forge. The TLS record
/// layer counts records and refuses to pass the last sequence number, and
/// PBES2 derives a key from a fresh random salt for every envelope.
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
    /// standardised maximum (e.g. GCM's `2^39 − 256` bits).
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

/// Error returned by [`ChaCha20::try_apply_keystream`] when the request would
/// run the block counter past the end of its range.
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

#[cfg(test)]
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
    let aes = Gcm::new(Aes128::new(&crate::Zeroizing::new([1; 16])));
    time("AES-128-GCM", |n, a, b| aes.encrypt(Nonce96(*n), a, b));
    let chacha = ChaCha20Poly1305::new(&crate::Zeroizing::new([2; 32]));
    time("ChaCha20-Poly1305", |n, a, b| {
        chacha.encrypt(Nonce96(*n), a, b)
    });
}
