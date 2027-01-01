/// Error returned by AEAD decryption when the authentication tag does not
/// match - the ciphertext is inauthentic and the plaintext must be discarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TagMismatch;

/// A full-width authentication tag for AES-GCM and ChaCha20-Poly1305.
#[derive(Debug, Clone, Copy)]
pub struct AeadTag(pub [u8; Self::LEN]);

impl crate::ct::ConstantTimeEq for AeadTag {
    fn ct_eq(&self, other: &Self) -> crate::ct::Choice {
        self.0.ct_eq(&other.0)
    }
}

impl AeadTag {
    /// The encoded tag length in bytes.
    pub const LEN: usize = 16;

    pub(super) fn verify(&self, expected: &[u8; Self::LEN]) -> Result<(), TagMismatch> {
        use crate::ct::ConstantTimeEq;
        if expected.ct_eq(&self.0).declassify() {
            Ok(())
        } else {
            Err(TagMismatch)
        }
    }
}
