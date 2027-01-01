use super::*;
use crate::cipher::Aes128;
use straumr_test_support::from_hex;

mod engines;
mod vectors;

fn gcm128(key_hex: &str) -> Gcm {
    Gcm::new(Aes128::new(&straumr_base::wipe::Zeroizing::new(
        from_hex::<16>(key_hex),
    )))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VectorError {
    InvalidNonceLength,
    Operation(AeadError),
}

/// Only vector suites accept IVs other than 96 bits.
pub(crate) trait VariableNonce {
    fn encrypt_with_variable_nonce(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<AeadTag, VectorError>;
    fn decrypt_with_variable_nonce(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &AeadTag,
    ) -> Result<(), VectorError>;
}

/// Computes the pre-counter block `J0` for a nonce of any length.
fn j0(gcm: &Gcm, nonce: &[u8]) -> Initial {
    if let Ok(bytes) = nonce.try_into() {
        Gcm::j0_96(Nonce96(bytes))
    } else {
        // J0 = GHASH_H(IV padded ‖ 0⁶⁴ ‖ [len(IV)]₆₄).
        let x = gcm.engine.padded_field(Accumulator::default(), nonce);
        Initial(gcm.engine.mul_h(x.0 ^ (nonce.len() as u128 * 8)))
    }
}

fn validate_nonce(nonce: &[u8]) -> Result<(), VectorError> {
    if nonce.is_empty() || nonce.len() as u64 > Gcm::MAX_AAD_LEN {
        return Err(VectorError::InvalidNonceLength);
    }
    Ok(())
}

impl VariableNonce for Gcm {
    /// Encrypts in place with a variable-length nonce.
    /// An invalid nonce length or oversized input leaves the buffer untouched.
    fn encrypt_with_variable_nonce(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<AeadTag, VectorError> {
        validate_nonce(nonce)?;
        self.encrypt_j0(j0(self, nonce), aad, buffer)
            .map_err(|e| VectorError::Operation(e.into()))
    }

    /// Decrypts in place with a variable-length nonce.
    /// An invalid nonce length or oversized input leaves the buffer untouched.
    fn decrypt_with_variable_nonce(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
        tag: &AeadTag,
    ) -> Result<(), VectorError> {
        validate_nonce(nonce)?;
        self.decrypt_j0(j0(self, nonce), aad, buffer, tag)
            .map_err(VectorError::Operation)
    }
}
