//! Pure ML-DSA over the exact signed bytes, with the empty context (RFC 9881 §3).
use super::{AnyPublicKey, Error};
use straumr_crypto::mldsa::ParameterSet;

/// Verifies by a key of this `set` and no other.
pub(super) fn verify(
    set: ParameterSet,
    key: &AnyPublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    match key {
        AnyPublicKey::MlDsa(key) if key.parameter_set() == set => {
            key.verify(message, signature).map_err(Error::MlDsa)
        }
        AnyPublicKey::MlDsa(_)
        | AnyPublicKey::Rsa(_)
        | AnyPublicKey::RsaPss(..)
        | AnyPublicKey::Ecdsa(_)
        | AnyPublicKey::X25519(_) => Err(Error::UnsupportedAlgorithm),
    }
}
