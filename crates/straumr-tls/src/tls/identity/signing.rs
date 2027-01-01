//! What a key of our own can sign in a handshake, and how it does.
//!
//! The registry binds the curve or the RSA form of a scheme to a fitted key.

use super::SigningKey;
use crate::signature_registry::{
    AlgorithmId, SCHEMES, SignaturePolicy, SignatureScheme, Use, ecdsa_scheme, find_by_tls_scheme,
};
use crate::tls::{Error, InternalFault, ProtocolVersion};
use alloc::vec::Vec;
use straumr_crypto::keys::AnyPublicKey;
use straumr_crypto::rng::CryptoRng;

fn rsa_signing_error(error: straumr_crypto::rsa::SignError) -> Error {
    use straumr_crypto::rsa::SignError as Rsa;
    match error {
        Rsa::Entropy(cause) => Error::Entropy(cause),
        Rsa::SelfCheck => Error::OwnSignatureInvalid,
        cause => Error::RsaSigning(cause),
    }
}

impl SigningKey {
    fn waits(&self) -> bool {
        matches!(self, Self::External { .. } | Self::Device { .. })
    }

    /// Both roles suspend for the same keys. TLS 1.2 has no suspended flight.
    pub(crate) fn sign_or_suspend(
        &self,
        version: ProtocolVersion,
        scheme: SignatureScheme,
        content: &[u8],
        rng: Option<&mut impl CryptoRng>,
    ) -> Result<Option<Vec<u8>>, Error> {
        if self.waits() {
            return match version {
                ProtocolVersion::TLSv1_3 => Ok(None),
                ProtocolVersion::TLSv1_2 => Err(InternalFault::ExternalSigner12.into()),
            };
        }
        self.sign(version, scheme, content, rng).map(Some)
    }

    pub(crate) fn supports_signing_version(&self, version: ProtocolVersion) -> bool {
        if self.waits() {
            return version == ProtocolVersion::TLSv1_3;
        }
        !self.preferences(version).is_empty()
    }

    /// Local preferences precede certificate binding. Either TLS RSA form
    /// can certify the same unrestricted local RSA key.
    pub(crate) fn preferences(&self, version: ProtocolVersion) -> Vec<SignatureScheme> {
        if let Self::External { schemes } | Self::Device { schemes, .. } = self {
            return if version == ProtocolVersion::TLSv1_3 {
                schemes.clone()
            } else {
                Vec::new()
            };
        }
        let Some(public) = self.public_key() else {
            return Vec::new();
        };
        self.ordered(version, &public, |id| {
            id.algorithm()
                .with_key(&public)
                .is_ok_and(|pair| id.accepts_local(pair))
        })
    }

    fn ordered(
        &self,
        version: ProtocolVersion,
        public: &AnyPublicKey,
        accept: impl Fn(AlgorithmId) -> bool,
    ) -> Vec<SignatureScheme> {
        let schemes = match self {
            Self::External { schemes } | Self::Device { schemes, .. }
                if version == ProtocolVersion::TLSv1_3 =>
            {
                schemes.as_slice()
            }
            Self::External { .. } | Self::Device { .. } => return Vec::new(),
            Self::Rsa(_) | Self::Ecdsa(_) | Self::MlDsa(_) => &SCHEMES,
        };
        let mut usable: Vec<_> = schemes
            .iter()
            .copied()
            .filter(|&s| find_by_tls_scheme(version, Use::Proof, s).is_some_and(&accept))
            .collect();
        if let (Self::Ecdsa(_), AnyPublicKey::Ecdsa(k)) = (self, public) {
            let preferred = ecdsa_scheme(k.curve().natural_hash());
            usable.sort_by_key(|s| *s != preferred);
        }
        usable
    }

    pub(crate) fn schemes(
        &self,
        version: ProtocolVersion,
        leaf: &AnyPublicKey,
        policy: &SignaturePolicy,
    ) -> Vec<SignatureScheme> {
        self.ordered(version, leaf, |id| {
            id.with_key(leaf)
                .is_some_and(|pair| policy.permits(Use::Proof, pair))
        })
    }

    pub(crate) fn sign(
        &self,
        version: ProtocolVersion,
        scheme: SignatureScheme,
        content: &[u8],
        rng: Option<&mut impl CryptoRng>,
    ) -> Result<Vec<u8>, Error> {
        use straumr_crypto::{
            keys::SigningKeyRef,
            signature::{SelfCheck, SignError},
        };
        let key = match self {
            Self::Rsa(k) => SigningKeyRef::Rsa(k),
            Self::Ecdsa(k) => SigningKeyRef::Ecdsa(k),
            Self::MlDsa(k) => SigningKeyRef::MlDsa(k),
            Self::External { .. } | Self::Device { .. } => return Err(Error::UnsupportedKeyType),
        };
        let id = find_by_tls_scheme(version, Use::Proof, scheme)
            .ok_or(Error::UnsupportedSignatureScheme(scheme))?;
        let signer = id
            .algorithm()
            .with_signer(key)
            .map_err(|_| Error::UnsupportedSignatureScheme(scheme))?;
        if !id.accepts_local(signer.pair()) {
            return Err(Error::UnsupportedSignatureScheme(scheme));
        }
        signer
            .sign(content, rng, SelfCheck::RsaSignature)
            .map_err(|cause| match cause {
                SignError::Entropy(e) => Error::Entropy(e),
                SignError::Rsa(e) => rsa_signing_error(e),
                SignError::Ecdsa(e) => Error::EcdsaSigning(e),
                SignError::MlDsa(e) => Error::MlDsaSigning(e),
                SignError::Unsupported => InternalFault::SigningMode.into(),
            })
    }
}

#[cfg(test)]
pub(in crate::tls) mod tests;
