//! TLS 1.2 and 1.3 handshake signatures.
//!
//! A `CertificateVerify` proves possession of the certified key by signing a
//! context-bound digest of the handshake transcript. The signature scheme is a
//! 16-bit code. The registry binds its curve or RSA form to a fitted key.
//! Policy and verification consume the same pair.

use super::TranscriptHash;
use crate::signature_registry::{
    AlgorithmId, SCHEMES, SignaturePolicy, Use, ecdsa_scheme, find_by_tls_scheme,
};
use crate::tls::Role;
use crate::tls::codec::SignatureScheme;
use crate::tls::conn::peer::ProofKey;
use crate::tls::opts::EngineIdentity;
use crate::tls::{
    Error, HandshakeMessage, InternalFault, ProtocolFault, ProtocolVersion, SigningKey,
};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use straumr_base::wipe::Zeroizing;
use straumr_crypto::hash::Sha256;
use straumr_crypto::keys::AnyPublicKey;
use straumr_crypto::rng::CryptoRng;

/// The 64 `0x20` (space) octets that prefix the signed content (RFC 8446
/// §4.4.3), guarding against cross-protocol signature reuse.
const SIG_PREFIX: [u8; 64] = [0x20; 64];

/// Builds the octet string signed in a `CertificateVerify`:
/// `0x20 * 64 || context_string || 0x00 || Transcript-Hash(Handshake Context)`.
///
/// The sender selects the server context string (the peer that signs during a
/// normal 1-RTT handshake) versus the client one (client authentication).
pub(crate) fn certificate_verify_content(sender: Role, digest: &TranscriptHash) -> Vec<u8> {
    let transcript_hash = digest.as_slice();
    let context: &[u8] = match sender {
        Role::Server => b"TLS 1.3, server CertificateVerify",
        Role::Client => b"TLS 1.3, client CertificateVerify",
    };
    let mut out = Vec::with_capacity(SIG_PREFIX.len() + context.len() + 1 + transcript_hash.len());
    out.extend_from_slice(&SIG_PREFIX);
    out.extend_from_slice(context);
    out.push(0);
    out.extend_from_slice(transcript_hash);
    out
}

fn rsa_signing_error(error: straumr_crypto::rsa::SignError) -> Error {
    use straumr_crypto::rsa::SignError as Rsa;
    match error {
        Rsa::Entropy(cause) => Error::Entropy(cause),
        Rsa::SelfCheck => Error::OwnSignatureInvalid,
        cause => Error::RsaSigning(cause),
    }
}

/// The client borrows the configured entropy source only while creating
/// the connection. Reserve signing entropy for local RSA and ML-DSA identities.
/// The opening gives it to the selected engine and signing consumes it once. Boxed, so that
/// handing it on leaves no copy behind.
pub(crate) struct PreparedSigner {
    pub(crate) identity: Arc<EngineIdentity>,
    seed: Option<SigningSeed>,
}
type SigningSeed = Box<Zeroizing<[u8; 32]>>;
impl PreparedSigner {
    pub(crate) fn reserve(
        cert: Option<&Arc<EngineIdentity>>,
        rng: &mut impl CryptoRng,
    ) -> Result<Option<Self>, Error> {
        let Some(identity) = cert else {
            return Ok(None);
        };
        let seed = match identity.key() {
            SigningKey::Rsa(_) | SigningKey::MlDsa(_) => {
                let mut seed = Box::new(Zeroizing::new([0; 32]));
                rng.try_fill_bytes(&mut seed[..]).map_err(Error::Entropy)?;
                Some(seed)
            }
            SigningKey::Ecdsa(_) | SigningKey::Device { .. } | SigningKey::External { .. } => None,
        };
        Ok(Some(Self {
            identity: Arc::clone(identity),
            seed,
        }))
    }
    /// Only an external signer suspends the flight.
    pub(crate) fn sign(
        self,
        version: ProtocolVersion,
        scheme: SignatureScheme,
        content: &[u8],
    ) -> Result<Option<Vec<u8>>, Error> {
        sign_client_certificate_verify(self.identity.key(), scheme, content, self.seed, version)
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
                SignError::MlDsa(e) => Error::MlDsaSigning(e),
                SignError::Unsupported => InternalFault::SigningMode.into(),
            })
    }
}

fn sign_client_certificate_verify(
    key: &SigningKey,
    scheme: SignatureScheme,
    content: &[u8],
    seed: Option<SigningSeed>,
    version: crate::tls::ProtocolVersion,
) -> Result<Option<Vec<u8>>, Error> {
    let mut rng = match seed {
        None => None,
        Some(seed) => {
            // Personalize the client signing DRBG (HMAC-SHA256) with the
            // purpose followed by the wire version and signature scheme.
            let mut context = b"TLS client CertificateVerify".to_vec();
            context.extend_from_slice(&version.as_u16().to_be_bytes());
            context.extend_from_slice(&scheme.codepoint().to_be_bytes());
            Some(
                straumr_crypto::rng::SecureDrbg::<Sha256>::from_trusted_seed(
                    straumr_crypto::rng::TrustedSeed {
                        entropy: &seed,
                        nonce: &[],
                        personalization: &context,
                    },
                )
                .map_err(Error::Entropy)?,
            )
        }
    };
    key.sign_or_suspend(version, scheme, content, rng.as_mut())
}

/// Verifies a handshake signature of `message` under `key`: a `CertificateVerify`, or
/// the signature of a TLS 1.2 `ServerKeyExchange`. What `scheme` stands for in
/// `version` is for [`find_by_tls_scheme`] to say, as for the offer.
///
/// * [`ProtocolFault::SchemeVersion`] (`illegal_parameter`): the version does not define the
///   scheme, or nothing here verifies it.
/// * [`ProtocolFault::SchemeKey`] (`illegal_parameter`): it does not fit the key. That includes
///   the form of an RSA key: `rsa_pss_rsae_*` is only for one certified as
///   `rsaEncryption`, `rsa_pss_pss_*` for one certified as `id-RSASSA-PSS`.
/// * [`Error::DisallowedSignature`]: `policy` permits this algorithm not at all, or
///   not with this key. It names what would have to be permitted.
/// * [`Error::PeerSignatureInvalid`] (`decrypt_error`): it is not the signature, whether
///   it is malformed or another one (RFC 5246 §7.2.2, RFC 8446 §4.4.3). To the
///   message it is an opaque vector, and that has been decoded when it gets here, so
///   nothing is a `decode_error` any more. The source tells the two apart.
///
/// `signed` is the message that has the signature.
pub(crate) fn verify_signature(
    version: ProtocolVersion,
    signed: HandshakeMessage,
    scheme: SignatureScheme,
    key: ProofKey<'_>,
    message: &[u8],
    signature: straumr_crypto::signature::Signature<'_>,
    policy: &SignaturePolicy,
) -> Result<(), Error> {
    let fit = |algorithm| key.fit(algorithm);
    verify_fitted(version, signed, scheme, fit, message, signature, policy)
}

/// All of [`verify_signature`] but for where the key is from.
fn verify_fitted<'a>(
    version: ProtocolVersion,
    signed: HandshakeMessage,
    scheme: SignatureScheme,
    fit: impl FnOnce(AlgorithmId) -> Option<straumr_crypto::signature::Fitting<&'a AnyPublicKey>>,
    message: &[u8],
    signature: straumr_crypto::signature::Signature<'_>,
    policy: &SignaturePolicy,
) -> Result<(), Error> {
    let algorithm = find_by_tls_scheme(version, Use::Proof, scheme)
        .ok_or(ProtocolFault::SchemeVersion(signed))?;
    let pair = fit(algorithm).ok_or(ProtocolFault::SchemeKey(signed))?;
    if policy.check(Use::Proof, pair).is_err() {
        return Err(Error::DisallowedSignature {
            scheme,
            algorithm: AlgorithmId::fitted(pair),
        });
    }
    pair.verify(message, signature)
        .map_err(|e| Error::PeerSignatureInvalid(e.into()))
}

/// [`verify_signature`] under a key that nobody has judged.
#[cfg(test)]
pub(crate) fn verify_signature_under(
    version: ProtocolVersion,
    signed: HandshakeMessage,
    scheme: SignatureScheme,
    key: &AnyPublicKey,
    message: &[u8],
    signature: straumr_crypto::signature::Signature<'_>,
    policy: &SignaturePolicy,
) -> Result<(), Error> {
    let fit = |algorithm: AlgorithmId| algorithm.with_key(key);
    verify_fitted(version, signed, scheme, fit, message, signature, policy)
}

#[cfg(test)]
mod tests;
