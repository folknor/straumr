//! TLS 1.2 and 1.3 handshake signatures.
//!
//! A `CertificateVerify` proves possession of the certified key by signing a
//! context-bound digest of the handshake transcript. The signature scheme is a
//! 16-bit `SignatureScheme` code (not an X.509 OID); dispatch goes through
//! [`crate::signature_registry`]: the scheme code stands for an algorithm, which says
//! what is signed and how, and whose `verify(key, message, signature)` uses the parsed key and
//! delegates to the underlying primitive.

use super::{Secret, Sender};
use crate::signature_registry::{
    Kind, Operation, RsaForm, SCHEMES, SignaturePolicy, Use, ecdsa_scheme, find_by_tls_scheme,
    mldsa_scheme, operation, rsa_fits,
};
use crate::tls::codec::SignatureScheme;
use crate::tls::opts::EngineIdentity;
use crate::tls::{
    Error, HandshakeMessage, InternalFault, ProtocolFault, ProtocolVersion, SigningKey,
};
#[cfg(test)]
use crate::x509::Certificate;
use crate::x509::Error as X509Error;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use straumr_crypto::Zeroizing;
use straumr_crypto::ec::CurveId;
use straumr_crypto::hash::{HashId, Sha256};
use straumr_crypto::keys::{AnyPublicKey, PssRestriction};
use straumr_crypto::rng::{CryptoRng, RngCore};
use straumr_crypto::rsa::{Mgf1Scheme, PssSalt, PssSpec, RsaPrivateKey};

/// The 64 `0x20` (space) octets that prefix the signed content (RFC 8446
/// §4.4.3), guarding against cross-protocol signature reuse.
const SIG_PREFIX: [u8; 64] = [0x20; 64];

/// Builds the octet string signed in a `CertificateVerify`:
/// `0x20 * 64 || context_string || 0x00 || Transcript-Hash(Handshake Context)`.
///
/// The sender selects the server context string (the peer that signs during a
/// normal 1-RTT handshake) versus the client one (client authentication).
pub(crate) fn certificate_verify_content(sender: Sender, digest: &Secret) -> Vec<u8> {
    let transcript_hash = digest.as_slice();
    let context: &[u8] = match sender {
        Sender::Server => b"TLS 1.3, server CertificateVerify",
        Sender::Client => b"TLS 1.3, client CertificateVerify",
    };
    let mut out = Vec::with_capacity(SIG_PREFIX.len() + context.len() + 1 + transcript_hash.len());
    out.extend_from_slice(&SIG_PREFIX);
    out.extend_from_slice(context);
    out.push(0);
    out.extend_from_slice(transcript_hash);
    out
}

/// What a signature under `scheme` in a handshake of `version` is, if the scheme settles that. An
/// ECDSA one of TLS 1.2 leaves the curve to the key.
fn named(version: ProtocolVersion, scheme: SignatureScheme) -> Option<Operation> {
    find_by_tls_scheme(version, Use::Handshake, scheme)?
        .kind()
        .one()
}

/// TLS 1.2 leaves the curve to the key. TLS 1.3 binds it in the scheme.
/// Use the same registry for the candidate list and the digest actually signed.
fn ecdsa_hash(version: ProtocolVersion, scheme: SignatureScheme, curve: CurveId) -> Option<HashId> {
    let id = find_by_tls_scheme(version, Use::Handshake, scheme)?;
    match id.kind() {
        Kind::EcdsaAnyCurve(hash) => Some(hash),
        Kind::One(Operation::Ecdsa(on, hash)) if on == curve => Some(hash),
        Kind::One(_) => None,
    }
}

fn rsa_signing_error(error: straumr_crypto::rsa::Error) -> Error {
    use straumr_crypto::rsa::Error as Rsa;
    match error {
        Rsa::Entropy(cause) => Error::Entropy(cause),
        Rsa::SelfCheck => Error::OwnSignatureInvalid,
        cause => Error::RsaSigning(cause),
    }
}

/// Signs `content` as `operation` says: with RSASSA-PSS, MGF1 over the same digest and a salt as
/// long as it (RFC 8446 §4.2.3; the two forms of the key differ in what the peer requires, not
/// in the signature), or with RSASSA-PKCS1-v1_5 and a DigestInfo over the digest (RFC 5246
/// §4.7), which is deterministic. `rng` salts PSS and blinds the private operation of
/// both. [`Error::UnsupportedKeyType`] for what TLS has no RSA signature for.
#[deny(clippy::wildcard_enum_match_arm)]
fn sign_rsa<R: RngCore + CryptoRng>(
    key: &RsaPrivateKey,
    operation: Operation,
    content: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, Error> {
    match operation {
        Operation::Pss(_, hash) => straumr_crypto::with_digest!(hash, D => {
            PssSpec::<Mgf1Scheme<D>>::new(PssSalt::Digest).sign(key, content, rng)
        }),
        Operation::Pkcs1(hash) => {
            straumr_crypto::with_digest!(hash, D => key.sign_pkcs1v15_with_rng::<D, _>(content, rng))
        }
        Operation::Pkcs1Sha1
        | Operation::PssShake128
        | Operation::PssShake256
        | Operation::Ecdsa(..)
        | Operation::MlDsa(_) => return Err(Error::UnsupportedKeyType),
    }
    .map_err(rsa_signing_error)
}

/// The client borrows the configured entropy source only while creating
/// the connection. Reserve signing entropy for local RSA and ML-DSA identities.
/// A version handoff transfers ownership and signing consumes it once. Boxed, so that
/// handing it on leaves no copy behind.
pub(crate) struct PreparedSigner {
    pub(crate) identity: Arc<EngineIdentity>,
    mode: SigningMode,
}
enum SigningMode {
    Deterministic,
    Seeded(Box<Zeroizing<[u8; 32]>>),
    External,
}
impl PreparedSigner {
    pub(crate) fn reserve(
        cert: Option<&Arc<EngineIdentity>>,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Option<Self>, Error> {
        let Some(identity) = cert else {
            return Ok(None);
        };
        use crate::tls::policy::Source13;
        let source = identity
            .signing
            .tls13
            .as_ref()
            .map_or_else(|| Source13::of(identity.key()), |cap| cap.source);
        let mode = match source {
            Source13::Seeded => {
                let mut seed = Box::new(Zeroizing::new([0; 32]));
                rng.try_fill_bytes(&mut seed[..]).map_err(Error::Entropy)?;
                SigningMode::Seeded(seed)
            }
            Source13::Deterministic => SigningMode::Deterministic,
            Source13::External => SigningMode::External,
        };
        Ok(Some(Self {
            identity: Arc::clone(identity),
            mode,
        }))
    }
    /// Only an external signer suspends the flight.
    pub(crate) fn sign(
        self,
        version: ProtocolVersion,
        scheme: SignatureScheme,
        content: &[u8],
    ) -> Result<Option<Vec<u8>>, Error> {
        match self.mode {
            SigningMode::External => Ok(None),
            mode => {
                sign_client_certificate_verify(self.identity.key(), scheme, content, mode, version)
                    .map(Some)
            }
        }
    }
}

#[cfg(test)]
/// What a leaf certificate's SPKI says about the RSA-PSS scheme family an
/// identity may sign under. RFC 8446 §4.2.3 defines `rsa_pss_rsae_*` for a
/// key certified as `rsaEncryption` and `rsa_pss_pss_*` for one certified
/// as `id-RSASSA-PSS`. Its restrictions cover the message and mask
/// digests and the minimum salt length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LeafRsaForm {
    /// `rsaEncryption`.
    RsaEncryption,
    /// `id-RSASSA-PSS`, including any RFC 4055 parameter restrictions.
    RsaPss(straumr_crypto::keys::PssRestriction),
    /// Not an RSA key, or no parseable leaf: nothing to bind (a chain that
    /// does not parse fails the handshake for its own reasons).
    Other,
}

/// The [`LeafRsaForm`] of `chain[0]`.
#[cfg(test)]
fn leaf_rsa_form(chain: &[Vec<u8>]) -> LeafRsaForm {
    let Some(leaf) = chain.first() else {
        return LeafRsaForm::Other;
    };
    let Ok(cert) = Certificate::from_der(leaf.clone()) else {
        return LeafRsaForm::Other;
    };
    // Only the key's form is read, so a small (legacy) RSA key is classified
    // too; whether it may sign is the signature policy's call.
    match cert.subject_public_key_with_rsa_policy(&straumr_crypto::rsa::RsaPolicy::LEGACY) {
        Ok(AnyPublicKey::Rsa(_)) => LeafRsaForm::RsaEncryption,
        Ok(AnyPublicKey::RsaPss(_, restriction)) => LeafRsaForm::RsaPss(restriction),
        Ok(AnyPublicKey::Ecdsa(_) | AnyPublicKey::X25519(_) | AnyPublicKey::MlDsa(_)) | Err(_) => {
            LeafRsaForm::Other
        }
    }
}

#[cfg(test)]
/// Whether a leaf of `form` permits this signature in a handshake (RFC 8446
/// §4.2.3): an `rsaEncryption` leaf excludes `rsa_pss_pss_*`, an
/// `id-RSASSA-PSS` leaf excludes every other RSA signature and, when restricted,
/// every `rsa_pss_pss_*` profile outside the key parameters. What is not RSA is left to the
/// key/certificate consistency check.
#[deny(clippy::wildcard_enum_match_arm)]
fn leaf_permits(form: LeafRsaForm, operation: Operation) -> bool {
    let restriction = match form {
        LeafRsaForm::Other => return true,
        LeafRsaForm::RsaEncryption => None,
        LeafRsaForm::RsaPss(restriction) => Some(restriction),
    };
    match operation {
        Operation::Pss(RsaForm::RsassaPss, hash) => {
            restriction.is_some_and(|restriction| restriction.permits(hash))
        }
        Operation::Pss(RsaForm::RsaEncryption, _)
        | Operation::Pkcs1(_)
        | Operation::Pkcs1Sha1
        | Operation::PssShake128
        | Operation::PssShake256 => restriction.is_none(),
        Operation::Ecdsa(..) | Operation::MlDsa(_) => true,
    }
}

impl SigningKey {
    #[cfg(test)]
    pub(crate) fn leaf_form(&self, chain: &[Vec<u8>]) -> LeafRsaForm {
        match self {
            Self::Rsa(_) | Self::External { .. } => leaf_rsa_form(chain),
            Self::Ecdsa(_) | Self::MlDsa(_) => LeafRsaForm::Other,
        }
    }

    /// Only the TLS 1.3 engines can suspend for a signature.
    pub(crate) fn supports_signing_version(&self, version: ProtocolVersion) -> bool {
        match version {
            ProtocolVersion::TLSv1_2 => matches!(self, Self::Rsa(_) | Self::Ecdsa(_)),
            ProtocolVersion::TLSv1_3 => true,
            _ => false,
        }
    }

    /// Intrinsic preferences, before the registry binds them to a certified key.
    pub(crate) fn preferences(&self, version: ProtocolVersion) -> Vec<SignatureScheme> {
        if !self.supports_signing_version(version) {
            return Vec::new();
        }
        match self {
            Self::Rsa(key) => SCHEMES
                .into_iter()
                .filter(|&scheme| {
                    named(version, scheme)
                        .is_some_and(|op| rsa_fits(Use::Handshake, op, key.public_key(), 0))
                })
                .collect(),
            Self::Ecdsa(key) => {
                let curve = key.curve();
                let preferred = ecdsa_scheme(curve.natural_hash());
                core::iter::once(preferred)
                    .chain(SCHEMES.into_iter().filter(|&s| s != preferred))
                    .filter(|&scheme| ecdsa_hash(version, scheme, curve).is_some())
                    .collect()
            }
            Self::MlDsa(key) => alloc::vec![mldsa_scheme(key.parameter_set())],
            Self::External { schemes } => schemes
                .iter()
                .copied()
                .filter(|&s| named(version, s).is_some())
                .collect(),
        }
    }

    /// Key-only fixtures can lack a parseable leaf. Those use rsaEncryption
    /// for a local RSA key, and leave a device's family unspecified.
    #[cfg(test)]
    pub(crate) fn schemes(
        &self,
        version: ProtocolVersion,
        leaf: Option<LeafRsaForm>,
    ) -> Vec<SignatureScheme> {
        let mut schemes = self.preferences(version);
        if let Some(mut form) = leaf {
            if matches!(self, Self::Rsa(_)) && form == LeafRsaForm::Other {
                form = LeafRsaForm::RsaEncryption;
            }
            schemes.retain(|&s| named(version, s).is_none_or(|op| leaf_permits(form, op)));
        }
        schemes
    }

    #[cfg(test)]
    pub(crate) fn negotiate(
        &self,
        version: ProtocolVersion,
        form: LeafRsaForm,
        offered: &[SignatureScheme],
    ) -> Option<SignatureScheme> {
        self.schemes(version, Some(form))
            .into_iter()
            .find(|s| offered.contains(s))
    }

    /// Sign under the negotiated scheme. The caller has already constrained
    /// the offer by the leaf. Check the actual key even for standalone calls.
    pub(crate) fn sign(
        &self,
        version: ProtocolVersion,
        scheme: SignatureScheme,
        content: &[u8],
        rng: Option<&mut (impl RngCore + CryptoRng)>,
    ) -> Result<Vec<u8>, Error> {
        if !self.preferences(version).contains(&scheme) {
            return Err(Error::UnsupportedSignatureScheme(scheme));
        }
        match self {
            Self::Rsa(key) => {
                let rng = rng.ok_or(InternalFault::SigningMode)?;
                let operation =
                    named(version, scheme).ok_or(Error::UnsupportedSignatureScheme(scheme))?;
                let signature = sign_rsa(key, operation, content, rng)?;
                // Check the complete encoded signature and scheme as well
                // as the representative checked by the private operation.
                let public = if matches!(operation, Operation::Pss(RsaForm::RsassaPss, _)) {
                    AnyPublicKey::RsaPss(key.public_key().clone(), PssRestriction::Unrestricted)
                } else {
                    AnyPublicKey::Rsa(key.public_key().clone())
                };
                operation
                    .id()
                    .verify(&public, content, &signature)
                    .map_err(|_| Error::OwnSignatureInvalid)?;
                Ok(signature)
            }
            Self::Ecdsa(key) => {
                let hash = ecdsa_hash(version, scheme, key.curve())
                    .ok_or(Error::UnsupportedSignatureScheme(scheme))?;
                let sig = straumr_crypto::with_digest!(hash, D => key.sign::<D>(content))
                    .map_err(Error::Entropy)?;
                Ok(sig.to_der())
            }
            // The TLS context string is already in content. FIPS 204 ctx is empty.
            Self::MlDsa(key) => key
                .try_sign(rng.ok_or(InternalFault::SigningMode)?, content)
                .map(straumr_crypto::mldsa::Signature::into_bytes)
                .map_err(|cause| match cause {
                    straumr_crypto::mldsa::Error::Entropy(e) => Error::Entropy(e),
                    other => Error::MlDsaSigning(other),
                }),
            Self::External { .. } => Err(Error::UnsupportedKeyType),
        }
    }
}

/// Signs `content` with a client identity's in-process `key` under `scheme`,
/// for the client `CertificateVerify` of every engine: the context-bound
/// transcript hash of TLS 1.3 (RFC 8446 §4.4.3), the raw handshake
/// messages of TLS 1.2 (RFC 5246 §7.4.8) - each primitive hashes its
/// input itself.
///
/// The caller selects a scheme allowed by the CertificateRequest and
/// protocol version. External signing suspends before reaching this path.
fn sign_client_certificate_verify(
    key: &SigningKey,
    scheme: SignatureScheme,
    content: &[u8],
    mode: SigningMode,
    version: crate::tls::ProtocolVersion,
) -> Result<Vec<u8>, Error> {
    let mut rng = match mode {
        SigningMode::External => return Err(InternalFault::SigningMode.into()),
        SigningMode::Deterministic => None,
        SigningMode::Seeded(seed) => {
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
    key.sign(version, scheme, content, rng.as_mut())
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
    key: &AnyPublicKey,
    message: &[u8],
    signature: &[u8],
    policy: &SignaturePolicy,
) -> Result<(), Error> {
    let algorithm = find_by_tls_scheme(version, Use::Handshake, scheme)
        .ok_or(ProtocolFault::SchemeVersion(signed))?;
    let operation =
        operation(Use::Handshake, algorithm, key).ok_or(ProtocolFault::SchemeKey(signed))?;
    let algorithm = operation.id();
    if policy.check(Use::Handshake, operation, key).is_err() {
        return Err(Error::DisallowedSignature { scheme, algorithm });
    }
    match algorithm.verify(key, message, signature) {
        Ok(()) => Ok(()),
        // `operation` has found the key to fit, by the same rule.
        Err(X509Error::UnsupportedAlgorithm) => {
            Err(Error::Internal(InternalFault::SchemeWithoutVerifier))
        }
        Err(cause) => Err(Error::PeerSignatureInvalid(cause)),
    }
}

#[cfg(test)]
mod tests;
