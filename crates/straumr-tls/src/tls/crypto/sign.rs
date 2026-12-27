//! TLS 1.2 and 1.3 handshake signatures.
//!
//! A `CertificateVerify` proves possession of the certified key by signing a
//! context-bound digest of the handshake transcript. The signature scheme is a
//! 16-bit `SignatureScheme` code (not an X.509 OID); dispatch goes through
//! [`crate::signature_registry`]: the scheme code picks a registry entry,
//! whose `verify(key, message, signature)` uses the parsed key and delegates
//! to the underlying primitive.

use crate::signature_registry::{
    SignaturePolicy, Use, find_by_id, find_by_tls_scheme, operation, rsa_fits,
};
use crate::tls::codec::SignatureScheme;
use crate::tls::{
    Error, HandshakeMessage, InternalFault, ProtocolFault, ProtocolVersion, SigningKey,
};
use crate::x509::{Certificate, Error as X509Error};
use alloc::boxed::Box;
use alloc::vec::Vec;
use straumr_crypto::Zeroizing;
#[cfg(test)]
use straumr_crypto::ec::CurveId;
use straumr_crypto::hash::{HashId, Sha256};
use straumr_crypto::keys::{AnyPublicKey, PssRestriction};
use straumr_crypto::rng::{CryptoRng, RngCore};
use straumr_crypto::rsa::{BoxedRsaPrivateKey, Mgf1Scheme, PssSalt, PssSpec};

/// The 64 `0x20` (space) octets that prefix the signed content (RFC 8446
/// §4.4.3), guarding against cross-protocol signature reuse.
const SIG_PREFIX: [u8; 64] = [0x20; 64];

/// Builds the octet string signed in a `CertificateVerify`:
/// `0x20 * 64 || context_string || 0x00 || Transcript-Hash(Handshake Context)`.
///
/// `server` selects the server context string (the peer that signs during a
/// normal 1-RTT handshake) versus the client one (client authentication).
pub(crate) fn certificate_verify_content(server: bool, transcript_hash: &[u8]) -> Vec<u8> {
    let context: &[u8] = if server {
        b"TLS 1.3, server CertificateVerify"
    } else {
        b"TLS 1.3, client CertificateVerify"
    };
    let mut out = Vec::with_capacity(SIG_PREFIX.len() + context.len() + 1 + transcript_hash.len());
    out.extend_from_slice(&SIG_PREFIX);
    out.extend_from_slice(context);
    out.push(0);
    out.extend_from_slice(transcript_hash);
    out
}

/// The digest one of the six RSA-PSS schemes (`rsa_pss_rsae_*` /
/// `rsa_pss_pss_*`, RFC 8446 §4.2.3) signs with - MGF1 over the same
/// digest, salt as long as the digest - or `None` for any other scheme.
fn rsa_pss_digest(scheme: SignatureScheme) -> Option<HashId> {
    match scheme {
        SignatureScheme::RSA_PSS_RSAE_SHA256 | SignatureScheme::RSA_PSS_PSS_SHA256 => {
            Some(HashId::Sha256)
        }
        SignatureScheme::RSA_PSS_RSAE_SHA384 | SignatureScheme::RSA_PSS_PSS_SHA384 => {
            Some(HashId::Sha384)
        }
        SignatureScheme::RSA_PSS_RSAE_SHA512 | SignatureScheme::RSA_PSS_PSS_SHA512 => {
            Some(HashId::Sha512)
        }
        _ => None,
    }
}

fn rsa_signing_error(error: straumr_crypto::rsa::Error) -> Error {
    use straumr_crypto::rsa::Error as Rsa;
    match error {
        Rsa::Entropy(cause) => Error::Entropy(cause),
        Rsa::InvalidKey => Error::OwnSignatureInvalid,
        cause => Error::RsaSigning(cause),
    }
}

/// Signs `content` with RSASSA-PSS under `scheme`'s digest (any of the six
/// RSA-PSS schemes; the RSAE and PSS families differ only in the SPKI form
/// the peer requires, not in the signature). [`Error::UnsupportedKeyType`]
/// for a non-RSA-PSS scheme.
fn sign_rsa_pss<R: RngCore + CryptoRng>(
    key: &BoxedRsaPrivateKey,
    scheme: SignatureScheme,
    content: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, Error> {
    let hash = rsa_pss_digest(scheme).ok_or(Error::UnsupportedKeyType)?;
    straumr_crypto::with_digest!(hash, D => {
        PssSpec::<Mgf1Scheme<D>>::new(PssSalt::Digest).sign(key, content, rng)
    })
    .map_err(rsa_signing_error)
}

/// Preference within each SPKI family. Only TLS 1.2 permits the PKCS#1
/// fallback for rsaEncryption (RFC 5246 §7.4.1.4.1, RFC 8446 §4.4.3).
const RSA_SCHEMES: [SignatureScheme; 9] = [
    SignatureScheme::RSA_PSS_RSAE_SHA256,
    SignatureScheme::RSA_PSS_RSAE_SHA384,
    SignatureScheme::RSA_PSS_RSAE_SHA512,
    SignatureScheme::RSA_PSS_PSS_SHA256,
    SignatureScheme::RSA_PSS_PSS_SHA384,
    SignatureScheme::RSA_PSS_PSS_SHA512,
    SignatureScheme::RSA_PKCS1_SHA256,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA512,
];

/// Signs `content` with an `rsaEncryption` RSA key for a TLS 1.2
/// handshake signature under `scheme` - one of the RSA-PSS schemes (see
/// [`sign_rsa_pss`]) or `rsa_pkcs1_sha{256,384,512}` (RSASSA-PKCS1-v1_5
/// with a DigestInfo over that hash, RFC 5246 §4.7). PKCS#1 v1.5 signatures
/// are deterministic; `rng` salts PSS and blinds the private operation of
/// both. [`Error::UnsupportedKeyType`] for a non-RSA scheme.
fn sign_rsa_tls12<R: RngCore + CryptoRng>(
    key: &BoxedRsaPrivateKey,
    scheme: SignatureScheme,
    content: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, Error> {
    let hash = match scheme {
        SignatureScheme::RSA_PKCS1_SHA256 => HashId::Sha256,
        SignatureScheme::RSA_PKCS1_SHA384 => HashId::Sha384,
        SignatureScheme::RSA_PKCS1_SHA512 => HashId::Sha512,
        _ => return sign_rsa_pss(key, scheme, content, rng),
    };
    straumr_crypto::with_digest!(hash, D => key.sign_pkcs1v15_with_rng::<D, _>(content, rng))
        .map_err(rsa_signing_error)
}

/// The client borrows the configured entropy source only while creating
/// the connection. Reserve signing entropy for local RSA and ML-DSA identities.
/// A version handoff transfers ownership and signing consumes it once. Boxed, so that
/// handing it on leaves no copy behind.
pub(crate) struct SigningSeed(Box<Zeroizing<[u8; 32]>>);

impl SigningSeed {
    pub(crate) fn reserve(
        cert: Option<&crate::tls::opts::EngineIdentity>,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Option<Self>, Error> {
        if !cert.is_some_and(|cert| matches!(cert.key, SigningKey::Rsa(_) | SigningKey::MlDsa(_))) {
            return Ok(None);
        }
        let mut seed = Box::new(Zeroizing::new([0; 32]));
        rng.try_fill_bytes(&mut seed[..]).map_err(Error::Entropy)?;
        Ok(Some(Self(seed)))
    }
}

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

/// Whether a leaf of `form` permits signing under `scheme` (RFC 8446
/// §4.2.3): an `rsaEncryption` leaf excludes `rsa_pss_pss_*`, an
/// `id-RSASSA-PSS` leaf excludes `rsa_pss_rsae_*` and, when restricted,
/// every `rsa_pss_pss_*` profile outside the key parameters. Non-RSA schemes are left to the
/// key/certificate consistency check.
fn leaf_permits_scheme(form: LeafRsaForm, scheme: SignatureScheme) -> bool {
    match form {
        LeafRsaForm::Other => true,
        LeafRsaForm::RsaEncryption => !scheme.is_rsa_pss_pss(),
        LeafRsaForm::RsaPss(restricted) => {
            !scheme.is_rsa_pss_rsae()
                && !scheme.is_rsa_pkcs1()
                && (!scheme.is_rsa_pss_pss()
                    || rsa_pss_digest(scheme).is_some_and(|hash| restricted.permits(hash)))
        }
    }
}

impl SigningKey {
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

    /// Handshake schemes in signing preference order. A standalone signer
    /// (`None`) can serve either RSA SPKI family. When installed without a
    /// parseable leaf, a local RSA key defaults to rsaEncryption.
    pub(crate) fn schemes(
        &self,
        version: ProtocolVersion,
        leaf: Option<LeafRsaForm>,
    ) -> Vec<SignatureScheme> {
        if !self.supports_signing_version(version) {
            return Vec::new();
        }
        match self {
            Self::Rsa(key) => {
                let form = match leaf {
                    Some(LeafRsaForm::Other) => LeafRsaForm::RsaEncryption,
                    other => other.unwrap_or(LeafRsaForm::Other),
                };
                RSA_SCHEMES
                    .into_iter()
                    .filter(|&scheme| {
                        leaf_permits_scheme(form, scheme)
                            && find_by_tls_scheme(version, Use::Handshake, scheme).is_some_and(
                                |algo| rsa_fits(Use::Handshake, algo.id(), key.public_key(), 0),
                            )
                    })
                    .collect()
            }
            Self::Ecdsa(key) => alloc::vec![crate::signature_registry::ecdsa_scheme(key.curve())],
            Self::MlDsa(key) => {
                use straumr_crypto::mldsa::ParameterSet;
                alloc::vec![match key.parameter_set() {
                    ParameterSet::MlDsa44 => SignatureScheme::MLDSA44,
                    ParameterSet::MlDsa65 => SignatureScheme::MLDSA65,
                    ParameterSet::MlDsa87 => SignatureScheme::MLDSA87,
                }]
            }
            Self::External { schemes } => schemes
                .iter()
                .copied()
                .filter(|&s| {
                    find_by_tls_scheme(version, Use::Handshake, s).is_some()
                        && leaf.is_none_or(|form| leaf_permits_scheme(form, s))
                })
                .collect(),
        }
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
        if !self.schemes(version, None).contains(&scheme) {
            return Err(Error::UnsupportedSignatureScheme(scheme));
        }
        match self {
            Self::Rsa(key) => {
                let rng = rng.ok_or(Error::InappropriateState)?;
                let signature = if version == ProtocolVersion::TLSv1_2 {
                    sign_rsa_tls12(key, scheme, content, rng)
                } else {
                    sign_rsa_pss(key, scheme, content, rng)
                }?;
                // Check the complete encoded signature and scheme as well
                // as the representative checked by the private operation.
                let public = if scheme.is_rsa_pss_pss() {
                    AnyPublicKey::RsaPss(key.public_key().clone(), PssRestriction::Unrestricted)
                } else {
                    AnyPublicKey::Rsa(key.public_key().clone())
                };
                find_by_tls_scheme(version, Use::Handshake, scheme)
                    .ok_or(Error::UnsupportedSignatureScheme(scheme))?
                    .verify(&public, content, &signature)
                    .map_err(|_| Error::OwnSignatureInvalid)?;
                Ok(signature)
            }
            Self::Ecdsa(key) => {
                let sig = key.sign_natural(content).map_err(Error::Entropy)?;
                Ok(sig.to_der())
            }
            // The TLS context string is already in content. FIPS 204 ctx is empty.
            Self::MlDsa(key) => key
                .try_sign(rng.ok_or(Error::InappropriateState)?, content)
                .map_err(Error::Entropy),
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
pub(crate) fn sign_client_certificate_verify(
    key: &SigningKey,
    scheme: SignatureScheme,
    content: &[u8],
    seed: Option<SigningSeed>,
    version: crate::tls::ProtocolVersion,
) -> Result<Vec<u8>, Error> {
    let mut rng = seed
        .map(|seed| {
            let mut context = b"TLS client CertificateVerify".to_vec();
            context.extend_from_slice(&version.as_u16().to_be_bytes());
            context.extend_from_slice(&scheme.0.to_be_bytes());
            straumr_crypto::rng::HmacDrbg::<Sha256>::new(&seed.0[..], &[], &context)
        })
        .transpose()
        .map_err(Error::Entropy)?;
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
    let algo = find_by_tls_scheme(version, Use::Handshake, scheme)
        .ok_or(ProtocolFault::SchemeVersion(signed))?;
    let algorithm =
        operation(Use::Handshake, algo.id(), key).ok_or(ProtocolFault::SchemeKey(signed))?;
    if policy.check(Use::Handshake, algorithm, key).is_err() {
        return Err(Error::DisallowedSignature { scheme, algorithm });
    }
    match find_by_id(algorithm).verify(key, message, signature) {
        Ok(()) => Ok(()),
        // `operation` has found the key to fit, by the same rule.
        Err(X509Error::UnsupportedAlgorithm) => {
            Err(Error::Internal(InternalFault::SchemeWithoutVerifier))
        }
        Err(cause) => Err(Error::PeerSignatureInvalid(cause)),
    }
}

/// Whether a leaf key of this type can authenticate a TLS 1.2
/// `ECDHE_ECDSA` cipher suite (RFC 8422 §2.2, §5.3). That RFC also allows
/// EdDSA keys, which are not supported here.
pub(crate) fn key_fits_ecdhe_ecdsa(key: &AnyPublicKey) -> bool {
    matches!(key, AnyPublicKey::Ecdsa(_))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509::Certificate;
    use straumr_crypto::hash::{Digest, Sha256, Sha384};
    use straumr_test_support::from_hex_vec;

    const TLS12: ProtocolVersion = ProtocolVersion::TLSv1_2;
    const TLS13: ProtocolVersion = ProtocolVersion::TLSv1_3;
    const SIGNED: HandshakeMessage = HandshakeMessage::CertificateVerify;

    #[test]
    fn rsa_signing_keeps_the_local_cause() {
        use straumr_crypto::rsa::Error as Rsa;
        let rng = straumr_crypto::rng::RngError::Unavailable;
        assert_eq!(rsa_signing_error(Rsa::Entropy(rng)), Error::Entropy(rng));
        assert_eq!(
            rsa_signing_error(Rsa::InvalidKey),
            Error::OwnSignatureInvalid
        );
        let cause = Rsa::MessageTooLong;
        let error = rsa_signing_error(cause);
        assert_eq!(error, Error::RsaSigning(cause));
        assert_eq!(
            core::error::Error::source(&error)
                .unwrap()
                .downcast_ref::<Rsa>(),
            Some(&cause)
        );
        assert_eq!(
            alloc::format!("{}", crate::WithCauses(&error)),
            alloc::format!("{error}: {cause}")
        );
    }

    /// The private operation's error reaches TLS in every padding.
    #[test]
    fn a_wrong_rsa_signature_is_not_handed_out() {
        let good = crate::test_util::rsa_test_key_a();
        let wrong = crate::test_util::rsa_key_with_a_composite_factor();
        let mut rng = crate::test_util::drbg(b"wrong", b"n");
        for (version, scheme) in [
            (TLS13, SignatureScheme::RSA_PSS_RSAE_SHA256),
            (TLS13, SignatureScheme::RSA_PSS_PSS_SHA384),
            (TLS12, SignatureScheme::RSA_PSS_RSAE_SHA512),
            (TLS12, SignatureScheme::RSA_PKCS1_SHA256),
        ] {
            let mut sign = |key: &BoxedRsaPrivateKey| {
                SigningKey::Rsa(key.clone()).sign(version, scheme, b"m", Some(&mut rng))
            };
            assert_eq!(sign(&wrong), Err(Error::OwnSignatureInvalid));
            assert!(sign(&good).is_ok());
        }
    }

    /// Every in-process `SigningKey` type round-trips through
    /// `SigningKey::sign` -> `verify_signature`: the scheme the
    /// signer reports resolves in the registry, is permitted by the default
    /// `modern()` policy, and its `verify` accepts the signature over the
    /// SPKI re-encoded from the matching `AnyPublicKey`. This pins the
    /// scheme <-> hash <-> signature-encoding agreement between the TLS
    /// signer, the registry entry and the x509 SPKI codec for each
    /// algorithm.
    #[test]
    fn every_server_key_type_round_trips_certificate_verify() {
        use straumr_crypto::ec::BoxedEcdsaPrivateKey;
        use straumr_crypto::keys::AnyPublicKey;
        use straumr_crypto::rsa::BoxedRsaPrivateKey;

        let mut rng = crate::test_util::drbg(b"cv-all-keys", b"nonce");
        let content = certificate_verify_content(true, &[0x5a; 32]);

        let rsa = crate::test_util::rsa_test_key_a();
        let rsa = BoxedRsaPrivateKey::from_pkcs1_der(&rsa.to_pkcs1_der()).unwrap();
        let p256 = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let p384 = BoxedEcdsaPrivateKey::try_generate(CurveId::P384, &mut rng).unwrap();
        let p521 = BoxedEcdsaPrivateKey::try_generate(CurveId::P521, &mut rng).unwrap();
        // TLS 1.2: `(sha256, ecdsa)` is a hash/signature pair, valid
        // under any curve the policy admits; TLS 1.3 pins the curve.
        {
            let msg = b"ServerKeyExchange params";
            let sig = p384.sign::<Sha256>(msg).unwrap().to_der();
            let key = AnyPublicKey::Ecdsa(p384.public_key());
            let policy = SignaturePolicy::modern();
            assert!(
                verify_signature(
                    TLS12,
                    SIGNED,
                    SignatureScheme::ECDSA_SECP256R1_SHA256,
                    &key,
                    msg,
                    &sig,
                    &policy
                )
                .is_ok()
            );
            assert!(matches!(
                verify_signature(
                    TLS13,
                    SIGNED,
                    SignatureScheme::ECDSA_SECP256R1_SHA256,
                    &key,
                    msg,
                    &sig,
                    &policy
                ),
                Err(Error::Protocol(ProtocolFault::SchemeKey(SIGNED)))
            ));
            // The hash is still the scheme's: SHA-384 over the same bytes
            // does not verify as (sha256, ecdsa).
            let sig384 = p384.sign::<Sha384>(msg).unwrap().to_der();
            assert!(
                verify_signature(
                    TLS12,
                    SIGNED,
                    SignatureScheme::ECDSA_SECP256R1_SHA256,
                    &key,
                    msg,
                    &sig384,
                    &policy
                )
                .is_err()
            );
        }

        let cases: Vec<(SigningKey, AnyPublicKey, SignatureScheme)> = alloc::vec![
            (
                SigningKey::Rsa(rsa.clone()),
                AnyPublicKey::Rsa(rsa.public_key().clone()),
                SignatureScheme::RSA_PSS_RSAE_SHA256,
            ),
            // The same RSA key certified as `id-RSASSA-PSS` signs the
            // `rsa_pss_pss_*` family: unrestricted (SHA-256) and pinned to
            // SHA-384 / SHA-512 by the SPKI's RSASSA-PSS-params.
            (
                SigningKey::Rsa(rsa.clone()),
                AnyPublicKey::RsaPss(
                    rsa.public_key().clone(),
                    straumr_crypto::keys::PssRestriction::Unrestricted
                ),
                SignatureScheme::RSA_PSS_PSS_SHA256,
            ),
            (
                SigningKey::Rsa(rsa.clone()),
                AnyPublicKey::RsaPss(
                    rsa.public_key().clone(),
                    straumr_crypto::keys::PssRestriction::for_hash(HashId::Sha384),
                ),
                SignatureScheme::RSA_PSS_PSS_SHA384,
            ),
            (
                SigningKey::Rsa(rsa.clone()),
                AnyPublicKey::RsaPss(
                    rsa.public_key().clone(),
                    straumr_crypto::keys::PssRestriction::for_hash(HashId::Sha512),
                ),
                SignatureScheme::RSA_PSS_PSS_SHA512,
            ),
            (
                SigningKey::Ecdsa(p256.clone()),
                AnyPublicKey::Ecdsa(p256.public_key()),
                SignatureScheme::ECDSA_SECP256R1_SHA256,
            ),
            (
                SigningKey::Ecdsa(p384.clone()),
                AnyPublicKey::Ecdsa(p384.public_key()),
                SignatureScheme::ECDSA_SECP384R1_SHA384,
            ),
            (
                SigningKey::Ecdsa(p521.clone()),
                AnyPublicKey::Ecdsa(p521.public_key()),
                SignatureScheme::ECDSA_SECP521R1_SHA512,
            ),
        ];

        // Not part of the default policy.
        let policy = SignaturePolicy::modern()
            .permit(crate::signature_registry::AlgorithmId::EcdsaP521Sha512);
        for (key, pk, want_scheme) in &cases {
            let form = match pk {
                AnyPublicKey::RsaPss(_, restriction) => LeafRsaForm::RsaPss(*restriction),
                AnyPublicKey::Rsa(_)
                | AnyPublicKey::Ecdsa(_)
                | AnyPublicKey::X25519(_)
                | AnyPublicKey::MlDsa(_) => LeafRsaForm::Other,
            };
            let version = ProtocolVersion::TLSv1_3;
            let scheme = key.schemes(version, Some(form))[0];
            assert_eq!(scheme, *want_scheme, "scheme for {want_scheme:?}");
            let sig = key.sign(version, scheme, &content, Some(&mut rng)).unwrap();
            let algo =
                find_by_tls_scheme(version, Use::Handshake, scheme).expect("scheme in registry");
            assert!(
                policy.permits(Use::Handshake, algo, pk),
                "the policy must permit {}",
                algo.id()
            );
            verify_signature(TLS13, SIGNED, scheme, pk, &content, &sig, &policy)
                .unwrap_or_else(|e| panic!("{}: {e:?}", algo.id()));
            // Wrong content: a bad signature, never a decode/misbehaviour error.
            let other = certificate_verify_content(false, &[0x5a; 32]);
            assert!(matches!(
                verify_signature(TLS13, SIGNED, scheme, pk, &other, &sig, &policy),
                Err(Error::PeerSignatureInvalid(_))
            ));
            // Every other case's key must be rejected as a key/scheme
            // mismatch, not verified. The one legitimate cross-match: the
            // RSA-PSS cases share one modulus, and an *unrestricted*
            // `id-RSASSA-PSS` key verifies any `rsa_pss_pss_*` digest.
            for (_, other_pk, other_scheme) in &cases {
                let unrestricted_pss = matches!(
                    other_pk,
                    AnyPublicKey::RsaPss(_, straumr_crypto::keys::PssRestriction::Unrestricted)
                );
                if other_scheme != want_scheme && !(unrestricted_pss && scheme.is_rsa_pss_pss()) {
                    assert!(
                        verify_signature(TLS13, SIGNED, scheme, other_pk, &content, &sig, &policy)
                            .is_err(),
                        "{} accepted a signature under a {other_scheme:?} key",
                        algo.id()
                    );
                }
            }
        }
    }

    /// RFC 8446 §4.2.3 ties each RSA-PSS scheme family to one SPKI form:
    /// `rsa_pss_rsae_*` verify only under a key certified as
    /// `rsaEncryption`, `rsa_pss_pss_*` only under one certified as
    /// `id-RSASSA-PSS` - and a restricted PSS key only under its digest.
    /// The signatures themselves are identical PSS signatures (the same
    /// bytes verify under both families' matching key form), so the family
    /// check is what separates them, as `SchemeKey`.
    #[test]
    fn rsa_pss_scheme_families_are_tied_to_the_spki_form() {
        use straumr_crypto::keys::PssRestriction;
        use straumr_crypto::rsa::BoxedRsaPrivateKey;

        let mut rng = crate::test_util::drbg(b"cv-pss-forms", b"nonce");
        let content = certificate_verify_content(true, &[0x5a; 32]);
        let rsa = crate::test_util::rsa_test_key_a();
        let rsa = BoxedRsaPrivateKey::from_pkcs1_der(&rsa.to_pkcs1_der()).unwrap();
        let policy = SignaturePolicy::modern();
        let rsae_key = AnyPublicKey::Rsa(rsa.public_key().clone());
        let pss_any = AnyPublicKey::RsaPss(rsa.public_key().clone(), PssRestriction::Unrestricted);
        let pss_for =
            |hash| AnyPublicKey::RsaPss(rsa.public_key().clone(), PssRestriction::for_hash(hash));

        for (rsae, pss, hash) in [
            (
                SignatureScheme::RSA_PSS_RSAE_SHA256,
                SignatureScheme::RSA_PSS_PSS_SHA256,
                HashId::Sha256,
            ),
            (
                SignatureScheme::RSA_PSS_RSAE_SHA384,
                SignatureScheme::RSA_PSS_PSS_SHA384,
                HashId::Sha384,
            ),
            (
                SignatureScheme::RSA_PSS_RSAE_SHA512,
                SignatureScheme::RSA_PSS_PSS_SHA512,
                HashId::Sha512,
            ),
        ] {
            assert_eq!(rsa_pss_digest(rsae), Some(hash));
            assert_eq!(rsa_pss_digest(pss), Some(hash));
            assert!(leaf_permits_scheme(
                LeafRsaForm::RsaPss(PssRestriction::for_hash(hash)),
                pss
            ));
            assert!(rsae.is_rsa_pss_rsae() && !rsae.is_rsa_pss_pss());
            assert!(pss.is_rsa_pss_pss() && !pss.is_rsa_pss_rsae());
            for (s, key, other) in [(rsae, &rsae_key, &pss_any), (pss, &pss_any, &rsae_key)] {
                let algo = find_by_tls_scheme(TLS13, Use::Handshake, s).unwrap();
                assert!(policy.permits(Use::Handshake, algo, key), "{}", algo.id());
                assert!(
                    !policy.permits(Use::Handshake, algo, other),
                    "{}",
                    algo.id()
                );
            }
            // One PSS signature serves both code points; the key form decides.
            let sig = sign_rsa_pss(&rsa, rsae, &content, &mut rng).unwrap();
            verify_signature(TLS13, SIGNED, rsae, &rsae_key, &content, &sig, &policy).unwrap();
            verify_signature(TLS13, SIGNED, pss, &pss_any, &content, &sig, &policy).unwrap();
            verify_signature(TLS13, SIGNED, pss, &pss_for(hash), &content, &sig, &policy).unwrap();
            assert!(matches!(
                verify_signature(TLS13, SIGNED, rsae, &pss_any, &content, &sig, &policy),
                Err(Error::Protocol(ProtocolFault::SchemeKey(SIGNED)))
            ));
            assert!(matches!(
                verify_signature(TLS13, SIGNED, rsae, &pss_for(hash), &content, &sig, &policy),
                Err(Error::Protocol(ProtocolFault::SchemeKey(SIGNED)))
            ));
            assert!(matches!(
                verify_signature(TLS13, SIGNED, pss, &rsae_key, &content, &sig, &policy),
                Err(Error::Protocol(ProtocolFault::SchemeKey(SIGNED)))
            ));
            // A PSS key restricted to another digest refuses the scheme.
            let other = if hash == HashId::Sha256 {
                HashId::Sha384
            } else {
                HashId::Sha256
            };
            assert!(matches!(
                verify_signature(TLS13, SIGNED, pss, &pss_for(other), &content, &sig, &policy),
                Err(Error::Protocol(ProtocolFault::SchemeKey(SIGNED)))
            ));
            let key = SigningKey::Rsa(rsa.clone());
            let sign = |byte, msg: &[u8]| {
                sign_client_certificate_verify(
                    &key,
                    pss,
                    msg,
                    Some(SigningSeed(Box::new(Zeroizing::new([byte; 32])))),
                    crate::tls::ProtocolVersion::TLSv1_3,
                )
                .unwrap()
            };
            let d1 = sign(1, &content);
            assert_eq!(d1, sign(1, &content));
            assert_ne!(d1, sign(2, &content));
            assert_ne!(d1, sign(1, b"other"));
            assert_eq!(
                sign_client_certificate_verify(
                    &key,
                    pss,
                    &content,
                    None,
                    crate::tls::ProtocolVersion::TLSv1_3
                ),
                Err(Error::InappropriateState)
            );
            verify_signature(TLS13, SIGNED, pss, &pss_any, &content, &d1, &policy).unwrap();
            verify_signature(TLS13, SIGNED, rsae, &rsae_key, &content, &d1, &policy).unwrap();
        }
        assert_eq!(rsa_pss_digest(SignatureScheme::ED25519), None);
        assert!(matches!(
            sign_rsa_pss(&rsa, SignatureScheme::ED25519, &content, &mut rng),
            Err(Error::UnsupportedKeyType)
        ));
    }

    /// The leaf certificate's SPKI form decides which RSA-PSS family an
    /// identity signs under (RFC 8446 §4.2.3): `leaf_rsa_form` reads it,
    /// `leaf_permits_scheme` filters an external key's schemes by it, and
    /// `SigningKey::schemes` turns an in-process RSA key certified as
    /// `id-RSASSA-PSS` into one that signs `rsa_pss_pss_*` over the
    /// restriction's digest.
    #[test]
    fn leaf_spki_form_binds_the_rsa_pss_family() {
        use crate::x509::{CertSigner, DistinguishedName, Time, Validity};
        use straumr_crypto::keys::PssRestriction;
        use straumr_crypto::rsa::BoxedRsaPrivateKey;

        let rsa = crate::test_util::rsa_test_key_a();
        let rsa = BoxedRsaPrivateKey::from_pkcs1_der(&rsa.to_pkcs1_der()).unwrap();
        let name = DistinguishedName::common_name("leaf.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let rsae_leaf = Certificate::self_signed_general(
            &CertSigner::Rsa(&rsa),
            &name,
            &validity,
            1,
            false,
            &[],
        )
        .unwrap()
        .to_der()
        .to_vec();
        let pss384_leaf = Certificate::self_signed_general(
            &CertSigner::RsaPss(&rsa, HashId::Sha384),
            &name,
            &validity,
            2,
            false,
            &[],
        )
        .unwrap()
        .to_der()
        .to_vec();
        // An unrestricted `id-RSASSA-PSS` SPKI: self-issued (PSS-SHA-256)
        // over the PSS form of the key with absent parameters.
        let pss_any_leaf = Certificate::issue_general(
            &CertSigner::RsaPss(&rsa, HashId::Sha256),
            &name,
            &name,
            &AnyPublicKey::RsaPss(rsa.public_key().clone(), PssRestriction::Unrestricted),
            &validity,
            3,
            false,
            &[],
        )
        .unwrap()
        .to_der()
        .to_vec();
        let mut rng = crate::test_util::drbg(b"leaf-form-ec", b"nonce");
        let ec = straumr_crypto::ec::BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng)
            .unwrap();
        let ec_leaf = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&ec),
            &name,
            &validity,
            4,
            false,
            &[],
        )
        .unwrap()
        .to_der()
        .to_vec();

        assert_eq!(
            leaf_rsa_form(core::slice::from_ref(&rsae_leaf)),
            LeafRsaForm::RsaEncryption
        );
        assert_eq!(
            leaf_rsa_form(core::slice::from_ref(&pss384_leaf)),
            LeafRsaForm::RsaPss(PssRestriction::for_hash(HashId::Sha384))
        );
        assert_eq!(
            leaf_rsa_form(core::slice::from_ref(&pss_any_leaf)),
            LeafRsaForm::RsaPss(PssRestriction::Unrestricted)
        );
        assert_eq!(
            leaf_rsa_form(core::slice::from_ref(&ec_leaf)),
            LeafRsaForm::Other
        );
        assert_eq!(leaf_rsa_form(&[]), LeafRsaForm::Other);
        assert_eq!(
            leaf_rsa_form(&[alloc::vec![0x30, 0x00]]),
            LeafRsaForm::Other
        );

        let all = [
            SignatureScheme::RSA_PSS_RSAE_SHA256,
            SignatureScheme::RSA_PSS_RSAE_SHA384,
            SignatureScheme::RSA_PSS_PSS_SHA256,
            SignatureScheme::RSA_PSS_PSS_SHA384,
            SignatureScheme::RSA_PSS_PSS_SHA512,
            SignatureScheme::ECDSA_SECP384R1_SHA384,
        ];
        let permitted = |form| -> Vec<SignatureScheme> {
            all.iter()
                .copied()
                .filter(|s| leaf_permits_scheme(form, *s))
                .collect()
        };
        assert_eq!(
            permitted(LeafRsaForm::RsaEncryption),
            [
                SignatureScheme::RSA_PSS_RSAE_SHA256,
                SignatureScheme::RSA_PSS_RSAE_SHA384,
                SignatureScheme::ECDSA_SECP384R1_SHA384,
            ]
        );
        assert_eq!(
            permitted(LeafRsaForm::RsaPss(PssRestriction::Unrestricted)),
            [
                SignatureScheme::RSA_PSS_PSS_SHA256,
                SignatureScheme::RSA_PSS_PSS_SHA384,
                SignatureScheme::RSA_PSS_PSS_SHA512,
                SignatureScheme::ECDSA_SECP384R1_SHA384,
            ]
        );
        assert_eq!(
            permitted(LeafRsaForm::RsaPss(PssRestriction::for_hash(
                HashId::Sha384
            ))),
            [
                SignatureScheme::RSA_PSS_PSS_SHA384,
                SignatureScheme::ECDSA_SECP384R1_SHA384
            ]
        );
        assert_eq!(permitted(LeafRsaForm::Other), all);

        let mut params = straumr_crypto::keys::PssParams::for_hash(HashId::Sha256);
        let accepts = |params| {
            leaf_permits_scheme(
                LeafRsaForm::RsaPss(PssRestriction::Restricted(params)),
                SignatureScheme::RSA_PSS_PSS_SHA256,
            )
        };
        params.salt_len = 20;
        assert!(accepts(params));
        params.salt_len = 33;
        assert!(!accepts(params));
        params.salt_len = 32;
        params.mgf1_hash = HashId::Sha384;
        assert!(!accepts(params));

        let key = SigningKey::Rsa(rsa.clone());
        for version in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
            let form = LeafRsaForm::RsaPss(PssRestriction::Unrestricted);
            assert_eq!(
                key.schemes(version, Some(form)),
                [
                    SignatureScheme::RSA_PSS_PSS_SHA256,
                    SignatureScheme::RSA_PSS_PSS_SHA384,
                    SignatureScheme::RSA_PSS_PSS_SHA512
                ]
            );
            assert_eq!(
                key.negotiate(
                    version,
                    form,
                    &[
                        SignatureScheme::RSA_PKCS1_SHA256,
                        SignatureScheme::RSA_PSS_PSS_SHA512
                    ]
                ),
                Some(SignatureScheme::RSA_PSS_PSS_SHA512)
            );
        }
        // Binding an in-process key.
        let scheme_of = |chain: &[Vec<u8>]| {
            key.schemes(ProtocolVersion::TLSv1_3, Some(key.leaf_form(chain)))
                .first()
                .copied()
        };
        assert_eq!(
            scheme_of(core::slice::from_ref(&rsae_leaf)),
            Some(SignatureScheme::RSA_PSS_RSAE_SHA256)
        );
        assert_eq!(
            scheme_of(core::slice::from_ref(&pss384_leaf)),
            Some(SignatureScheme::RSA_PSS_PSS_SHA384)
        );
        assert_eq!(
            scheme_of(core::slice::from_ref(&pss_any_leaf)),
            Some(SignatureScheme::RSA_PSS_PSS_SHA256)
        );
        assert_eq!(scheme_of(&[]), Some(SignatureScheme::RSA_PSS_RSAE_SHA256));
        // Binding an external key narrows its advertised schemes.
        let external = SigningKey::External {
            schemes: all.to_vec(),
        };
        let schemes_of = |chain: &[Vec<u8>]| {
            external.schemes(ProtocolVersion::TLSv1_3, Some(leaf_rsa_form(chain)))
        };
        assert_eq!(
            schemes_of(core::slice::from_ref(&pss384_leaf)),
            [
                SignatureScheme::RSA_PSS_PSS_SHA384,
                SignatureScheme::ECDSA_SECP384R1_SHA384
            ]
        );
        assert_eq!(
            schemes_of(core::slice::from_ref(&rsae_leaf)),
            permitted(LeafRsaForm::RsaEncryption)
        );
        assert_eq!(schemes_of(core::slice::from_ref(&ec_leaf)), all);
        // An external key does not bring in a scheme this crate lacks.
        assert_eq!(
            SigningKey::External {
                schemes: alloc::vec![SignatureScheme::ED25519],
            }
            .schemes(ProtocolVersion::TLSv1_3, None),
            []
        );
    }

    // RFC 8448 §3: verify the server's CertificateVerify (rsa_pss_rsae_sha256,
    // RSA-1024 certified key) over the reconstructed transcript.
    #[test]
    fn rfc8448_certificate_verify() {
        let ch = from_hex_vec(include_str!("../../../testdata/rfc8448_client_hello.hex"));
        let sh = from_hex_vec(include_str!("../../../testdata/rfc8448_server_hello.hex"));
        let flight = from_hex_vec(include_str!(
            "../../../testdata/rfc8448_server_flight_payload.hex"
        ));

        // Server key from the Certificate message (cert DER at offset 51..483).
        let cert = Certificate::from_der(flight[51..483].to_vec()).unwrap();
        let key = cert.subject_public_key().unwrap();

        // Transcript-Hash(ClientHello .. Certificate): CH || SH || EE || Cert,
        // where EE||Cert is flight[0..485].
        let mut transcript = Vec::new();
        transcript.extend_from_slice(&ch);
        transcript.extend_from_slice(&sh);
        transcript.extend_from_slice(&flight[0..485]);
        let th = Sha256::digest(&transcript);

        let content = certificate_verify_content(true, th.as_ref());

        // CertificateVerify message at flight[485..621]: 0f 00 00 84 | 08 04 |
        // 00 80 | sig(128).
        let scheme = SignatureScheme(u16::from_be_bytes([flight[489], flight[490]]));
        assert_eq!(scheme, SignatureScheme::RSA_PSS_RSAE_SHA256);
        let sig = &flight[493..621];

        // RFC 8448 uses an RSA-1024 server key; the modern default policy
        // floors RSA at 2048. Loosen for this single legacy fixture.
        let policy = SignaturePolicy::modern().with_min_rsa_bits(1024);
        verify_signature(TLS13, SIGNED, scheme, &key, &content, sig, &policy).unwrap();

        // A tampered transcript must not verify.
        let mut bad = content.clone();
        *bad.last_mut().unwrap() ^= 0x01;
        assert!(matches!(
            verify_signature(TLS13, SIGNED, scheme, &key, &bad, sig, &policy),
            Err(Error::PeerSignatureInvalid(X509Error::Rsa(
                straumr_crypto::rsa::Error::Verification
            )))
        ));

        // Wrong scheme for an RSA key (ECDSA) is a misbehavior, not a bad sig.
        assert!(matches!(
            verify_signature(
                TLS13,
                SIGNED,
                SignatureScheme::ECDSA_SECP256R1_SHA256,
                &key,
                &content,
                sig,
                &policy,
            ),
            Err(Error::Protocol(ProtocolFault::SchemeKey(SIGNED)))
        ));
    }

    /// The TLS 1.2 RSA scheme choice (RFC 5246 §7.4.1.4.1, RFC 8446
    /// §4.2.3): RSA-PSS when the peer offers it, else PKCS#1 v1.5 in digest
    /// order, else nothing; and a PKCS#1 v1.5 signature made for it
    /// verifies under the 1.2 verifier and the default policy (which admits
    /// `(sha256, rsa)` / `(sha384, rsa)`, not `(sha512, rsa)`).
    #[test]
    fn tls12_skips_schemes_a_small_key_cannot_sign() {
        let s = |v: &[u16]| v.iter().map(|&c| SignatureScheme(c)).collect::<Vec<_>>();
        let choose = |key: &BoxedRsaPrivateKey, offered: &[SignatureScheme]| {
            SigningKey::Rsa(key.clone()).negotiate(
                ProtocolVersion::TLSv1_2,
                LeafRsaForm::RsaEncryption,
                offered,
            )
        };
        let offered = s(&[0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601]);
        let big = crate::test_util::rsa_test_key_a();
        let big = BoxedRsaPrivateKey::from_pkcs1_der(&big.to_pkcs1_der()).unwrap();
        assert_eq!(
            choose(&big, &offered),
            Some(SignatureScheme::RSA_PSS_RSAE_SHA256)
        );
        // 512 bits: too small for any PSS digest-length salt and for the
        // SHA-384/512 DigestInfo, but `rsa_pkcs1_sha256` fits (64 ≥ 62).
        let small = BoxedRsaPrivateKey::from_pkcs8_pem_with_policy(
            include_str!("../../../../straumr-crypto/testdata/rsa512_selfsigned_key.pem"),
            &straumr_crypto::rsa::RsaPolicy::LEGACY,
        )
        .unwrap();
        assert_eq!(
            choose(&small, &offered),
            Some(SignatureScheme::RSA_PKCS1_SHA256)
        );
        assert_eq!(choose(&small, &s(&[0x0804, 0x0601])), None);
        let small_cert = straumr_crypto::der::pem_decode(
            include_str!("../../../testdata/rsa512_selfsigned_cert.pem"),
            "CERTIFICATE",
        )
        .unwrap();
        let identity =
            crate::tls::Identity::new(alloc::vec![small_cert], SigningKey::Rsa(small.clone()));
        // The policy is not what stands in the way.
        let policy = SignaturePolicy::modern().with_min_rsa_bits(512);
        let identity = identity.unwrap();
        assert_eq!(identity.schemes(ProtocolVersion::TLSv1_3, &policy), []);
        assert_eq!(
            identity.schemes(ProtocolVersion::TLSv1_2, &policy),
            [SignatureScheme::RSA_PKCS1_SHA256]
        );
        let mut rng = crate::test_util::drbg(b"small-rsa", b"n");
        sign_rsa_tls12(&small, SignatureScheme::RSA_PKCS1_SHA256, b"x", &mut rng).unwrap();
        assert!(
            sign_rsa_tls12(&small, SignatureScheme::RSA_PSS_RSAE_SHA256, b"x", &mut rng).is_err()
        );
    }

    #[test]
    fn tls12_rsa_scheme_prefers_pss_then_pkcs1() {
        use straumr_crypto::keys::AnyPublicKey;
        let s = |v: &[u16]| v.iter().map(|&c| SignatureScheme(c)).collect::<Vec<_>>();
        let rsa = crate::test_util::rsa_test_key_a();
        let rsa = BoxedRsaPrivateKey::from_pkcs1_der(&rsa.to_pkcs1_der()).unwrap();
        let signing_key = SigningKey::Rsa(rsa.clone());
        let choose = |offered: &[SignatureScheme]| {
            signing_key.negotiate(
                ProtocolVersion::TLSv1_2,
                LeafRsaForm::RsaEncryption,
                offered,
            )
        };
        // Only PKCS#1 v1.5 offered (Mbed TLS's 1.2 client): PKCS#1 v1.5.
        assert_eq!(
            choose(&s(&[0x0403, 0x0401, 0x0501])),
            Some(SignatureScheme::RSA_PKCS1_SHA256)
        );
        assert_eq!(
            choose(&s(&[0x0501, 0x0601])),
            Some(SignatureScheme::RSA_PKCS1_SHA384)
        );
        // Both offered, in either order: RSA-PSS, the server's preference.
        assert_eq!(
            choose(&s(&[0x0401, 0x0806, 0x0804])),
            Some(SignatureScheme::RSA_PSS_RSAE_SHA256)
        );
        assert_eq!(
            choose(&s(&[0x0401, 0x0805])),
            Some(SignatureScheme::RSA_PSS_RSAE_SHA384)
        );
        // Neither (ECDSA / EdDSA only; `rsa_pss_pss_*` is not for an
        // `rsaEncryption` key): nothing.
        assert_eq!(choose(&s(&[0x0403, 0x0807, 0x0809])), None);
        assert_eq!(choose(&[]), None);

        let key = AnyPublicKey::Rsa(rsa.public_key().clone());
        let mut rng = crate::test_util::drbg(b"tls12-pkcs1", b"nonce");
        let msg = b"client_random || server_random || ServerECDHParams";
        let policy = SignaturePolicy::modern();
        for scheme in [
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PSS_RSAE_SHA256,
        ] {
            let sig = sign_rsa_tls12(&rsa, scheme, msg, &mut rng).unwrap();
            verify_signature(TLS12, SIGNED, scheme, &key, msg, &sig, &policy).unwrap();
            let det = sign_client_certificate_verify(
                &SigningKey::Rsa(rsa.clone()),
                scheme,
                msg,
                Some(SigningSeed(Box::new(Zeroizing::new([1; 32])))),
                crate::tls::ProtocolVersion::TLSv1_2,
            )
            .unwrap();
            verify_signature(TLS12, SIGNED, scheme, &key, msg, &det, &policy).unwrap();
            if scheme.is_rsa_pkcs1() {
                assert_eq!(det, sig);
            }
        }
        // `(sha512, rsa)` resolves in the 1.2 verifier, and the default
        // policy refuses it; one that admits it accepts the signature.
        let sig = sign_rsa_tls12(&rsa, SignatureScheme::RSA_PKCS1_SHA512, msg, &mut rng).unwrap();
        assert!(matches!(
            verify_signature(
                TLS12,
                SIGNED,
                SignatureScheme::RSA_PKCS1_SHA512,
                &key,
                msg,
                &sig,
                &policy
            ),
            Err(Error::DisallowedSignature {
                algorithm: crate::signature_registry::AlgorithmId::Pkcs1Sha512,
                ..
            })
        ));
        let with512 =
            SignaturePolicy::empty().permit(crate::signature_registry::AlgorithmId::Pkcs1Sha512);
        verify_signature(
            TLS12,
            SIGNED,
            SignatureScheme::RSA_PKCS1_SHA512,
            &key,
            msg,
            &sig,
            &with512,
        )
        .unwrap();
        // A PKCS#1 v1.5 signature presented under the PSS code point (and
        // the reverse) does not verify.
        let pkcs1 = sign_rsa_tls12(&rsa, SignatureScheme::RSA_PKCS1_SHA256, msg, &mut rng).unwrap();
        assert!(
            verify_signature(
                TLS12,
                SIGNED,
                SignatureScheme::RSA_PSS_RSAE_SHA256,
                &key,
                msg,
                &pkcs1,
                &policy
            )
            .is_err()
        );
    }

    /// What the verifiers refuse, and how: a scheme that does not fit the key is
    /// `SchemeKey`, and one that TLS 1.2 does not define or that has no verifier here
    /// (EdDSA) is `SchemeVersion`, whatever the key is; one that does not verify is
    /// `PeerSignatureInvalid` (RFC 5246 §7.2.2, RFC 8446 §4.4.3), of whatever kind the key
    /// is and also if it is malformed; one the policy strikes off is
    /// `DisallowedSignature`.
    #[test]
    fn verifiers_refuse_by_cause() {
        use straumr_crypto::{ec, mldsa, rsa};
        let policy = SignaturePolicy::modern();
        let msg = b"client_random || server_random || ServerECDHParams";
        let p384 = crate::test_util::p384_key(b"verifier-refusals");
        let key = AnyPublicKey::Ecdsa(p384.public_key());
        let good = SignatureScheme::ECDSA_SECP384R1_SHA384;
        let sig = p384.sign::<Sha384>(msg).unwrap().to_der();
        let rsa_key = crate::test_util::rsa_test_key_a();
        let rsa = AnyPublicKey::Rsa(rsa_key.public_key().clone());
        let mut rng = crate::test_util::drbg(b"verifier-refusals", b"nonce");
        let pss = SignatureScheme::RSA_PSS_RSAE_SHA256;
        let pss_sig = sign_rsa_pss(&rsa_key, pss, msg, &mut rng).unwrap();
        let ml = mldsa::PrivateKey::from_seed(mldsa::ParameterSet::MlDsa44, &[7; 32]);
        let ml_sig = ml.try_sign(&mut rng, msg).unwrap();
        let ml = AnyPublicKey::MlDsa(ml.public_key().clone());
        let with_ml =
            SignaturePolicy::modern().permit(crate::signature_registry::AlgorithmId::MlDsa44);

        for (what, version) in [("1.2", TLS12), ("1.3", TLS13)] {
            let verify =
                |scheme, key: &AnyPublicKey, message: &[u8], signature: &[u8], policy: &_| {
                    verify_signature(version, SIGNED, scheme, key, message, signature, policy)
                };
            verify(good, &key, msg, &sig, &policy).unwrap();
            let (misfit, unknown) = (
                ProtocolFault::SchemeKey(SIGNED),
                ProtocolFault::SchemeVersion(SIGNED),
            );
            let mldsa = if version == TLS13 { misfit } else { unknown };
            for (scheme, key, fault) in [
                (good, &rsa, misfit),
                (SignatureScheme::RSA_PSS_RSAE_SHA256, &key, misfit),
                (SignatureScheme::ED25519, &key, unknown),
                (SignatureScheme(0x0808), &key, unknown),
                (SignatureScheme::MLDSA44, &key, mldsa),
                (SignatureScheme::MLDSA65, &key, mldsa),
                (SignatureScheme::MLDSA87, &key, mldsa),
                (
                    SignatureScheme::ECDSA_BRAINPOOLP256R1TLS13_SHA256,
                    &key,
                    unknown,
                ),
                (SignatureScheme(0x0402), &key, unknown),
                (SignatureScheme(0xfe00), &key, unknown),
            ] {
                assert_eq!(
                    verify(scheme, key, msg, &sig, &policy),
                    Err(fault.into()),
                    "{what}: {scheme:?}"
                );
            }
            // Of each kind: one that is cut off, none at all, and that of another message.
            let mut kinds = Vec::from([
                (
                    good,
                    &key,
                    &sig[..],
                    X509Error::Ec(ec::Error::Der(straumr_crypto::der::Error::Truncated)),
                    X509Error::Ec(ec::Error::Verification),
                ),
                (
                    pss,
                    &rsa,
                    &pss_sig,
                    X509Error::Rsa(rsa::Error::InvalidLength),
                    X509Error::Rsa(rsa::Error::Verification),
                ),
            ]);
            if version == TLS13 {
                kinds.push((
                    SignatureScheme::MLDSA44,
                    &ml,
                    &ml_sig,
                    X509Error::MlDsa(mldsa::Error::MalformedSignature),
                    X509Error::MlDsa(mldsa::Error::Verification),
                ));
            }
            for (scheme, key, signature, malformed, wrong) in kinds {
                let judge = |message: &[u8], signature: &[u8]| {
                    verify(scheme, key, message, signature, &with_ml)
                };
                judge(msg, signature).unwrap();
                for (message, signature, cause) in [
                    (&msg[..], &signature[..signature.len() - 1], &malformed),
                    (msg, &[], &malformed),
                    (b"other", signature, &wrong),
                ] {
                    let error = judge(message, signature).unwrap_err();
                    assert_eq!(error, Error::PeerSignatureInvalid(*cause), "{what}");
                    assert_eq!(error.alert(), crate::tls::AlertDescription::DecryptError);
                    let source = core::error::Error::source(&error).unwrap();
                    let source = source.downcast_ref::<X509Error>().unwrap();
                    assert_eq!(source, cause);
                    assert!(core::error::Error::source(source).is_some());
                }
            }
            assert!(
                matches!(
                    verify(good, &key, msg, &sig, &SignaturePolicy::empty()),
                    Err(Error::DisallowedSignature { scheme, .. }) if scheme == good
                ),
                "{what}"
            );
        }
        assert!(key_fits_ecdhe_ecdsa(&key));
        assert!(!key_fits_ecdhe_ecdsa(&rsa));
    }
}
