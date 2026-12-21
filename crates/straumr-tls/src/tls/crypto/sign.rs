//! TLS 1.2 and 1.3 handshake signatures.
//!
//! A `CertificateVerify` proves possession of the certified key by signing a
//! context-bound digest of the handshake transcript. The signature scheme is a
//! 16-bit `SignatureScheme` code (not an X.509 OID); dispatch goes through
//! [`crate::signature_registry`]: the scheme code picks a registry entry,
//! whose `verify(key, message, signature)` uses the parsed key and delegates
//! to the underlying primitive.

#[cfg(test)]
use crate::ec::CurveId;
use crate::hash::{HashId, Sha256, Sha384, Sha512};
use crate::rng::RngCore;
use crate::rsa::{BoxedRsaPrivateKey, Mgf1Scheme, Pkcs1Digest, PssSalt, PssSpec};
use crate::signature_registry::{
    SignatureAlgorithm, SignaturePolicy, find_by_id, find_by_tls_scheme,
};
use crate::tls::Error;
use crate::tls::codec::SignatureScheme;
use crate::tls::{ProtocolVersion, SigningKey};
use crate::x509::{AnyPublicKey, Certificate, Error as X509Error};
use crate::zeroize::Zeroizing;
use alloc::vec::Vec;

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

/// Signs `content` with RSASSA-PSS under `scheme`'s digest (any of the six
/// RSA-PSS schemes; the RSAE and PSS families differ only in the SPKI form
/// the peer requires, not in the signature). [`Error::UnsupportedKeyType`]
/// for a non-RSA-PSS scheme.
fn sign_rsa_pss<R: RngCore>(
    key: &BoxedRsaPrivateKey,
    scheme: SignatureScheme,
    content: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, Error> {
    let hash = rsa_pss_digest(scheme).ok_or(Error::UnsupportedKeyType)?;
    match hash {
        HashId::Sha256 => {
            PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest).sign(key, content, rng)
        }
        HashId::Sha384 => {
            PssSpec::<Mgf1Scheme<Sha384>>::new(PssSalt::Digest).sign(key, content, rng)
        }
        HashId::Sha512 => {
            PssSpec::<Mgf1Scheme<Sha512>>::new(PssSalt::Digest).sign(key, content, rng)
        }
    }
    .map_err(|error| match error {
        crate::rsa::Error::Entropy(error) => Error::Entropy(error),
        _ => Error::HandshakeFailure,
    })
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

/// RFC 8017 §§9.1.1, 9.2. PSS uses modBits - 1 and a digest-length salt.
/// PKCS#1 v1.5 needs the 19-byte DigestInfo prefix and 11 bytes of padding.
fn rsa_fits(bits: usize, scheme: SignatureScheme) -> bool {
    fn encoded_len<D: Pkcs1Digest>() -> usize {
        D::DIGEST_INFO_PREFIX.len() + D::OUTPUT_LEN
    }
    let digest_info_len = match scheme {
        SignatureScheme::RSA_PKCS1_SHA256 => encoded_len::<Sha256>(),
        SignatureScheme::RSA_PKCS1_SHA384 => encoded_len::<Sha384>(),
        SignatureScheme::RSA_PKCS1_SHA512 => encoded_len::<Sha512>(),
        _ => {
            return rsa_pss_digest(scheme)
                .is_some_and(|hash| (bits - 1).div_ceil(8) >= 2 * hash.output_len() + 2);
        }
    };
    bits.div_ceil(8) >= digest_info_len + 11
}

/// Signs `content` with an `rsaEncryption` RSA key for a TLS 1.2
/// handshake signature under `scheme` - one of the RSA-PSS schemes (see
/// [`sign_rsa_pss`]) or `rsa_pkcs1_sha{256,384,512}` (RSASSA-PKCS1-v1_5
/// with a DigestInfo over that hash, RFC 5246 §4.7). PKCS#1 v1.5 signatures
/// are deterministic; `rng` salts PSS and blinds the private operation of
/// both. [`Error::UnsupportedKeyType`] for a non-RSA scheme.
fn sign_rsa_tls12<R: RngCore>(
    key: &BoxedRsaPrivateKey,
    scheme: SignatureScheme,
    content: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, Error> {
    match scheme {
        SignatureScheme::RSA_PKCS1_SHA256 => key.sign_pkcs1v15_with_rng::<Sha256, _>(content, rng),
        SignatureScheme::RSA_PKCS1_SHA384 => key.sign_pkcs1v15_with_rng::<Sha384, _>(content, rng),
        SignatureScheme::RSA_PKCS1_SHA512 => key.sign_pkcs1v15_with_rng::<Sha512, _>(content, rng),
        _ => return sign_rsa_pss(key, scheme, content, rng),
    }
    .map_err(|error| match error {
        crate::rsa::Error::Entropy(error) => Error::Entropy(error),
        _ => Error::HandshakeFailure,
    })
}

/// The client borrows the configured entropy source only while creating
/// the connection. Reserve signing entropy only for a local RSA identity.
/// A version handoff transfers ownership and signing consumes it once.
pub(crate) struct SigningSeed(Zeroizing<[u8; 32]>);

impl SigningSeed {
    pub(crate) fn reserve(
        cert: Option<&crate::tls::opts::EngineIdentity>,
        rng: &mut impl RngCore,
    ) -> Result<Option<Self>, Error> {
        if !cert.is_some_and(|cert| matches!(cert.key, SigningKey::Rsa(_))) {
            return Ok(None);
        }
        let mut seed = Zeroizing::new([0; 32]);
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
    RsaPss(crate::x509::PssRestriction),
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
    match cert.subject_public_key_with_rsa_policy(&crate::rsa::RsaPolicy::LEGACY) {
        Ok(AnyPublicKey::Rsa(_)) => LeafRsaForm::RsaEncryption,
        Ok(AnyPublicKey::RsaPss(_, restriction)) => LeafRsaForm::RsaPss(restriction),
        _ => LeafRsaForm::Other,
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
            Self::Ecdsa(_) | Self::Ed25519(_) => LeafRsaForm::Other,
        }
    }

    /// Only the TLS 1.3 engines can suspend for a signature.
    pub(crate) fn supports_signing_version(&self, version: ProtocolVersion) -> bool {
        match version {
            ProtocolVersion::TLSv1_2 => !matches!(self, Self::External { .. }),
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
        use SignatureScheme as S;
        if !self.supports_signing_version(version) {
            return Vec::new();
        }
        match self {
            Self::Rsa(key) => {
                let bits = key.modulus().bit_len();
                let form = match leaf {
                    Some(LeafRsaForm::Other) => LeafRsaForm::RsaEncryption,
                    other => other.unwrap_or(LeafRsaForm::Other),
                };
                RSA_SCHEMES
                    .into_iter()
                    .filter(|&scheme| {
                        (version == ProtocolVersion::TLSv1_2 || !scheme.is_rsa_pkcs1())
                            && leaf_permits_scheme(form, scheme)
                            && rsa_fits(bits, scheme)
                    })
                    .collect()
            }
            Self::Ecdsa(key) => alloc::vec![crate::signature_registry::ecdsa_scheme(key.curve())],
            Self::Ed25519(_) => alloc::vec![S::ED25519],
            Self::External { schemes } => {
                let supported = crate::tls::codec::extension::offered_signature_schemes();
                schemes
                    .iter()
                    .copied()
                    .filter(|&s| {
                        supported.contains(&s)
                            && !s.is_rsa_pkcs1()
                            && leaf.is_none_or(|form| leaf_permits_scheme(form, s))
                    })
                    .collect()
            }
        }
    }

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
        rng: Option<&mut impl RngCore>,
    ) -> Result<Vec<u8>, Error> {
        if !self.schemes(version, None).contains(&scheme) {
            return Err(Error::UnsupportedSignatureScheme(scheme.0));
        }
        match self {
            Self::Rsa(key) => {
                let rng = rng.ok_or(Error::InappropriateState)?;
                if version == ProtocolVersion::TLSv1_2 {
                    sign_rsa_tls12(key, scheme, content, rng)
                } else {
                    sign_rsa_pss(key, scheme, content, rng)
                }
            }
            Self::Ecdsa(key) => {
                let sig = key
                    .sign_natural(content)
                    .map_err(|_| Error::HandshakeFailure)?;
                Ok(sig.to_der())
            }
            Self::Ed25519(key) => Ok(key.sign(content).to_bytes().to_vec()),
            Self::External { .. } => Err(Error::UnsupportedKeyType),
        }
    }
}

/// The `supported_signature_algorithms` a TLS 1.2 server lists in its
/// `CertificateRequest` (RFC 5246 §7.4.4): every TLS scheme of every
/// registry algorithm `policy` permits, in registry order, keeping only the
/// schemes TLS 1.2 defines ([`is_tls12_signature_scheme`]): the RFC 8734
/// Brainpool code points are TLS 1.3 only (§2: "MUST NOT be used in TLS
/// 1.2") and ML-DSA has no TLS 1.2 definition, while `ed25519` /
/// `ed448` are defined for both (RFC 8422 §5.1.3). The client's
/// `CertificateVerify` scheme is then checked against this list
/// (§7.4.8).
///
/// Only the whitelist is consulted: key sizes can only be judged against a
/// concrete key, which happens when the chain is verified.
pub(crate) fn tls12_certificate_request_schemes(policy: &SignaturePolicy) -> Vec<SignatureScheme> {
    let mut out: Vec<SignatureScheme> = Vec::new();
    for algo in crate::signature_registry::ALGORITHMS {
        if !policy.permits(crate::signature_registry::Use::Handshake, *algo, None) {
            continue;
        }
        for &s in algo.tls_schemes() {
            if is_tls12_signature_scheme(s) && !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}

/// Signs `content` with a client identity's in-process `key` under `scheme`,
/// for the client `CertificateVerify` of every engine: the context-bound
/// transcript hash of (D)TLS 1.3 (RFC 8446 §4.4.3), the raw handshake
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
    let mut rng = seed.map(|seed| {
        let mut context = b"TLS client CertificateVerify".to_vec();
        context.extend_from_slice(&version.as_u16().to_be_bytes());
        context.extend_from_slice(&scheme.0.to_be_bytes());
        crate::rng::HmacDrbg::<Sha256>::new(&seed.0[..], &[], &context)
    });
    key.sign(version, scheme, content, rng.as_mut())
}

/// Verifies a TLS 1.3 handshake signature of `message` under `key`, dispatching
/// through [`crate::signature_registry`] on `scheme`.
///
/// `policy` gates the scheme: a scheme not on its whitelist (even one in the
/// registry) is rejected with [`Error::BadCertificate`].
///
/// Returns [`Error::PeerMisbehaved`] if the scheme is unsupported by the
/// registry or does not match the key type - including the RFC 8446 §4.2.3
/// SPKI-form rule: `rsa_pss_rsae_*` only under a key certified as
/// `rsaEncryption`, `rsa_pss_pss_*` only under one certified as
/// `id-RSASSA-PSS` - [`Error::Decode`] if the signature wire format is
/// malformed, and [`Error::BadCertificate`] if the signature is otherwise
/// invalid (or policy-rejected).
pub(crate) fn verify_signature(
    scheme: SignatureScheme,
    key: &AnyPublicKey,
    message: &[u8],
    signature: &[u8],
    policy: &SignaturePolicy,
) -> Result<(), Error> {
    let algo = find_by_tls_scheme(scheme).ok_or(Error::PeerMisbehaved)?;
    verify_with(
        algo,
        scheme,
        key,
        message,
        signature,
        policy,
        Error::BadCertificate,
    )
}

/// Whether `scheme` is defined as a TLS 1.2 handshake signature, i.e. may
/// appear in a `ServerKeyExchange` or a `CertificateVerify` of that version:
///
/// * the RFC 5246 §7.4.1.4.1 `SignatureAndHashAlgorithm` pairs over RSA
///   PKCS#1 v1.5 (signature 1) and ECDSA (signature 3) with SHA-1 through
///   SHA-512 (hash 2..=6) - which of them is *accepted* is the
///   [`SignaturePolicy`]'s call;
/// * the six RSASSA-PSS schemes, which RFC 8446 §4.2.3 defines for TLS 1.2
///   as well;
/// * `ed25519` (0x0807) and `ed448` (0x0808): RFC 8422 §5.1.3 writes them as
///   the pairs (8, 7) and (8, 8), hash 8 being "Intrinsic".
///
/// Everything else is closed: the RFC 8734 Brainpool code points ("MUST NOT
/// be used in TLS 1.2", §2), ML-DSA (draft-ietf-tls-mldsa: TLS 1.3 only; a
/// peer that uses one in a TLS 1.2 `ServerKeyExchange` or
/// `CertificateVerify` is answered with `illegal_parameter`), and any code
/// point this crate does not know.
pub(crate) fn is_tls12_signature_scheme(scheme: SignatureScheme) -> bool {
    let [hash, signature] = scheme.0.to_be_bytes();
    match hash {
        2..=6 => matches!(signature, 1 | 3),
        8 => matches!(signature, 0x04..=0x0b),
        _ => false,
    }
}

/// The registry entry a TLS 1.2 handshake signature under `scheme` is
/// verified with, or `None` for a scheme that version does not define or the
/// registry cannot verify.
///
/// RFC 5246 §7.4.1.4.1: the two-byte scheme is a `SignatureAndHashAlgorithm`
/// pair, and for ECDSA the pair names a hash only - `(sha256, ecdsa)` is
/// valid under a P-384 key, which is what wolfSSL signs its
/// `ServerKeyExchange` with. TLS 1.3 gave the same code points curve-pinned
/// meanings (RFC 8446 §4.2.3, which also says a TLS 1.3 implementation
/// negotiating 1.2 "MUST behave in accordance with the requirements of
/// [RFC5246]"), so the ECDSA schemes go to the OID-keyed any-curve entries.
/// The EdDSA scheme means the same thing in both versions - PureEdDSA over
/// the signed bytes (RFC 8422 §5.10) - and so do the RSA ones; `ed448` has
/// no registry entry here, so it verifies nothing.
fn tls12_registry_entry(scheme: SignatureScheme) -> Option<&'static dyn SignatureAlgorithm> {
    if !is_tls12_signature_scheme(scheme) {
        return None;
    }
    match scheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256 => Some(find_by_id(
            crate::signature_registry::AlgorithmId::EcdsaSha256AnyCurve,
        )),
        SignatureScheme::ECDSA_SECP384R1_SHA384 => Some(find_by_id(
            crate::signature_registry::AlgorithmId::EcdsaSha384AnyCurve,
        )),
        SignatureScheme::ECDSA_SECP521R1_SHA512 => Some(find_by_id(
            crate::signature_registry::AlgorithmId::EcdsaSha512AnyCurve,
        )),
        // `(sha512, rsa)`: RFC 8446 left the TLS 1.3 registry entry without a
        // code point, but the RFC 5246 pair is valid in 1.2 (the policy
        // decides whether it is accepted).
        SignatureScheme::RSA_PKCS1_SHA512 => Some(find_by_id(
            crate::signature_registry::AlgorithmId::Pkcs1Sha512,
        )),
        _ => find_by_tls_scheme(scheme),
    }
}

/// [`verify_signature`] under TLS 1.2 rules: `scheme` must be one that
/// version defines ([`is_tls12_signature_scheme`]; anything else -
/// Brainpool-TLS-1.3, ML-DSA, unknown - is [`Error::PeerMisbehaved`], i.e.
/// `illegal_parameter`), the ECDSA schemes are hash/signature pairs valid
/// under any curve the policy's floor admits (see [`tls12_registry_entry`]),
/// and `ed25519` / `ed448` are PureEdDSA over `message` (RFC 8422 §5.4,
/// §5.8, §5.10).
///
/// A scheme that does not fit the key - an ECDSA code point over an Ed25519
/// key or the reverse (RFC 8422 §5.9: "Ed25519 ... keys MUST NOT be used
/// with ECDSA") - is [`Error::PeerMisbehaved`]; a signature that does not
/// verify is [`Error::DecryptError`] (RFC 5246 §7.2.2 `decrypt_error`:
/// "unable to correctly verify a signature"); a malformed one (wrong length
/// for EdDSA, bad DER for ECDSA) is [`Error::Decode`]; a scheme or key the
/// policy refuses is [`Error::BadCertificate`].
pub(crate) fn verify_signature_tls12(
    scheme: SignatureScheme,
    key: &AnyPublicKey,
    message: &[u8],
    signature: &[u8],
    policy: &SignaturePolicy,
) -> Result<(), Error> {
    let algo = tls12_registry_entry(scheme).ok_or(Error::PeerMisbehaved)?;
    verify_with(
        algo,
        scheme,
        key,
        message,
        signature,
        policy,
        Error::DecryptError,
    )
}

/// Whether a leaf key of this type can authenticate a TLS 1.2
/// `ECDHE_ECDSA` cipher suite: RFC 8422 §2.2 / §5.3 - "the certificate MUST
/// contain an ECDSA- or EdDSA-capable public key".
pub(crate) fn key_fits_ecdhe_ecdsa(key: &AnyPublicKey) -> bool {
    matches!(key, AnyPublicKey::Ecdsa(_) | AnyPublicKey::Ed25519(_))
}

fn verify_with(
    algo: &'static dyn SignatureAlgorithm,
    scheme: SignatureScheme,
    key: &AnyPublicKey,
    message: &[u8],
    signature: &[u8],
    policy: &SignaturePolicy,
    // What a signature that fails to verify is reported as: the versions
    // differ (see the callers).
    bad_signature: Error,
) -> Result<(), Error> {
    // The `rsa-pss-pss-*` registry entries accept both RSA SPKI forms (the
    // X.509 path needs the `rsaEncryption` one), so the TLS rule is applied
    // here, where the parsed key is at hand.
    let form_ok = if scheme.is_rsa_pss_rsae() {
        matches!(key, AnyPublicKey::Rsa(_))
    } else if scheme.is_rsa_pss_pss() {
        matches!(key, AnyPublicKey::RsaPss(..))
    } else {
        true
    };
    if !form_ok {
        return Err(Error::PeerMisbehaved);
    }
    if !policy.permits(crate::signature_registry::Use::Handshake, algo, Some(key)) {
        return Err(Error::BadCertificate);
    }
    match algo.verify(key, message, signature) {
        Ok(()) => Ok(()),
        // `UnsupportedAlgorithm` here means the SPKI's key type doesn't match
        // the scheme (e.g. an RSA key against `ecdsa_secp256r1_sha256`).
        Err(X509Error::UnsupportedAlgorithm) => Err(Error::PeerMisbehaved),
        Err(X509Error::Malformed | X509Error::Ec(crate::ec::Error::Malformed)) => {
            Err(Error::Decode)
        }
        Err(_) => Err(bad_signature),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::{Digest, Sha256};
    use crate::test_util::from_hex_vec;
    use crate::x509::Certificate;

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
        use crate::ec::{BoxedEcdsaPrivateKey, Ed25519PrivateKey};
        use crate::rng::HmacDrbg;
        use crate::rsa::BoxedRsaPrivateKey;
        use crate::x509::AnyPublicKey;

        let mut rng = HmacDrbg::<Sha256>::new(b"cv-all-keys", b"nonce", &[]);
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
                verify_signature_tls12(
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
                    SignatureScheme::ECDSA_SECP256R1_SHA256,
                    &key,
                    msg,
                    &sig,
                    &policy
                ),
                Err(Error::PeerMisbehaved)
            ));
            // The hash is still the scheme's: SHA-384 over the same bytes
            // does not verify as (sha256, ecdsa).
            let sig384 = p384.sign::<Sha384>(msg).unwrap().to_der();
            assert!(
                verify_signature_tls12(
                    SignatureScheme::ECDSA_SECP256R1_SHA256,
                    &key,
                    msg,
                    &sig384,
                    &policy
                )
                .is_err()
            );
        }
        let ed25519 = Ed25519PrivateKey::generate(&mut rng);

        let cases: Vec<(SigningKey, AnyPublicKey, SignatureScheme)> = alloc::vec![
            (
                SigningKey::Rsa(rsa.clone()),
                AnyPublicKey::Rsa(rsa.public_key()),
                SignatureScheme::RSA_PSS_RSAE_SHA256,
            ),
            // The same RSA key certified as `id-RSASSA-PSS` signs the
            // `rsa_pss_pss_*` family: unrestricted (SHA-256) and pinned to
            // SHA-384 / SHA-512 by the SPKI's RSASSA-PSS-params.
            (
                SigningKey::Rsa(rsa.clone()),
                AnyPublicKey::RsaPss(rsa.public_key(), crate::x509::PssRestriction::Unrestricted),
                SignatureScheme::RSA_PSS_PSS_SHA256,
            ),
            (
                SigningKey::Rsa(rsa.clone()),
                AnyPublicKey::RsaPss(
                    rsa.public_key(),
                    crate::x509::PssRestriction::for_hash(HashId::Sha384),
                ),
                SignatureScheme::RSA_PSS_PSS_SHA384,
            ),
            (
                SigningKey::Rsa(rsa.clone()),
                AnyPublicKey::RsaPss(
                    rsa.public_key(),
                    crate::x509::PssRestriction::for_hash(HashId::Sha512),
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
            (
                SigningKey::Ed25519(ed25519.clone()),
                AnyPublicKey::Ed25519(ed25519.public_key()),
                SignatureScheme::ED25519,
            ),
        ];

        let policy = SignaturePolicy::modern();
        for (key, pk, want_scheme) in &cases {
            let form = match pk {
                AnyPublicKey::RsaPss(_, restriction) => LeafRsaForm::RsaPss(*restriction),
                _ => LeafRsaForm::Other,
            };
            let version = ProtocolVersion::TLSv1_3;
            let scheme = key.schemes(version, Some(form))[0];
            assert_eq!(scheme, *want_scheme, "scheme for {want_scheme:?}");
            let sig = key.sign(version, scheme, &content, Some(&mut rng)).unwrap();
            let algo = find_by_tls_scheme(scheme).expect("scheme in registry");
            assert!(
                policy.permits(crate::signature_registry::Use::Handshake, algo, Some(pk)),
                "modern() must permit {}",
                algo.id()
            );
            verify_signature(scheme, pk, &content, &sig, &policy)
                .unwrap_or_else(|e| panic!("{}: {e:?}", algo.id()));
            // Wrong content: a bad signature, never a decode/misbehaviour error.
            let other = certificate_verify_content(false, &[0x5a; 32]);
            assert!(matches!(
                verify_signature(scheme, pk, &other, &sig, &policy),
                Err(Error::BadCertificate)
            ));
            // Every other case's key must be rejected as a key/scheme
            // mismatch, not verified. The one legitimate cross-match: the
            // RSA-PSS cases share one modulus, and an *unrestricted*
            // `id-RSASSA-PSS` key verifies any `rsa_pss_pss_*` digest.
            for (_, other_pk, other_scheme) in &cases {
                let unrestricted_pss = matches!(
                    other_pk,
                    AnyPublicKey::RsaPss(_, crate::x509::PssRestriction::Unrestricted)
                );
                if other_scheme != want_scheme && !(unrestricted_pss && scheme.is_rsa_pss_pss()) {
                    assert!(
                        verify_signature(scheme, other_pk, &content, &sig, &policy).is_err(),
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
    /// check is what separates them, as `PeerMisbehaved`.
    #[test]
    fn rsa_pss_scheme_families_are_tied_to_the_spki_form() {
        use crate::rng::HmacDrbg;
        use crate::rsa::BoxedRsaPrivateKey;
        use crate::x509::PssRestriction;

        let mut rng = HmacDrbg::<Sha256>::new(b"cv-pss-forms", b"nonce", &[]);
        let content = certificate_verify_content(true, &[0x5a; 32]);
        let rsa = crate::test_util::rsa_test_key_a();
        let rsa = BoxedRsaPrivateKey::from_pkcs1_der(&rsa.to_pkcs1_der()).unwrap();
        let policy = SignaturePolicy::modern();
        let rsae_key = AnyPublicKey::Rsa(rsa.public_key());
        let pss_any = AnyPublicKey::RsaPss(rsa.public_key(), PssRestriction::Unrestricted);
        let pss_for = |hash| AnyPublicKey::RsaPss(rsa.public_key(), PssRestriction::for_hash(hash));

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
            for s in [rsae, pss] {
                let algo = find_by_tls_scheme(s).unwrap();
                assert!(
                    policy.permits(
                        crate::signature_registry::Use::Handshake,
                        algo,
                        Some(&rsae_key)
                    ),
                    "{}",
                    algo.id()
                );
                assert!(
                    policy.permits(
                        crate::signature_registry::Use::Handshake,
                        algo,
                        Some(&pss_any)
                    ),
                    "{}",
                    algo.id()
                );
            }
            // One PSS signature serves both code points; the key form decides.
            let sig = sign_rsa_pss(&rsa, rsae, &content, &mut rng).unwrap();
            verify_signature(rsae, &rsae_key, &content, &sig, &policy).unwrap();
            verify_signature(pss, &pss_any, &content, &sig, &policy).unwrap();
            verify_signature(pss, &pss_for(hash), &content, &sig, &policy).unwrap();
            assert!(matches!(
                verify_signature(rsae, &pss_any, &content, &sig, &policy),
                Err(Error::PeerMisbehaved)
            ));
            assert!(matches!(
                verify_signature(rsae, &pss_for(hash), &content, &sig, &policy),
                Err(Error::PeerMisbehaved)
            ));
            assert!(matches!(
                verify_signature(pss, &rsae_key, &content, &sig, &policy),
                Err(Error::PeerMisbehaved)
            ));
            // A PSS key restricted to another digest refuses the scheme.
            let other = if hash == HashId::Sha256 {
                HashId::Sha384
            } else {
                HashId::Sha256
            };
            assert!(matches!(
                verify_signature(pss, &pss_for(other), &content, &sig, &policy),
                Err(Error::PeerMisbehaved)
            ));
            let key = SigningKey::Rsa(rsa.clone());
            let sign = |byte, msg: &[u8]| {
                sign_client_certificate_verify(
                    &key,
                    pss,
                    msg,
                    Some(SigningSeed(Zeroizing::new([byte; 32]))),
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
            verify_signature(pss, &pss_any, &content, &d1, &policy).unwrap();
            verify_signature(rsae, &rsae_key, &content, &d1, &policy).unwrap();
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
        use crate::rsa::BoxedRsaPrivateKey;
        use crate::x509::{CertSigner, DistinguishedName, PssRestriction, Time, Validity};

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
            &AnyPublicKey::RsaPss(rsa.public_key(), PssRestriction::Unrestricted),
            &validity,
            3,
            false,
            &[],
        )
        .unwrap()
        .to_der()
        .to_vec();
        let mut rng = crate::rng::HmacDrbg::<Sha256>::new(b"leaf-form-ec", b"nonce", &[]);
        let ec = crate::ec::BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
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
            SignatureScheme::ED25519,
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
                SignatureScheme::ED25519,
            ]
        );
        assert_eq!(
            permitted(LeafRsaForm::RsaPss(PssRestriction::Unrestricted)),
            [
                SignatureScheme::RSA_PSS_PSS_SHA256,
                SignatureScheme::RSA_PSS_PSS_SHA384,
                SignatureScheme::RSA_PSS_PSS_SHA512,
                SignatureScheme::ED25519,
            ]
        );
        assert_eq!(
            permitted(LeafRsaForm::RsaPss(PssRestriction::for_hash(
                HashId::Sha384
            ))),
            [
                SignatureScheme::RSA_PSS_PSS_SHA384,
                SignatureScheme::ED25519
            ]
        );
        assert_eq!(permitted(LeafRsaForm::Other), all);

        let mut params = crate::x509::PssParams::for_hash(HashId::Sha256);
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
                SignatureScheme::ED25519
            ]
        );
        assert_eq!(
            schemes_of(core::slice::from_ref(&rsae_leaf)),
            permitted(LeafRsaForm::RsaEncryption)
        );
        assert_eq!(schemes_of(core::slice::from_ref(&ec_leaf)), all);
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
        verify_signature(scheme, &key, &content, sig, &policy).unwrap();

        // A tampered transcript must not verify.
        let mut bad = content.clone();
        *bad.last_mut().unwrap() ^= 0x01;
        assert!(matches!(
            verify_signature(scheme, &key, &bad, sig, &policy),
            Err(Error::BadCertificate)
        ));

        // Wrong scheme for an RSA key (ECDSA) is a misbehavior, not a bad sig.
        assert!(matches!(
            verify_signature(
                SignatureScheme::ECDSA_SECP256R1_SHA256,
                &key,
                &content,
                sig,
                &policy,
            ),
            Err(Error::PeerMisbehaved)
        ));
    }

    /// The TLS 1.2 scheme set (`is_tls12_signature_scheme`): the RFC
    /// 5246 §7.4.1.4.1 RSA / ECDSA pairs, the RFC 8446 §4.2.3 RSA-PSS
    /// schemes, and RFC 8422 §5.1.3's `ed25519` / `ed448` - and nothing
    /// else: no RFC 8734 Brainpool (TLS 1.3 only), no ML-DSA (unspecified
    /// for 1.2), no DSA, no unknown code point.
    #[test]
    fn tls12_scheme_set_is_closed() {
        for s in [
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_SECP256R1_SHA256,
            SignatureScheme::ECDSA_SECP384R1_SHA384,
            SignatureScheme::ECDSA_SECP521R1_SHA512,
            SignatureScheme::RSA_PSS_RSAE_SHA256,
            SignatureScheme::RSA_PSS_RSAE_SHA384,
            SignatureScheme::RSA_PSS_RSAE_SHA512,
            SignatureScheme::RSA_PSS_PSS_SHA256,
            SignatureScheme::RSA_PSS_PSS_SHA384,
            SignatureScheme::RSA_PSS_PSS_SHA512,
            SignatureScheme::ED25519,
            SignatureScheme(0x0808),
            // (sha1, rsa), (sha1, ecdsa), (sha224, ecdsa): defined, if not
            // acceptable to the default policy.
            SignatureScheme(0x0201),
            SignatureScheme(0x0203),
            SignatureScheme(0x0303),
        ] {
            assert!(is_tls12_signature_scheme(s), "{s:?}");
        }
        for s in [
            SignatureScheme::ECDSA_BRAINPOOLP256R1TLS13_SHA256,
            SignatureScheme::ECDSA_BRAINPOOLP384R1TLS13_SHA384,
            SignatureScheme::ECDSA_BRAINPOOLP512R1TLS13_SHA512,
            SignatureScheme::MLDSA44,
            SignatureScheme::MLDSA65,
            SignatureScheme::MLDSA87,
            // dsa_sha256, (none, anonymous), (sha256, unassigned), hash 8
            // with a signature outside 4..=11, reserved / private use.
            SignatureScheme(0x0402),
            SignatureScheme(0x0000),
            SignatureScheme(0x0404),
            SignatureScheme(0x0803),
            SignatureScheme(0x080c),
            SignatureScheme(0xfe00),
            SignatureScheme(0xffff),
        ] {
            assert!(!is_tls12_signature_scheme(s), "{s:?}");
        }
        // What the 1.2 ClientHello offers is exactly the 1.3 offer's
        // TLS-1.2-defined subset, with EdDSA in it, followed by the RFC 5246
        // PKCS#1 v1.5 pairs the default policy admits.
        let tls12 = crate::tls::codec::extension::parse_signature_algorithms(
            &crate::tls::codec::extension::signature_algorithms_tls12().1,
        )
        .unwrap();
        let tls13 = crate::tls::codec::extension::offered_signature_schemes();
        let mut expected: Vec<SignatureScheme> = tls13
            .iter()
            .copied()
            .filter(|s| is_tls12_signature_scheme(*s))
            .collect();
        expected.push(SignatureScheme::RSA_PKCS1_SHA256);
        expected.push(SignatureScheme::RSA_PKCS1_SHA384);
        assert_eq!(tls12, expected);
        assert!(tls12.contains(&SignatureScheme::ED25519));
        assert!(!tls12.contains(&SignatureScheme(0x0808)));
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
            include_str!("../../../testdata/rsa512_selfsigned_key.pem"),
            &crate::rsa::RsaPolicy::LEGACY,
        )
        .unwrap();
        assert_eq!(
            choose(&small, &offered),
            Some(SignatureScheme::RSA_PKCS1_SHA256)
        );
        assert_eq!(choose(&small, &s(&[0x0804, 0x0601])), None);
        assert_eq!(
            crate::tls::Config::builder()
                .min_version(ProtocolVersion::TLSv1_3)
                .identity(Vec::new(), SigningKey::Rsa(small.clone()))
                .build()
                .err(),
            Some(crate::tls::ConfigError::NoSigningScheme)
        );
        let mut rng = crate::rng::HmacDrbg::<Sha256>::new(b"small-rsa", b"n", &[]);
        sign_rsa_tls12(&small, SignatureScheme::RSA_PKCS1_SHA256, b"x", &mut rng).unwrap();
        assert!(
            sign_rsa_tls12(&small, SignatureScheme::RSA_PSS_RSAE_SHA256, b"x", &mut rng).is_err()
        );
    }

    #[test]
    fn tls12_rsa_scheme_prefers_pss_then_pkcs1() {
        use crate::rng::HmacDrbg;
        use crate::x509::AnyPublicKey;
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

        let key = AnyPublicKey::Rsa(rsa.public_key());
        let mut rng = HmacDrbg::<Sha256>::new(b"tls12-pkcs1", b"nonce", &[]);
        let msg = b"client_random || server_random || ServerECDHParams";
        let policy = SignaturePolicy::modern();
        for scheme in [
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PSS_RSAE_SHA256,
        ] {
            let sig = sign_rsa_tls12(&rsa, scheme, msg, &mut rng).unwrap();
            verify_signature_tls12(scheme, &key, msg, &sig, &policy).unwrap();
            let det = sign_client_certificate_verify(
                &SigningKey::Rsa(rsa.clone()),
                scheme,
                msg,
                Some(SigningSeed(Zeroizing::new([1; 32]))),
                crate::tls::ProtocolVersion::TLSv1_2,
            )
            .unwrap();
            verify_signature_tls12(scheme, &key, msg, &det, &policy).unwrap();
            if scheme.is_rsa_pkcs1() {
                assert_eq!(det, sig);
            }
        }
        // `(sha512, rsa)` resolves in the 1.2 verifier, and the default
        // policy refuses it; one that admits it accepts the signature.
        let sig = sign_rsa_tls12(&rsa, SignatureScheme::RSA_PKCS1_SHA512, msg, &mut rng).unwrap();
        assert!(matches!(
            verify_signature_tls12(SignatureScheme::RSA_PKCS1_SHA512, &key, msg, &sig, &policy),
            Err(Error::BadCertificate)
        ));
        let with512 =
            SignaturePolicy::empty().permit(crate::signature_registry::AlgorithmId::Pkcs1Sha512);
        verify_signature_tls12(SignatureScheme::RSA_PKCS1_SHA512, &key, msg, &sig, &with512)
            .unwrap();
        // A PKCS#1 v1.5 signature presented under the PSS code point (and
        // the reverse) does not verify.
        let pkcs1 = sign_rsa_tls12(&rsa, SignatureScheme::RSA_PKCS1_SHA256, msg, &mut rng).unwrap();
        assert!(
            verify_signature_tls12(
                SignatureScheme::RSA_PSS_RSAE_SHA256,
                &key,
                msg,
                &pkcs1,
                &policy
            )
            .is_err()
        );
    }

    /// RFC 8422 §5.4 / §5.8 / §5.10 in the 1.2 verifier: `ed25519` is
    /// PureEdDSA over the signed bytes, the same signature TLS 1.3 verifies; a scheme that does
    /// not fit the key (RFC 8422 §5.9: EdDSA keys "MUST NOT be used with
    /// ECDSA", and the reverse) or that TLS 1.2 does not define (ML-DSA)
    /// is `PeerMisbehaved` (`illegal_parameter`); a signature of the wrong
    /// length is `Decode`; one that does not verify is `DecryptError` (RFC
    /// 5246 §7.2.2), where TLS 1.3 reports `BadCertificate`.
    #[test]
    fn tls12_verifier_dispatches_eddsa_and_refuses_the_rest() {
        use crate::ec::{BoxedEcdsaPrivateKey, Ed25519PrivateKey};
        use crate::rng::HmacDrbg;
        use crate::x509::AnyPublicKey;

        let mut rng = HmacDrbg::<Sha256>::new(b"tls12-eddsa", b"nonce", &[]);
        let policy = SignaturePolicy::modern();
        let msg = b"client_random || server_random || ServerECDHParams";
        let ed25519 = Ed25519PrivateKey::generate(&mut rng);
        let p256 = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let k25519 = AnyPublicKey::Ed25519(ed25519.public_key());
        let kp256 = AnyPublicKey::Ecdsa(p256.public_key());
        let s25519 = ed25519.sign(msg).to_bytes().to_vec();
        let sp256 = p256.sign::<Sha256>(msg).unwrap().to_der();

        // The happy paths, identical in both versions.
        {
            let (scheme, key, sig) = (SignatureScheme::ED25519, &k25519, &s25519);
            verify_signature_tls12(scheme, key, msg, sig, &policy).unwrap();
            verify_signature(scheme, key, msg, sig, &policy).unwrap();
        }

        // Scheme / key mismatches: an ECDSA code point over an EdDSA key
        // and the reverse, and RSA-PSS over an EdDSA key.
        for (scheme, key, sig) in [
            (SignatureScheme::ECDSA_SECP256R1_SHA256, &k25519, &s25519),
            (SignatureScheme::ED25519, &kp256, &sp256),
            (SignatureScheme::RSA_PSS_RSAE_SHA256, &k25519, &s25519),
        ] {
            assert!(
                matches!(
                    verify_signature_tls12(scheme, key, msg, sig, &policy),
                    Err(Error::PeerMisbehaved)
                ),
                "{scheme:?}"
            );
        }
        // Schemes TLS 1.2 does not define, whatever the key.
        for scheme in [
            SignatureScheme::MLDSA44,
            SignatureScheme::MLDSA65,
            SignatureScheme::MLDSA87,
            SignatureScheme::ECDSA_BRAINPOOLP256R1TLS13_SHA256,
            SignatureScheme(0x0402),
            SignatureScheme(0xfe00),
        ] {
            assert!(
                matches!(
                    verify_signature_tls12(scheme, &k25519, msg, &s25519, &policy),
                    Err(Error::PeerMisbehaved)
                ),
                "{scheme:?}"
            );
        }
        // Wrong length: `decode_error`.
        assert!(matches!(
            verify_signature_tls12(
                SignatureScheme::ED25519,
                &k25519,
                msg,
                &s25519[..63],
                &policy
            ),
            Err(Error::Decode)
        ));
        // A signature that does not verify: `decrypt_error` on 1.2,
        // `bad_certificate` on 1.3.
        let mut bad = s25519.clone();
        bad[40] ^= 1;
        assert!(matches!(
            verify_signature_tls12(SignatureScheme::ED25519, &k25519, msg, &bad, &policy),
            Err(Error::DecryptError)
        ));
        assert!(matches!(
            verify_signature(SignatureScheme::ED25519, &k25519, msg, &bad, &policy),
            Err(Error::BadCertificate)
        ));
        assert!(matches!(
            verify_signature_tls12(
                SignatureScheme::ED25519,
                &k25519,
                b"other",
                &s25519,
                &policy
            ),
            Err(Error::DecryptError)
        ));
        // The policy still gates EdDSA: with `ed25519` struck off, the
        // scheme is refused as `BadCertificate` (the registry never runs).
        let no_ed = SignaturePolicy::empty();
        assert!(matches!(
            verify_signature_tls12(SignatureScheme::ED25519, &k25519, msg, &s25519, &no_ed),
            Err(Error::BadCertificate)
        ));
        // RFC 8422 §2.2: EdDSA keys authenticate the `ECDHE_ECDSA` suites,
        // as ECDSA ones do; RSA keys do not.
        assert!(key_fits_ecdhe_ecdsa(&k25519));
        assert!(key_fits_ecdhe_ecdsa(&kp256));
        let rsa = crate::test_util::rsa_test_key_a();
        let rsa = BoxedRsaPrivateKey::from_pkcs1_der(&rsa.to_pkcs1_der()).unwrap();
        assert!(!key_fits_ecdhe_ecdsa(&AnyPublicKey::Rsa(rsa.public_key())));
    }
}
