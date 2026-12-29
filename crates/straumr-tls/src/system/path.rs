//! What TLS adds to a platform's verdict: checks of the path it accepted. They
//! can only turn an accept into a refusal, which is final. No system calls, so
//! that all of it is tested on any host.
use super::machine::{AcceptedPath, Server};
use super::{PlatformError, PlatformOperation, staples};
use crate::signature_registry::{SignaturePolicy, SignatureRefusal, Use, operation, resolve};
use crate::tls::pki::{TrustAnchor, is_p256, supplied_path};
use crate::tls::{CertificateError, CertificateReason, IssuerPolicy, PathLimit, VerifierError};
use crate::x509::extension::Extensions;
use crate::x509::extension::parse_key_usage;
use crate::x509::fault::ExtensionsField;
use crate::x509::limits::VERIFY_LIMITS;
use crate::x509::{KeyUsage, SerialNumber, SignatureAlgorithmIdentifier, oid};
use alloc::vec::Vec;
use straumr_crypto::der::{Reader, tag};
use straumr_crypto::keys::AnyPublicKey;
use straumr_diagnostics::TlsSystemVerdict;

/// Judges the path a platform accepted `server` on, as
/// [`PathVerifier`](super::machine::PathVerifier) gives it.
///
/// Below an anchor that the machine trusts by itself, only what this crate adds is checked.
/// Below one that the caller supplied it is all that the built-in verifier checks, on this
/// very path. A supplied root vouches for no more here than in a
/// [`RootCertStore`](crate::tls::RootCertStore), and what limits it sets itself is not left
/// to the platform. Of an anchor that issues, trustd reads neither the extended key usage
/// nor the limits on policies, going by the source that Apple published as
/// Security-61901.120.67. What Windows reads is not documented.
///
/// With a refusal goes word that the platform had accepted, and for whose trust. Whoever looks
/// into it would search the machine's settings otherwise.
pub(crate) fn judge(
    server: &Server<'_>,
    accepted: &AcceptedPath<'_>,
    issuers: &IssuerPolicy,
    policy: &SignaturePolicy,
) -> Result<(), VerifierError> {
    let (said, verdict) = match accepted {
        AcceptedPath::Machine(path) => (
            TlsSystemVerdict::Trusted,
            judge_machine(server, path, issuers, policy),
        ),
        AcceptedPath::Supplied { path, anchor } => (
            TlsSystemVerdict::ExtraRoot,
            judge_supplied(server, path, anchor, issuers, policy),
        ),
    };
    if matches!(verdict, Err(VerifierError::Refused(_))) {
        server.judgement().system(said);
    }
    verdict
}

/// The selected path has its own pool, including the anchors and any issuers
/// the system found elsewhere. All simple chains share the same allowance.
fn check_path_size<'a>(
    server: &Server<'_>,
    certificates: impl Iterator<Item = &'a Vec<u8>>,
) -> Result<(), CertificateError> {
    let mut bytes = 0;
    for (index, der) in certificates.enumerate() {
        if index >= VERIFY_LIMITS.certificates {
            return Err(CertificateError::new(CertificateReason::Limit(
                PathLimit::CertificateCount,
            )));
        }
        if der.len() > VERIFY_LIMITS.certificate_bytes {
            let reason = CertificateReason::Limit(PathLimit::CertificateBytes);
            return Err(about(server, reason, der));
        }
        bytes += der.len();
    }
    if bytes > VERIFY_LIMITS.chain_bytes {
        return Err(CertificateError::new(CertificateReason::Limit(
            PathLimit::ChainBytes,
        )));
    }
    Ok(())
}

fn judge_supplied(
    server: &Server<'_>,
    path: &[Vec<u8>],
    anchor: &TrustAnchor,
    issuers: &IssuerPolicy,
    policy: &SignaturePolicy,
) -> Result<(), VerifierError> {
    check_path_size(server, path.iter())?;
    if !leads_to(path, server.chain().leaf(), anchor) {
        return Err(PlatformError::failed(PlatformOperation::ReadPath, None));
    }
    Ok(supplied_path(server, path, anchor, issuers, policy)?)
}

/// Whether `path` is one from `leaf` to `anchor` at all, with no certificate on it twice.
/// If not, the platform has given something else than it says, and the server is not to blame.
fn leads_to(path: &[Vec<u8>], leaf: &[u8], anchor: &TrustAnchor) -> bool {
    let is_anchor = |cert: &Vec<u8>| straumr_crypto::hash::sha256(cert) == anchor.cert_sha256;
    path.first().is_some_and(|first| first == leaf)
        && path.last().is_some_and(is_anchor)
        && (1..path.len()).all(|i| !path[..i].contains(&path[i]))
}

/// Within the path limits a revocation comes first, wherever in the path,
/// since it says more, and the rule for issuers last.
fn judge_machine(
    server: &Server<'_>,
    path: &[Vec<Vec<u8>>],
    issuers: &IssuerPolicy,
    policy: &SignaturePolicy,
) -> Result<(), VerifierError> {
    let begins = path.first().and_then(|chain| chain.first());
    if begins.is_none_or(|leaf| leaf != server.chain().leaf()) || path.iter().any(Vec::is_empty) {
        return Err(PlatformError::failed(PlatformOperation::ReadPath, None));
    }
    check_path_size(server, path.iter().flatten())?;
    staples::refusal(server, path, policy)
        .or_else(|| refused_path(server, path, issuers, policy))
        .map_or(Ok(()), |refusal| Err(refusal.into()))
}

/// Keep the first refusal of each kind so a later bad key still takes
/// precedence over a bad signature, and either over an issuer restriction.
fn refused_path(
    server: &Server<'_>,
    path: &[Vec<Vec<u8>>],
    issuers: &IssuerPolicy,
    policy: &SignaturePolicy,
) -> Option<CertificateError> {
    let mut signature = None;
    let mut issuer = None;
    for (index, chain) in path.iter().enumerate() {
        let anchor = chain.last()?;
        let mut child = None;
        for cert in chain {
            let parts = Parts::of(cert);
            // Only the peer's own leaf is exempt. A Windows trust list's
            // first certificate counts as an authority too.
            let own = index == 0 && child.is_none() && cert.as_slice() == server.chain().leaf();
            if !own {
                let Some(key) = parts.as_ref().and_then(|p| p.key(policy)) else {
                    return Some(about(server, CertificateReason::DisallowedKey, cert));
                };
                if issuer.is_none()
                    && is_p256(&key)
                    && !issuers.permits_p256_below(&straumr_crypto::hash::sha256(anchor))
                {
                    issuer = Some(about(server, CertificateReason::P256Issuer, cert));
                }
                if signature.is_none()
                    && let Some((der, algorithm)) = child
                    && let Some(reason) = refused_signature(algorithm, &key, policy)
                {
                    signature = Some(about(server, reason, der));
                }
            }
            child = Some((cert.as_slice(), parts.and_then(|p| p.algorithm())));
        }
    }
    signature.or(issuer)
}

/// Why a signature under this issuer key does not count. There is no
/// signature check behind this, so one that such a key cannot make at all is
/// refused here.
fn refused_signature(
    algorithm: Option<SignatureAlgorithmIdentifier<'_>>,
    key: &AnyPublicKey,
    policy: &SignaturePolicy,
) -> Option<CertificateReason> {
    let judged = || {
        let algorithm = algorithm?;
        let entry = resolve(key, &algorithm)?;
        let permitted = match key {
            AnyPublicKey::RsaPss(_, restriction) => algorithm
                .pss_params()
                .is_some_and(|params| restriction.permits_params(params)),
            // These carry no restriction of their own.
            AnyPublicKey::Rsa(_)
            | AnyPublicKey::Ecdsa(_)
            | AnyPublicKey::X25519(_)
            | AnyPublicKey::MlDsa(_) => true,
        };
        if !permitted {
            return None;
        }
        let operation = operation(Use::Chain, entry, key)?;
        Some(policy.check(Use::Chain, operation, key))
    };
    match judged() {
        Some(Ok(())) => None,
        Some(Err(SignatureRefusal::DisallowedKey)) => Some(CertificateReason::DisallowedKey),
        Some(Err(_)) => Some(CertificateReason::DisallowedAlgorithm),
        None => Some(CertificateReason::UnsupportedAlgorithm),
    }
}

fn about(server: &Server<'_>, reason: CertificateReason, cert: &[u8]) -> CertificateError {
    let refusal = CertificateError::new(reason);
    match staples::position(server.chain().as_slice(), cert) {
        Some(position) => refusal.at(position),
        None => refusal,
    }
}

/// What decides about algorithms in a certificate below an anchor of the machine. The rest
/// is not read: whether this crate would take it is no question here, since the platform
/// did. These parts are read as strictly as everywhere in this crate, so an RSA key without
/// its NULL parameters or a curve spelled out in full is refused.
///
/// The elements are only found here. Whoever needs one reads it, and a fault in it is nobody
/// else's: with a serial number that is odd an issuer still has its key.
pub(super) struct Parts<'a> {
    serial: &'a [u8],
    /// As the signed part names it, and as the signature does.
    algorithms: [&'a [u8]; 2],
    /// This and the next two as encoded.
    pub(super) issuer: &'a [u8],
    pub(super) subject: &'a [u8],
    pub(super) spki: &'a [u8],
    /// What comes after the key.
    rest: Reader<'a>,
}

impl<'a> Parts<'a> {
    pub(super) fn of(cert: &'a [u8]) -> Option<Self> {
        let read = || -> Result<Self, straumr_crypto::der::Error> {
            let mut outer = Reader::new(cert).read_sequence()?;
            let mut fields = outer.read_sequence()?;
            // The version is left out in the first one.
            if fields.peek_tag() == Some(tag::context(0)) {
                fields.read_element()?;
            }
            let serial = fields.read_element()?;
            let inner = fields.read_element()?;
            let issuer = fields.read_element()?;
            let _validity = fields.read_element()?;
            Ok(Self {
                serial,
                algorithms: [inner, outer.read_element()?],
                issuer,
                subject: fields.read_element()?,
                spki: fields.read_element()?,
                rest: fields,
            })
        };
        read().ok()
    }

    /// Of any length, as in an OCSP response, but not negative.
    pub(super) fn serial(&self) -> Option<SerialNumber> {
        SerialNumber::read(&mut Reader::new(self.serial)).ok()
    }

    /// The key usage, as far as it matters whether `key`, its own, may sign a response or a
    /// certificate for a responder. That is for ML-DSA, whose standard for certificates has rules
    /// for it, and for the rest the platform has seen to it. `None` if it cannot be told.
    pub(super) fn usage_for(&self, key: &AnyPublicKey) -> Option<KeyUsage> {
        match key {
            AnyPublicKey::MlDsa(_) => self.usage(),
            AnyPublicKey::Rsa(_)
            | AnyPublicKey::RsaPss(..)
            | AnyPublicKey::Ecdsa(_)
            | AnyPublicKey::X25519(_) => Some(KeyUsage::Absent),
        }
    }

    fn usage(&self) -> Option<KeyUsage> {
        let mut rest = self.rest.clone();
        for unique_id in [tag::context_primitive(1), tag::context_primitive(2)] {
            if rest.peek_tag() == Some(unique_id) {
                rest.read_element().ok()?;
            }
        }
        let extensions = Extensions::read_last_field(ExtensionsField::Certificate, rest, 3).ok()?;
        match extensions.get(oid::KEY_USAGE) {
            Some(usage) => parse_key_usage(usage.value).ok(),
            None => Some(KeyUsage::Absent),
        }
    }

    /// The key, if it may sign certificates by `policy`.
    pub(super) fn key(&self, policy: &SignaturePolicy) -> Option<AnyPublicKey> {
        policy.key_from_spki(Use::Chain, self.spki).ok()
    }

    fn algorithm(&self) -> Option<SignatureAlgorithmIdentifier<'a>> {
        let [inner, outer] = self.algorithms;
        if inner != outer {
            return None;
        }
        SignatureAlgorithmIdentifier::from_der(outer).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
    use straumr_crypto::algorithm_oid;
    use straumr_crypto::der::{Oid, encode_bit_string, encode_oid, encode_sequence};

    fn cert(signer: &CertSigner<'_>) -> Vec<u8> {
        let name = DistinguishedName::common_name("path");
        let validity = Validity::new(Time::from_unix(0), Time::from_unix(9));
        let cert = Certificate::self_signed_general(signer, &name, &validity, 1, true, &[]);
        cert.unwrap().to_der().to_vec()
    }

    /// A certificate as far as it is read here, of version 1 or 3.
    fn bare(versioned: bool, inner: &[u8], outer: &[u8], spki: &[u8]) -> Vec<u8> {
        let empty: &[u8] = &[0x30, 0];
        let odd_name = encode_sequence(&[0x31, 2, 3, 0]);
        let version: &[u8] = if versioned { &[0xa0, 3, 2, 1, 2] } else { &[] };
        let serial: &[u8] = &[2, 1, 1];
        let tbs = [version, serial, inner, &odd_name, empty, &odd_name, spki].concat();
        encode_sequence(&[&encode_sequence(&tbs)[..], outer, &encode_bit_string(&[0])].concat())
    }

    /// Only what decides about the algorithms is read, whatever is around it.
    #[test]
    fn the_operation_is_worked_out_from_the_real_key() {
        use straumr_crypto::hash::HashId;
        let policy = SignaturePolicy::modern();
        let p384 = crate::test_util::p384_key(b"path");
        let rsa = crate::test_util::rsa_test_key_a();
        let certs = [
            CertSigner::Ecdsa(&p384),
            CertSigner::Rsa(&rsa),
            CertSigner::RsaPss(&rsa, HashId::Sha384),
        ]
        .map(|signer| cert(&signer));
        let judged = |child: &[u8], issuer: &[u8]| {
            let key = Parts::of(issuer).unwrap().key(&policy).unwrap();
            refused_signature(Parts::of(child).and_then(|p| p.algorithm()), &key, &policy)
        };
        for child in &certs {
            assert_eq!(judged(child, child), None);
        }
        // Neither an RSA key nor one for PSS alone makes an ECDSA signature or that
        // of PKCS#1 respectively.
        let unknown = Some(CertificateReason::UnsupportedAlgorithm);
        assert_eq!(judged(&certs[0], &certs[1]), unknown);
        assert_eq!(judged(&certs[1], &certs[0]), unknown);
        assert_eq!(judged(&certs[1], &certs[2]), unknown);

        let named = |kind: Oid<'_>| straumr_crypto::der::algorithm_identifier(kind, false);
        let spki = Parts::of(&certs[0]).unwrap().spki;
        let good = named(algorithm_oid::ECDSA_WITH_SHA256);
        for versioned in [false, true] {
            let old = bare(versioned, &good, &good, spki);
            assert_eq!(judged(&old, &old), None);
        }
        // SHA-1, one that nothing here knows, and two that contradict each other.
        let sha1 = straumr_crypto::der::algorithm_identifier(
            straumr_crypto::oid!(1, 2, 840, 113_549, 1, 1, 5),
            true,
        );
        let child = bare(true, &sha1, &sha1, spki);
        let refused = Some(CertificateReason::DisallowedAlgorithm);
        assert_eq!(judged(&child, &certs[1]), refused);
        let ed25519 = named(algorithm_oid::ID_ED25519);
        for (inner, outer) in [
            (&ed25519, &ed25519),
            (&good, &named(algorithm_oid::ECDSA_WITH_SHA384)),
        ] {
            let child = bare(true, inner, outer, spki);
            assert_eq!(judged(&child, &certs[0]), unknown);
        }
        assert_eq!(judged(&[0x30, 0], &certs[0]), unknown);
    }

    /// A key for PSS alone needs parameters to compare with its own here, and the SHAKE
    /// identifiers have none. The verifier of this crate takes them under such a key.
    #[test]
    fn shake_signatures_count_under_a_plain_rsa_key_alone() {
        use crate::signature_registry::AlgorithmId;
        use straumr_crypto::keys::PssRestriction;
        let policy = SignaturePolicy::modern()
            .permit(AlgorithmId::PssShake128)
            .permit(AlgorithmId::PssShake256);
        let key = crate::test_util::rsa_test_key_a().public_key().clone();
        let plain = AnyPublicKey::Rsa(key.clone());
        let pss = AnyPublicKey::RsaPss(key, PssRestriction::Unrestricted);
        for shake in [
            algorithm_oid::ID_RSASSA_PSS_SHAKE128,
            algorithm_oid::ID_RSASSA_PSS_SHAKE256,
        ] {
            let algorithm = SignatureAlgorithmIdentifier::from_oid(shake);
            assert_eq!(policy.check_chain_signature(&pss, &algorithm), Ok(()));
            assert_eq!(refused_signature(Some(algorithm), &plain, &policy), None);
            assert_eq!(
                refused_signature(Some(algorithm), &pss, &policy),
                Some(CertificateReason::UnsupportedAlgorithm)
            );
        }
    }

    #[test]
    fn a_key_that_is_not_permitted_by_name_is_none() {
        let policy = SignaturePolicy::modern();
        let key = crate::test_util::p384_key(b"path").public_key();
        let spki = AnyPublicKey::Ecdsa(key).to_spki_der();
        let mut fields = Reader::new(&spki).read_sequence().unwrap();
        fields.read_element().unwrap();
        let point = fields.read_element().unwrap();
        let signature =
            straumr_crypto::der::algorithm_identifier(algorithm_oid::ECDSA_WITH_SHA256, false);
        let has_key = |algorithm: &[u8]| {
            let spki = encode_sequence(&[algorithm, point].concat());
            let cert = bare(true, &signature, &signature, &spki);
            Parts::of(&cert).unwrap().key(&policy).is_some()
        };
        let curve = |parameters: &[u8]| {
            encode_sequence(&[&encode_oid(algorithm_oid::EC_PUBLIC_KEY)[..], parameters].concat())
        };
        assert!(has_key(&curve(&encode_oid(algorithm_oid::SECP384R1))));
        for other in [
            oid::SECP256K1,
            oid::SM2_P256V1,
            oid::SECP224R1,
            oid::BRAINPOOL_P256R1,
            straumr_crypto::oid!(1, 2, 3, 4),
        ] {
            assert!(!has_key(&curve(&encode_oid(other))), "{other:?}");
        }
        // Explicit parameters can spell out any curve.
        assert!(!has_key(&curve(&encode_sequence(&[2, 1, 1]))));
        for kind in [
            algorithm_oid::ID_ED25519,
            oid::ID_ED448,
            algorithm_oid::ID_ML_DSA_65,
        ] {
            assert!(!has_key(&encode_sequence(&encode_oid(kind))), "{kind:?}");
        }
        assert!(Parts::of(&[0x30, 0]).is_none());
    }
}
