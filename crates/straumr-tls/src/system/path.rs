//! What TLS adds to a platform's verdict: checks of the path it accepted. They
//! can only turn an accept into a refusal, which is final. No system calls, so
//! that all of it is tested on any host.
use super::machine::{PlatformPath, Server};
use super::{PlatformError, staples};
use crate::signature_registry::{SignaturePolicy, SignatureRefusal};
use crate::tls::pki::Collection;
use crate::tls::pki::{TrustAnchor, supplied_path};
use crate::tls::{CertificateError, CertificateReason, IssuerPolicy, VerifierError};
use crate::x509::SignatureAlgorithmIdentifier;
#[cfg(test)]
use crate::x509::oid;
use crate::x509::partial::Parts;
use alloc::vec::Vec;
#[cfg(test)]
use straumr_crypto::der::Reader;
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
pub(super) fn judge(
    server: &Server<'_>,
    accepted: &PlatformPath<'_>,
    leaf: crate::tls::pki::JudgedLeaf<'_>,
    rules: &crate::tls::pki::ChainRules,
) -> Result<(), VerifierError> {
    let (said, verdict) = match accepted {
        PlatformPath::Machine(path) => (
            TlsSystemVerdict::Trusted,
            judge_machine(server, path, rules.issuers(), rules.signatures()),
        ),
        PlatformPath::Supplied { path, anchor } => (
            TlsSystemVerdict::ExtraRoot,
            judge_supplied(server, path, anchor, leaf, rules),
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
    certificates: impl Iterator<Item = &'a Vec<u8>> + Clone,
) -> Result<(), CertificateError> {
    let mut meter = Collection::default();
    meter
        .room(certificates.clone().count())
        .map_err(CertificateError::from)?;
    for der in certificates {
        meter
            .charge(der.len(), || server.sent.first_sent(der))
            .map_err(CertificateError::from)?;
    }
    Ok(())
}

fn judge_supplied(
    server: &Server<'_>,
    path: &[Vec<u8>],
    anchor: &TrustAnchor,
    leaf: crate::tls::pki::JudgedLeaf<'_>,
    rules: &crate::tls::pki::ChainRules,
) -> Result<(), VerifierError> {
    let chosen = server
        .sent
        .supplied(path, anchor)
        .map_err(CertificateError::from)?
        .ok_or_else(|| VerifierError::from(PlatformError::Answer(crate::PlatformAnswer::Path)))?;
    Ok(supplied_path(
        chosen,
        leaf,
        server.time().instant(),
        server.judgement(),
        rules,
    )?)
}

#[derive(Clone, Copy)]
pub(super) struct MachinePath<'a>(&'a [Vec<Vec<u8>>]);

impl<'a> MachinePath<'a> {
    pub(super) fn new(
        server: &Server<'_>,
        path: &'a [Vec<Vec<u8>>],
    ) -> Result<Self, VerifierError> {
        let begins = path.first().and_then(|chain| chain.first());
        if begins.is_none_or(|leaf| leaf != server.chain().leaf()) || path.iter().any(Vec::is_empty)
        {
            return Err(VerifierError::from(PlatformError::Answer(
                crate::PlatformAnswer::Path,
            )));
        }
        check_path_size(server, path.iter().flatten())?;
        Ok(Self(path))
    }
    pub(super) fn pairs(self) -> impl Iterator<Item = &'a [Vec<u8>]> {
        self.0.iter().flat_map(|chain| chain.windows(2))
    }
    fn chains(self) -> impl Iterator<Item = (&'a [Vec<u8>], &'a [u8])> {
        self.0.iter().map(|chain| {
            (
                chain.as_slice(),
                chain.last().expect("checked chain").as_slice(),
            )
        })
    }
}
/// Within the path limits a revocation comes first, wherever in the path,
/// since it says more, and the rule for issuers last.
fn judge_machine(
    server: &Server<'_>,
    path: &[Vec<Vec<u8>>],
    issuers: &IssuerPolicy,
    policy: &SignaturePolicy,
) -> Result<(), VerifierError> {
    let path = MachinePath::new(server, path)?;
    staples::refusal(server, path, policy)
        .or_else(|| refused_path(server, path, issuers, policy))
        .map_or(Ok(()), |refusal| Err(refusal.into()))
}

/// Keep the first refusal of each kind so a later bad key still takes
/// precedence over a bad signature, and either over an issuer restriction.
fn refused_path(
    server: &Server<'_>,
    path: MachinePath<'_>,
    issuers: &IssuerPolicy,
    policy: &SignaturePolicy,
) -> Option<CertificateError> {
    let mut signature = None;
    let mut issuer = None;
    for (index, (chain, anchor)) in path.chains().enumerate() {
        let bound = issuers.rule(Some(&crate::CertSha256::of_der(anchor)));
        let mut child = None;
        for (position, cert) in chain.iter().enumerate() {
            let parts = Parts::of(cert);
            // Only the peer's own leaf is exempt. A Windows trust list's
            // first certificate counts as an authority too.
            if index != 0 || position != 0 {
                // Hold a peer-supplied intermediate on the chosen path to
                // peer admission. The platform can also supply certificates
                // from its own stores, including the anchor itself.
                // The first certificate of a simple chain issues no certificate
                // in that chain, even when its key must pass issuer policy.
                let key = if position != 0
                    && position + 1 < chain.len()
                    && server.sent.first_sent(cert).is_some()
                {
                    match crate::tls::pki::decode_peer(
                        cert,
                        crate::x509::cert::PeerRole::Intermediate(
                            policy,
                            crate::x509::cert::ValidityCheck::Platform,
                        ),
                    ) {
                        Ok(parsed) => parsed.key,
                        Err(reason) => return Some(about(server, reason, cert)),
                    }
                } else if let Some(key) = parts.as_ref().and_then(|p| p.key(policy)) {
                    key
                } else {
                    return Some(about(server, CertificateReason::DisallowedKey, cert));
                };
                if issuer.is_none() && bound.refuses(&key) {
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
    let Some(algorithm) = algorithm else {
        return Some(CertificateReason::UnsupportedAlgorithm);
    };
    match policy.check_verified_link(key, &algorithm) {
        Ok(()) => None,
        Err(SignatureRefusal::Mismatch) => Some(CertificateReason::InvalidSignature(Some(
            crate::x509::Error::KeyMismatch,
        ))),
        Err(SignatureRefusal::DisallowedKey) => Some(CertificateReason::DisallowedKey),
        Err(SignatureRefusal::DisallowedAlgorithm) => Some(CertificateReason::DisallowedAlgorithm),
        Err(SignatureRefusal::UnsupportedAlgorithm) => {
            Some(CertificateReason::UnsupportedAlgorithm)
        }
    }
}

fn about(server: &Server<'_>, reason: CertificateReason, cert: &[u8]) -> CertificateError {
    let refusal = CertificateError::new(reason);
    match server.sent.first_sent(cert) {
        Some(position) => refusal.at(position),
        None => refusal,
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
        let validity = Validity::new(Time::from_unix(0), Time::from_unix(9)).unwrap();
        let cert = Certificate::self_signed_general(
            signer,
            &name,
            &validity,
            1,
            crate::x509::DeclaredRole::Ca { path_len: None },
            &[],
        );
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
        let mismatch = Some(CertificateReason::InvalidSignature(Some(
            crate::x509::Error::KeyMismatch,
        )));
        let unknown = Some(CertificateReason::UnsupportedAlgorithm);
        assert_eq!(judged(&certs[0], &certs[1]), mismatch);
        assert_eq!(judged(&certs[1], &certs[0]), mismatch);
        assert_eq!(judged(&certs[1], &certs[2]), mismatch);

        let named = |kind: Oid<'_>| {
            straumr_crypto::der::algorithm_identifier(kind, straumr_crypto::der::Parameters::Absent)
        };
        let spki = Parts::of(&certs[0]).unwrap().spki;
        let good = named(algorithm_oid::ECDSA_WITH_SHA256);
        for versioned in [false, true] {
            let old = bare(versioned, &good, &good, spki);
            assert_eq!(judged(&old, &old), None);
        }
        // SHA-1, one that nothing here knows, and two that contradict each other.
        let sha1 = straumr_crypto::der::algorithm_identifier(
            straumr_crypto::oid!(1, 2, 840, 113_549, 1, 1, 5),
            straumr_crypto::der::Parameters::Null,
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
            let algorithm = SignatureAlgorithmIdentifier::from_oid(shake).unwrap();
            assert_eq!(
                policy.check_chain_signature(&pss, &algorithm).map(|_| ()),
                Ok(())
            );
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
        fields.read_element().unwrap().encoded();
        let point = fields.read_element().unwrap().encoded();
        let signature = straumr_crypto::der::algorithm_identifier(
            algorithm_oid::ECDSA_WITH_SHA256,
            straumr_crypto::der::Parameters::Absent,
        );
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
