//! What TLS adds to a platform's verdict: checks of the path it accepted. They
//! can only turn an accept into a refusal, which is final. No system calls, so
//! that all of it is tested on any host.
use super::{PlatformError, staples};
use crate::der::Reader;
use crate::ec::CurveId;
use crate::signature_registry::{SignaturePolicy, SignatureRefusal, Use, operation};
use crate::tls::{
    CertificateError, CertificateReason, Error, IssuerPolicy, PeerCertificates, VerifierError,
};
use crate::x509::{AnyPublicKey, SignatureAlgorithmIdentifier};
use alloc::vec::Vec;

/// Judges the path a platform accepted `peer` on, as
/// [`PathVerifier`](crate::tls::config::PathVerifier) gives it. A revocation comes
/// first, wherever in it, since it says more, and the rule for issuers last.
pub(crate) fn judge(
    peer: &PeerCertificates<'_>,
    path: &[Vec<Vec<u8>>],
    issuers: &IssuerPolicy,
) -> Result<(), VerifierError> {
    if path.is_empty() || path.iter().any(Vec::is_empty) {
        return Err(PlatformError::failed(
            "reading the path the system chose",
            None,
        ));
    }
    let time = peer.verification_time.ok_or(Error::NoVerificationTime)?;
    let revoked = path
        .iter()
        .find_map(|chain| staples::revocation(peer, chain, time));
    revoked
        .or_else(|| refused_algorithm(peer, path))
        .or_else(|| refused_issuer(peer, path, issuers))
        .map_or(Ok(()), |refusal| Err(refusal.into()))
}

/// The certificates of `path` that are authorities, each with the chain it is in.
///
/// Within a chain every certificate but the first issued the one before it. In the
/// first chain that one is `leaf`, the server's own, and is not judged. A later chain says
/// why the anchor of the one before it is trusted, by way of a certificate trust
/// list. Windows does not document what its first certificate did for that, so it
/// counts as an authority too.
fn authorities<'a>(
    leaf: &'a [u8],
    path: &'a [Vec<Vec<u8>>],
) -> impl Iterator<Item = (&'a [Vec<u8>], &'a [u8])> {
    path.iter().enumerate().flat_map(move |(index, chain)| {
        let own = index == 0 && chain.first().is_some_and(|first| first == leaf);
        let above = chain.iter().skip(usize::from(own));
        above.map(move |cert| (&chain[..], &cert[..]))
    })
}

/// The refusal over an algorithm or a key that no path may have, whoever is its
/// anchor and whatever the rule for P-256 says.
///
/// The system checked the signatures. Which algorithms it did that with is judged
/// here, by the policy for public servers. The key of the server is judged with its
/// handshake signature.
fn refused_algorithm(
    peer: &PeerCertificates<'_>,
    path: &[Vec<Vec<u8>>],
) -> Option<CertificateError> {
    let policy = SignaturePolicy::modern();
    let unfit = authorities(peer.chain().leaf(), path)
        .find(|(_, cert)| Parts::of(cert).and_then(|p| p.key(&policy)).is_none())
        .map(|(_, cert)| about(peer, CertificateReason::DisallowedKey, cert));
    unfit.or_else(|| {
        let mut pairs = path.iter().flat_map(|chain| chain.windows(2));
        pairs.find_map(|pair| {
            let reason = refused_signature(&pair[0], &pair[1], &policy)?;
            Some(about(peer, reason, &pair[0]))
        })
    })
}

/// Why the signature that `issuer` made on `cert` does not count. There is no
/// signature check behind this, so one that such a key cannot make at all is
/// refused here.
fn refused_signature(
    cert: &[u8],
    issuer: &[u8],
    policy: &SignaturePolicy,
) -> Option<CertificateReason> {
    let judged = || {
        let key = Parts::of(issuer)?.key(policy)?;
        let algorithm = Parts::of(cert)?.algorithm()?;
        let entry = key.signature_algorithm(&algorithm)?;
        if let AnyPublicKey::RsaPss(_, restriction) = &key
            && !algorithm
                .pss_params()
                .is_some_and(|params| restriction.permits_params(params))
        {
            return None;
        }
        let operation = operation(Use::Chain, entry.id(), &key)?;
        Some(policy.check(Use::Chain, operation, &key))
    };
    match judged() {
        Some(Ok(())) => None,
        Some(Err(SignatureRefusal::DisallowedKey)) => Some(CertificateReason::DisallowedKey),
        Some(Err(_)) => Some(CertificateReason::DisallowedAlgorithm),
        None => Some(CertificateReason::UnsupportedAlgorithm),
    }
}

/// The refusal over an issuer with a P-256 key. Each chain is judged below its own
/// anchor: what vouches for a private authority is not that authority.
fn refused_issuer(
    peer: &PeerCertificates<'_>,
    path: &[Vec<Vec<u8>>],
    issuers: &IssuerPolicy,
) -> Option<CertificateError> {
    let policy = SignaturePolicy::modern();
    authorities(peer.chain().leaf(), path)
        .find(|(chain, cert)| {
            let p256 = matches!(
                Parts::of(cert).and_then(|p| p.key(&policy)),
                Some(AnyPublicKey::Ecdsa(key)) if key.curve() == CurveId::P256
            );
            let anchor = chain.last().map(|der| crate::hash::sha256(der));
            p256 && !anchor.is_some_and(|sha256| issuers.permits_p256_below(&sha256))
        })
        .map(|(_, cert)| about(peer, CertificateReason::P256Issuer, cert))
}

fn about(peer: &PeerCertificates<'_>, reason: CertificateReason, cert: &[u8]) -> CertificateError {
    let refusal = CertificateError::new(reason);
    match staples::position(peer.chain().as_slice(), cert) {
        Some(position) => refusal.at(position),
        None => refusal,
    }
}

/// What decides about algorithms in a certificate. The rest is not read: whether this
/// crate would take it is no question here, since the platform did. These parts are read
/// as strictly as everywhere in this crate, so an RSA key without its NULL parameters or
/// a curve spelled out in full is refused.
struct Parts<'a> {
    /// As the signed part names it, and as the signature does.
    algorithms: [&'a [u8]; 2],
    spki: &'a [u8],
}

impl<'a> Parts<'a> {
    fn of(cert: &'a [u8]) -> Option<Self> {
        let read = || -> Result<Self, crate::der::Error> {
            let mut outer = Reader::new(cert).read_sequence()?;
            let mut fields = outer.read_sequence()?;
            // The version is left out in the first one, and then it is the serial.
            if fields.read_any()?.0 == VERSION {
                fields.read_element()?;
            }
            let inner = fields.read_element()?;
            for _issuer_validity_subject in 0..3 {
                fields.read_element()?;
            }
            Ok(Self {
                spki: fields.read_element()?,
                algorithms: [inner, outer.read_element()?],
            })
        };
        read().ok()
    }

    /// The key, if it may sign certificates by `policy`.
    fn key(&self, policy: &SignaturePolicy) -> Option<AnyPublicKey> {
        policy.key_from_spki(Use::Chain, self.spki).ok()
    }

    fn algorithm(&self) -> Option<SignatureAlgorithmIdentifier> {
        let [inner, outer] = self.algorithms;
        if inner != outer {
            return None;
        }
        SignatureAlgorithmIdentifier::from_der(outer).ok()
    }
}

/// `[0]`, constructed.
const VERSION: u8 = 0xa0;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der::{encode_bit_string, encode_sequence, oid_tlv};
    use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity, oid};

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
        use crate::hash::HashId;
        let policy = SignaturePolicy::modern();
        let p384 = crate::test_util::p384_key(b"path");
        let rsa = crate::test_util::rsa_test_key_a();
        let rsa = crate::rsa::BoxedRsaPrivateKey::from_pkcs1_der(&rsa.to_pkcs1_der()).unwrap();
        let certs = [
            CertSigner::Ecdsa(&p384),
            CertSigner::Rsa(&rsa),
            CertSigner::RsaPss(&rsa, HashId::Sha384),
        ]
        .map(|signer| cert(&signer));
        let judged = |child: &[u8], issuer: &[u8]| refused_signature(child, issuer, &policy);
        for child in &certs {
            assert_eq!(judged(child, child), None);
        }
        // Neither an RSA key nor one for PSS alone makes an ECDSA signature or that
        // of PKCS#1 respectively.
        let unknown = Some(CertificateReason::UnsupportedAlgorithm);
        assert_eq!(judged(&certs[0], &certs[1]), unknown);
        assert_eq!(judged(&certs[1], &certs[0]), unknown);
        assert_eq!(judged(&certs[1], &certs[2]), unknown);

        let named = |kind: &[u64]| crate::x509::algorithm_identifier(kind, false);
        let spki = Parts::of(&certs[0]).unwrap().spki;
        let good = named(oid::ECDSA_WITH_SHA256);
        for versioned in [false, true] {
            let old = bare(versioned, &good, &good, spki);
            assert_eq!(judged(&old, &old), None);
        }
        // SHA-1, one that nothing here knows, and two that contradict each other.
        let sha1 = crate::x509::algorithm_identifier(&[1, 2, 840, 113_549, 1, 1, 5], true);
        let child = bare(true, &sha1, &sha1, spki);
        let refused = Some(CertificateReason::DisallowedAlgorithm);
        assert_eq!(judged(&child, &certs[1]), refused);
        let ed25519 = named(oid::ID_ED25519);
        for (inner, outer) in [
            (&ed25519, &ed25519),
            (&good, &named(oid::ECDSA_WITH_SHA384)),
        ] {
            let child = bare(true, inner, outer, spki);
            assert_eq!(judged(&child, &certs[0]), unknown);
        }
        assert_eq!(judged(&[0x30, 0], &certs[0]), unknown);
    }

    #[test]
    fn a_key_that_is_not_permitted_by_name_is_none() {
        let policy = SignaturePolicy::modern();
        let key = crate::test_util::p384_key(b"path").public_key();
        let spki = AnyPublicKey::Ecdsa(key).to_spki_der();
        let mut fields = Reader::new(&spki).read_sequence().unwrap();
        fields.read_element().unwrap();
        let point = fields.read_element().unwrap();
        let signature = crate::x509::algorithm_identifier(oid::ECDSA_WITH_SHA256, false);
        let has_key = |algorithm: &[u8]| {
            let spki = encode_sequence(&[algorithm, point].concat());
            let cert = bare(true, &signature, &signature, &spki);
            Parts::of(&cert).unwrap().key(&policy).is_some()
        };
        let curve = |parameters: &[u8]| {
            encode_sequence(&[&oid_tlv(oid::EC_PUBLIC_KEY)[..], parameters].concat())
        };
        assert!(has_key(&curve(&oid_tlv(oid::SECP384R1))));
        for other in [
            oid::SECP256K1,
            oid::SM2_P256V1,
            oid::SECP224R1,
            oid::BRAINPOOL_P256R1,
            &[1, 2, 3, 4],
        ] {
            assert!(!has_key(&curve(&oid_tlv(other))), "{other:?}");
        }
        // Explicit parameters can spell out any curve.
        assert!(!has_key(&curve(&encode_sequence(&[2, 1, 1]))));
        for kind in [oid::ID_ED25519, oid::ID_ED448, oid::ID_ML_DSA_65] {
            assert!(!has_key(&encode_sequence(&oid_tlv(kind))), "{kind:?}");
        }
        assert!(Parts::of(&[0x30, 0]).is_none());
    }
}
