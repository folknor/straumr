//! What TLS adds to a platform's verdict: checks of the path it accepted. They
//! can only turn an accept into a refusal, which is final. No system calls, so
//! that all of it is tested on any host.
use super::{PlatformError, staples};
use crate::der::{Reader, parse_oid};
use crate::tls::{
    CertificateError, CertificateReason, Error, IssuerPolicy, PeerCertificates, VerifierError,
};
use crate::x509::oid;
use alloc::vec::Vec;

/// Judges the path a platform accepted `peer` on, as
/// [`PathVerifier`](crate::tls::config::PathVerifier) gives it. A revocation comes
/// first, wherever in it, since it says more.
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
        .or_else(|| refused_issuer(peer, path, issuers))
        .map_or(Ok(()), |refusal| Err(refusal.into()))
}

/// The refusal over the key of an issuer.
///
/// Within a chain every certificate but the first issued the one before it. In the
/// first chain that one is the server's own and is not judged. A later chain says
/// why the anchor of the one before it is trusted, by way of a certificate trust
/// list. Windows does not document what its first certificate did for that, so it
/// counts as an authority too. Each chain is judged below its own anchor: what
/// vouches for a private authority is not that authority.
fn refused_issuer(
    peer: &PeerCertificates<'_>,
    path: &[Vec<Vec<u8>>],
    issuers: &IssuerPolicy,
) -> Option<CertificateError> {
    path.iter().enumerate().find_map(|(index, chain)| {
        let anchor = crate::hash::sha256(chain.last()?);
        if issuers.permits_p256_below(&anchor) {
            return None;
        }
        chain.iter().skip(usize::from(index == 0)).find_map(|cert| {
            let reason = match key_of(cert) {
                Key::Other => return None,
                Key::P256 => CertificateReason::P256Issuer,
                Key::Unknown => CertificateReason::DisallowedKey,
            };
            let refusal = CertificateError::new(reason);
            Some(match staples::position(peer.chain().as_slice(), cert) {
                Some(position) => refusal.at(position),
                None => refusal,
            })
        })
    })
}

#[derive(Debug, PartialEq, Eq)]
enum Key {
    P256,
    /// Certainly not one.
    Other,
    /// Nothing says which.
    Unknown,
}

/// Goes by the algorithm that the key is labelled with. Whether this crate could
/// use the key, or read the rest of the certificate, is no question here: the
/// platform did.
fn key_of(cert: &[u8]) -> Key {
    let labelled = || -> Result<Key, crate::x509::Error> {
        let mut fields = Reader::new(cert).read_sequence()?.read_sequence()?;
        // The version is left out in the first one, and then it is the serial.
        if fields.read_any()?.0 == VERSION {
            fields.read_element()?;
        }
        for _signature_issuer_validity_subject in 0..4 {
            fields.read_element()?;
        }
        let mut algorithm = fields.read_sequence()?.read_sequence()?;
        let kind = parse_oid(algorithm.read_oid()?)?;
        if kind != oid::EC_PUBLIC_KEY {
            return Ok(if OTHER_KEYS.contains(&kind.as_slice()) {
                Key::Other
            } else {
                Key::Unknown
            });
        }
        // Explicit parameters can spell out P-256 as well.
        let curve = parse_oid(algorithm.read_oid()?)?;
        algorithm.finish()?;
        Ok(match curve.as_slice() {
            oid::PRIME256V1 => Key::P256,
            curve if OTHER_CURVES.contains(&curve) => Key::Other,
            _ => Key::Unknown,
        })
    };
    labelled().unwrap_or(Key::Unknown)
}

/// `[0]`, constructed.
const VERSION: u8 = 0xa0;

const OTHER_KEYS: &[&[u64]] = &[
    oid::RSA_ENCRYPTION,
    oid::ID_RSASSA_PSS,
    oid::ID_ED25519,
    oid::ID_ED448,
    // ML-DSA-44, -65 and -87.
    &[2, 16, 840, 1, 101, 3, 4, 3, 17],
    oid::ID_ML_DSA_65,
    &[2, 16, 840, 1, 101, 3, 4, 3, 19],
];

const OTHER_CURVES: &[&[u64]] = &[
    oid::SECP384R1,
    oid::SECP521R1,
    oid::SECP256K1,
    oid::SM2_P256V1,
    oid::SECP224R1,
    oid::BRAINPOOL_P224R1,
    oid::BRAINPOOL_P256R1,
    oid::BRAINPOOL_P320R1,
    oid::BRAINPOOL_P384R1,
    oid::BRAINPOOL_P512R1,
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der::{encode_bit_string, encode_sequence, oid_tlv};

    /// A certificate as far as its key, with this `AlgorithmIdentifier`.
    fn labelled(algorithm: &[u8]) -> Vec<u8> {
        let key = crate::test_util::p384_key(b"labelled");
        let name = crate::x509::DistinguishedName::common_name("labelled");
        let validity = crate::x509::Validity::new(
            crate::x509::Time::from_unix(0),
            crate::x509::Time::from_unix(9),
        );
        let spki = encode_sequence(&[algorithm, &encode_bit_string(&[4; 9])].concat());
        let signature = crate::x509::algorithm_identifier(oid::ECDSA_WITH_SHA384, false);
        let tbs =
            crate::x509::cert::build_tbs_raw(1, &name, &name, &validity, &spki, &signature, &[])
                .unwrap();
        let signed = key.sign_natural(&tbs).unwrap().to_der();
        encode_sequence(&[tbs, signature, encode_bit_string(&signed)].concat())
    }

    #[test]
    fn a_key_is_known_by_its_label() {
        let of = |kind: &[u64], parameters: &[u8]| {
            key_of(&labelled(&encode_sequence(
                &[&oid_tlv(kind)[..], parameters].concat(),
            )))
        };
        let curve = |curve: &[u64]| of(oid::EC_PUBLIC_KEY, &oid_tlv(curve));
        assert_eq!(curve(oid::PRIME256V1), Key::P256);
        for other in [
            &[1, 3, 132, 0, 34][..],
            &[1, 3, 132, 0, 35],
            &[1, 3, 132, 0, 10],
        ] {
            assert_eq!(curve(other), Key::Other, "{other:?}");
        }
        let rsa = [1, 2, 840, 113_549, 1, 1, 1];
        assert_eq!(of(&rsa, &[5, 0]), Key::Other);
        for other in [
            &[1, 2, 840, 113_549, 1, 1, 10][..],
            &[1, 3, 101, 112],
            &[2, 16, 840, 1, 101, 3, 4, 3, 17],
            &[2, 16, 840, 1, 101, 3, 4, 3, 18],
            &[2, 16, 840, 1, 101, 3, 4, 3, 19],
        ] {
            assert_eq!(of(other, &[]), Key::Other, "{other:?}");
        }
        // Explicit parameters, implicit ones, none, something behind the name, an
        // unheard-of curve, a key for ECDH only, and no certificate at all.
        let explicit = encode_sequence(&[2, 1, 1]);
        let trailing = [oid_tlv(oid::SECP384R1), alloc::vec![5, 0]].concat();
        for parameters in [&explicit[..], &[5, 0], &[], &trailing] {
            assert_eq!(of(oid::EC_PUBLIC_KEY, parameters), Key::Unknown);
        }
        assert_eq!(curve(&[1, 2, 3, 4]), Key::Unknown);
        assert_eq!(
            of(&[1, 3, 132, 1, 12], &oid_tlv(oid::PRIME256V1)),
            Key::Unknown
        );
        assert_eq!(key_of(&[0x30, 0]), Key::Unknown);
        // Only the fields before the key are counted: with a version and without,
        // and whatever is in a name.
        let odd_name = encode_sequence(&[0x31, 2, 3, 0]);
        for version in [&[0xa0, 3, 2, 1, 2][..], &[]] {
            for (named, expected) in [(oid::PRIME256V1, Key::P256), (oid::SECP384R1, Key::Other)] {
                let algorithm =
                    encode_sequence(&[oid_tlv(oid::EC_PUBLIC_KEY), oid_tlv(named)].concat());
                let empty = [0x30, 0];
                let fields = [
                    version,
                    &[2, 1, 1],
                    &empty,
                    &odd_name,
                    &empty,
                    &odd_name,
                    &encode_sequence(&algorithm),
                ];
                let cert = encode_sequence(&encode_sequence(&fields.concat()));
                assert_eq!(key_of(&cert), expected);
            }
        }
    }
}
