//! ECDSA signatures: a DER-encoded `Ecdsa-Sig-Value` per RFC 5480, in X.509 as in the
//! handshakes of TLS.
//!
//! The X.509 OID `ecdsa-with-SHA-N` does not pin the curve, and neither do the schemes of TLS
//! 1.2: the curve is that of the key. TLS 1.3 binds one curve to each scheme, and a policy
//! permits pairs of curve and hash. The modern default permits all nine pairs for chains, and
//! for handshakes SHA-256 and SHA-384 with either P-256 or P-384.

use crate::x509::Error;
use straumr_crypto::ec::{BoxedEcPublicKey, BoxedEcdsaSignature, CurveId};
use straumr_crypto::hash::HashId;
use straumr_crypto::keys::AnyPublicKey;

/// The ECDSA key inside `key` - on `curve` when one is named, on any
/// supported curve otherwise.
fn ecdsa_key(key: &AnyPublicKey, curve: Option<CurveId>) -> Result<&BoxedEcPublicKey, Error> {
    match key {
        AnyPublicKey::Ecdsa(k) if curve.is_none_or(|c| c == k.curve()) => Ok(k),
        AnyPublicKey::Ecdsa(_)
        | AnyPublicKey::Rsa(_)
        | AnyPublicKey::RsaPss(..)
        | AnyPublicKey::X25519(_)
        | AnyPublicKey::MlDsa(_) => Err(Error::UnsupportedAlgorithm),
    }
}

/// Verifies over `hash`, by a key on `curve` if one is named.
pub(super) fn verify(
    curve: Option<CurveId>,
    hash: HashId,
    key: &AnyPublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let key = ecdsa_key(key, curve)?;
    let signature = BoxedEcdsaSignature::from_der(signature, key.curve()).map_err(Error::Ec)?;
    straumr_crypto::with_digest!(hash, D => key.verify::<D>(message, &signature)).map_err(Error::Ec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signature_registry::{SignaturePolicy, find_by_oid};
    use straumr_crypto::algorithm_oid;
    use straumr_crypto::ec::BoxedEcdsaPrivateKey;
    use straumr_crypto::hash::Sha256;

    #[test]
    fn ecdsa_p256_sha256_verify_via_registry() {
        let mut rng = crate::test_util::drbg(b"reg-ec-p256", b"n");
        let sk = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let pk = AnyPublicKey::Ecdsa(sk.public_key());
        let sig = sk.sign::<Sha256>(b"hi").unwrap().to_der();

        let algo = crate::signature_registry::AlgorithmId::EcdsaP256Sha256;
        algo.verify(&pk, b"hi", &sig).unwrap();
        assert_eq!(
            algo.verify(&pk, b"other", &sig),
            Err(Error::Ec(straumr_crypto::ec::Error::Verification))
        );
        assert_eq!(
            algo.verify(&pk, b"hi", &sig[..1]),
            Err(Error::Ec(straumr_crypto::ec::Error::Der(
                straumr_crypto::der::Error::Truncated
            )))
        );

        // The X.509 OID resolves to the any-curve entry.
        let by_oid = find_by_oid(algorithm_oid::ECDSA_WITH_SHA256).unwrap();
        assert_eq!(
            by_oid,
            crate::signature_registry::AlgorithmId::EcdsaSha256AnyCurve
        );
        by_oid.verify(&pk, b"hi", &sig).unwrap();
    }

    /// Curves are permitted by name and by use: P-521 signs certificates and no
    /// handshakes, and neither do the others with SHA-512.
    #[test]
    fn modern_policy_names_its_curves() {
        use crate::signature_registry::{AlgorithmId as Id, Use};
        let mut rng = crate::test_util::drbg(b"reg-ec-floor", b"n");
        let modern = SignaturePolicy::modern();
        for &curve in CurveId::ALL {
            let key = BoxedEcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
            let key = AnyPublicKey::Ecdsa(key.public_key());
            let handshakes = curve != CurveId::P521;
            assert_eq!(modern.admit_key(Use::Handshake, &key).is_ok(), handshakes);
            assert!(modern.admit_key(Use::Chain, &key).is_ok());
            for (id, sha512) in [
                (Id::EcdsaSha256AnyCurve, false),
                (Id::EcdsaSha384AnyCurve, false),
                (Id::EcdsaSha512AnyCurve, true),
            ] {
                let algo = id;
                assert!(modern.permits(Use::Chain, algo, &key), "{curve:?} {id}");
                assert_eq!(
                    modern.permits(Use::Handshake, algo, &key),
                    handshakes && !sha512,
                    "{curve:?} {id}"
                );
            }
        }
    }

    /// A strict-pair entry refuses a key on another curve, and every EC
    /// entry refuses a non-EC key, as `UnsupportedAlgorithm` (the TLS layer
    /// maps that to a scheme/key mismatch).
    #[test]
    fn ecdsa_entries_refuse_other_curves_and_key_types() {
        let mut rng = crate::test_util::drbg(b"reg-ec-p256-2", b"n");
        let sk = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let pk = AnyPublicKey::Ecdsa(sk.public_key());
        let sig = sk.sign::<Sha256>(b"hi").unwrap().to_der();
        let algo = crate::signature_registry::AlgorithmId::EcdsaP384Sha384;
        assert_eq!(
            algo.verify(&pk, b"hi", &sig).err(),
            Some(Error::UnsupportedAlgorithm)
        );
        let rsa = AnyPublicKey::Rsa(crate::test_util::rsa_test_key_a().public_key().clone());
        for id in [
            crate::signature_registry::AlgorithmId::EcdsaSha256AnyCurve,
            crate::signature_registry::AlgorithmId::EcdsaP256Sha256,
        ] {
            assert_eq!(
                id.verify(&rsa, b"hi", &sig).err(),
                Some(Error::UnsupportedAlgorithm),
                "{id}"
            );
        }
    }
}
