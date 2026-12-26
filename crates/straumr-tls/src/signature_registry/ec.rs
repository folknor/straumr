//! Elliptic-curve entries in the signature registry.
//!
//! Two "shapes" of ECDSA entry:
//!
//! 1. **OID-keyed** entries (`EcdsaSha{256,384,512}AnyCurve`) - used for
//!    X.509 chain dispatch. The X.509 OID `ecdsa-with-SHA-N` does NOT pin
//!    the curve; the curve is the issuer key's. These entries accept any
//!    supported curve at verify time. The ECDSA schemes of TLS 1.2 name a hash
//!    alone too, and stand for these.
//! 2. **Strict curve/hash pair** entries (`EcdsaP{256,384,521}Sha{256,384,
//!    512}`) - what a policy is made of, and used for TLS 1.3
//!    `CertificateVerify` dispatch, where the matched pairs have a scheme each.
//!    A policy judges a signature of an OID-keyed entry as the pair that the
//!    signing key makes of it, and permitting such an entry permits its three
//!    pairs. The modern default permits all nine pairs for chains.
//!    For TLS 1.2 handshakes it permits SHA-256 and SHA-384 with
//!    either P-256 or P-384.
//!
//! ECDSA signatures are DER-encoded `Ecdsa-Sig-Value` per RFC 5480, in both
//! X.509 chain signatures and TLS 1.3 `CertificateVerify`.
//!
//! Every entry verifies under an already-parsed [`AnyPublicKey`]: the SPKI
//! is walked once, by [`keys`](straumr_crypto::keys), and never again here.

use super::SignatureAlgorithm;
use crate::tls::codec::SignatureScheme;
use crate::x509::Error;
use straumr_crypto::algorithm_oid;
use straumr_crypto::der::Oid;
use straumr_crypto::ec::{BoxedEcPublicKey, BoxedEcdsaSignature, CurveId};
use straumr_crypto::hash::{Sha256, Sha384, Sha512};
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

/// Verifies a DER `Ecdsa-Sig-Value` over `message` under `key`, hashing
/// with `D`.
fn verify_ecdsa_key<D: straumr_crypto::hash::Digest>(
    key: &BoxedEcPublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let sig = BoxedEcdsaSignature::from_der(signature, key.curve()).map_err(Error::Ec)?;
    key.verify::<D>(message, &sig).map_err(Error::Ec)
}

/// TLS 1.3 binds each curve to its natural signing hash. Other pairs
/// remain separate registry entries without a TLS scheme.
pub(crate) const fn ecdsa_scheme(curve: CurveId) -> SignatureScheme {
    use straumr_crypto::hash::HashId;
    match curve.natural_hash() {
        HashId::Sha256 => SignatureScheme::ECDSA_SECP256R1_SHA256,
        HashId::Sha384 => SignatureScheme::ECDSA_SECP384R1_SHA384,
        HashId::Sha512 => SignatureScheme::ECDSA_SECP521R1_SHA512,
    }
}

macro_rules! any_curve_ecdsa_entry {
    ($(#[$m:meta])* $name:ident, $oid:expr, $digest:ty) => {
        $(#[$m])*
        pub(crate) struct $name;

        impl SignatureAlgorithm for $name {
            fn id(&self) -> super::AlgorithmId { super::AlgorithmId::$name }
            fn x509_oids(&self) -> &'static [Oid<'static>] { &[$oid] }
            fn verify(&self, key: &AnyPublicKey, message: &[u8], signature: &[u8]) -> Result<(), Error> {
                verify_ecdsa_key::<$digest>(ecdsa_key(key, None)?, message, signature)
            }
        }
    };
}

any_curve_ecdsa_entry!(
    /// X.509 `ecdsa-with-SHA256` - the OID-keyed dispatch entry for the
    /// chain verifier. Accepts any supported curve; the hash is SHA-256.
    EcdsaSha256AnyCurve,
    algorithm_oid::ECDSA_WITH_SHA256,
    Sha256
);
any_curve_ecdsa_entry!(
    /// X.509 `ecdsa-with-SHA384` - OID-keyed dispatch entry.
    EcdsaSha384AnyCurve,
    algorithm_oid::ECDSA_WITH_SHA384,
    Sha384
);
any_curve_ecdsa_entry!(
    /// X.509 `ecdsa-with-SHA512` - OID-keyed dispatch entry.
    EcdsaSha512AnyCurve,
    algorithm_oid::ECDSA_WITH_SHA512,
    Sha512
);

// --- TLS / strict-pair ECDSA entries ---
//
// Each entry pins both the curve and the hash. The scheme codes of TLS 1.3
// (RFC 8446 §4.2.3) are those of the matched pairs. The others exist so
// that the policy can decide pair by pair.
macro_rules! strict_ecdsa_entry {
    (
        $(#[$m:meta])*
        $name:ident, $curve:expr, $digest:ty
    ) => {
        $(#[$m])*
        pub(crate) struct $name;

        impl SignatureAlgorithm for $name {
            fn id(&self) -> super::AlgorithmId { super::AlgorithmId::$name }
            fn x509_oids(&self) -> &'static [Oid<'static>] { &[] }
            fn verify(&self, key: &AnyPublicKey, message: &[u8], signature: &[u8]) -> Result<(), Error> {
                verify_ecdsa_key::<$digest>(ecdsa_key(key, Some($curve))?, message, signature)
            }
        }
    };
}

strict_ecdsa_entry!(
    /// `ecdsa_secp256r1_sha256` - P-256 + SHA-256. TLS scheme `0x0403`.
    EcdsaP256Sha256,
    CurveId::P256,
    Sha256
);
strict_ecdsa_entry!(
    /// `ecdsa_secp384r1_sha384` - P-384 + SHA-384. TLS scheme `0x0503`.
    EcdsaP384Sha384,
    CurveId::P384,
    Sha384
);
strict_ecdsa_entry!(
    /// `ecdsa_secp521r1_sha512` - P-521 + SHA-512. TLS scheme `0x0603`.
    EcdsaP521Sha512,
    CurveId::P521,
    Sha512
);

// Cross-hash pairs, without a TLS 1.3 scheme.
strict_ecdsa_entry!(
    /// P-256 with SHA-384.
    EcdsaP256Sha384,
    CurveId::P256,
    Sha384
);
strict_ecdsa_entry!(
    /// P-256 with SHA-512.
    EcdsaP256Sha512,
    CurveId::P256,
    Sha512
);
strict_ecdsa_entry!(
    /// P-384 with SHA-256.
    EcdsaP384Sha256,
    CurveId::P384,
    Sha256
);
strict_ecdsa_entry!(
    /// P-384 with SHA-512.
    EcdsaP384Sha512,
    CurveId::P384,
    Sha512
);
strict_ecdsa_entry!(
    /// P-521 with SHA-256.
    EcdsaP521Sha256,
    CurveId::P521,
    Sha256
);
strict_ecdsa_entry!(
    /// P-521 with SHA-384.
    EcdsaP521Sha384,
    CurveId::P521,
    Sha384
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signature_registry::{SignaturePolicy, find_by_id, find_by_oid};
    use straumr_crypto::ec::BoxedEcdsaPrivateKey;

    #[test]
    fn ecdsa_p256_sha256_verify_via_registry() {
        let mut rng = crate::test_util::drbg(b"reg-ec-p256", b"n");
        let sk = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let pk = AnyPublicKey::Ecdsa(sk.public_key());
        let sig = sk.sign::<Sha256>(b"hi").unwrap().to_der();

        let algo = find_by_id(crate::signature_registry::AlgorithmId::EcdsaP256Sha256);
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
            by_oid.id(),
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
                let algo = find_by_id(id);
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
        let algo = find_by_id(crate::signature_registry::AlgorithmId::EcdsaP384Sha384);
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
                find_by_id(id).verify(&rsa, b"hi", &sig).err(),
                Some(Error::UnsupportedAlgorithm),
                "{id}"
            );
        }
    }
}
