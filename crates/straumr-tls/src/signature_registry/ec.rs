//! Elliptic-curve entries in the signature registry.
//!
//! Two "shapes" of ECDSA entry:
//!
//! 1. **OID-keyed** entries (`EcdsaSha{256,384,512}AnyCurve`) - used for
//!    X.509 chain dispatch. The X.509 OID `ecdsa-with-SHA-N` does NOT pin
//!    the curve; the curve is the issuer key's. These entries accept any
//!    supported curve at verify time. They have no TLS scheme.
//! 2. **Strict curve/hash pair** entries (`EcdsaP{256,384,521}Sha{256,384,
//!    512}`) - used for TLS 1.3 `CertificateVerify` dispatch (one TLS scheme
//!    code point per pair) and for fine-grained policy whitelisting. The
//!    modern default permits exactly the matched pairs over
//!    P-256/P-384/P-521; the cross-hash pair entries (which carry no TLS
//!    scheme) require explicit opt-in. X.509 chain signatures go through the
//!    OID-keyed entries above, so a chain signature verifies over any
//!    supported curve with the OID's hash, provided the key passes the
//!    policy's key admission (`SignaturePolicy::admit_key`: a named curve
//!    whose group order meets `min_ec_bits`).
//!
//! Ed25519 has a single entry (the OID and the TLS scheme both fully pin
//! the algorithm).
//!
//! ECDSA signatures are DER-encoded `Ecdsa-Sig-Value` per RFC 5480, in both
//! X.509 chain signatures and TLS 1.3 `CertificateVerify`.
//!
//! Every entry verifies under an already-parsed [`AnyPublicKey`]: the SPKI
//! is walked once, by `x509::pubkey`, and never again here.

use super::SignatureAlgorithm;
use crate::ec::{BoxedEcdsaPublicKey, BoxedEcdsaSignature, CurveId, Ed25519Signature};
use crate::hash::{Sha256, Sha384, Sha512};
use crate::x509::{AnyPublicKey, Error, oid};

/// The ECDSA key inside `key` - on `curve` when one is named, on any
/// supported named curve otherwise. Any other key, one on another curve, or
/// one on explicit (unnamed) curve parameters is
/// [`Error::UnsupportedAlgorithm`].
fn ecdsa_key(key: &AnyPublicKey, curve: Option<CurveId>) -> Result<&BoxedEcdsaPublicKey, Error> {
    match key {
        AnyPublicKey::Ecdsa(k) => match k.named_curve() {
            Some(named) if curve.is_none_or(|c| c == named) => Ok(k),
            _ => Err(Error::UnsupportedAlgorithm),
        },
        _ => Err(Error::UnsupportedAlgorithm),
    }
}

/// Verifies a DER `Ecdsa-Sig-Value` over `message` under `key`, hashing
/// with `D`.
fn verify_ecdsa_key<D: crate::hash::Digest>(
    key: &BoxedEcdsaPublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let sig =
        BoxedEcdsaSignature::from_der(signature, key.curve()).map_err(|error| match error {
            crate::ec::Error::Verification => Error::Verification,
            _ => Error::Malformed,
        })?;
    key.verify::<D>(message, &sig)
        .map_err(|_| Error::Verification)
}

/// Declares an OID-keyed ECDSA entry: any supported curve, hash fixed by
/// the OID.
macro_rules! any_curve_ecdsa_entry {
    ($(#[$m:meta])* $name:ident, $id:expr, $oid:expr, $digest:ty) => {
        $(#[$m])*
        pub(crate) struct $name;

        impl SignatureAlgorithm for $name {
            fn id(&self) -> &'static str { $id }
            fn x509_oids(&self) -> &'static [&'static [u64]] { &[$oid] }
            fn tls_schemes(&self) -> &'static [u16] { &[] }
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
    "ecdsa-with-sha256",
    oid::ECDSA_WITH_SHA256,
    Sha256
);
any_curve_ecdsa_entry!(
    /// X.509 `ecdsa-with-SHA384` - OID-keyed dispatch entry.
    EcdsaSha384AnyCurve,
    "ecdsa-with-sha384",
    oid::ECDSA_WITH_SHA384,
    Sha384
);
any_curve_ecdsa_entry!(
    /// X.509 `ecdsa-with-SHA512` - OID-keyed dispatch entry.
    EcdsaSha512AnyCurve,
    "ecdsa-with-sha512",
    oid::ECDSA_WITH_SHA512,
    Sha512
);

// --- TLS / strict-pair ECDSA entries ---
//
// Each entry pins both the curve and the hash. The TLS-allocated scheme
// codes (RFC 8446 §4.2.3) match the matched-curve / matched-hash pairs;
// cross-hash pairs have no TLS scheme but exist as registry entries so
// the policy can decide pair-by-pair (the modern default permits only the
// matched-pair set).
macro_rules! strict_ecdsa_entry {
    (
        $(#[$m:meta])*
        $name:ident, $id:expr, $curve:expr, $digest:ty, $tls_schemes:expr
    ) => {
        $(#[$m])*
        pub(crate) struct $name;

        impl SignatureAlgorithm for $name {
            fn id(&self) -> &'static str { $id }
            fn x509_oids(&self) -> &'static [&'static [u64]] { &[] }
            fn tls_schemes(&self) -> &'static [u16] { $tls_schemes }
            fn verify(&self, key: &AnyPublicKey, message: &[u8], signature: &[u8]) -> Result<(), Error> {
                verify_ecdsa_key::<$digest>(ecdsa_key(key, Some($curve))?, message, signature)
            }
        }
    };
}

strict_ecdsa_entry!(
    /// `ecdsa_secp256r1_sha256` - P-256 + SHA-256. TLS scheme `0x0403`.
    EcdsaP256Sha256,
    "ecdsa-secp256r1-sha256",
    CurveId::P256,
    Sha256,
    &[0x0403]
);
strict_ecdsa_entry!(
    /// `ecdsa_secp384r1_sha384` - P-384 + SHA-384. TLS scheme `0x0503`.
    EcdsaP384Sha384,
    "ecdsa-secp384r1-sha384",
    CurveId::P384,
    Sha384,
    &[0x0503]
);
strict_ecdsa_entry!(
    /// `ecdsa_secp521r1_sha512` - P-521 + SHA-512. TLS scheme `0x0603`.
    EcdsaP521Sha512,
    "ecdsa-secp521r1-sha512",
    CurveId::P521,
    Sha512,
    &[0x0603]
);

// Cross-hash pairs - no TLS scheme; opt-in via policy.
strict_ecdsa_entry!(
    /// P-256 with SHA-384. No IANA TLS scheme; registered for policy
    /// whitelisting only.
    EcdsaP256Sha384,
    "ecdsa-secp256r1-sha384",
    CurveId::P256,
    Sha384,
    &[]
);
strict_ecdsa_entry!(
    /// P-256 with SHA-512. Policy-only.
    EcdsaP256Sha512,
    "ecdsa-secp256r1-sha512",
    CurveId::P256,
    Sha512,
    &[]
);
strict_ecdsa_entry!(
    /// P-384 with SHA-256. Policy-only.
    EcdsaP384Sha256,
    "ecdsa-secp384r1-sha256",
    CurveId::P384,
    Sha256,
    &[]
);
strict_ecdsa_entry!(
    /// P-384 with SHA-512. Policy-only.
    EcdsaP384Sha512,
    "ecdsa-secp384r1-sha512",
    CurveId::P384,
    Sha512,
    &[]
);
strict_ecdsa_entry!(
    /// P-521 with SHA-256. Policy-only.
    EcdsaP521Sha256,
    "ecdsa-secp521r1-sha256",
    CurveId::P521,
    Sha256,
    &[]
);
strict_ecdsa_entry!(
    /// P-521 with SHA-384. Policy-only.
    EcdsaP521Sha384,
    "ecdsa-secp521r1-sha384",
    CurveId::P521,
    Sha384,
    &[]
);

/// `ed25519` - pure Ed25519 (RFC 8032 / RFC 8410).
/// X.509 OID `1.3.101.112`; TLS scheme `0x0807`.
pub(crate) struct Ed25519;

impl SignatureAlgorithm for Ed25519 {
    fn id(&self) -> &'static str {
        "ed25519"
    }
    fn x509_oids(&self) -> &'static [&'static [u64]] {
        &[oid::ID_ED25519]
    }
    fn tls_schemes(&self) -> &'static [u16] {
        &[0x0807]
    }
    fn verify(&self, key: &AnyPublicKey, message: &[u8], signature: &[u8]) -> Result<(), Error> {
        let AnyPublicKey::Ed25519(key) = key else {
            return Err(Error::UnsupportedAlgorithm);
        };
        let bytes: [u8; 64] = signature.try_into().map_err(|_| Error::Malformed)?;
        key.verify(message, &Ed25519Signature::from_bytes(bytes))
            .map_err(|_| Error::Verification)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ec::BoxedEcdsaPrivateKey;
    use crate::rng::HmacDrbg;
    use crate::signature_registry::{SignaturePolicy, find_by_id, find_by_oid, find_by_tls_scheme};

    #[test]
    fn ecdsa_p256_sha256_verify_via_registry() {
        let mut rng = HmacDrbg::<Sha256>::new(b"reg-ec-p256", b"n", &[]);
        let sk = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let pk = AnyPublicKey::Ecdsa(sk.public_key());
        let sig = sk.sign::<Sha256>(b"hi").unwrap().to_der();

        let algo = find_by_id("ecdsa-secp256r1-sha256").unwrap();
        algo.verify(&pk, b"hi", &sig).unwrap();
        assert!(algo.verify(&pk, b"other", &sig).is_err());

        // X.509 OID resolves to the any-curve entry; TLS scheme to the strict pair.
        let by_oid = find_by_oid(oid::ECDSA_WITH_SHA256).unwrap();
        assert_eq!(by_oid.id(), "ecdsa-with-sha256");
        by_oid.verify(&pk, b"hi", &sig).unwrap();
        let by_scheme = find_by_tls_scheme(0x0403).unwrap();
        assert_eq!(by_scheme.id(), "ecdsa-secp256r1-sha256");
    }

    /// Regression: `SignaturePolicy::modern()` floored RSA at 2048 bits but
    /// had no EC floor, so a sub-256-bit chain signature would have verified
    /// through the any-curve `ecdsa-with-sha*` entries. Every supported
    /// curve is at least 256 bits, so the default `min_ec_bits = 256` keeps
    /// them all; lowering the floor changes nothing and raising it refuses.
    #[test]
    fn modern_policy_floors_ec_curve_size() {
        let mut rng = HmacDrbg::<Sha256>::new(b"reg-ec-floor", b"n", &[]);
        let modern = SignaturePolicy::modern();
        let algo = find_by_id("ecdsa-with-sha256").unwrap();
        for &curve in CurveId::ALL {
            let key = AnyPublicKey::Ecdsa(
                BoxedEcdsaPrivateKey::try_generate(curve, &mut rng)
                    .unwrap()
                    .public_key(),
            );
            assert!(modern.permits(algo, &key), "{curve:?}");
            assert!(
                modern.clone().with_min_ec_bits(160).permits(algo, &key),
                "{curve:?}"
            );
            assert!(
                !modern.clone().with_min_ec_bits(600).permits(algo, &key),
                "{curve:?}"
            );
            assert!(
                modern
                    .clone()
                    .with_min_ec_bits(curve.order_bits())
                    .permits(algo, &key)
            );
            assert!(
                !modern
                    .clone()
                    .with_min_ec_bits(curve.order_bits() + 1)
                    .permits(algo, &key)
            );
        }
        // The EC floor never touches non-EC keys.
        let ed =
            AnyPublicKey::Ed25519(crate::ec::Ed25519PrivateKey::generate(&mut rng).public_key());
        assert!(
            modern
                .clone()
                .with_min_ec_bits(4096)
                .permits(find_by_id("ed25519").unwrap(), &ed)
        );
    }

    /// A strict-pair entry refuses a key on another curve, and every EC
    /// entry refuses a non-EC key, as `UnsupportedAlgorithm` (the TLS layer
    /// maps that to a scheme/key mismatch).
    #[test]
    fn ecdsa_entries_refuse_other_curves_and_key_types() {
        let mut rng = HmacDrbg::<Sha256>::new(b"reg-ec-p256-2", b"n", &[]);
        let sk = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let pk = AnyPublicKey::Ecdsa(sk.public_key());
        let sig = sk.sign::<Sha256>(b"hi").unwrap().to_der();
        let algo = find_by_id("ecdsa-secp384r1-sha384").unwrap();
        assert_eq!(
            algo.verify(&pk, b"hi", &sig).err(),
            Some(Error::UnsupportedAlgorithm)
        );
        let ed =
            AnyPublicKey::Ed25519(crate::ec::Ed25519PrivateKey::generate(&mut rng).public_key());
        for id in ["ecdsa-with-sha256", "ecdsa-secp256r1-sha256"] {
            assert_eq!(
                find_by_id(id).unwrap().verify(&ed, b"hi", &sig).err(),
                Some(Error::UnsupportedAlgorithm),
                "{id}"
            );
        }
        assert_eq!(
            find_by_id("ed25519")
                .unwrap()
                .verify(&pk, b"hi", &[0; 64])
                .err(),
            Some(Error::UnsupportedAlgorithm)
        );
    }

    /// The Ed25519 entry verifies a signature under its key, refuses one
    /// over another message, and a signature of the wrong length is
    /// malformed.
    #[test]
    fn ed25519_verify_via_registry() {
        use crate::ec::Ed25519PrivateKey;
        let mut rng = HmacDrbg::<Sha256>::new(b"reg-ed25519", b"n", &[]);
        let sk = Ed25519PrivateKey::generate(&mut rng);
        let pk = AnyPublicKey::Ed25519(sk.public_key());
        let sig = sk.sign(b"hi").to_bytes().to_vec();

        let algo = find_by_id("ed25519").unwrap();
        algo.verify(&pk, b"hi", &sig).unwrap();
        assert!(algo.verify(&pk, b"other", &sig).is_err());
        assert_eq!(
            algo.verify(&pk, b"hi", &sig[..63]).err(),
            Some(Error::Malformed)
        );
    }
}
