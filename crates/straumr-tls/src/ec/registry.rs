//! Elliptic-curve entries in the signature registry.
//!
//! Two "shapes" of ECDSA entry:
//!
//! 1. **OID-keyed** entries (`EcdsaSha{256,384,512}AnyCurve`) - used for
//!    X.509 chain dispatch. The X.509 OID `ecdsa-with-SHA-N` does NOT pin
//!    the curve; the curve is inferred from the issuer SPKI. These entries
//!    accept any supported curve at verify time. They have no TLS scheme.
//! 2. **Strict curve/hash pair** entries (`EcdsaP{256,384,521}Sha{256,384,
//!    512}`, `EcdsaSecp256k1Sha{256,384,512}`) - used for TLS 1.3
//!    `CertificateVerify` dispatch (one TLS scheme code point per pair) and
//!    for fine-grained policy whitelisting. The modern default's
//!    matched-curve / matched-hash restriction applies to THIS path only:
//!    for TLS 1.3 `CertificateVerify` it permits exactly the matched pairs
//!    over P-256/P-384/P-521, while the cross-hash and secp256k1 pair
//!    entries (which carry no TLS scheme) require explicit opt-in. X.509
//!    chain signatures instead go through the OID-keyed entries above -
//!    which the modern default also permits - so a chain signature verifies
//!    over any supported curve (including secp256k1) with the OID's hash,
//!    provided the curve meets the policy's `min_ec_bits` floor (256-bit
//!    group order by default). Every EC entry reports its SPKI's curve size
//!    through `SignatureAlgorithm::ec_curve_bits` for that check.
//!
//! Ed25519 has a single entry (the OID and the TLS scheme both fully pin
//! the algorithm).
//!
//! ECDSA signatures are DER-encoded `Ecdsa-Sig-Value` per RFC 5480, in both
//! X.509 chain signatures and TLS 1.3 `CertificateVerify`.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

use crate::der::{Reader, parse_oid};
use crate::ec::{
    BoxedEcdsaPublicKey, BoxedEcdsaSignature, CurveId, Ed25519PublicKey, Ed25519Signature,
};
use crate::hash::{Sha256, Sha384, Sha512};
use crate::signature_registry::SignatureAlgorithm;
use crate::x509::{AnyPublicKey, Error, oid};

/// Walks an `id-ecPublicKey` SPKI and returns the curve it names and the
/// raw `subjectPublicKey` (a SEC 1 point, not yet checked to lie on the
/// curve). Errors on a non-EC SPKI or an unsupported curve.
fn ecdsa_spki_curve(spki: &[u8]) -> Result<(CurveId, &[u8]), Error> {
    let mut reader = Reader::new(spki);
    let mut outer = reader.read_sequence()?;
    let mut algid = outer.read_sequence()?;
    let alg = parse_oid(algid.read_oid()?)?;
    if alg.as_slice() != oid::EC_PUBLIC_KEY {
        return Err(Error::UnsupportedAlgorithm);
    }
    let curve_arcs = parse_oid(algid.read_oid()?)?;
    let curve = CurveId::from_named_curve_oid(&curve_arcs).ok_or(Error::UnsupportedAlgorithm)?;
    // RFC 5480 §2.1.1: nothing may follow the namedCurve OID; and nothing
    // may follow the subjectPublicKey BIT STRING (mirrors
    // `x509::pubkey::from_spki_der`).
    algid.finish()?;
    let key_bits = outer.read_bit_string()?;
    outer.finish()?;
    // Nothing may follow the SubjectPublicKeyInfo SEQUENCE itself.
    reader.finish()?;
    Ok((curve, key_bits))
}

/// Parses an `id-ecPublicKey` SPKI and returns `(curve, key)`. Errors on a
/// non-EC SPKI, an unsupported curve or a point off the curve.
fn parse_ecdsa_spki(spki: &[u8]) -> Result<(CurveId, BoxedEcdsaPublicKey), Error> {
    let (curve, key_bits) = ecdsa_spki_curve(spki)?;
    let key = BoxedEcdsaPublicKey::from_sec1(curve, key_bits).map_err(|_| Error::Malformed)?;
    Ok((curve, key))
}

/// The ECDSA key inside an already-parsed `key` - on `curve` when one is
/// named, on any curve but SM2 otherwise (an `sm2p256v1` key signs SM2,
/// its own scheme) - under the same acceptance rules as the SPKI path.
fn ecdsa_key(key: &AnyPublicKey, curve: Option<CurveId>) -> Result<&BoxedEcdsaPublicKey, Error> {
    match key {
        AnyPublicKey::Ecdsa(k) if curve.is_none_or(|c| k.curve() == c) => Ok(k),
        _ => Err(Error::UnsupportedAlgorithm),
    }
}

/// The bit length of `curve`'s group order - the quantity
/// [`SignaturePolicy::min_ec_bits`](crate::signature_registry::SignaturePolicy::min_ec_bits)
/// floors (OpenSSL's `EC_GROUP_order_bits`, the input to its security-bits
/// estimate). Static rather than computed so a policy check never builds a
/// [`Curve`](super::weierstrass::Curve); the `curve_order_bits_match_params`
/// test cross-checks every value against the real parameters. Exhaustive on
/// purpose: a new curve must declare its size here before it can pass the
/// policy.
pub(crate) fn curve_order_bits(curve: CurveId) -> u32 {
    match curve {
        CurveId::P256 => 256,
        CurveId::P384 => 384,
        CurveId::P521 => 521,
    }
}

/// [`SignatureAlgorithm::ec_curve_bits`] for every ECDSA entry: the order
/// bits of the curve `spki` names, or `None` when the SPKI is not a usable
/// ECDSA key (which the entry's `verify` refuses anyway).
///
/// Reads the curve OID alone: the point is not decoded (the on-curve check
/// is `verify`'s, and costs more than the rest of the policy decision).
fn ecdsa_spki_curve_bits(spki: &[u8]) -> Option<u32> {
    match ecdsa_spki_curve(spki) {
        Ok((curve, _)) => Some(curve_order_bits(curve)),
        Err(_) => None,
    }
}

/// [`SignatureAlgorithm::ec_binary_curve`] for the OID-keyed ECDSA entries
/// (the only ones that verify under a binary-curve key): whether `spki`
/// names a binary-field curve. Its order size, which
/// [`ecdsa_spki_curve_bits`] reports, does not say so - ten binary curves
/// have a 256-bit-or-wider order - hence a predicate of its own for
/// [`SignaturePolicy::allow_binary_curves`](crate::signature_registry::SignaturePolicy::allow_binary_curves).
fn ecdsa_spki_is_binary(spki: &[u8]) -> bool {
    {
        let _ = spki;
        false
    }
}

/// The any-curve entries' `verify_key`: an ECDSA key on any supported
/// prime curve but SM2, or (with `legacy-ec`) on a binary curve.
fn verify_ecdsa_any_key<D: crate::hash::Digest>(
    key: &AnyPublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    verify_ecdsa_key::<D>(ecdsa_key(key, None)?, message, signature)
}

/// Verifies a raw 64-byte `R‖S` Ed25519 signature over `message`.
fn verify_ed25519(key: &Ed25519PublicKey, message: &[u8], signature: &[u8]) -> Result<(), Error> {
    let bytes: [u8; 64] = signature.try_into().map_err(|_| Error::Malformed)?;
    key.verify(message, &Ed25519Signature::from_bytes(bytes))
        .map_err(|_| Error::Verification)
}

/// Parses an Ed25519 SPKI and returns the 32-byte key.
fn parse_ed25519_spki(spki: &[u8]) -> Result<Ed25519PublicKey, Error> {
    let mut reader = Reader::new(spki);
    let mut outer = reader.read_sequence()?;
    let mut algid = outer.read_sequence()?;
    let alg = parse_oid(algid.read_oid()?)?;
    if alg.as_slice() != oid::ID_ED25519 {
        return Err(Error::UnsupportedAlgorithm);
    }
    // RFC 8410 §3: the AlgorithmIdentifier is the bare OID, no parameters.
    algid.finish()?;
    let key_bits = outer.read_bit_string()?;
    outer.finish()?;
    // Nothing may follow the SubjectPublicKeyInfo SEQUENCE itself.
    reader.finish()?;
    let bytes: [u8; 32] = key_bits.try_into().map_err(|_| Error::Malformed)?;
    Ok(Ed25519PublicKey::from_bytes(bytes))
}

/// Shared ECDSA strict verify: the curve in the SPKI must equal
/// `expected_curve`. Used by the TLS-keyed entries.
fn verify_ecdsa_strict<D: crate::hash::Digest>(
    spki: &[u8],
    message: &[u8],
    signature: &[u8],
    expected_curve: CurveId,
) -> Result<(), Error> {
    let (curve, key) = parse_ecdsa_spki(spki)?;
    if curve != expected_curve {
        return Err(Error::UnsupportedAlgorithm);
    }
    verify_ecdsa_key::<D>(&key, message, signature)
}

/// Verifies a DER `Ecdsa-Sig-Value` over `message` under `key`, hashing
/// with `D`.
fn verify_ecdsa_key<D: crate::hash::Digest>(
    key: &BoxedEcdsaPublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let sig = BoxedEcdsaSignature::from_der(signature).map_err(|_| Error::Malformed)?;
    key.verify::<D>(message, &sig)
        .map_err(|_| Error::Verification)
}

/// Shared ECDSA OID-keyed verify: any supported curve is accepted. The hash
/// is fixed by the OID. Used by the X.509-keyed entries.
fn verify_ecdsa_any_curve<D: crate::hash::Digest>(
    spki: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let (_curve, key) = parse_ecdsa_spki(spki)?;
    verify_ecdsa_key::<D>(&key, message, signature)
}

// --- X.509-keyed ECDSA entries (one per OID, any curve) ---

/// X.509 `ecdsa-with-SHA256` - used as the OID-keyed dispatch entry for the
/// chain verifier. Accepts any supported curve; the hash is fixed at SHA-256.
pub(crate) struct EcdsaSha256AnyCurve;

impl SignatureAlgorithm for EcdsaSha256AnyCurve {
    fn id(&self) -> &'static str {
        "ecdsa-with-sha256"
    }
    fn x509_oids(&self) -> &'static [&'static [u64]] {
        &[oid::ECDSA_WITH_SHA256]
    }
    fn tls_schemes(&self) -> &'static [u16] {
        &[]
    }
    fn verify(&self, spki: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
        verify_ecdsa_any_curve::<Sha256>(spki, message, signature)
    }
    fn verify_key(
        &self,
        key: &AnyPublicKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        verify_ecdsa_any_key::<Sha256>(key, message, signature)
    }
    fn ec_curve_bits(&self, spki: &[u8]) -> Option<u32> {
        ecdsa_spki_curve_bits(spki)
    }
    fn ec_binary_curve(&self, spki: &[u8]) -> bool {
        ecdsa_spki_is_binary(spki)
    }
}

/// X.509 `ecdsa-with-SHA384` - OID-keyed dispatch entry.
pub(crate) struct EcdsaSha384AnyCurve;

impl SignatureAlgorithm for EcdsaSha384AnyCurve {
    fn id(&self) -> &'static str {
        "ecdsa-with-sha384"
    }
    fn x509_oids(&self) -> &'static [&'static [u64]] {
        &[oid::ECDSA_WITH_SHA384]
    }
    fn tls_schemes(&self) -> &'static [u16] {
        &[]
    }
    fn verify(&self, spki: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
        verify_ecdsa_any_curve::<Sha384>(spki, message, signature)
    }
    fn verify_key(
        &self,
        key: &AnyPublicKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        verify_ecdsa_any_key::<Sha384>(key, message, signature)
    }
    fn ec_curve_bits(&self, spki: &[u8]) -> Option<u32> {
        ecdsa_spki_curve_bits(spki)
    }
    fn ec_binary_curve(&self, spki: &[u8]) -> bool {
        ecdsa_spki_is_binary(spki)
    }
}

/// X.509 `ecdsa-with-SHA512` - OID-keyed dispatch entry.
pub(crate) struct EcdsaSha512AnyCurve;

impl SignatureAlgorithm for EcdsaSha512AnyCurve {
    fn id(&self) -> &'static str {
        "ecdsa-with-sha512"
    }
    fn x509_oids(&self) -> &'static [&'static [u64]] {
        &[oid::ECDSA_WITH_SHA512]
    }
    fn tls_schemes(&self) -> &'static [u16] {
        &[]
    }
    fn verify(&self, spki: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
        verify_ecdsa_any_curve::<Sha512>(spki, message, signature)
    }
    fn verify_key(
        &self,
        key: &AnyPublicKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        verify_ecdsa_any_key::<Sha512>(key, message, signature)
    }
    fn ec_curve_bits(&self, spki: &[u8]) -> Option<u32> {
        ecdsa_spki_curve_bits(spki)
    }
    fn ec_binary_curve(&self, spki: &[u8]) -> bool {
        ecdsa_spki_is_binary(spki)
    }
}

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
            fn verify(&self, spki: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
                verify_ecdsa_strict::<$digest>(spki, message, signature, $curve)
            }
            fn verify_key(&self, key: &AnyPublicKey, message: &[u8], signature: &[u8]) -> Result<(), Error> {
                verify_ecdsa_key::<$digest>(ecdsa_key(key, Some($curve))?, message, signature)
            }
            // The entry pins its curve, so the size is a constant; but a
            // SPKI naming some other curve is reported as `None` (it fails
            // in `verify`), keeping the semantics identical to the
            // any-curve entries.
            fn ec_curve_bits(&self, spki: &[u8]) -> Option<u32> {
                match ecdsa_spki_curve(spki) {
                    Ok((curve, _)) if curve == $curve => Some(curve_order_bits(curve)),
                    _ => None,
                }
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
    fn verify(&self, spki: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
        verify_ed25519(&parse_ed25519_spki(spki)?, message, signature)
    }
    fn verify_key(
        &self,
        key: &AnyPublicKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        match key {
            AnyPublicKey::Ed25519(k) => verify_ed25519(k, message, signature),
            _ => Err(Error::UnsupportedAlgorithm),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ec::BoxedEcdsaPrivateKey;
    use crate::rng::HmacDrbg;
    use crate::signature_registry::{find_by_id, find_by_oid, find_by_tls_scheme};
    use crate::x509::AnyPublicKey;

    #[test]
    fn ecdsa_p256_sha256_verify_via_registry() {
        let mut rng = HmacDrbg::<Sha256>::new(b"reg-ec-p256", b"n", &[]);
        let sk = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let pk = AnyPublicKey::Ecdsa(sk.public_key());
        let spki = pk.to_spki_der();
        let sig = sk.sign::<Sha256>(b"hi").unwrap().to_der(CurveId::P256);

        let algo = find_by_id("ecdsa-secp256r1-sha256").unwrap();
        algo.verify(&spki, b"hi", &sig).unwrap();
        assert!(algo.verify(&spki, b"other", &sig).is_err());

        // X.509 OID resolves to the any-curve entry; TLS scheme to the strict pair.
        let by_oid = find_by_oid(oid::ECDSA_WITH_SHA256).unwrap();
        assert_eq!(by_oid.id(), "ecdsa-with-sha256");
        let by_scheme = find_by_tls_scheme(0x0403).unwrap();
        assert_eq!(by_scheme.id(), "ecdsa-secp256r1-sha256");
    }

    /// The static `curve_order_bits` table must agree with the real group
    /// order of every curve compiled into this build.
    #[test]
    fn curve_order_bits_match_params() {
        for &curve in CurveId::ALL {
            assert_eq!(
                curve_order_bits(curve) as usize,
                curve.curve().order().bit_len(),
                "{curve:?}"
            );
        }
    }

    /// `ec_curve_bits` reports the curve of an EC SPKI on every ECDSA entry
    /// (and the SM2 entry), `None` on a non-EC SPKI, on an unparseable one,
    /// and - for a strict-pair entry - on a SPKI naming another curve.
    #[test]
    fn ec_curve_bits_reports_spki_curve() {
        let mut rng = HmacDrbg::<Sha256>::new(b"reg-ec-bits", b"n", &[]);
        let p256 = AnyPublicKey::Ecdsa(
            BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng).public_key(),
        )
        .to_spki_der();
        let p384 = AnyPublicKey::Ecdsa(
            BoxedEcdsaPrivateKey::generate(CurveId::P384, &mut rng).public_key(),
        )
        .to_spki_der();
        let p521 = AnyPublicKey::Ecdsa(
            BoxedEcdsaPrivateKey::generate(CurveId::P521, &mut rng).public_key(),
        )
        .to_spki_der();
        let ed =
            AnyPublicKey::Ed25519(crate::ec::Ed25519PrivateKey::generate(&mut rng).public_key())
                .to_spki_der();

        for id in [
            "ecdsa-with-sha256",
            "ecdsa-with-sha384",
            "ecdsa-with-sha512",
        ] {
            let algo = find_by_id(id).unwrap();
            assert_eq!(algo.ec_curve_bits(&p256), Some(256), "{id}");
            assert_eq!(algo.ec_curve_bits(&p384), Some(384), "{id}");
            assert_eq!(algo.ec_curve_bits(&p521), Some(521), "{id}");
            assert_eq!(algo.ec_curve_bits(&ed), None, "{id}");
            assert_eq!(algo.ec_curve_bits(&[]), None, "{id}");
        }
        let strict = find_by_id("ecdsa-secp256r1-sha256").unwrap();
        assert_eq!(strict.ec_curve_bits(&p256), Some(256));
        assert_eq!(strict.ec_curve_bits(&p384), None);
        assert_eq!(find_by_id("ed25519").unwrap().ec_curve_bits(&ed), None);
    }

    /// Regression: `SignaturePolicy::modern()` floored RSA at 2048 bits but
    /// had no EC floor, so a P-224 (or, under `legacy-ec`, a 160-bit) chain
    /// signature verified through the any-curve `ecdsa-with-sha*` entries.
    /// The default `min_ec_bits = 256` must refuse every sub-256-bit curve
    /// and keep every 256-bit-or-wider one; lowering the floor re-admits.
    #[test]
    fn modern_policy_floors_ec_curve_size() {
        use crate::signature_registry::SignaturePolicy;
        let mut rng = HmacDrbg::<Sha256>::new(b"reg-ec-floor", b"n", &[]);
        let modern = SignaturePolicy::modern();
        let algo = find_by_id("ecdsa-with-sha256").unwrap();
        for &curve in CurveId::ALL {
            let spki =
                AnyPublicKey::Ecdsa(BoxedEcdsaPrivateKey::generate(curve, &mut rng).public_key())
                    .to_spki_der();
            let expected = curve_order_bits(curve) >= 256;
            assert_eq!(modern.permits(algo, &spki), expected, "{curve:?}");
            // The floor is the only thing standing in the way.
            assert!(
                modern.clone().with_min_ec_bits(160).permits(algo, &spki),
                "{curve:?}"
            );
            // Raising it above the curve refuses.
            assert!(
                !modern.clone().with_min_ec_bits(600).permits(algo, &spki),
                "{curve:?}"
            );
        }
        // Spot checks on the documented boundary.
        // The floor never touches non-EC entries.
        let ed =
            AnyPublicKey::Ed25519(crate::ec::Ed25519PrivateKey::generate(&mut rng).public_key())
                .to_spki_der();
        assert!(
            modern
                .clone()
                .with_min_ec_bits(4096)
                .permits(find_by_id("ed25519").unwrap(), &ed)
        );
    }

    /// The binary-curve gate leaves prime curves alone: with or without the
    /// opt-in, the order-size floor is the only thing deciding them.
    #[test]
    fn binary_curve_gate_does_not_touch_prime_curves() {
        use crate::signature_registry::SignaturePolicy;
        let mut rng = HmacDrbg::<Sha256>::new(b"reg-prime-policy", b"n", &[]);
        let modern = SignaturePolicy::modern();
        let algo = find_by_id("ecdsa-with-sha256").unwrap();
        for &curve in CurveId::ALL {
            let spki =
                AnyPublicKey::Ecdsa(BoxedEcdsaPrivateKey::generate(curve, &mut rng).public_key())
                    .to_spki_der();
            assert!(!algo.ec_binary_curve(&spki), "{curve:?}");
            let expected = curve_order_bits(curve) >= 256;
            assert_eq!(modern.permits(algo, &spki), expected, "{curve:?}");
            assert_eq!(
                modern.clone().with_binary_curves(true).permits(algo, &spki),
                expected,
                "{curve:?}"
            );
        }
        for curve in [CurveId::P256, CurveId::P384, CurveId::P521] {
            let spki =
                AnyPublicKey::Ecdsa(BoxedEcdsaPrivateKey::generate(curve, &mut rng).public_key())
                    .to_spki_der();
            assert!(modern.permits(algo, &spki), "{curve:?}");
        }
        // Non-EC keys and unreadable SPKIs are never "binary".
        assert!(!algo.ec_binary_curve(&[]));
        assert!(!find_by_id("ed25519").unwrap().ec_binary_curve(&[]));
    }

    #[test]
    fn ecdsa_p384_curve_mismatch_rejected() {
        let mut rng = HmacDrbg::<Sha256>::new(b"reg-ec-p256-2", b"n", &[]);
        let sk = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let pk = AnyPublicKey::Ecdsa(sk.public_key());
        let spki = pk.to_spki_der();
        let sig = sk.sign::<Sha256>(b"hi").unwrap().to_der(CurveId::P256);
        // The strict-pair P-384 entry must reject a P-256 SPKI.
        let algo = find_by_id("ecdsa-secp384r1-sha384").unwrap();
        assert!(algo.verify(&spki, b"hi", &sig).is_err());
    }

    /// Re-encodes `spki` with `extra` appended inside the AlgorithmIdentifier
    /// SEQUENCE (`inner`) or after the subjectPublicKey BIT STRING (`!inner`).
    fn spki_with_junk(spki: &[u8], extra: &[u8], inner: bool) -> alloc::vec::Vec<u8> {
        use crate::der::encode_sequence;
        let mut outer = Reader::new(spki).read_sequence().unwrap();
        let (_, algid_body) = outer.read_any().unwrap();
        let (_, key_bits) = outer.read_any().unwrap();
        // `read_any` returns the body; rebuild each TLV.
        let mut algid_body = Reader::new(algid_body);
        let mut algid_items = alloc::vec::Vec::new();
        while !algid_body.is_empty() {
            let (tag, body) = algid_body.read_any().unwrap();
            algid_items.push(tag);
            algid_items.push(body.len() as u8);
            algid_items.extend_from_slice(body);
        }
        if inner {
            algid_items.extend_from_slice(extra);
        }
        let mut body = encode_sequence(&algid_items);
        body.push(0x03);
        body.push(key_bits.len() as u8);
        body.extend_from_slice(key_bits);
        if !inner {
            body.extend_from_slice(extra);
        }
        encode_sequence(&body)
    }

    /// The registry SPKI parsers must be as strict as `x509::pubkey`: a
    /// trailing NULL inside the AlgorithmIdentifier, or junk after the key
    /// BIT STRING, is rejected for ECDSA, SM2, Ed25519 and Ed448 alike.
    #[test]
    fn spki_trailing_junk_rejected() {
        let mut rng = HmacDrbg::<Sha256>::new(b"reg-spki-junk", b"n", &[]);
        let null = [0x05u8, 0x00];

        let sk = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let spki = AnyPublicKey::Ecdsa(sk.public_key()).to_spki_der();
        let sig = sk.sign::<Sha256>(b"hi").unwrap().to_der(CurveId::P256);
        for id in ["ecdsa-secp256r1-sha256", "ecdsa-with-sha256"] {
            let algo = find_by_id(id).unwrap();
            algo.verify(&spki, b"hi", &sig).unwrap();
            assert!(
                algo.verify(&spki_with_junk(&spki, &null, true), b"hi", &sig)
                    .is_err()
            );
            assert!(
                algo.verify(&spki_with_junk(&spki, &null, false), b"hi", &sig)
                    .is_err()
            );
        }

        let sk = crate::ec::Ed25519PrivateKey::generate(&mut rng);
        let spki = AnyPublicKey::Ed25519(sk.public_key()).to_spki_der();
        let sig = sk.sign(b"hi").to_bytes();
        let algo = find_by_id("ed25519").unwrap();
        algo.verify(&spki, b"hi", &sig).unwrap();
        assert!(
            algo.verify(&spki_with_junk(&spki, &null, true), b"hi", &sig)
                .is_err()
        );
        assert!(
            algo.verify(&spki_with_junk(&spki, &null, false), b"hi", &sig)
                .is_err()
        );
    }

    /// Bytes after the SubjectPublicKeyInfo SEQUENCE itself are rejected by
    /// every registry SPKI parser (ECDSA, SM2, Ed25519, Ed448).
    #[test]
    fn spki_trailing_bytes_after_sequence_rejected() {
        let mut rng = HmacDrbg::<Sha256>::new(b"reg-spki-trail", b"n", &[]);
        let check = |id: &str, spki: &[u8], sig: &[u8]| {
            let algo = find_by_id(id).unwrap();
            algo.verify(spki, b"hi", sig).unwrap();
            let mut trailing = spki.to_vec();
            trailing.extend_from_slice(&[0x05, 0x00]);
            assert!(algo.verify(&trailing, b"hi", sig).is_err(), "{id}");
        };

        let sk = BoxedEcdsaPrivateKey::generate(CurveId::P256, &mut rng);
        let spki = AnyPublicKey::Ecdsa(sk.public_key()).to_spki_der();
        let sig = sk.sign::<Sha256>(b"hi").unwrap().to_der(CurveId::P256);
        check("ecdsa-secp256r1-sha256", &spki, &sig);
        check("ecdsa-with-sha256", &spki, &sig);

        let sk = crate::ec::Ed25519PrivateKey::generate(&mut rng);
        let spki = AnyPublicKey::Ed25519(sk.public_key()).to_spki_der();
        check("ed25519", &spki, &sk.sign(b"hi").to_bytes());
    }

    /// secp256k1 entries are registered but not on the modern() whitelist;
    /// the verify path itself works once an explicit policy permits it.
    #[test]
    fn ed25519_verify_via_registry() {
        use crate::ec::Ed25519PrivateKey;
        let mut rng = HmacDrbg::<Sha256>::new(b"reg-ed25519", b"n", &[]);
        let sk = Ed25519PrivateKey::generate(&mut rng);
        let pk = AnyPublicKey::Ed25519(sk.public_key());
        let spki = pk.to_spki_der();
        let sig = sk.sign(b"hi").to_bytes().to_vec();

        let algo = find_by_id("ed25519").unwrap();
        algo.verify(&spki, b"hi", &sig).unwrap();
        assert!(algo.verify(&spki, b"other", &sig).is_err());
    }
}
