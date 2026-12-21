//! RSA entries in the signature registry.
//!
//! Zero-sized types - four PKCS#1 v1.5 (SHA-1 legacy + SHA-256/384/512),
//! three RSA-PSS-RSAE (the TLS `rsa_pss_rsae_*` schemes, `rsaEncryption`
//! SPKI only), three RSA-PSS-PSS (X.509 `id-RSASSA-PSS` signatures,
//! dispatched by their `RSASSA-PSS-params`, and the TLS `rsa_pss_pss_*`
//! schemes) entries, one per SHA-2 digest, and two RSA-PSS-SHAKE (RFC 8702
//! `id-RSASSA-PSS-SHAKE128` / `-SHAKE256`, X.509 only) entries - each
//! implementing [`SignatureAlgorithm`].
//! Each `verify` takes the already-parsed key (the SPKI is walked once, by
//! `x509::pubkey`), checks that its form - `rsaEncryption`, or
//! `id-RSASSA-PSS` and its restriction - permits the entry's use, then
//! delegates to `BoxedRsaPublicKey::verify_pkcs1v15` or `PssSpec`. A PSS
//! entry's digest is the *message* digest; under `verify_with_params` the
//! MGF1 digest is whichever SHA-2 the signature's parameters name (RFC 8017
//! §8.1 lets it differ).

use super::SignatureAlgorithm;
use crate::hash::{HashId, IdentifiedDigest};
use crate::hash::{Sha1, Sha256, Sha384, Sha512, Shake128, Shake256};
use crate::rsa::{BoxedRsaPublicKey, Mgf1Scheme, PssSalt, PssShake, PssSpec, ShakeScheme};
use crate::tls::codec::SignatureScheme;
use crate::x509::{AnyPublicKey, Error, PssParams, PssRestriction, SignatureParams, oid};

/// Which RSA key forms an entry accepts, and how it checks an
/// `id-RSASSA-PSS` key's restriction.
#[derive(Clone, Copy)]
enum KeyUse {
    /// PKCS#1 v1.5: `rsaEncryption` only. RFC 4055 §1.2 makes
    /// `id-RSASSA-PSS` a *key restriction* ("the key MUST only be used with
    /// RSASSA-PSS"), so verifying a v1.5 signature under such a key would
    /// ignore the very restriction the issuer encoded.
    Pkcs1,
    /// RSASSA-PSS over `hash` with MGF1 over `mgf1_hash` (trailer 1) and a
    /// salt of `salt_len` octets: an `rsaEncryption` key, or - unless
    /// `rsa_encryption_only` - an `id-RSASSA-PSS` key whose restriction
    /// permits that signature (RFC 4055 §3.3: digests equal, salt at least
    /// the key's). The `rsa_pss_rsae_*` entries set `rsa_encryption_only`:
    /// RFC 8446 §4.2.3 defines those schemes for a key certified as
    /// `rsaEncryption`, and a PSS-restricted key signs under `rsa_pss_pss_*`.
    Pss {
        hash: HashId,
        mgf1_hash: HashId,
        salt_len: u32,
        rsa_encryption_only: bool,
    },
    /// RSASSA-PSS with SHAKE (RFC 8702): an `rsaEncryption` SPKI, or an
    /// `id-RSASSA-PSS` one with *absent* parameters. `RSASSA-PSS-params`
    /// name a SHA-2 hash and MGF1, which a SHAKE signature can never
    /// satisfy (RFC 4055 §3.3 requires equal hash and MGF), so a restricted
    /// key is refused.
    PssShake,
}

/// Whether an `id-RSASSA-PSS` key carrying `restriction` may be used the
/// way `use_` names: never for PKCS#1 v1.5 or the `rsa_pss_rsae_*`
/// schemes, for SHAKE-PSS only when unrestricted, and for SHA-2 PSS when
/// the restriction permits the parameter set (RFC 4055 §3.3: digests
/// equal, salt at least the key's).
fn check_pss_restriction(restriction: &PssRestriction, use_: KeyUse) -> Result<(), Error> {
    let (hash, mgf1_hash, salt_len) = match use_ {
        KeyUse::Pss {
            hash,
            mgf1_hash,
            salt_len,
            rsa_encryption_only: false,
        } => (hash, mgf1_hash, salt_len),
        KeyUse::PssShake if *restriction == PssRestriction::Unrestricted => return Ok(()),
        _ => return Err(Error::UnsupportedAlgorithm),
    };
    let permitted = restriction.permits_params(&PssParams {
        hash,
        mgf1_hash,
        salt_len,
        trailer_field: 1,
    });
    if permitted {
        Ok(())
    } else {
        Err(Error::UnsupportedAlgorithm)
    }
}

/// The RSA key inside `key`: an `rsaEncryption` key as is, an
/// `id-RSASSA-PSS` key when its restriction permits `use_`
/// ([`check_pss_restriction`]), anything else refused.
fn rsa_key(key: &AnyPublicKey, use_: KeyUse) -> Result<&BoxedRsaPublicKey, Error> {
    match key {
        AnyPublicKey::Rsa(k) => Ok(k),
        AnyPublicKey::RsaPss(k, restriction) => {
            check_pss_restriction(restriction, use_)?;
            Ok(k)
        }
        _ => Err(Error::UnsupportedAlgorithm),
    }
}

/// Bind the key check and verification to the same digest, MGF and salt.
fn verify_pss<D: IdentifiedDigest, M: IdentifiedDigest>(
    key: &AnyPublicKey,
    rsa_encryption_only: bool,
    salt: PssSalt,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let spec = PssSpec::<Mgf1Scheme<D, M>>::new(salt);
    // The key restricts a minimum. The signature fixes an exact length,
    // including when its profile selects the digest width.
    let salt_len = spec
        .salt_len()
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(Error::Malformed)?;
    let key = rsa_key(
        key,
        KeyUse::Pss {
            hash: D::ID,
            mgf1_hash: M::ID,
            salt_len,
            rsa_encryption_only,
        },
    )?;
    spec.verify(key, message, signature).map_err(Error::Rsa)
}

macro_rules! rsa_pkcs1_entry {
    ($(#[$m:meta])* $name:ident, $oid:expr, $tls:expr, $digest:ty) => {
        $(#[$m])*
        pub(crate) struct $name;

        impl SignatureAlgorithm for $name {
            fn id(&self) -> super::AlgorithmId { super::AlgorithmId::$name }
            fn x509_oids(&self) -> &'static [&'static [u64]] { &[$oid] }
            fn tls_schemes(&self) -> &'static [SignatureScheme] { $tls }
            fn verify(&self, key: &AnyPublicKey, message: &[u8], signature: &[u8]) -> Result<(), Error> {
                let key = rsa_key(key, KeyUse::Pkcs1)?;
                key.verify_pkcs1v15::<$digest>(message, signature).map_err(Error::Rsa)
            }
        }
    };
}

/// The RSA-PSS entries: message digest `$digest`; MGF1 over the same digest
/// and salt = digest length under `verify`, the signature's MGF1 digest and
/// salt under `verify_with_params`; `$rsae` restricts the entry to
/// `rsaEncryption` SPKIs.
macro_rules! rsa_pss_entry {
    ($(#[$m:meta])* $name:ident, $tls:expr, $digest:ty, $rsae:expr) => {
        $(#[$m])*
        pub(crate) struct $name;


        impl SignatureAlgorithm for $name {
            fn id(&self) -> super::AlgorithmId { super::AlgorithmId::$name }
            fn x509_oids(&self) -> &'static [&'static [u64]] { &[] }
            fn tls_schemes(&self) -> &'static [SignatureScheme] { $tls }
            fn verify(&self, key: &AnyPublicKey, message: &[u8], signature: &[u8]) -> Result<(), Error> {
                verify_pss::<$digest, $digest>(key, $rsae, PssSalt::Digest, message, signature)
            }
            fn verify_with_params(
                &self,
                key: &AnyPublicKey,
                message: &[u8],
                signature: &[u8],
                params: SignatureParams,
            ) -> Result<(), Error> {
                let p = match params {
                    SignatureParams::None => return self.verify(key, message, signature),
                    SignatureParams::RsaPss(p) => p,
                };
                // The message digest must be the entry's and the trailer
                // field 1 (RFC 4055 §3.1); the MGF1 digest and the salt
                // length are the signature's.
                if p.hash != <$digest as IdentifiedDigest>::ID || p.trailer_field != 1 {
                    return Err(Error::UnsupportedAlgorithm);
                }
                let salt = PssSalt::Exact(usize::try_from(p.salt_len).map_err(|_| Error::Malformed)?);
                match p.mgf1_hash {
                    HashId::Sha256 => verify_pss::<$digest, Sha256>(key, $rsae, salt, message, signature),
                    HashId::Sha384 => verify_pss::<$digest, Sha384>(key, $rsae, salt, message, signature),
                    HashId::Sha512 => verify_pss::<$digest, Sha512>(key, $rsae, salt, message, signature),
                }
            }
        }
    };
}

rsa_pkcs1_entry!(
    /// `rsa_pkcs1_sha1` - RSASSA-PKCS1-v1_5 with SHA-1.
    /// X.509 OID `1.2.840.113549.1.1.5`. Legacy: SHA-1 is collision-broken;
    /// this entry exists in the registry for opt-in interop only and is
    /// **not** on the default whitelist.
    Pkcs1Sha1,
    oid::SHA1_WITH_RSA,
    &[],
    Sha1
);
rsa_pkcs1_entry!(
    /// `rsa_pkcs1_sha256` - RSASSA-PKCS1-v1_5 with SHA-256.
    /// X.509 OID `1.2.840.113549.1.1.11`; TLS scheme `0x0401`.
    Pkcs1Sha256,
    oid::SHA256_WITH_RSA,
    &[SignatureScheme::RSA_PKCS1_SHA256],
    Sha256
);
rsa_pkcs1_entry!(
    /// `rsa_pkcs1_sha384` - RSASSA-PKCS1-v1_5 with SHA-384.
    /// X.509 OID `1.2.840.113549.1.1.12`; TLS scheme `0x0501`.
    Pkcs1Sha384,
    oid::SHA384_WITH_RSA,
    &[SignatureScheme::RSA_PKCS1_SHA384],
    Sha384
);
rsa_pkcs1_entry!(
    /// `rsa_pkcs1_sha512` - RSASSA-PKCS1-v1_5 with SHA-512.
    /// X.509 OID `1.2.840.113549.1.1.13`; only advertised for certificate
    /// signatures, with TLS 1.2 verification available by explicit opt-in.
    Pkcs1Sha512,
    oid::SHA512_WITH_RSA,
    &[],
    Sha512
);

// The PSS-RSAE entries are reached exclusively through their TLS 1.3
// signature-scheme code points (RFC 8446 §4.2.3). They deliberately
// advertise NO X.509 OIDs: in X.509, RSA-PSS signatures are identified by
// `id-RSASSA-PSS` (the `PssPss*` entries below), while the PKCS#1
// `sha*WithRSAEncryption` OIDs identify PKCS#1 v1.5 signatures and belong
// to the `Pkcs1Sha*` entries above. Listing the PKCS#1 OIDs here too (as an
// earlier revision did) made `find_by_oid` correct only by slice ordering.
// RFC 8446 §4.2.3 defines the RSAE code points for a key certified as
// `rsaEncryption`; a PSS-restricted `id-RSASSA-PSS` key is refused here and
// signs under the `rsa_pss_pss_*` code points (the `PssPss*` entries).
rsa_pss_entry!(
    /// `rsa_pss_rsae_sha256` - RSASSA-PSS (MGF1 = SHA-256, salt = 32) on an
    /// `rsaEncryption` SPKI key. TLS scheme `0x0804`; no X.509 OID.
    PssRsaeSha256,
    &[SignatureScheme::RSA_PSS_RSAE_SHA256],
    Sha256,
    true
);
rsa_pss_entry!(
    /// `rsa_pss_rsae_sha384`. TLS scheme `0x0805`; no X.509 OID.
    PssRsaeSha384,
    &[SignatureScheme::RSA_PSS_RSAE_SHA384],
    Sha384,
    true
);
rsa_pss_entry!(
    /// `rsa_pss_rsae_sha512`. TLS scheme `0x0806`; no X.509 OID.
    PssRsaeSha512,
    &[SignatureScheme::RSA_PSS_RSAE_SHA512],
    Sha512,
    true
);

// The `id-RSASSA-PSS` entries, one per SHA-2 message digest, with trailer
// field 1.
//
// In X.509 they verify `id-RSASSA-PSS` signatures, whose digest, MGF and
// salt length live inside the `RSASSA-PSS-params` of the signature's
// AlgorithmIdentifier (RFC 4055 §3.1) - so no entry carries the OID:
// `AnyPublicKey::signature_algorithm` resolves the params to the entry for
// their message digest and passes them to `verify_with_params`, which
// verifies with the signature's MGF1 digest (any SHA-2, equal to the
// message digest or not) and salt length. The signing key may be certified
// as `rsaEncryption` or, PSS-restricted, as `id-RSASSA-PSS`; a key whose
// own RSASSA-PSS-params restrict it to another digest or MGF1 digest, or to
// a longer salt, is refused by `rsa_key` rather than mis-verified (RFC 4055
// §3.3).
//
// In TLS they are the `rsa_pss_pss_*` schemes (RFC 8446 §4.2.3; salt =
// digest length). The RFC ties those code points to an `id-RSASSA-PSS`
// SPKI; the entries accept both forms because the X.509 path needs the
// `rsaEncryption` one, and `tls::crypto::sign::verify_signature` enforces
// the SPKI form per scheme.
rsa_pss_entry!(
    /// RSA-PSS with SHA-256 (MGF1-SHA-256) under `id-RSASSA-PSS`: X.509
    /// signatures whose parameters name SHA-256, reached through
    /// `AnyPublicKey::signature_algorithm` (no OID of its own), and the
    /// TLS scheme `rsa_pss_pss_sha256` (`0x0809`).
    PssPssSha256,
    &[SignatureScheme::RSA_PSS_PSS_SHA256],
    Sha256,
    false
);
rsa_pss_entry!(
    /// RSA-PSS with SHA-384 (MGF1-SHA-384) under `id-RSASSA-PSS`: X.509
    /// signatures whose parameters name SHA-384, and the TLS scheme
    /// `rsa_pss_pss_sha384` (`0x080A`).
    PssPssSha384,
    &[SignatureScheme::RSA_PSS_PSS_SHA384],
    Sha384,
    false
);
rsa_pss_entry!(
    /// RSA-PSS with SHA-512 (MGF1-SHA-512) under `id-RSASSA-PSS`: X.509
    /// signatures whose parameters name SHA-512, and the TLS scheme
    /// `rsa_pss_pss_sha512` (`0x080B`).
    PssPssSha512,
    &[SignatureScheme::RSA_PSS_PSS_SHA512],
    Sha512,
    false
);

/// The RFC 8702 entries: RSASSA-PSS with SHAKE `$xof` as hash and mask
/// generation function and a salt of the hash length, identified in X.509
/// by their own parameterless OID (`id-RSASSA-PSS-SHAKE128` / `-SHAKE256`,
/// §3.1). The key may be certified as `rsaEncryption` or as an unrestricted
/// `id-RSASSA-PSS` key (RFC 8702 §3.3). No TLS scheme exists for them.
macro_rules! rsa_pss_shake_entry {
    ($(#[$m:meta])* $name:ident, $oid:expr, $xof:ty) => {
        $(#[$m])*
        pub(crate) struct $name;

        impl SignatureAlgorithm for $name {
            fn id(&self) -> super::AlgorithmId { super::AlgorithmId::$name }
            fn x509_oids(&self) -> &'static [&'static [u64]] { &[$oid] }
            fn tls_schemes(&self) -> &'static [SignatureScheme] { &[] }
            fn verify(&self, key: &AnyPublicKey, message: &[u8], signature: &[u8]) -> Result<(), Error> {
                let key = rsa_key(key, KeyUse::PssShake)?;
                PssSpec::<ShakeScheme<$xof>>::new(PssSalt::Digest).verify(key, message, signature).map_err(Error::Rsa)
            }
        }
    };
}

rsa_pss_shake_entry!(
    /// `id-RSASSA-PSS-SHAKE128` (`1.3.6.1.5.5.7.6.30`): RSASSA-PSS with
    /// SHAKE128 as hash (32 octets) and MGF, salt 32 (RFC 8702 §3.1).
    PssShake128,
    oid::ID_RSASSA_PSS_SHAKE128,
    Shake128
);
rsa_pss_shake_entry!(
    /// `id-RSASSA-PSS-SHAKE256` (`1.3.6.1.5.5.7.6.31`): RSASSA-PSS with
    /// SHAKE256 as hash (64 octets) and MGF, salt 64 (RFC 8702 §3.1).
    PssShake256,
    oid::ID_RSASSA_PSS_SHAKE256,
    Shake256
);

/// Keeps the `PssShake` bound in use where the entries name a concrete
/// SHAKE, so the trait is what ties the two OIDs to their `hLen`.
const _: () = {
    assert!(<Shake128 as PssShake>::OUTPUT_LEN == 32);
    assert!(<Shake256 as PssShake>::OUTPUT_LEN == 64);
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signature_registry::{find_by_id, find_by_oid, find_by_tls_scheme};
    use crate::test_util::rsa_test_key_a;
    use crate::x509::{AnyPublicKey, SignatureAlgorithmIdentifier};

    #[test]
    fn ids_and_oids_resolve() {
        for (id, scheme) in [
            (
                crate::signature_registry::AlgorithmId::Pkcs1Sha256,
                0x0401u16,
            ),
            (crate::signature_registry::AlgorithmId::Pkcs1Sha384, 0x0501),
            (
                crate::signature_registry::AlgorithmId::PssRsaeSha256,
                0x0804,
            ),
            (
                crate::signature_registry::AlgorithmId::PssRsaeSha384,
                0x0805,
            ),
            (
                crate::signature_registry::AlgorithmId::PssRsaeSha512,
                0x0806,
            ),
            (crate::signature_registry::AlgorithmId::PssPssSha256, 0x0809),
            (crate::signature_registry::AlgorithmId::PssPssSha384, 0x080A),
            (crate::signature_registry::AlgorithmId::PssPssSha512, 0x080B),
        ] {
            let by_id = find_by_id(id);
            assert_eq!(by_id.id(), id);
            let by_scheme =
                find_by_tls_scheme(SignatureScheme(scheme)).unwrap_or_else(|| panic!("{id}"));
            assert_eq!(by_scheme.id(), id);
        }
        // RSA-PKCS1-SHA512 has an X.509 OID but no handshake dispatch.
        assert!(
            find_by_id(crate::signature_registry::AlgorithmId::Pkcs1Sha512).id()
                == crate::signature_registry::AlgorithmId::Pkcs1Sha512
        );
        assert!(find_by_oid(oid::SHA512_WITH_RSA).is_some());
    }

    #[test]
    fn pkcs1_oids_resolve_to_pkcs1_entries_only() {
        // The `sha*WithRSAEncryption` OIDs identify PKCS#1 v1.5 in X.509 and
        // must resolve to the PKCS#1 entries. The PSS-RSAE entries used to
        // also list these OIDs, which made the dispatch depend on
        // `ALGORITHMS` slice ordering - they now carry no X.509 OIDs at all
        // (RSA-PSS in X.509 is `id-RSASSA-PSS`).
        for (o, id) in [
            (
                oid::SHA256_WITH_RSA,
                crate::signature_registry::AlgorithmId::Pkcs1Sha256,
            ),
            (
                oid::SHA384_WITH_RSA,
                crate::signature_registry::AlgorithmId::Pkcs1Sha384,
            ),
            (
                oid::SHA512_WITH_RSA,
                crate::signature_registry::AlgorithmId::Pkcs1Sha512,
            ),
        ] {
            assert_eq!(find_by_oid(o).unwrap_or_else(|| panic!("{id}")).id(), id);
        }
        for id in [
            crate::signature_registry::AlgorithmId::PssRsaeSha256,
            crate::signature_registry::AlgorithmId::PssRsaeSha384,
            crate::signature_registry::AlgorithmId::PssRsaeSha512,
            crate::signature_registry::AlgorithmId::PssPssSha256,
            crate::signature_registry::AlgorithmId::PssPssSha384,
            crate::signature_registry::AlgorithmId::PssPssSha512,
        ] {
            assert!(
                find_by_id(id).x509_oids().is_empty(),
                "{id} must not advertise X.509 OIDs"
            );
        }
        // `id-RSASSA-PSS` names no digest by itself: the OID lookup resolves
        // nothing, the signature's parameters pick the entry.
        assert!(find_by_oid(oid::ID_RSASSA_PSS).is_none());
    }

    fn boxed_pk_from_rsa_test_key() -> BoxedRsaPublicKey {
        let pk = rsa_test_key_a().public_key();
        let mut n = [0u8; 256];
        pk.modulus().write_be_bytes(&mut n);
        let mut e = [0u8; 256];
        pk.exponent().write_be_bytes(&mut e);
        BoxedRsaPublicKey::try_new(
            crate::bignum::BoxedUint::from_be_bytes(&n),
            crate::bignum::BoxedUint::from_be_bytes(&e),
        )
        .unwrap()
    }

    #[test]
    fn pkcs1_sha1_verify_via_registry() {
        // SHA-1 is in the registry for opt-in interop. The verify path
        // round-trips a freshly minted SHA-1 RSA signature.
        let key = rsa_test_key_a();
        let spki = AnyPublicKey::Rsa(boxed_pk_from_rsa_test_key());
        let sig = key.sign_pkcs1v15::<crate::hash::Sha1>(b"hi").unwrap();
        let algo = find_by_id(crate::signature_registry::AlgorithmId::Pkcs1Sha1);
        algo.verify(&spki, b"hi", &sig).unwrap();
        assert!(algo.verify(&spki, b"other", &sig).is_err());
        // No TLS scheme.
        assert!(algo.tls_schemes().is_empty());
    }

    /// RFC 8446 §4.2.3 defines the `rsa_pss_rsae_*` schemes for a key
    /// certified as `rsaEncryption`: the RSAE entries refuse an
    /// `id-RSASSA-PSS` SPKI (restricted or not), and the key-size hook
    /// agrees. The `rsa-pss-pss-*` entries keep accepting both forms - the
    /// X.509 path needs the `rsaEncryption` one - and the TLS layer
    /// enforces the form per scheme.
    #[test]
    fn pss_rsae_entries_require_rsa_encryption_spki() {
        let key = rsa_test_key_a();
        let mut rng = crate::rng::HmacDrbg::<Sha256>::new(b"reg-rsae-form", b"n", &[]);
        let sig = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let rsae_spki = AnyPublicKey::Rsa(boxed_pk_from_rsa_test_key());
        let unrestricted = pss_spki(None);
        let restricted = pss_spki(Some(pss_params(oid::ID_SHA256, oid::ID_SHA256, 32)));
        let rsae = find_by_id(crate::signature_registry::AlgorithmId::PssRsaeSha256);
        let pss = find_by_id(crate::signature_registry::AlgorithmId::PssPssSha256);
        rsae.verify(&rsae_spki, b"hi", &sig).unwrap();
        for spki in [&unrestricted, &restricted] {
            assert_eq!(
                rsae.verify(spki, b"hi", &sig).err(),
                Some(Error::UnsupportedAlgorithm)
            );
            pss.verify(spki, b"hi", &sig).unwrap();
        }
        pss.verify(&rsae_spki, b"hi", &sig).unwrap();
    }

    /// The RFC 8702 entries resolve by id and by their own OID (no TLS
    /// scheme), verify a SHAKE-PSS signature under an `rsaEncryption` SPKI
    /// and under an unrestricted `id-RSASSA-PSS` SPKI, refuse a restricted
    /// `id-RSASSA-PSS` key (whose params name SHA-2 / MGF1), reject the
    /// other SHAKE's signature, and take only parameterless identifiers.
    #[test]
    fn pss_shake_entries_verify_via_registry() {
        use crate::hash::{Shake128, Shake256};
        let key = rsa_test_key_a();
        let mut rng = crate::rng::HmacDrbg::<Sha256>::new(b"reg-pss-shake", b"n", &[]);
        let sig128 = PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Digest)
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let sig256 = PssSpec::<ShakeScheme<Shake256>>::new(PssSalt::Digest)
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let rsae_spki = AnyPublicKey::Rsa(boxed_pk_from_rsa_test_key());
        let unrestricted = pss_spki(None);
        let restricted = pss_spki(Some(pss_params(oid::ID_SHA256, oid::ID_SHA256, 32)));

        for (id, o, sig, other) in [
            (
                crate::signature_registry::AlgorithmId::PssShake128,
                oid::ID_RSASSA_PSS_SHAKE128,
                &sig128,
                &sig256,
            ),
            (
                crate::signature_registry::AlgorithmId::PssShake256,
                oid::ID_RSASSA_PSS_SHAKE256,
                &sig256,
                &sig128,
            ),
        ] {
            let algo = find_by_id(id);
            assert_eq!(find_by_oid(o).unwrap_or_else(|| panic!("{id}")).id(), id);
            assert!(algo.tls_schemes().is_empty());
            for spki in [&rsae_spki, &unrestricted] {
                algo.verify(spki, b"hi", sig).unwrap();
                assert!(algo.verify(spki, b"other", sig).is_err());
                assert!(algo.verify(spki, b"hi", other).is_err());
            }
            assert_eq!(
                algo.verify(&restricted, b"hi", sig).err(),
                Some(Error::UnsupportedAlgorithm)
            );
            // Parameters belonging to `id-RSASSA-PSS` are refused.
            let params = PssParams::for_hash(HashId::Sha256);
            assert_eq!(
                algo.verify_with_params(&rsae_spki, b"hi", sig, SignatureParams::RsaPss(params))
                    .err(),
                Some(Error::UnsupportedAlgorithm)
            );
            algo.verify_with_params(&rsae_spki, b"hi", sig, SignatureParams::None)
                .unwrap();

            // Through the X.509 dispatch: the identifier must be the bare
            // OID (RFC 8702 §3.1), and an `AnyPublicKey` routes it to this
            // entry - for an `rsaEncryption` key and an unrestricted PSS
            // key, never for a restricted one.
            use crate::der::{encode_null, encode_sequence, oid_tlv};
            let algid =
                SignatureAlgorithmIdentifier::from_der(&encode_sequence(&oid_tlv(o))).unwrap();
            assert_eq!(algid.oid(), o);
            assert!(algid.pss_params().is_none());
            assert_eq!(
                SignatureAlgorithmIdentifier::from_der(&encode_sequence(
                    &[oid_tlv(o), encode_null()].concat()
                ))
                .err(),
                Some(Error::Der(crate::der::Error::TrailingData))
            );
            for pk in [&rsae_spki, &unrestricted] {
                assert_eq!(
                    pk.signature_algorithm(&algid)
                        .map(crate::signature_registry::SignatureAlgorithm::id),
                    Some(id)
                );
                pk.verify(&algid, b"hi", sig).unwrap();
                assert!(pk.verify(&algid, b"hi", other).is_err());
            }
            let pk = &restricted;
            assert!(pk.signature_algorithm(&algid).is_none());
            assert_eq!(
                pk.verify(&algid, b"hi", sig).err(),
                Some(Error::UnsupportedAlgorithm)
            );
        }
    }

    #[test]
    fn pss_pss_sha256_verify_accepts_rsa_encryption_spki() {
        // An `id-RSASSA-PSS` *signature* may be made under a key certified
        // as plain `rsaEncryption` (RFC 4055 §3.1 only constrains the
        // parameters when the key is `id-RSASSA-PSS`), so the X.509 PSS
        // entries accept both SPKI forms.
        let key = rsa_test_key_a();
        let spki = AnyPublicKey::Rsa(boxed_pk_from_rsa_test_key());
        let mut rng = crate::rng::HmacDrbg::<Sha256>::new(b"reg-pss-pss", b"n", &[]);
        let sig = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let algo = find_by_id(crate::signature_registry::AlgorithmId::PssPssSha256);
        algo.verify(&spki, b"hi", &sig).unwrap();
    }

    /// Builds an `id-RSASSA-PSS` SPKI around the shared RSA test key, with
    /// the given AlgorithmIdentifier parameters (`None` = absent =
    /// unrestricted key), parsed back into the key the registry verifies
    /// under.
    fn pss_spki(params: Option<alloc::vec::Vec<u8>>) -> AnyPublicKey {
        AnyPublicKey::from_spki_der(&pss_spki_der(params)).unwrap()
    }

    fn pss_spki_der(params: Option<alloc::vec::Vec<u8>>) -> alloc::vec::Vec<u8> {
        use crate::der::{encode_bit_string, encode_sequence, oid_tlv};
        let pkcs1 = boxed_pk_from_rsa_test_key().to_pkcs1_der();
        let mut algid = oid_tlv(oid::ID_RSASSA_PSS);
        if let Some(p) = params {
            algid.extend_from_slice(&p);
        }
        encode_sequence(&[encode_sequence(&algid), encode_bit_string(&pkcs1)].concat())
    }

    /// Encodes an `RSASSA-PSS-params` SEQUENCE with the given hash OID, MGF1
    /// hash OID, and salt length (trailerField left absent = DEFAULT 1).
    fn pss_params(hash: &[u64], mgf1_hash: &[u64], salt_len: u8) -> alloc::vec::Vec<u8> {
        use crate::der::{encode_context, encode_integer, encode_null, encode_sequence, oid_tlv};
        let hash_algid = encode_sequence(&[oid_tlv(hash), encode_null()].concat());
        let mgf1_hash_algid = encode_sequence(&[oid_tlv(mgf1_hash), encode_null()].concat());
        let mgf_algid = encode_sequence(&[oid_tlv(oid::ID_MGF1), mgf1_hash_algid].concat());
        encode_sequence(
            &[
                encode_context(0, &hash_algid),
                encode_context(1, &mgf_algid),
                encode_context(2, &encode_integer(&[salt_len])),
            ]
            .concat(),
        )
    }

    #[test]
    fn pss_pss_sha256_validates_rsassa_pss_params() {
        use crate::der::encode_sequence;
        let key = rsa_test_key_a();
        let mut rng = crate::rng::HmacDrbg::<Sha256>::new(b"reg-pss-params", b"n", &[]);
        let sig = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let algo = find_by_id(crate::signature_registry::AlgorithmId::PssPssSha256);

        // Absent parameters: unrestricted key, accepted.
        algo.verify(&pss_spki(None), b"hi", &sig).unwrap();
        // The supported parameter set (SHA-256 / MGF1-SHA-256 / salt 32).
        let good = pss_params(oid::ID_SHA256, oid::ID_SHA256, 32);
        algo.verify(&pss_spki(Some(good)), b"hi", &sig).unwrap();

        // An empty params SEQUENCE means ALL fields take their DER DEFAULTs -
        // SHA-1 / MGF1-SHA-1 / salt 20 - which no key parse accepts.
        let empty = encode_sequence(&[]);
        assert_eq!(
            AnyPublicKey::from_spki_der(&pss_spki_der(Some(empty))).err(),
            Some(Error::UnsupportedAlgorithm)
        );
        // Mismatched hash or MGF1 hash must each reject.
        let bad_hash = pss_params(oid::ID_SHA384, oid::ID_SHA256, 32);
        assert!(algo.verify(&pss_spki(Some(bad_hash)), b"hi", &sig).is_err());
        let bad_mgf = pss_params(oid::ID_SHA256, oid::ID_SHA384, 32);
        assert!(algo.verify(&pss_spki(Some(bad_mgf)), b"hi", &sig).is_err());
        // RFC 4055 §3.3: the signature's salt (32 here) must be at least the
        // key's - a key restricted to salt 20 accepts it, one restricted to
        // salt 48 does not.
        let short_salt = pss_params(oid::ID_SHA256, oid::ID_SHA256, 20);
        algo.verify(&pss_spki(Some(short_salt)), b"hi", &sig)
            .unwrap();
        let long_salt = pss_params(oid::ID_SHA256, oid::ID_SHA256, 48);
        assert!(
            algo.verify(&pss_spki(Some(long_salt)), b"hi", &sig)
                .is_err()
        );
    }

    /// `verify_with_params` honours the signature's `RSASSA-PSS-params`:
    /// the salt length is the signature's (not assumed equal to the
    /// digest), parameters naming another digest or trailer are refused,
    /// parameters naming another MGF1 digest verify under that digest (and
    /// so fail for a plain-profile signature), and a restricted key bounds
    /// the salt from below.
    #[test]
    fn pss_verify_with_params_uses_the_signature_salt_length() {
        let key = rsa_test_key_a();
        let mut rng = crate::rng::HmacDrbg::<Sha256>::new(b"reg-pss-salt", b"n", &[]);
        let sig32 = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let sig20 = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(20))
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let sig0 = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(0))
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let algo = find_by_id(crate::signature_registry::AlgorithmId::PssPssSha256);
        let params = |salt_len| {
            SignatureParams::RsaPss(PssParams {
                hash: HashId::Sha256,
                mgf1_hash: HashId::Sha256,
                salt_len,
                trailer_field: 1,
            })
        };
        let unrestricted = pss_spki(None);
        for (sig, salt) in [(&sig32, 32), (&sig20, 20), (&sig0, 0)] {
            algo.verify_with_params(&unrestricted, b"hi", sig, params(salt))
                .unwrap();
            assert!(
                algo.verify_with_params(&unrestricted, b"other", sig, params(salt))
                    .is_err()
            );
            for other in [0, 20, 32] {
                if other != salt {
                    assert!(
                        algo.verify_with_params(&unrestricted, b"hi", sig, params(other))
                            .is_err(),
                        "salt {salt} accepted as {other}"
                    );
                }
            }
        }
        // `None` params = the entry's default profile (salt = digest length).
        algo.verify_with_params(&unrestricted, b"hi", &sig32, SignatureParams::None)
            .unwrap();
        assert!(
            algo.verify_with_params(&unrestricted, b"hi", &sig20, SignatureParams::None)
                .is_err()
        );
        // Parameters for another digest, MGF1 digest or trailer: refused.
        assert_eq!(
            algo.verify_with_params(
                &unrestricted,
                b"hi",
                &sig32,
                SignatureParams::RsaPss(PssParams::for_hash(HashId::Sha384))
            )
            .err(),
            Some(Error::UnsupportedAlgorithm)
        );
        assert_eq!(
            algo.verify_with_params(
                &unrestricted,
                b"hi",
                &sig32,
                SignatureParams::RsaPss(PssParams {
                    hash: HashId::Sha256,
                    mgf1_hash: HashId::Sha384,
                    salt_len: 32,
                    trailer_field: 1,
                })
            )
            .err(),
            Some(Error::Rsa(crate::rsa::Error::Verification))
        );
        assert_eq!(
            algo.verify_with_params(
                &unrestricted,
                b"hi",
                &sig32,
                SignatureParams::RsaPss(PssParams {
                    hash: HashId::Sha256,
                    mgf1_hash: HashId::Sha256,
                    salt_len: 32,
                    trailer_field: 2,
                })
            )
            .err(),
            Some(Error::UnsupportedAlgorithm)
        );
        // A key restricted to salt 32 refuses a salt-20 signature even with
        // honest parameters; a key restricted to salt 20 accepts both.
        let r32 = pss_spki(Some(pss_params(oid::ID_SHA256, oid::ID_SHA256, 32)));
        let r20 = pss_spki(Some(pss_params(oid::ID_SHA256, oid::ID_SHA256, 20)));
        assert_eq!(
            algo.verify_with_params(&r32, b"hi", &sig20, params(20))
                .err(),
            Some(Error::UnsupportedAlgorithm)
        );
        algo.verify_with_params(&r20, b"hi", &sig20, params(20))
            .unwrap();
        algo.verify_with_params(&r20, b"hi", &sig32, params(32))
            .unwrap();
        // Non-PSS entries take no parameters.
        assert_eq!(
            find_by_id(crate::signature_registry::AlgorithmId::Pkcs1Sha256)
                .verify_with_params(&unrestricted, b"hi", &sig32, params(32))
                .err(),
            Some(Error::UnsupportedAlgorithm)
        );
    }

    /// RFC 8017 §8.1 / RFC 4055 §3.1: the MGF1 digest is a parameter of its
    /// own. A signature made with `<SHA-256, MGF1-SHA-384>` (and the
    /// Wycheproof `sha512_mgf1sha256_32` profile) verifies through the
    /// entry for its *message* digest under parameters naming that MGF1
    /// digest - for an unrestricted key and for a key restricted to exactly
    /// that pair - and under no other parameters; a key restricted to the
    /// plain profile refuses the pair, and the key-size probe accepts every
    /// SPKI `verify_with_params` would.
    #[test]
    fn pss_verify_with_params_honours_the_mgf1_digest() {
        let key = rsa_test_key_a();
        let mut rng = crate::rng::HmacDrbg::<Sha256>::new(b"reg-pss-mgf", b"n", &[]);
        let plain = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let mixed = PssSpec::<Mgf1Scheme<Sha256, Sha384>>::new(PssSalt::Digest)
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let algo = find_by_id(crate::signature_registry::AlgorithmId::PssPssSha256);
        let params = |mgf1_hash| {
            SignatureParams::RsaPss(PssParams {
                hash: HashId::Sha256,
                mgf1_hash,
                salt_len: 32,
                trailer_field: 1,
            })
        };
        let unrestricted = pss_spki(None);
        let r_mixed = pss_spki(Some(pss_params(oid::ID_SHA256, oid::ID_SHA384, 32)));
        let r_plain = pss_spki(Some(pss_params(oid::ID_SHA256, oid::ID_SHA256, 32)));
        let rsa_spki = AnyPublicKey::Rsa(boxed_pk_from_rsa_test_key());

        for spki in [&unrestricted, &r_mixed, &rsa_spki] {
            algo.verify_with_params(spki, b"hi", &mixed, params(HashId::Sha384))
                .unwrap();
            assert!(
                algo.verify_with_params(spki, b"other", &mixed, params(HashId::Sha384))
                    .is_err()
            );
            // Another MGF1 digest: a verification failure for the keys
            // that permit it, a refused parameter set for the restricted one.
            assert!(
                algo.verify_with_params(spki, b"hi", &mixed, params(HashId::Sha512))
                    .is_err()
            );
        }
        assert_eq!(
            algo.verify_with_params(&unrestricted, b"hi", &mixed, params(HashId::Sha512))
                .err(),
            Some(Error::Rsa(crate::rsa::Error::Verification))
        );
        // The plain-profile signature does not verify under the mixed
        // parameters, nor the mixed one under the plain parameters or the
        // parameterless default profile.
        assert_eq!(
            algo.verify_with_params(&unrestricted, b"hi", &plain, params(HashId::Sha384))
                .err(),
            Some(Error::Rsa(crate::rsa::Error::Verification))
        );
        assert_eq!(
            algo.verify_with_params(&unrestricted, b"hi", &mixed, params(HashId::Sha256))
                .err(),
            Some(Error::Rsa(crate::rsa::Error::Verification))
        );
        assert!(
            algo.verify_with_params(&unrestricted, b"hi", &mixed, SignatureParams::None)
                .is_err()
        );
        // Restrictions are honoured in both directions (RFC 4055 §3.3).
        assert_eq!(
            algo.verify_with_params(&r_plain, b"hi", &mixed, params(HashId::Sha384))
                .err(),
            Some(Error::UnsupportedAlgorithm)
        );
        assert_eq!(
            algo.verify_with_params(&r_mixed, b"hi", &plain, params(HashId::Sha256))
                .err(),
            Some(Error::UnsupportedAlgorithm)
        );
        assert_eq!(
            algo.verify(&r_mixed, b"hi", &plain).err(),
            Some(Error::UnsupportedAlgorithm)
        );
        // Another entry never verifies these parameters: the message digest
        // is the entry's.
        assert_eq!(
            find_by_id(crate::signature_registry::AlgorithmId::PssPssSha384)
                .verify_with_params(&unrestricted, b"hi", &mixed, params(HashId::Sha384))
                .err(),
            Some(Error::UnsupportedAlgorithm)
        );

        // SHA-512 message digest with MGF1-SHA-256 and a 32-octet salt: the
        // `rsa_pss_2048_sha512_mgf1sha256_32_params` Wycheproof profile.
        let sig = PssSpec::<Mgf1Scheme<Sha512, Sha256>>::new(PssSalt::Exact(32))
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let p = SignatureParams::RsaPss(PssParams {
            hash: HashId::Sha512,
            mgf1_hash: HashId::Sha256,
            salt_len: 32,
            trailer_field: 1,
        });
        let a512 = find_by_id(crate::signature_registry::AlgorithmId::PssPssSha512);
        a512.verify_with_params(&unrestricted, b"hi", &sig, p)
            .unwrap();
        let r = pss_spki(Some(pss_params(oid::ID_SHA512, oid::ID_SHA256, 32)));
        a512.verify_with_params(&r, b"hi", &sig, p).unwrap();
        assert!(a512.verify_with_params(&r, b"other", &sig, p).is_err());
        assert!(
            a512.verify_with_params(
                &unrestricted,
                b"hi",
                &sig,
                SignatureParams::RsaPss(PssParams::for_hash(HashId::Sha512))
            )
            .is_err()
        );
        // The parameter set round-trips through `AnyPublicKey`.
        let any = r;
        let alg = SignatureAlgorithmIdentifier::rsa_pss(PssParams {
            hash: HashId::Sha512,
            mgf1_hash: HashId::Sha256,
            salt_len: 32,
            trailer_field: 1,
        });
        assert_eq!(
            any.signature_algorithm(&alg).unwrap().id(),
            crate::signature_registry::AlgorithmId::PssPssSha512
        );
        any.verify(&alg, b"hi", &sig).unwrap();
        assert!(any.verify(&alg, b"hi", &plain).is_err());
    }

    /// The SHA-384 / SHA-512 PSS-PSS entries mirror the SHA-256 one: an
    /// unrestricted key or a key restricted to exactly their profile
    /// verifies, a key restricted to another digest does not, and a
    /// signature over the other digest never verifies. The key's
    /// restriction and the signature's parameters route to them via
    /// `AnyPublicKey::signature_algorithm`.
    #[test]
    fn pss_pss_sha384_and_sha512_follow_the_key_restriction() {
        let key = rsa_test_key_a();
        let mut rng = crate::rng::HmacDrbg::<Sha256>::new(b"reg-pss-384-512", b"n", &[]);
        let sig384 = PssSpec::<Mgf1Scheme<Sha384>>::new(PssSalt::Digest)
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let sig512 = PssSpec::<Mgf1Scheme<Sha512>>::new(PssSalt::Digest)
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let a384 = find_by_id(crate::signature_registry::AlgorithmId::PssPssSha384);
        let a512 = find_by_id(crate::signature_registry::AlgorithmId::PssPssSha512);
        assert!(a384.x509_oids().is_empty() && a512.x509_oids().is_empty());
        assert_eq!(a384.tls_schemes(), &[SignatureScheme::RSA_PSS_PSS_SHA384]);
        assert_eq!(a512.tls_schemes(), &[SignatureScheme::RSA_PSS_PSS_SHA512]);

        let r384 = pss_spki(Some(pss_params(oid::ID_SHA384, oid::ID_SHA384, 48)));
        let r512 = pss_spki(Some(pss_params(oid::ID_SHA512, oid::ID_SHA512, 64)));
        let r256 = pss_spki(Some(pss_params(oid::ID_SHA256, oid::ID_SHA256, 32)));
        a384.verify(&pss_spki(None), b"hi", &sig384).unwrap();
        a384.verify(&r384, b"hi", &sig384).unwrap();
        a512.verify(&pss_spki(None), b"hi", &sig512).unwrap();
        a512.verify(&r512, b"hi", &sig512).unwrap();
        // Wrong digest for the entry, or a key pinned elsewhere.
        assert!(a384.verify(&pss_spki(None), b"hi", &sig512).is_err());
        assert!(a384.verify(&r256, b"hi", &sig384).is_err());
        assert!(a384.verify(&r512, b"hi", &sig384).is_err());
        assert!(a512.verify(&r256, b"hi", &sig512).is_err());
        // The RSAE entries never accept a PSS-restricted key, whatever its
        // digest (RFC 8446 §4.2.3).
        assert!(
            find_by_id(crate::signature_registry::AlgorithmId::PssRsaeSha384)
                .verify(&r384, b"hi", &sig384)
                .is_err()
        );
        // The key's own dispatch picks the entry for the signature's digest,
        // gated by its restriction.
        let any = r384;
        let alg384 = SignatureAlgorithmIdentifier::rsa_pss(PssParams::for_hash(HashId::Sha384));
        let alg512 = SignatureAlgorithmIdentifier::rsa_pss(PssParams::for_hash(HashId::Sha512));
        assert_eq!(
            any.signature_algorithm(&alg384).unwrap().id(),
            crate::signature_registry::AlgorithmId::PssPssSha384
        );
        assert!(any.signature_algorithm(&alg512).is_none());
        any.verify(&alg384, b"hi", &sig384).unwrap();
        assert!(any.verify(&alg512, b"hi", &sig512).is_err());
        assert!(any.verify(&alg384, b"hi", &sig512).is_err());
    }

    /// RFC 4055 §1.2: an `id-RSASSA-PSS` SPKI is a *restricted* key - "the
    /// key MUST only be used with RSASSA-PSS". The PKCS#1 v1.5 entries used
    /// to accept it (they shared the permissive SPKI parser), verifying v1.5
    /// signatures under a key whose issuer restricted it to PSS.
    #[test]
    fn pkcs1_entries_reject_pss_restricted_keys() {
        let key = rsa_test_key_a();
        let spki = pss_spki(None); // id-RSASSA-PSS, unrestricted parameters
        let sig = key.sign_pkcs1v15::<Sha256>(b"hi").unwrap();
        for id in [
            crate::signature_registry::AlgorithmId::Pkcs1Sha256,
            crate::signature_registry::AlgorithmId::Pkcs1Sha384,
            crate::signature_registry::AlgorithmId::Pkcs1Sha1,
        ] {
            let algo = find_by_id(id);
            assert!(
                algo.verify(&spki, b"hi", &sig).is_err(),
                "{id} must refuse a PSS-restricted key"
            );
        }
        // The same signature under an `rsaEncryption` SPKI still verifies.
        let rsa_spki = AnyPublicKey::Rsa(boxed_pk_from_rsa_test_key());
        find_by_id(crate::signature_registry::AlgorithmId::Pkcs1Sha256)
            .verify(&rsa_spki, b"hi", &sig)
            .unwrap();
    }

    #[test]
    fn pkcs1_sha256_verify_via_registry() {
        let key = rsa_test_key_a();
        let spki = AnyPublicKey::Rsa(boxed_pk_from_rsa_test_key());
        let sig = key.sign_pkcs1v15::<Sha256>(b"hi").unwrap();

        let algo = find_by_id(crate::signature_registry::AlgorithmId::Pkcs1Sha256);
        algo.verify(&spki, b"hi", &sig).unwrap();
        assert!(algo.verify(&spki, b"other", &sig).is_err());
    }
}
