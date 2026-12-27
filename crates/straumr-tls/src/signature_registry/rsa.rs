//! RSA signatures: PKCS#1 v1.5, RSASSA-PSS with SHA-2 and RSASSA-PSS with SHAKE (RFC 8702).
//!
//! Each function takes the already-parsed key (the SPKI is walked once, by
//! [`keys`](straumr_crypto::keys)) and checks that its form - `rsaEncryption`, or
//! `id-RSASSA-PSS` and its restriction - permits the signature.

use super::RsaForm;
use crate::x509::Error;
use straumr_crypto::keys::{AnyPublicKey, PssParams, PssRestriction};
use straumr_crypto::rsa::{
    self, BoxedRsaPublicKey, Mgf1Scheme, Pkcs1Digest, PssSalt, PssShake, PssSpec, ShakeScheme,
};
use straumr_crypto::with_digest;

/// The RSA key inside `key`: an `rsaEncryption` key as is, an `id-RSASSA-PSS` key when
/// `permitted` says so of its restriction, anything else refused.
fn rsa_key(
    key: &AnyPublicKey,
    permitted: impl FnOnce(&PssRestriction) -> bool,
) -> Result<&BoxedRsaPublicKey, Error> {
    match key {
        AnyPublicKey::Rsa(k) => Ok(k),
        AnyPublicKey::RsaPss(k, restriction) if permitted(restriction) => Ok(k),
        AnyPublicKey::RsaPss(..)
        | AnyPublicKey::Ecdsa(_)
        | AnyPublicKey::X25519(_)
        | AnyPublicKey::MlDsa(_) => Err(Error::UnsupportedAlgorithm),
    }
}

/// PKCS#1 v1.5, by an `rsaEncryption` key only. RFC 4055 §1.2 makes `id-RSASSA-PSS` a *key
/// restriction* ("the key MUST only be used with RSASSA-PSS"), so verifying a v1.5 signature
/// under such a key would ignore the very restriction the issuer encoded.
pub(super) fn verify_pkcs1<D: Pkcs1Digest>(
    key: &AnyPublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let key = rsa_key(key, |_| false)?;
    key.verify_pkcs1v15::<D>(message, signature)
        .map_err(Error::Rsa)
}

/// RSASSA-PSS with exactly these `params`, whose trailer field the caller has found to be 1.
///
/// An `id-RSASSA-PSS` key has to permit them (RFC 4055 §3.3: digests equal, salt at least the
/// key's). For [`RsaForm::RsaEncryption`] such a key is refused: RFC 8446 §4.2.3 defines
/// `rsa_pss_rsae_*` for a key certified as `rsaEncryption`. An `rsaEncryption` key passes for
/// either form, since the arithmetic is the same. It is
/// [`operation`](super::operation) that tells the two apart there.
pub(super) fn verify_pss(
    form: RsaForm,
    params: &PssParams,
    key: &AnyPublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    // The key restricts a minimum. The signature fixes an exact length,
    // including when its profile selects the digest width.
    let key = rsa_key(key, |restriction| match form {
        RsaForm::RsaEncryption => false,
        RsaForm::RsassaPss => restriction.permits_params(params),
    })?;
    // No modulus has room for a salt that does not even fit into the memory.
    let Ok(salt_len) = usize::try_from(params.salt_len) else {
        return Err(Error::Rsa(rsa::Error::Verification));
    };
    let salt = PssSalt::Exact(salt_len);
    with_digest!(params.hash, D => with_digest!(params.mgf1_hash, M => {
        PssSpec::<Mgf1Scheme<D, M>>::new(salt).verify(key, message, signature)
    }))
    .map_err(Error::Rsa)
}

/// RSASSA-PSS with SHAKE `X` as hash and mask generation function and a salt of the hash
/// length. The key may be certified as `rsaEncryption` or as an *unrestricted* `id-RSASSA-PSS`
/// key (RFC 8702 §3.3). `RSASSA-PSS-params` name a SHA-2 hash and MGF1, which a SHAKE signature
/// can never satisfy (RFC 4055 §3.3 requires equal hash and MGF).
pub(super) fn verify_shake<X: PssShake>(
    key: &AnyPublicKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let key = rsa_key(key, |restriction| {
        *restriction == PssRestriction::Unrestricted
    })?;
    PssSpec::<ShakeScheme<X>>::new(PssSalt::Digest)
        .verify(key, message, signature)
        .map_err(Error::Rsa)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signature_registry::{find_by_oid, resolve, verify};
    use crate::test_util::rsa_test_key_a;
    use crate::x509::{SignatureAlgorithmIdentifier, SignatureParams};
    use straumr_crypto::algorithm_oid;
    use straumr_crypto::der::Oid;
    use straumr_crypto::hash::{HashId, Sha256, Sha384, Sha512};

    #[test]
    fn pkcs1_oids_resolve_to_pkcs1_entries_only() {
        // The `sha*WithRSAEncryption` OIDs identify PKCS#1 v1.5 in X.509 and
        // must resolve to the PKCS#1 entries. The PSS-RSAE entries used to
        // also list these OIDs, which made the dispatch depend on
        // `ALGORITHMS` slice ordering - they now carry no X.509 OIDs at all
        // (RSA-PSS in X.509 is `id-RSASSA-PSS`).
        for (o, id) in [
            (
                algorithm_oid::SHA256_WITH_RSA,
                crate::signature_registry::AlgorithmId::Pkcs1Sha256,
            ),
            (
                algorithm_oid::SHA384_WITH_RSA,
                crate::signature_registry::AlgorithmId::Pkcs1Sha384,
            ),
            (
                algorithm_oid::SHA512_WITH_RSA,
                crate::signature_registry::AlgorithmId::Pkcs1Sha512,
            ),
        ] {
            assert_eq!(find_by_oid(o).unwrap_or_else(|| panic!("{id}")), id);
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
                id.x509_oid().is_none(),
                "{id} must not advertise X.509 OIDs"
            );
        }
        // `id-RSASSA-PSS` names no digest by itself: the OID lookup resolves
        // nothing, the signature's parameters pick the entry.
        assert!(find_by_oid(algorithm_oid::ID_RSASSA_PSS).is_none());
    }

    fn boxed_pk_from_rsa_test_key() -> BoxedRsaPublicKey {
        let pk = rsa_test_key_a().public_key().clone();
        let mut n = [0u8; 256];
        pk.modulus().write_be_bytes(&mut n);
        let mut e = [0u8; 256];
        pk.exponent().write_be_bytes(&mut e);
        BoxedRsaPublicKey::try_new(
            straumr_crypto::bignum::BoxedUint::from_be_bytes(&n),
            straumr_crypto::bignum::BoxedUint::from_be_bytes(&e),
        )
        .unwrap()
    }

    #[test]
    fn pkcs1_sha1_verify_via_registry() {
        // SHA-1 is in the registry for opt-in interop. The verify path
        // round-trips a freshly minted SHA-1 RSA signature.
        let key = rsa_test_key_a();
        let spki = AnyPublicKey::Rsa(boxed_pk_from_rsa_test_key());
        let sig = key
            .sign_pkcs1v15::<straumr_crypto::hash::Sha1>(b"hi")
            .unwrap();
        let algo = crate::signature_registry::AlgorithmId::Pkcs1Sha1;
        algo.verify(&spki, b"hi", &sig).unwrap();
        assert!(algo.verify(&spki, b"other", &sig).is_err());
    }

    /// RFC 8446 §4.2.3 defines the `rsa_pss_rsae_*` schemes for a key
    /// certified as `rsaEncryption`: the RSAE entries refuse an
    /// `id-RSASSA-PSS` SPKI (restricted or not), and the key-size hook
    /// agrees. The `rsa-pss-pss-*` entries verify under both forms.
    #[test]
    fn pss_rsae_entries_require_rsa_encryption_spki() {
        let key = rsa_test_key_a();
        let mut rng = crate::test_util::drbg(b"reg-rsae-form", b"n");
        let sig = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let rsae_spki = AnyPublicKey::Rsa(boxed_pk_from_rsa_test_key());
        let unrestricted = pss_spki(None);
        let restricted = pss_spki(Some(pss_params(
            algorithm_oid::ID_SHA256,
            algorithm_oid::ID_SHA256,
            32,
        )));
        let rsae = crate::signature_registry::AlgorithmId::PssRsaeSha256;
        let pss = crate::signature_registry::AlgorithmId::PssPssSha256;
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
        use straumr_crypto::hash::{Shake128, Shake256};
        let key = rsa_test_key_a();
        let mut rng = crate::test_util::drbg(b"reg-pss-shake", b"n");
        let sig128 = PssSpec::<ShakeScheme<Shake128>>::new(PssSalt::Digest)
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let sig256 = PssSpec::<ShakeScheme<Shake256>>::new(PssSalt::Digest)
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let rsae_spki = AnyPublicKey::Rsa(boxed_pk_from_rsa_test_key());
        let unrestricted = pss_spki(None);
        let restricted = pss_spki(Some(pss_params(
            algorithm_oid::ID_SHA256,
            algorithm_oid::ID_SHA256,
            32,
        )));

        for (id, o, sig, other) in [
            (
                crate::signature_registry::AlgorithmId::PssShake128,
                algorithm_oid::ID_RSASSA_PSS_SHAKE128,
                &sig128,
                &sig256,
            ),
            (
                crate::signature_registry::AlgorithmId::PssShake256,
                algorithm_oid::ID_RSASSA_PSS_SHAKE256,
                &sig256,
                &sig128,
            ),
        ] {
            let algo = id;
            assert_eq!(find_by_oid(o).unwrap_or_else(|| panic!("{id}")), id);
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
            // OID (RFC 8702 §3.1), and it resolves to this entry - for an
            // `rsaEncryption` key and an unrestricted PSS key, never for a
            // restricted one.
            use straumr_crypto::der::{encode_null, encode_oid, encode_sequence};
            let der = encode_sequence(&encode_oid(o));
            let algid = SignatureAlgorithmIdentifier::from_der(&der).unwrap();
            assert_eq!(algid.oid(), o);
            assert!(algid.pss_params().is_none());
            assert_eq!(
                SignatureAlgorithmIdentifier::from_der(&encode_sequence(
                    &[encode_oid(o), encode_null()].concat()
                ))
                .err(),
                Some(Error::Der(straumr_crypto::der::Error::TrailingData))
            );
            for pk in [&rsae_spki, &unrestricted] {
                assert_eq!(resolve(pk, &algid), Some(id));
                verify(pk, &algid, b"hi", sig).unwrap();
                assert!(verify(pk, &algid, b"hi", other).is_err());
            }
            let pk = &restricted;
            assert!(resolve(pk, &algid).is_none());
            assert_eq!(
                verify(pk, &algid, b"hi", sig).err(),
                Some(Error::UnsupportedAlgorithm)
            );
        }
    }

    #[test]
    fn pss_pss_sha256_verify_accepts_rsa_encryption_spki() {
        // An `id-RSASSA-PSS` *signature* may be made under a key certified
        // as plain `rsaEncryption` (RFC 4055 §3.1 only constrains the
        // parameters when the key is `id-RSASSA-PSS`).
        let key = rsa_test_key_a();
        let spki = AnyPublicKey::Rsa(boxed_pk_from_rsa_test_key());
        let mut rng = crate::test_util::drbg(b"reg-pss-pss", b"n");
        let sig = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let algo = crate::signature_registry::AlgorithmId::PssPssSha256;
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
        use straumr_crypto::der::{encode_bit_string, encode_oid, encode_sequence};
        let pkcs1 = boxed_pk_from_rsa_test_key().to_pkcs1_der();
        let mut algid = encode_oid(algorithm_oid::ID_RSASSA_PSS);
        if let Some(p) = params {
            algid.extend_from_slice(&p);
        }
        encode_sequence(&[encode_sequence(&algid), encode_bit_string(&pkcs1)].concat())
    }

    /// Encodes an `RSASSA-PSS-params` SEQUENCE with the given hash OID, MGF1
    /// hash OID, and salt length (trailerField left absent = DEFAULT 1).
    fn pss_params(hash: Oid<'_>, mgf1_hash: Oid<'_>, salt_len: u8) -> alloc::vec::Vec<u8> {
        use straumr_crypto::der::{
            encode_context, encode_integer, encode_null, encode_oid, encode_sequence,
        };
        let hash_algid = encode_sequence(&[encode_oid(hash), encode_null()].concat());
        let mgf1_hash_algid = encode_sequence(&[encode_oid(mgf1_hash), encode_null()].concat());
        let mgf_algid =
            encode_sequence(&[encode_oid(algorithm_oid::ID_MGF1), mgf1_hash_algid].concat());
        // DER leaves the default out.
        let salt = if salt_len == 20 {
            alloc::vec::Vec::new()
        } else {
            encode_context(2, &encode_integer(&[salt_len]))
        };
        encode_sequence(
            &[
                encode_context(0, &hash_algid),
                encode_context(1, &mgf_algid),
                salt,
            ]
            .concat(),
        )
    }

    #[test]
    fn pss_pss_sha256_validates_rsassa_pss_params() {
        use straumr_crypto::der::encode_sequence;
        let key = rsa_test_key_a();
        let mut rng = crate::test_util::drbg(b"reg-pss-params", b"n");
        let sig = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let algo = crate::signature_registry::AlgorithmId::PssPssSha256;

        // Absent parameters: unrestricted key, accepted.
        algo.verify(&pss_spki(None), b"hi", &sig).unwrap();
        // The supported parameter set (SHA-256 / MGF1-SHA-256 / salt 32).
        let good = pss_params(algorithm_oid::ID_SHA256, algorithm_oid::ID_SHA256, 32);
        algo.verify(&pss_spki(Some(good)), b"hi", &sig).unwrap();

        // An empty params SEQUENCE means ALL fields take their DER DEFAULTs -
        // SHA-1 / MGF1-SHA-1 / salt 20 - which no key parse accepts.
        let empty = encode_sequence(&[]);
        assert_eq!(
            AnyPublicKey::from_spki_der(&pss_spki_der(Some(empty))).err(),
            Some(straumr_crypto::keys::PublicKeyError::UnsupportedAlgorithm)
        );
        // Mismatched hash or MGF1 hash must each reject.
        let bad_hash = pss_params(algorithm_oid::ID_SHA384, algorithm_oid::ID_SHA256, 32);
        assert!(algo.verify(&pss_spki(Some(bad_hash)), b"hi", &sig).is_err());
        let bad_mgf = pss_params(algorithm_oid::ID_SHA256, algorithm_oid::ID_SHA384, 32);
        assert!(algo.verify(&pss_spki(Some(bad_mgf)), b"hi", &sig).is_err());
        // RFC 4055 §3.3: the signature's salt (32 here) must be at least the
        // key's - a key restricted to salt 20 accepts it, one restricted to
        // salt 48 does not.
        let short_salt = pss_params(algorithm_oid::ID_SHA256, algorithm_oid::ID_SHA256, 20);
        algo.verify(&pss_spki(Some(short_salt)), b"hi", &sig)
            .unwrap();
        let long_salt = pss_params(algorithm_oid::ID_SHA256, algorithm_oid::ID_SHA256, 48);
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
        let mut rng = crate::test_util::drbg(b"reg-pss-salt", b"n");
        let sig32 = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let sig20 = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(20))
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let sig0 = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(0))
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let algo = crate::signature_registry::AlgorithmId::PssPssSha256;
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
            Some(Error::Rsa(straumr_crypto::rsa::Error::Verification))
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
        let r32 = pss_spki(Some(pss_params(
            algorithm_oid::ID_SHA256,
            algorithm_oid::ID_SHA256,
            32,
        )));
        let r20 = pss_spki(Some(pss_params(
            algorithm_oid::ID_SHA256,
            algorithm_oid::ID_SHA256,
            20,
        )));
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
            crate::signature_registry::AlgorithmId::Pkcs1Sha256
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
        let mut rng = crate::test_util::drbg(b"reg-pss-mgf", b"n");
        let plain = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let mixed = PssSpec::<Mgf1Scheme<Sha256, Sha384>>::new(PssSalt::Digest)
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let algo = crate::signature_registry::AlgorithmId::PssPssSha256;
        let params = |mgf1_hash| {
            SignatureParams::RsaPss(PssParams {
                hash: HashId::Sha256,
                mgf1_hash,
                salt_len: 32,
                trailer_field: 1,
            })
        };
        let unrestricted = pss_spki(None);
        let r_mixed = pss_spki(Some(pss_params(
            algorithm_oid::ID_SHA256,
            algorithm_oid::ID_SHA384,
            32,
        )));
        let r_plain = pss_spki(Some(pss_params(
            algorithm_oid::ID_SHA256,
            algorithm_oid::ID_SHA256,
            32,
        )));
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
            Some(Error::Rsa(straumr_crypto::rsa::Error::Verification))
        );
        // The plain-profile signature does not verify under the mixed
        // parameters, nor the mixed one under the plain parameters or the
        // parameterless default profile.
        assert_eq!(
            algo.verify_with_params(&unrestricted, b"hi", &plain, params(HashId::Sha384))
                .err(),
            Some(Error::Rsa(straumr_crypto::rsa::Error::Verification))
        );
        assert_eq!(
            algo.verify_with_params(&unrestricted, b"hi", &mixed, params(HashId::Sha256))
                .err(),
            Some(Error::Rsa(straumr_crypto::rsa::Error::Verification))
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
            crate::signature_registry::AlgorithmId::PssPssSha384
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
        let a512 = crate::signature_registry::AlgorithmId::PssPssSha512;
        a512.verify_with_params(&unrestricted, b"hi", &sig, p)
            .unwrap();
        let r = pss_spki(Some(pss_params(
            algorithm_oid::ID_SHA512,
            algorithm_oid::ID_SHA256,
            32,
        )));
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
        // The same through the identifier.
        let any = r;
        let alg = SignatureAlgorithmIdentifier::rsa_pss(PssParams {
            hash: HashId::Sha512,
            mgf1_hash: HashId::Sha256,
            salt_len: 32,
            trailer_field: 1,
        });
        assert_eq!(
            resolve(&any, &alg).unwrap(),
            crate::signature_registry::AlgorithmId::PssPssSha512
        );
        verify(&any, &alg, b"hi", &sig).unwrap();
        assert!(verify(&any, &alg, b"hi", &plain).is_err());
    }

    /// The SHA-384 / SHA-512 PSS-PSS entries mirror the SHA-256 one: an
    /// unrestricted key or a key restricted to exactly their profile
    /// verifies, a key restricted to another digest does not, and a
    /// signature over the other digest never verifies. The key's
    /// restriction and the signature's parameters resolve to them.
    #[test]
    fn pss_pss_sha384_and_sha512_follow_the_key_restriction() {
        let key = rsa_test_key_a();
        let mut rng = crate::test_util::drbg(b"reg-pss-384-512", b"n");
        let sig384 = PssSpec::<Mgf1Scheme<Sha384>>::new(PssSalt::Digest)
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let sig512 = PssSpec::<Mgf1Scheme<Sha512>>::new(PssSalt::Digest)
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let a384 = crate::signature_registry::AlgorithmId::PssPssSha384;
        let a512 = crate::signature_registry::AlgorithmId::PssPssSha512;
        assert!(a384.x509_oid().is_none() && a512.x509_oid().is_none());

        let r384 = pss_spki(Some(pss_params(
            algorithm_oid::ID_SHA384,
            algorithm_oid::ID_SHA384,
            48,
        )));
        let r512 = pss_spki(Some(pss_params(
            algorithm_oid::ID_SHA512,
            algorithm_oid::ID_SHA512,
            64,
        )));
        let r256 = pss_spki(Some(pss_params(
            algorithm_oid::ID_SHA256,
            algorithm_oid::ID_SHA256,
            32,
        )));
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
            crate::signature_registry::AlgorithmId::PssRsaeSha384
                .verify(&r384, b"hi", &sig384)
                .is_err()
        );
        // The entry is the one for the signature's digest, if the key's
        // restriction permits it.
        let any = r384;
        let alg384 = SignatureAlgorithmIdentifier::rsa_pss(PssParams::for_hash(HashId::Sha384));
        let alg512 = SignatureAlgorithmIdentifier::rsa_pss(PssParams::for_hash(HashId::Sha512));
        assert_eq!(
            resolve(&any, &alg384).unwrap(),
            crate::signature_registry::AlgorithmId::PssPssSha384
        );
        assert!(resolve(&any, &alg512).is_none());
        verify(&any, &alg384, b"hi", &sig384).unwrap();
        assert!(verify(&any, &alg512, b"hi", &sig512).is_err());
        assert!(verify(&any, &alg384, b"hi", &sig512).is_err());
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
            let algo = id;
            assert!(
                algo.verify(&spki, b"hi", &sig).is_err(),
                "{id} must refuse a PSS-restricted key"
            );
        }
        // The same signature under an `rsaEncryption` SPKI still verifies.
        let rsa_spki = AnyPublicKey::Rsa(boxed_pk_from_rsa_test_key());
        crate::signature_registry::AlgorithmId::Pkcs1Sha256
            .verify(&rsa_spki, b"hi", &sig)
            .unwrap();
    }

    #[test]
    fn pkcs1_sha256_verify_via_registry() {
        let key = rsa_test_key_a();
        let spki = AnyPublicKey::Rsa(boxed_pk_from_rsa_test_key());
        let sig = key.sign_pkcs1v15::<Sha256>(b"hi").unwrap();

        let algo = crate::signature_registry::AlgorithmId::Pkcs1Sha256;
        algo.verify(&spki, b"hi", &sig).unwrap();
        assert!(algo.verify(&spki, b"other", &sig).is_err());
    }
}
