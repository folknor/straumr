//! From the `AlgorithmIdentifier` of a signature and the key that is said to have made it
//! to the algorithm that verifies it.

use super::{AlgorithmId, Operation, RsaForm, Use, find_by_oid, operation};
use crate::x509::{Error, SignatureAlgorithmIdentifier};
use straumr_crypto::keys::AnyPublicKey;

/// Verifies `signature` over `message` by `key`, as `algorithm` says that it was made: the
/// entry that they [resolve](resolve()) to, with the parameters of `algorithm`
/// ([`AlgorithmId::verify_with_params`]).
///
/// RSA signatures are PKCS#1 v1.5 or RSA-PSS (the OID fixes which; the
/// `RSASSA-PSS-params` fix the digest, the mask and the salt length); ECDSA signatures
/// are DER `Ecdsa-Sig-Value`. An unsupported identifier and a key of another kind are
/// [`Error::UnsupportedAlgorithm`]. So is an [`AnyPublicKey::RsaPss`] key with a
/// PKCS#1 v1.5 OID, or with parameters that its restriction does not permit
/// ([`straumr_crypto::keys::PssRestriction::permits_params`]).
///
/// This checks the signature without a strength policy: there is an entry for RSA with
/// SHA-1. Callers must separately apply a [`SignaturePolicy`](super::SignaturePolicy) or
/// their own rules for algorithms and key sizes.
pub fn verify(
    key: &AnyPublicKey,
    algorithm: &SignatureAlgorithmIdentifier<'_>,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let entry = resolve(key, algorithm).ok_or(Error::UnsupportedAlgorithm)?;
    entry.verify_with_params(key, message, signature, algorithm.params())
}

/// The entry for this identifier if the key can make such signatures.
/// Returns `None` for unknown identifiers and incompatible keys alike.
/// This checks the key form, ML-DSA parameter set and PSS restrictions.
/// Key strength and room in an RSA modulus are separate checks.
///
/// For `id-RSASSA-PSS` the message digest comes from the signature parameters
/// and the key selects the RSAE or PSS form. The MGF1 digest can differ from
/// the message digest. Fixed SHAKE identifiers need no parameters.
pub fn resolve(
    key: &AnyPublicKey,
    algorithm: &SignatureAlgorithmIdentifier<'_>,
) -> Option<AlgorithmId> {
    match classify(key, algorithm) {
        Resolution::Compatible(id, _) => Some(id),
        Resolution::Unknown | Resolution::Mismatch => None,
    }
}

/// Only an unknown identifier says anything about every potential issuer.
/// A mismatch rules out just the key being tried.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Resolution {
    Unknown,
    Mismatch,
    Compatible(AlgorithmId, Operation),
}

pub(super) fn classify(
    key: &AnyPublicKey,
    algorithm: &SignatureAlgorithmIdentifier<'_>,
) -> Resolution {
    let id = if let Some(params) = algorithm.pss_params() {
        let form = match key {
            AnyPublicKey::Rsa(_) => RsaForm::RsaEncryption,
            AnyPublicKey::RsaPss(_, restriction) if restriction.permits_params(params) => {
                RsaForm::RsassaPss
            }
            AnyPublicKey::RsaPss(..)
            | AnyPublicKey::Ecdsa(_)
            | AnyPublicKey::X25519(_)
            | AnyPublicKey::MlDsa(_) => return Resolution::Mismatch,
        };
        Operation::Pss(form, params.hash()).id()
    } else if let Some(id) = find_by_oid(algorithm.oid()) {
        id
    } else {
        return Resolution::Unknown;
    };
    match operation(Use::Chain, id, key) {
        Some(op) => Resolution::Compatible(id, op),
        None => Resolution::Mismatch,
    }
}

#[cfg(test)]
mod tests {
    use super::super::{AlgorithmId as Id, SignaturePolicy, SignatureRefusal, Use, operation};
    use super::{Resolution, classify, resolve, verify};
    use crate::test_util::rsa_test_key_a;
    use crate::x509::SignatureAlgorithmIdentifier as Algorithm;
    use crate::x509::{Error, oid};
    use alloc::vec::Vec;
    use straumr_crypto::algorithm_oid;
    use straumr_crypto::der::Oid;
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey, X25519PublicKey};
    use straumr_crypto::hash::{HashId, Sha256, Sha384, Sha512};
    use straumr_crypto::keys::{AnyPublicKey, PssRestriction};
    use straumr_crypto::mldsa::{ParameterSet, PrivateKey};
    use straumr_crypto::rsa::PssParams;
    use straumr_crypto::rsa::{Mgf1Scheme, PssSalt, PssSpec};

    fn rsa() -> AnyPublicKey {
        AnyPublicKey::Rsa(rsa_test_key_a().public_key().clone())
    }

    fn pss(restriction: PssRestriction) -> AnyPublicKey {
        AnyPublicKey::RsaPss(rsa_test_key_a().public_key().clone(), restriction)
    }

    fn ecdsa(curve: CurveId) -> AnyPublicKey {
        let mut rng = crate::test_util::drbg(b"resolve", b"n");
        AnyPublicKey::Ecdsa(
            EcdsaPrivateKey::try_generate(curve, &mut rng)
                .unwrap()
                .public_key(),
        )
    }

    fn x25519() -> AnyPublicKey {
        AnyPublicKey::X25519(X25519PublicKey::from_bytes([9; 32]))
    }

    fn mldsa(set: ParameterSet) -> AnyPublicKey {
        AnyPublicKey::MlDsa(PrivateKey::from_seed(set, &[7; 32]).public_key().clone())
    }

    /// `id-RSASSA-PSS` over SHA-256.
    fn pss_sha256(mgf1_hash: HashId, salt_len: u32) -> Algorithm<'static> {
        Algorithm::rsa_pss(PssParams::new(HashId::Sha256, mgf1_hash, salt_len))
    }

    /// Every identifier against every kind of key, including keys the
    /// default policy has no use for. Only unknown identifiers fail policy
    /// as unsupported. A mismatch always fails verification.
    #[test]
    fn every_key_and_identifier_has_its_answer() {
        const NONE: Option<Id> = None;
        let plain = rsa();
        let unrestricted = pss(PssRestriction::Unrestricted);
        let pinned = pss(PssRestriction::for_hash(HashId::Sha256));
        let curves = [CurveId::P256, CurveId::P384, CurveId::P521].map(ecdsa);
        let x25519 = x25519();
        let sets = [
            (ParameterSet::MlDsa44, Id::MlDsa44),
            (ParameterSet::MlDsa65, Id::MlDsa65),
            (ParameterSet::MlDsa87, Id::MlDsa87),
        ];

        let by_oid = |oid| Algorithm::from_oid(oid).unwrap();
        let by_hash = |hash| Algorithm::rsa_pss(PssParams::for_hash(hash));
        // Expected entries for plain RSA, unrestricted PSS, SHA-256
        // restricted PSS and ECDSA respectively.
        let pkcs1 = |id| [Some(id), NONE, NONE, NONE];
        let ec = |id| [NONE, NONE, NONE, Some(id)];
        let shake = |id| [Some(id), Some(id), NONE, NONE];
        let pss256 = |pinned| {
            [
                Some(Id::PssRsaeSha256),
                Some(Id::PssPssSha256),
                pinned,
                NONE,
            ]
        };
        let rows = [
            (by_oid(algorithm_oid::SHA1_WITH_RSA), pkcs1(Id::Pkcs1Sha1)),
            (
                by_oid(algorithm_oid::SHA256_WITH_RSA),
                pkcs1(Id::Pkcs1Sha256),
            ),
            (
                by_oid(algorithm_oid::SHA384_WITH_RSA),
                pkcs1(Id::Pkcs1Sha384),
            ),
            (
                by_oid(algorithm_oid::SHA512_WITH_RSA),
                pkcs1(Id::Pkcs1Sha512),
            ),
            (
                by_oid(algorithm_oid::ECDSA_WITH_SHA256),
                ec(Id::EcdsaSha256AnyCurve),
            ),
            (
                by_oid(algorithm_oid::ECDSA_WITH_SHA384),
                ec(Id::EcdsaSha384AnyCurve),
            ),
            (
                by_oid(algorithm_oid::ECDSA_WITH_SHA512),
                ec(Id::EcdsaSha512AnyCurve),
            ),
            (
                by_oid(algorithm_oid::ID_RSASSA_PSS_SHAKE128),
                shake(Id::PssShake128),
            ),
            (
                by_oid(algorithm_oid::ID_RSASSA_PSS_SHAKE256),
                shake(Id::PssShake256),
            ),
            (by_hash(HashId::Sha256), pss256(Some(Id::PssPssSha256))),
            (
                by_hash(HashId::Sha384),
                [Some(Id::PssRsaeSha384), Some(Id::PssPssSha384), NONE, NONE],
            ),
            (
                by_hash(HashId::Sha512),
                [Some(Id::PssRsaeSha512), Some(Id::PssPssSha512), NONE, NONE],
            ),
            // Another mask, too little salt for the key, and a salt which
            // the key permits but the modulus has no room for.
            (pss_sha256(HashId::Sha384, 32), pss256(NONE)),
            (pss_sha256(HashId::Sha256, 20), pss256(NONE)),
            (
                pss_sha256(HashId::Sha256, 223),
                pss256(Some(Id::PssPssSha256)),
            ),
        ];

        let modern = SignaturePolicy::modern();
        let check = |key: &AnyPublicKey, algorithm: &Algorithm, id: Option<Id>| {
            assert_eq!(resolve(key, algorithm), id, "{key:?} {algorithm:?}");
            if let Some(id) = id {
                assert!(operation(Use::Chain, id, key).is_some());
            } else {
                assert_eq!(classify(key, algorithm), Resolution::Mismatch);
                let signs = !matches!(key, AnyPublicKey::X25519(_));
                assert_eq!(
                    modern.check_chain_signature(key, algorithm),
                    signs.then_some(()).ok_or(SignatureRefusal::DisallowedKey)
                );
                #[cfg(feature = "system-trust")]
                assert_eq!(
                    modern.check_verified_link(key, algorithm),
                    Err(SignatureRefusal::UnsupportedAlgorithm)
                );
            }
            // No signature is empty. Only compatible pairs reach the primitive.
            let refusal = verify(key, algorithm, b"hi", &[]).unwrap_err();
            assert_eq!(
                refusal != Error::UnsupportedAlgorithm,
                id.is_some(),
                "{key:?} {algorithm:?}: {refusal:?}"
            );
        };
        let ml = sets.map(|(set, _)| mldsa(set));
        let classical = [&plain, &unrestricted, &pinned, &x25519]
            .into_iter()
            .chain(&curves);
        for (algorithm, [by_rsa, by_pss, by_pinned, by_ec]) in &rows {
            check(&plain, algorithm, *by_rsa);
            check(&unrestricted, algorithm, *by_pss);
            check(&pinned, algorithm, *by_pinned);
            for key in &curves {
                check(key, algorithm, *by_ec);
            }
            for key in core::iter::once(&x25519).chain(&ml) {
                check(key, algorithm, NONE);
            }
        }
        for (set, id) in sets {
            let algorithm = by_oid(set.oid());
            for key in classical.clone() {
                check(key, &algorithm, NONE);
            }
            for ((other, _), key) in sets.into_iter().zip(&ml) {
                check(key, &algorithm, (set == other).then_some(id));
            }
        }
        for oid in [
            oid::ECDSA_WITH_SHA1,
            algorithm_oid::ID_ED25519,
            straumr_crypto::oid!(1, 2, 3),
        ] {
            let algorithm = by_oid(oid);
            for key in classical.clone().chain(&ml) {
                assert_eq!(classify(key, &algorithm), Resolution::Unknown);
                assert_eq!(resolve(key, &algorithm), None);
                assert_eq!(
                    modern.check_chain_signature(key, &algorithm),
                    Err(SignatureRefusal::UnsupportedAlgorithm)
                );
                assert_eq!(
                    verify(key, &algorithm, b"hi", &[]),
                    Err(Error::UnsupportedAlgorithm)
                );
            }
        }
        // An entry with a new identifier belongs into the table.
        let known: Vec<Oid<'_>> = rows
            .iter()
            .map(|(algorithm, ..)| algorithm.oid())
            .chain(sets.iter().map(|(set, _)| set.oid()))
            .collect();
        for oid in Id::ALL.iter().filter_map(|id| id.x509_oid()) {
            assert!(known.contains(&oid), "{oid:?}");
        }
    }

    /// A policy judges compatible pairs. Mismatches fail even when a
    /// policy independently permits the signature algorithm and the key. A key
    /// that cannot sign at all is what is wrong, whatever the signature.
    #[test]
    fn a_policy_judges_the_pair_that_was_resolved() {
        const OK: Result<(), SignatureRefusal> = Ok(());
        const ALGORITHM: Result<(), SignatureRefusal> = Err(SignatureRefusal::DisallowedAlgorithm);
        const KEY: Result<(), SignatureRefusal> = Err(SignatureRefusal::DisallowedKey);
        let (modern, private) = (SignaturePolicy::modern(), SignaturePolicy::private());

        let (rsa, x25519, ml) = (rsa(), x25519(), mldsa(ParameterSet::MlDsa44));
        let [p256, p384, p521] = [CurveId::P256, CurveId::P384, CurveId::P521].map(ecdsa);
        let unrestricted = pss(PssRestriction::Unrestricted);
        let long = pss_sha256(HashId::Sha256, 223);
        let demands_long = pss(PssRestriction::Restricted(
            long.pss_params().unwrap().minimum(),
        ));
        let sha256 = Algorithm::rsa_pss(PssParams::for_hash(HashId::Sha256));
        let by_oid = |oid| Algorithm::from_oid(oid).unwrap();
        for (key, algorithm, by_modern, by_private) in [
            (&p384, &sha256, OK, OK),
            (&p384, &by_oid(algorithm_oid::SHA256_WITH_RSA), OK, OK),
            (&p384, &by_oid(algorithm_oid::SHA1_WITH_RSA), OK, OK),
            (
                &p384,
                &by_oid(algorithm_oid::ID_RSASSA_PSS_SHAKE128),
                OK,
                OK,
            ),
            (&x25519, &sha256, KEY, KEY),
            (&x25519, &by_oid(algorithm_oid::ECDSA_WITH_SHA256), KEY, KEY),
            (&rsa, &by_oid(algorithm_oid::ECDSA_WITH_SHA256), OK, OK),
            (
                &unrestricted,
                &by_oid(algorithm_oid::SHA256_WITH_RSA),
                OK,
                OK,
            ),
            (&ml, &sha256, OK, OK),
            (&rsa, &by_oid(ParameterSet::MlDsa44.oid()), OK, OK),
            // The hash is permitted with some curve, and this key is on another one.
            (&p256, &by_oid(algorithm_oid::ECDSA_WITH_SHA256), OK, KEY),
            (&p256, &by_oid(algorithm_oid::ECDSA_WITH_SHA384), OK, KEY),
            (&p256, &by_oid(algorithm_oid::ECDSA_WITH_SHA512), OK, KEY),
            (&p384, &by_oid(algorithm_oid::ECDSA_WITH_SHA256), OK, OK),
            (&p384, &by_oid(algorithm_oid::ECDSA_WITH_SHA384), OK, OK),
            (&p384, &by_oid(algorithm_oid::ECDSA_WITH_SHA512), OK, OK),
            (&p521, &by_oid(algorithm_oid::ECDSA_WITH_SHA256), OK, KEY),
            (&p521, &by_oid(algorithm_oid::ECDSA_WITH_SHA384), OK, KEY),
            (&p521, &by_oid(algorithm_oid::ECDSA_WITH_SHA512), OK, KEY),
            (&rsa, &sha256, OK, ALGORITHM),
            (
                &rsa,
                &by_oid(algorithm_oid::SHA1_WITH_RSA),
                ALGORITHM,
                ALGORITHM,
            ),
            // Room for the salt is looked for with what the key demands. That of the
            // signature is for the verification.
            (&rsa, &long, OK, ALGORITHM),
            (&unrestricted, &long, OK, ALGORITHM),
            (&demands_long, &long, KEY, ALGORITHM),
        ] {
            for (policy, verdict) in [(&modern, by_modern), (&private, by_private)] {
                assert_eq!(
                    policy.check_chain_signature(key, algorithm),
                    verdict,
                    "{key:?} {algorithm:?}"
                );
            }
        }

        // Even permitting both kinds leaves the pair incompatible.
        let entry = SignaturePolicy::empty().permit(Id::PssPssSha256);
        assert_eq!(entry.check_chain_signature(&p384, &sha256), OK);
        let both = entry.permit(Id::EcdsaP384Sha384);
        assert_eq!(both.check_chain_signature(&p384, &sha256), OK);
        assert!(!both.permits(Use::Chain, Id::PssPssSha256, &p384));
        assert_eq!(
            verify(&p384, &sha256, b"hi", &[]),
            Err(Error::UnsupportedAlgorithm)
        );

        // The salt that does not fit is refused as a signature.
        let mut rng = crate::test_util::drbg(b"resolve-salt", b"n");
        let signature = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&rsa_test_key_a(), b"hi", &mut rng)
            .unwrap();
        verify(&rsa, &sha256, b"hi", &signature).unwrap();
        assert_eq!(
            verify(&rsa, &long, b"hi", &signature),
            Err(Error::Rsa(straumr_crypto::rsa::VerifyError::Verification))
        );
    }

    #[test]
    fn ec_spki_roundtrip_and_verify() {
        // Each supported curve round-trips through SPKI and verifies a signature.
        for (curve, sig_alg) in [
            (CurveId::P256, algorithm_oid::ECDSA_WITH_SHA256),
            (CurveId::P384, algorithm_oid::ECDSA_WITH_SHA384),
            (CurveId::P521, algorithm_oid::ECDSA_WITH_SHA512),
        ] {
            let mut rng = crate::test_util::drbg(b"spki-ec", b"n");
            let sk = EcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
            let any = AnyPublicKey::Ecdsa(sk.public_key());

            let der = any.to_spki_der();
            let parsed = AnyPublicKey::from_spki_der(&der).unwrap();
            let AnyPublicKey::Ecdsa(key) = &parsed else {
                panic!("expected ECDSA")
            };
            assert_eq!(key.curve(), curve);

            let sig = match curve {
                CurveId::P256 => sk.sign::<Sha256>(b"hello").unwrap(),
                CurveId::P384 => sk.sign::<Sha384>(b"hello").unwrap(),
                CurveId::P521 => sk.sign::<Sha512>(b"hello").unwrap(),
            };
            let sig_alg = Algorithm::from_oid(sig_alg).unwrap();
            verify(&parsed, &sig_alg, b"hello", &sig.to_der()).unwrap();
            assert!(verify(&parsed, &sig_alg, b"other", &sig.to_der()).is_err());
        }
    }

    /// RFC 4055 at the `AnyPublicKey` level: an `id-RSASSA-PSS` signature
    /// dispatches to the entry for the form of the key and the digest *its
    /// parameters* name, a PSS-restricted key refuses every PKCS#1 v1.5 OID
    /// and any PSS parameters incompatible with its restriction (§3.3:
    /// digest equal, salt at least the key's). A bare PSS identifier
    /// is refused at construction. The same modulus as `AnyPublicKey::Rsa`
    /// still verifies PKCS#1 v1.5 and PSS over any supported digest.
    #[test]
    fn rsa_pss_key_dispatches_only_to_matching_pss_entries() {
        let sk = rsa_test_key_a();
        let mut rng = crate::test_util::drbg(b"spki-pss-dispatch", b"n");
        let pss256 = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&sk, b"hi", &mut rng)
            .unwrap();
        let pss384 = PssSpec::<Mgf1Scheme<Sha384>>::new(PssSalt::Digest)
            .sign(&sk, b"hi", &mut rng)
            .unwrap();
        let pss256_salt20 = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Exact(20))
            .sign(&sk, b"hi", &mut rng)
            .unwrap();
        let pkcs1 = sk.sign_pkcs1v15::<Sha256>(b"hi").unwrap();
        let key = sk.public_key();
        let alg256 = Algorithm::rsa_pss(PssParams::for_hash(HashId::Sha256));
        let alg384 = Algorithm::rsa_pss(PssParams::for_hash(HashId::Sha384));
        let alg256_salt20 = Algorithm::rsa_pss(PssParams::new(HashId::Sha256, HashId::Sha256, 20));
        assert_eq!(
            Algorithm::from_oid(algorithm_oid::ID_RSASSA_PSS),
            Err(Error::UnsupportedAlgorithm)
        );

        let unrestricted = AnyPublicKey::RsaPss(key.clone(), PssRestriction::Unrestricted);
        let r256 = AnyPublicKey::RsaPss(key.clone(), PssRestriction::for_hash(HashId::Sha256));
        let r384 = AnyPublicKey::RsaPss(key.clone(), PssRestriction::for_hash(HashId::Sha384));
        let plain = AnyPublicKey::Rsa(key.clone());

        // Dispatch follows the signature's parameters, gated by the key's
        // restriction.
        for (k, alg, id) in [
            (&unrestricted, &alg256, Some(Id::PssPssSha256)),
            (&unrestricted, &alg384, Some(Id::PssPssSha384)),
            (&unrestricted, &alg256_salt20, Some(Id::PssPssSha256)),
            (&r256, &alg256, Some(Id::PssPssSha256)),
            (&r256, &alg384, None),
            (&r256, &alg256_salt20, None),
            (&r384, &alg384, Some(Id::PssPssSha384)),
            (&r384, &alg256, None),
            (&plain, &alg256, Some(Id::PssRsaeSha256)),
            (&plain, &alg384, Some(Id::PssRsaeSha384)),
            (&plain, &alg256_salt20, Some(Id::PssRsaeSha256)),
        ] {
            assert_eq!(resolve(k, alg), id, "{k:?} / {alg:?}");
        }
        for k in [&unrestricted, &r256, &r384] {
            for pkcs1_oid in [
                algorithm_oid::SHA256_WITH_RSA,
                algorithm_oid::SHA384_WITH_RSA,
                algorithm_oid::SHA1_WITH_RSA,
            ] {
                let alg = Algorithm::from_oid(pkcs1_oid).unwrap();
                assert!(resolve(k, &alg).is_none());
                assert_eq!(
                    verify(k, &alg, b"hi", &pkcs1).err(),
                    Some(Error::UnsupportedAlgorithm)
                );
            }
        }
        verify(&unrestricted, &alg256, b"hi", &pss256).unwrap();
        verify(&unrestricted, &alg384, b"hi", &pss384).unwrap();
        // The signature's salt length is honoured, not assumed.
        verify(&unrestricted, &alg256_salt20, b"hi", &pss256_salt20).unwrap();
        assert!(verify(&unrestricted, &alg256, b"hi", &pss256_salt20).is_err());
        assert!(verify(&unrestricted, &alg256_salt20, b"hi", &pss256).is_err());
        verify(&r256, &alg256, b"hi", &pss256).unwrap();
        verify(&r384, &alg384, b"hi", &pss384).unwrap();
        // Digest the restriction forbids, or a salt shorter than the key's:
        // refused before any RSA math.
        assert_eq!(
            verify(&r256, &alg384, b"hi", &pss384).err(),
            Some(Error::UnsupportedAlgorithm)
        );
        assert_eq!(
            verify(&r256, &alg256_salt20, b"hi", &pss256_salt20).err(),
            Some(Error::UnsupportedAlgorithm)
        );
        assert!(verify(&r384, &alg256, b"hi", &pss256).is_err());
        assert!(verify(&unrestricted, &alg256, b"other", &pss256).is_err());
        // A key restricted to a *shorter* salt accepts the longer one
        // (RFC 4055 §3.3) but not a shorter-still one.
        let salt20_key = AnyPublicKey::RsaPss(
            key.clone(),
            PssRestriction::Restricted(
                PssParams::new(HashId::Sha256, HashId::Sha256, 20).minimum(),
            ),
        );
        verify(&salt20_key, &alg256, b"hi", &pss256).unwrap();
        verify(&salt20_key, &alg256_salt20, b"hi", &pss256_salt20).unwrap();
        let alg256_salt16 = Algorithm::rsa_pss(PssParams::new(HashId::Sha256, HashId::Sha256, 16));
        assert!(resolve(&salt20_key, &alg256_salt16).is_none());
        // MGF1 over another digest (RFC 8017 §8.1 allows it): a key
        // restricted to SHA-256 / MGF1-SHA-384 refuses the SHA-256 /
        // MGF1-SHA-256 profile, and a signature carrying those parameters
        // resolves to the SHA-256 entry, which verifies with MGF1-SHA-384 -
        // so the plain-profile signature fails under it and a signature
        // made with that pair succeeds, under the plain, the unrestricted
        // and the matching restricted key alike.
        let odd_params = PssParams::new(HashId::Sha256, HashId::Sha384, 32);
        let odd = AnyPublicKey::RsaPss(
            key.clone(),
            PssRestriction::Restricted(odd_params.minimum()),
        );
        assert!(resolve(&odd, &alg256).is_none());
        assert!(verify(&odd, &alg256, b"hi", &pss256).is_err());
        let odd_alg = Algorithm::rsa_pss(odd_params);
        let pss256_mgf384 = PssSpec::<Mgf1Scheme<Sha256, Sha384>>::new(PssSalt::Digest)
            .sign(&sk, b"hi", &mut rng)
            .unwrap();
        for (k, id) in [
            (&plain, Id::PssRsaeSha256),
            (&unrestricted, Id::PssPssSha256),
            (&odd, Id::PssPssSha256),
        ] {
            assert_eq!(resolve(k, &odd_alg).unwrap(), id);
            verify(k, &odd_alg, b"hi", &pss256_mgf384).unwrap();
            assert!(verify(k, &odd_alg, b"hi", &pss256).is_err());
            assert!(verify(k, &odd_alg, b"other", &pss256_mgf384).is_err());
        }
        assert!(verify(&plain, &alg256, b"hi", &pss256_mgf384).is_err());
        // The key pinned to the plain profile refuses the odd parameters.
        assert!(resolve(&r256, &odd_alg).is_none());
        assert!(verify(&r256, &odd_alg, b"hi", &pss256_mgf384).is_err());
        // The unrestricted `rsaEncryption` form of the same key is not bound.
        let pkcs1_alg = Algorithm::from_oid(algorithm_oid::SHA256_WITH_RSA).unwrap();
        verify(&plain, &pkcs1_alg, b"hi", &pkcs1).unwrap();
        verify(&plain, &alg256, b"hi", &pss256).unwrap();
        verify(&plain, &alg384, b"hi", &pss384).unwrap();
        assert_eq!(resolve(&plain, &pkcs1_alg).unwrap(), Id::Pkcs1Sha256);
    }
}
