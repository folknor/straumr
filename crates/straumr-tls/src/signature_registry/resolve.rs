//! From the `AlgorithmIdentifier` of a signature and the key that is said to have made it
//! to the entry that verifies it.

use super::{AlgorithmId, SignatureAlgorithm, find_by_id, find_by_oid};
use crate::x509::{Error, SignatureAlgorithmIdentifier};
use straumr_crypto::algorithm_oid;
use straumr_crypto::hash::HashId;
use straumr_crypto::keys::{AnyPublicKey, PssRestriction};
use straumr_crypto::mldsa::ParameterSet;

/// Verifies `signature` over `message` by `key`, as `algorithm` says that it was made: the
/// entry that they [resolve](resolve()) to, with the parameters of `algorithm`
/// ([`SignatureAlgorithm::verify_with_params`]).
///
/// RSA signatures are PKCS#1 v1.5 or RSA-PSS (the OID fixes which; the
/// `RSASSA-PSS-params` fix the digest, the mask and the salt length); ECDSA signatures
/// are DER `Ecdsa-Sig-Value`. An unsupported identifier and a key of another kind are
/// [`Error::UnsupportedAlgorithm`]. So is an [`AnyPublicKey::RsaPss`] key with a
/// PKCS#1 v1.5 OID, or with parameters that its restriction does not permit
/// ([`PssRestriction::permits_params`]).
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

/// The entry that [`verify`] selects for `key` and `algorithm`, or `None` if it refuses
/// the pair before there is one.
///
/// An entry does not mean that the key can make such a signature. For example,
/// `sha256WithRSAEncryption` selects the entry for RSA PKCS#1 with SHA-256 under an ECDSA
/// key too. Both that entry and
/// [`SignaturePolicy::permits`](super::SignaturePolicy::permits) refuse the key.
///
/// To ask a policy about a signature, ask about the entry from here. [`find_by_oid`]
/// knows neither the key nor the parameters.
///
/// An ML-DSA key and an ML-DSA OID go together only if both name the same parameter set,
/// and neither goes with anything else.
///
/// `id-RSASSA-PSS` names no digest. The `RSASSA-PSS-params` do (RFC 4055 §3.1), and the
/// entry is the one for the digest of the *message*: `rsa-pss-rsae-<digest>` under an
/// [`AnyPublicKey::Rsa`] key, as in TLS, and `rsa-pss-pss-<digest>` under any that is left. The
/// mask may be made with another digest (RFC 8017 §8.1). There is no entry for a trailer
/// field other than 1, which RFC 4055 does not allow, for parameters that the restriction
/// of an [`AnyPublicKey::RsaPss`] key does not permit, and for an identifier without
/// parameters, which stands for the defaults with SHA-1.
///
/// Any other OID has the entry of [`find_by_oid`], except under an
/// [`AnyPublicKey::RsaPss`] key, which may be used with RSASSA-PSS alone (RFC 4055 §1.2).
/// That leaves the SHAKE forms of RFC 8702, and those only without a restriction, since
/// one names SHA-2 and MGF1.
pub fn resolve(
    key: &AnyPublicKey,
    algorithm: &SignatureAlgorithmIdentifier<'_>,
) -> Option<&'static dyn SignatureAlgorithm> {
    match (key, ParameterSet::from_oid(algorithm.oid())) {
        (AnyPublicKey::MlDsa(key), Some(set)) if key.parameter_set() == set => {
            return find_by_oid(algorithm.oid());
        }
        (AnyPublicKey::MlDsa(_), _) | (_, Some(_)) => return None,
        (
            AnyPublicKey::Rsa(_)
            | AnyPublicKey::RsaPss(..)
            | AnyPublicKey::Ecdsa(_)
            | AnyPublicKey::X25519(_),
            None,
        ) => {}
    }
    if algorithm.oid() == algorithm_oid::ID_RSASSA_PSS {
        let params = algorithm.pss_params()?;
        if params.trailer_field != 1 {
            return None;
        }
        use AlgorithmId as Id;
        let (sha256, sha384, sha512) = match key {
            AnyPublicKey::Rsa(_) => (Id::PssRsaeSha256, Id::PssRsaeSha384, Id::PssRsaeSha512),
            AnyPublicKey::RsaPss(_, restriction) if !restriction.permits_params(params) => {
                return None;
            }
            // The last two make no RSA signature. They get an entry all the same, which
            // refuses the key, so the signature is known and the key is what is wrong.
            AnyPublicKey::RsaPss(..) | AnyPublicKey::Ecdsa(_) | AnyPublicKey::X25519(_) => {
                (Id::PssPssSha256, Id::PssPssSha384, Id::PssPssSha512)
            }
            AnyPublicKey::MlDsa(_) => return None,
        };
        return Some(find_by_id(match params.hash {
            HashId::Sha256 => sha256,
            HashId::Sha384 => sha384,
            HashId::Sha512 => sha512,
        }));
    }
    match key {
        AnyPublicKey::RsaPss(_, restriction) => {
            let shake = algorithm.oid() == algorithm_oid::ID_RSASSA_PSS_SHAKE128
                || algorithm.oid() == algorithm_oid::ID_RSASSA_PSS_SHAKE256;
            if !(shake && *restriction == PssRestriction::Unrestricted) {
                return None;
            }
        }
        AnyPublicKey::Rsa(_)
        | AnyPublicKey::Ecdsa(_)
        | AnyPublicKey::X25519(_)
        | AnyPublicKey::MlDsa(_) => {}
    }
    find_by_oid(algorithm.oid())
}

#[cfg(test)]
mod tests {
    use super::super::{ALGORITHMS, AlgorithmId as Id, SignatureRefusal, operation};
    use super::super::{SignatureAlgorithm, SignaturePolicy, Use, find_by_id};
    use super::{resolve, verify};
    use crate::test_util::rsa_test_key_a;
    use crate::x509::SignatureAlgorithmIdentifier as Algorithm;
    use crate::x509::{Error, oid};
    use alloc::vec::Vec;
    use straumr_crypto::algorithm_oid;
    use straumr_crypto::der::Oid;
    use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId, X25519PublicKey};
    use straumr_crypto::hash::{HashId, Sha256, Sha384, Sha512};
    use straumr_crypto::keys::{AnyPublicKey, PssParams, PssRestriction};
    use straumr_crypto::mldsa::{ParameterSet, PrivateKey};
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
            BoxedEcdsaPrivateKey::try_generate(curve, &mut rng)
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
    fn pss_sha256(mgf1_hash: HashId, salt_len: u32, trailer_field: u8) -> Algorithm<'static> {
        Algorithm::rsa_pss(PssParams {
            hash: HashId::Sha256,
            mgf1_hash,
            salt_len,
            trailer_field,
        })
    }

    /// Every kind of key with every identifier: which entry it is, and whether that
    /// entry then looks at the signature. An entry for a key that it refuses is an
    /// answer too, since a policy names what it refuses by it. A pair without an entry
    /// and one that does not fit are both `UnsupportedAlgorithm` to who verifies.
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

        let by_oid = Algorithm::from_oid;
        let by_hash = |hash| Algorithm::rsa_pss(PssParams::for_hash(hash));
        // The entry for: an RSA key, one for PSS alone, that pinned to SHA-256, and
        // both ECDSA and X25519. Then which of these the entry does not refuse for
        // its kind or restriction, with ECDSA and X25519 apart.
        let (yes, no) = (true, false);
        let pkcs1 = [yes, no, no, no, no];
        let ec = [no, no, no, yes, no];
        let shake = [yes, yes, no, no, no];
        let nobody = [no; 5];
        let rows = [
            (
                by_oid(algorithm_oid::SHA1_WITH_RSA),
                [Some(Id::Pkcs1Sha1), NONE, NONE, Some(Id::Pkcs1Sha1)],
                pkcs1,
            ),
            (
                by_oid(algorithm_oid::SHA256_WITH_RSA),
                [Some(Id::Pkcs1Sha256), NONE, NONE, Some(Id::Pkcs1Sha256)],
                pkcs1,
            ),
            (
                by_oid(algorithm_oid::SHA384_WITH_RSA),
                [Some(Id::Pkcs1Sha384), NONE, NONE, Some(Id::Pkcs1Sha384)],
                pkcs1,
            ),
            (
                by_oid(algorithm_oid::SHA512_WITH_RSA),
                [Some(Id::Pkcs1Sha512), NONE, NONE, Some(Id::Pkcs1Sha512)],
                pkcs1,
            ),
            (
                by_oid(algorithm_oid::ECDSA_WITH_SHA256),
                [
                    Some(Id::EcdsaSha256AnyCurve),
                    NONE,
                    NONE,
                    Some(Id::EcdsaSha256AnyCurve),
                ],
                ec,
            ),
            (
                by_oid(algorithm_oid::ECDSA_WITH_SHA384),
                [
                    Some(Id::EcdsaSha384AnyCurve),
                    NONE,
                    NONE,
                    Some(Id::EcdsaSha384AnyCurve),
                ],
                ec,
            ),
            (
                by_oid(algorithm_oid::ECDSA_WITH_SHA512),
                [
                    Some(Id::EcdsaSha512AnyCurve),
                    NONE,
                    NONE,
                    Some(Id::EcdsaSha512AnyCurve),
                ],
                ec,
            ),
            (
                by_oid(algorithm_oid::ID_RSASSA_PSS_SHAKE128),
                [
                    Some(Id::PssShake128),
                    Some(Id::PssShake128),
                    NONE,
                    Some(Id::PssShake128),
                ],
                shake,
            ),
            (
                by_oid(algorithm_oid::ID_RSASSA_PSS_SHAKE256),
                [
                    Some(Id::PssShake256),
                    Some(Id::PssShake256),
                    NONE,
                    Some(Id::PssShake256),
                ],
                shake,
            ),
            (
                by_hash(HashId::Sha256),
                [
                    Some(Id::PssRsaeSha256),
                    Some(Id::PssPssSha256),
                    Some(Id::PssPssSha256),
                    Some(Id::PssPssSha256),
                ],
                [yes, yes, yes, no, no],
            ),
            (
                by_hash(HashId::Sha384),
                [
                    Some(Id::PssRsaeSha384),
                    Some(Id::PssPssSha384),
                    NONE,
                    Some(Id::PssPssSha384),
                ],
                [yes, yes, no, no, no],
            ),
            (
                by_hash(HashId::Sha512),
                [
                    Some(Id::PssRsaeSha512),
                    Some(Id::PssPssSha512),
                    NONE,
                    Some(Id::PssPssSha512),
                ],
                [yes, yes, no, no, no],
            ),
            // Another mask, a salt that is shorter than the pinned key's, and one that
            // is longer than the modulus has room for.
            (
                pss_sha256(HashId::Sha384, 32, 1),
                [
                    Some(Id::PssRsaeSha256),
                    Some(Id::PssPssSha256),
                    NONE,
                    Some(Id::PssPssSha256),
                ],
                [yes, yes, no, no, no],
            ),
            (
                pss_sha256(HashId::Sha256, 20, 1),
                [
                    Some(Id::PssRsaeSha256),
                    Some(Id::PssPssSha256),
                    NONE,
                    Some(Id::PssPssSha256),
                ],
                [yes, yes, no, no, no],
            ),
            (
                pss_sha256(HashId::Sha256, 223, 1),
                [
                    Some(Id::PssRsaeSha256),
                    Some(Id::PssPssSha256),
                    Some(Id::PssPssSha256),
                    Some(Id::PssPssSha256),
                ],
                [yes, yes, yes, no, no],
            ),
            // A trailer that is not allowed, the defaults of SHA-1, and identifiers that
            // nothing here verifies.
            (pss_sha256(HashId::Sha256, 32, 2), [NONE; 4], nobody),
            (by_oid(algorithm_oid::ID_RSASSA_PSS), [NONE; 4], nobody),
            (by_oid(oid::ECDSA_WITH_SHA1), [NONE; 4], nobody),
            (by_oid(algorithm_oid::ID_ED25519), [NONE; 4], nobody),
            (by_oid(straumr_crypto::oid!(1, 2, 3)), [NONE; 4], nobody),
        ];

        let check =
            |key: &AnyPublicKey, algorithm: &Algorithm, id: Option<Id>, accepts_key: bool| {
                let entry = resolve(key, algorithm);
                assert_eq!(
                    entry.map(SignatureAlgorithm::id),
                    id,
                    "{key:?} {algorithm:?}"
                );
                if let Some(id) = id {
                    let operation = operation(Use::Chain, id, key);
                    assert_eq!(operation.is_some(), accepts_key, "{key:?} {algorithm:?}");
                }
                // No signature is empty, so all are refused, and it matters where.
                let refusal = verify(key, algorithm, b"hi", &[]).unwrap_err();
                assert_eq!(
                    refusal != Error::UnsupportedAlgorithm,
                    accepts_key,
                    "{key:?} {algorithm:?}: {refusal:?}"
                );
            };
        for (algorithm, [by_rsa, by_pss, by_pinned, by_other], accepts_key) in &rows {
            check(&plain, algorithm, *by_rsa, accepts_key[0]);
            check(&unrestricted, algorithm, *by_pss, accepts_key[1]);
            check(&pinned, algorithm, *by_pinned, accepts_key[2]);
            for key in &curves {
                check(key, algorithm, *by_other, accepts_key[3]);
            }
            check(&x25519, algorithm, *by_other, accepts_key[4]);
            for (set, _) in sets {
                check(&mldsa(set), algorithm, NONE, no);
            }
        }
        // ML-DSA has an identifier for each set, and only the key of that set goes
        // with it.
        for (set, id) in sets {
            let algorithm = by_oid(set.oid());
            for key in [&plain, &unrestricted, &pinned, &x25519]
                .into_iter()
                .chain(&curves)
            {
                check(key, &algorithm, NONE, no);
            }
            for (other, _) in sets {
                let same = set == other;
                check(&mldsa(other), &algorithm, same.then_some(id), same);
            }
        }
        // An entry with a new identifier belongs into the table.
        let known: Vec<Oid<'_>> = rows
            .iter()
            .map(|(algorithm, ..)| algorithm.oid())
            .chain(sets.iter().map(|(set, _)| set.oid()))
            .collect();
        for oid in ALGORITHMS.iter().flat_map(|entry| entry.x509_oids()) {
            assert!(known.contains(oid), "{oid:?}");
        }
    }

    /// What a policy says before anything is verified, which names the refusal that a
    /// user sees. A key of another kind passes if the policy has a use for both the entry
    /// and the key, and the verification refuses the pair.
    #[test]
    fn a_policy_judges_the_pair_that_was_resolved() {
        const OK: Result<(), SignatureRefusal> = Ok(());
        const UNKNOWN: Result<(), SignatureRefusal> = Err(SignatureRefusal::UnsupportedAlgorithm);
        const ALGORITHM: Result<(), SignatureRefusal> = Err(SignatureRefusal::DisallowedAlgorithm);
        const KEY: Result<(), SignatureRefusal> = Err(SignatureRefusal::DisallowedKey);
        let (modern, private) = (SignaturePolicy::modern(), SignaturePolicy::private());

        let (rsa, x25519, ml) = (rsa(), x25519(), mldsa(ParameterSet::MlDsa44));
        let [p256, p384, p521] = [CurveId::P256, CurveId::P384, CurveId::P521].map(ecdsa);
        let unrestricted = pss(PssRestriction::Unrestricted);
        let long = pss_sha256(HashId::Sha256, 223, 1);
        let demands_long = pss(PssRestriction::Restricted(*long.pss_params().unwrap()));
        let sha256 = Algorithm::rsa_pss(PssParams::for_hash(HashId::Sha256));
        let by_oid = Algorithm::from_oid;
        for (key, algorithm, by_modern, by_private) in [
            // Another kind of key than the entry is for.
            (&p384, &sha256, OK, ALGORITHM),
            (
                &p384,
                &by_oid(algorithm_oid::SHA256_WITH_RSA),
                OK,
                ALGORITHM,
            ),
            (
                &p384,
                &by_oid(algorithm_oid::SHA1_WITH_RSA),
                ALGORITHM,
                ALGORITHM,
            ),
            (
                &p384,
                &by_oid(algorithm_oid::ID_RSASSA_PSS_SHAKE128),
                ALGORITHM,
                ALGORITHM,
            ),
            (&x25519, &sha256, KEY, ALGORITHM),
            (&x25519, &by_oid(algorithm_oid::ECDSA_WITH_SHA256), KEY, KEY),
            (&rsa, &by_oid(algorithm_oid::ECDSA_WITH_SHA256), OK, KEY),
            // No entry at all.
            (
                &unrestricted,
                &by_oid(algorithm_oid::SHA256_WITH_RSA),
                UNKNOWN,
                UNKNOWN,
            ),
            (&ml, &sha256, UNKNOWN, UNKNOWN),
            (&rsa, &by_oid(ParameterSet::MlDsa44.oid()), UNKNOWN, UNKNOWN),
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

        // The key has to be of use to the policy, not only the entry. Even then no such
        // signature is permitted, and none verifies.
        let entry = SignaturePolicy::empty().permit(Id::PssPssSha256);
        assert_eq!(entry.check_chain_signature(&p384, &sha256), KEY);
        let both = entry.permit(Id::EcdsaP384Sha384);
        assert_eq!(both.check_chain_signature(&p384, &sha256), OK);
        assert!(!both.permits(Use::Chain, find_by_id(Id::PssPssSha256), &p384));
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
            Err(Error::Rsa(straumr_crypto::rsa::Error::Verification))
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
            let sk = BoxedEcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
            let any = AnyPublicKey::Ecdsa(sk.public_key());

            let der = any.to_spki_der();
            let parsed = AnyPublicKey::from_spki_der(&der).unwrap();
            match &parsed {
                AnyPublicKey::Ecdsa(k) => assert_eq!(k.curve(), curve),
                _ => panic!("expected ECDSA"),
            }

            let sig = match curve {
                CurveId::P256 => sk.sign::<Sha256>(b"hello").unwrap(),
                CurveId::P384 => sk.sign::<Sha384>(b"hello").unwrap(),
                CurveId::P521 => sk.sign::<Sha512>(b"hello").unwrap(),
            };
            let sig_alg = Algorithm::from_oid(sig_alg);
            verify(&parsed, &sig_alg, b"hello", &sig.to_der()).unwrap();
            assert!(verify(&parsed, &sig_alg, b"other", &sig.to_der()).is_err());
        }
    }

    /// RFC 4055 at the `AnyPublicKey` level: an `id-RSASSA-PSS` signature
    /// dispatches to the entry for the form of the key and the digest *its
    /// parameters* name, a PSS-restricted key refuses every PKCS#1 v1.5 OID
    /// and any PSS parameters incompatible with its restriction (§3.3:
    /// digest equal, salt at least the key's), an identifier without
    /// parameters (the SHA-1 defaults) resolves to nothing - while the same
    /// modulus as `AnyPublicKey::Rsa` still verifies PKCS#1 v1.5 and PSS
    /// over any digest.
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
        let alg256_salt20 = Algorithm::rsa_pss(PssParams {
            hash: HashId::Sha256,
            mgf1_hash: HashId::Sha256,
            salt_len: 20,
            trailer_field: 1,
        });
        let bare = Algorithm::from_oid(algorithm_oid::ID_RSASSA_PSS);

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
            // No parameters = SHA-1 defaults: nothing implements them.
            (&unrestricted, &bare, None),
            (&r256, &bare, None),
            (&plain, &bare, None),
        ] {
            assert_eq!(
                resolve(k, alg).map(SignatureAlgorithm::id),
                id,
                "{k:?} / {alg:?}"
            );
        }
        for k in [&unrestricted, &r256, &r384] {
            for pkcs1_oid in [
                algorithm_oid::SHA256_WITH_RSA,
                algorithm_oid::SHA384_WITH_RSA,
                algorithm_oid::SHA1_WITH_RSA,
            ] {
                let alg = Algorithm::from_oid(pkcs1_oid);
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
        assert_eq!(
            verify(&unrestricted, &bare, b"hi", &pss256).err(),
            Some(Error::UnsupportedAlgorithm)
        );
        // A key restricted to a *shorter* salt accepts the longer one
        // (RFC 4055 §3.3) but not a shorter-still one.
        let salt20_key = AnyPublicKey::RsaPss(
            key.clone(),
            PssRestriction::Restricted(PssParams {
                hash: HashId::Sha256,
                mgf1_hash: HashId::Sha256,
                salt_len: 20,
                trailer_field: 1,
            }),
        );
        verify(&salt20_key, &alg256, b"hi", &pss256).unwrap();
        verify(&salt20_key, &alg256_salt20, b"hi", &pss256_salt20).unwrap();
        let alg256_salt16 = Algorithm::rsa_pss(PssParams {
            hash: HashId::Sha256,
            mgf1_hash: HashId::Sha256,
            salt_len: 16,
            trailer_field: 1,
        });
        assert!(resolve(&salt20_key, &alg256_salt16).is_none());
        // MGF1 over another digest (RFC 8017 §8.1 allows it): a key
        // restricted to SHA-256 / MGF1-SHA-384 refuses the SHA-256 /
        // MGF1-SHA-256 profile, and a signature carrying those parameters
        // resolves to the SHA-256 entry, which verifies with MGF1-SHA-384 -
        // so the plain-profile signature fails under it and a signature
        // made with that pair succeeds, under the plain, the unrestricted
        // and the matching restricted key alike.
        let odd_params = PssParams {
            hash: HashId::Sha256,
            mgf1_hash: HashId::Sha384,
            salt_len: 32,
            trailer_field: 1,
        };
        let odd = AnyPublicKey::RsaPss(key.clone(), PssRestriction::Restricted(odd_params));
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
            assert_eq!(resolve(k, &odd_alg).unwrap().id(), id);
            verify(k, &odd_alg, b"hi", &pss256_mgf384).unwrap();
            assert!(verify(k, &odd_alg, b"hi", &pss256).is_err());
            assert!(verify(k, &odd_alg, b"other", &pss256_mgf384).is_err());
        }
        assert!(verify(&plain, &alg256, b"hi", &pss256_mgf384).is_err());
        // The key pinned to the plain profile refuses the odd parameters.
        assert!(resolve(&r256, &odd_alg).is_none());
        assert!(verify(&r256, &odd_alg, b"hi", &pss256_mgf384).is_err());
        // The unrestricted `rsaEncryption` form of the same key is not bound.
        let pkcs1_alg = Algorithm::from_oid(algorithm_oid::SHA256_WITH_RSA);
        verify(&plain, &pkcs1_alg, b"hi", &pkcs1).unwrap();
        verify(&plain, &alg256, b"hi", &pss256).unwrap();
        verify(&plain, &alg384, b"hi", &pss384).unwrap();
        assert_eq!(resolve(&plain, &pkcs1_alg).unwrap().id(), Id::Pkcs1Sha256);
    }
}
