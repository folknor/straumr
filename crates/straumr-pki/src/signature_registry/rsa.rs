#[cfg(test)]
mod tests {
    use crate::signature_registry::verify_named;
    use crate::signature_registry::{find_by_oid, resolve, verify};
    use crate::test_util::rsa_test_key_a;
    use crate::x509::Error;
    use crate::x509::SignatureAlgorithmIdentifier;
    use straumr_crypto::algorithm_oid;
    use straumr_crypto::der::Oid;
    use straumr_crypto::hash::{HashId, Sha256, Sha384, Sha512};
    use straumr_crypto::keys::AnyPublicKey;
    use straumr_crypto::rsa::{Mgf1Scheme, PssParams, PssSalt, PssSpec, RsaPublicKey, ShakeScheme};
    use straumr_crypto::signature::Signature;

    #[test]
    fn pkcs1_oids_resolve_to_pkcs1_entries_only() {
        // The `sha*WithRSAEncryption` OIDs identify PKCS#1 v1.5 in X.509 and
        // must resolve to the PKCS#1 entries. RSA-PSS with SHA-2 has its own
        // OID, `id-RSASSA-PSS`, with the digest in its parameters.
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

    fn rsa_test_public_key() -> RsaPublicKey {
        let pk = rsa_test_key_a().public_key().clone();
        let mut n = [0u8; 256];
        pk.modulus().write_be_bytes(&mut n).unwrap();
        let mut e = [0u8; 256];
        pk.exponent().write_be_bytes(&mut e).unwrap();
        RsaPublicKey::try_new(
            straumr_crypto::rsa::BoxedUint::from_be_bytes(&n),
            straumr_crypto::rsa::BoxedUint::from_be_bytes(&e),
        )
        .unwrap()
    }

    #[test]
    fn pkcs1_sha1_verify_via_registry() {
        // SHA-1 is in the registry for opt-in interop. The verify path
        // round-trips a freshly minted SHA-1 RSA signature.
        let key = rsa_test_key_a();
        let spki = AnyPublicKey::Rsa(rsa_test_public_key());
        let sig = key
            .sign_pkcs1v15::<straumr_crypto::hash::Sha1>(b"hi")
            .unwrap();
        let algo = crate::signature_registry::AlgorithmId::Pkcs1Sha1;
        verify_named(algo, &spki, b"hi", Signature(&sig)).unwrap();
        assert!(verify_named(algo, &spki, b"other", Signature(&sig)).is_err());
    }

    /// RFC 8446 §4.2.3 defines the `rsa_pss_rsae_*` schemes for a key
    /// certified as `rsaEncryption`: the RSAE entries refuse an
    /// `id-RSASSA-PSS` SPKI (restricted or not), and the key-size hook
    /// agrees. The PSS-only names require PSS keys.
    #[test]
    fn pss_rsae_entries_require_rsa_encryption_spki() {
        let key = rsa_test_key_a();
        let mut rng = crate::test_util::drbg(b"reg-rsae-form", b"n");
        let sig = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let rsae_spki = AnyPublicKey::Rsa(rsa_test_public_key());
        let unrestricted = pss_spki(None);
        let restricted = pss_spki(Some(pss_params(
            algorithm_oid::ID_SHA256,
            algorithm_oid::ID_SHA256,
            32,
        )));
        let rsae = crate::signature_registry::AlgorithmId::PssRsaeSha256;
        let pss = crate::signature_registry::AlgorithmId::PssPssSha256;
        verify_named(rsae, &rsae_spki, b"hi", Signature(&sig)).unwrap();
        for spki in [&unrestricted, &restricted] {
            assert_eq!(
                verify_named(rsae, spki, b"hi", Signature(&sig)).err(),
                Some(Error::KeyMismatch)
            );
            verify_named(pss, spki, b"hi", Signature(&sig)).unwrap();
        }
        assert!(pss.with_key(&rsae_spki).is_none());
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
        let rsae_spki = AnyPublicKey::Rsa(rsa_test_public_key());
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
                verify_named(algo, spki, b"hi", Signature(sig)).unwrap();
                assert!(verify_named(algo, spki, b"other", Signature(sig)).is_err());
                assert!(verify_named(algo, spki, b"hi", Signature(other)).is_err());
            }
            assert_eq!(
                verify_named(algo, &restricted, b"hi", Signature(sig)).err(),
                Some(Error::KeyMismatch)
            );
            let der = encode_sequence(
                &[encode_oid(o), PssParams::for_hash(HashId::Sha256).encode()].concat(),
            );
            assert!(SignatureAlgorithmIdentifier::from_der(&der).is_err());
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
                assert_eq!(
                    resolve(pk, &algid)
                        .map(
                            |pair| crate::signature_registry::AlgorithmId::certificate(pair)
                                .unwrap()
                        )
                        .unwrap(),
                    id
                );
                verify(pk, &algid, b"hi", Signature(sig)).unwrap();
                assert!(verify(pk, &algid, b"hi", Signature(other)).is_err());
            }
            let pk = &restricted;
            assert!(resolve(pk, &algid).is_err());
            assert_eq!(
                verify(pk, &algid, b"hi", Signature(sig)).err(),
                Some(Error::KeyMismatch)
            );
        }
    }

    #[test]
    fn x509_pss_sha256_accepts_rsa_encryption_spki() {
        // An `id-RSASSA-PSS` *signature* may be made under a key certified
        // as plain `rsaEncryption` (RFC 4055 §3.1 only constrains the
        // parameters when the key is `id-RSASSA-PSS`).
        let key = rsa_test_key_a();
        let spki = AnyPublicKey::Rsa(rsa_test_public_key());
        let mut rng = crate::test_util::drbg(b"reg-pss-pss", b"n");
        let sig = PssSpec::<Mgf1Scheme<Sha256>>::new(PssSalt::Digest)
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let algo = SignatureAlgorithmIdentifier::rsa_pss(PssParams::for_hash(HashId::Sha256));
        verify(&spki, &algo, b"hi", Signature(&sig)).unwrap();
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
        let pkcs1 = rsa_test_public_key().to_pkcs1_der();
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
            encode_context::<2>(&encode_integer(&[salt_len]))
        };
        encode_sequence(
            &[
                encode_context::<0>(&hash_algid),
                encode_context::<1>(&mgf_algid),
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
        verify_named(algo, &pss_spki(None), b"hi", Signature(&sig)).unwrap();
        // The supported parameter set (SHA-256 / MGF1-SHA-256 / salt 32).
        let good = pss_params(algorithm_oid::ID_SHA256, algorithm_oid::ID_SHA256, 32);
        verify_named(algo, &pss_spki(Some(good)), b"hi", Signature(&sig)).unwrap();

        // An empty params SEQUENCE means ALL fields take their DER DEFAULTs -
        // SHA-1 / MGF1-SHA-1 / salt 20 - which no key parse accepts.
        let empty = encode_sequence(&[]);
        assert_eq!(
            AnyPublicKey::from_spki_der(&pss_spki_der(Some(empty))).err(),
            Some(straumr_crypto::keys::PublicKeyError::PssAlgorithm)
        );
        // Mismatched hash or MGF1 hash must each reject.
        let bad_hash = pss_params(algorithm_oid::ID_SHA384, algorithm_oid::ID_SHA256, 32);
        assert!(verify_named(algo, &pss_spki(Some(bad_hash)), b"hi", Signature(&sig)).is_err());
        let bad_mgf = pss_params(algorithm_oid::ID_SHA256, algorithm_oid::ID_SHA384, 32);
        assert!(verify_named(algo, &pss_spki(Some(bad_mgf)), b"hi", Signature(&sig)).is_err());
        // RFC 4055 §3.3: the signature's salt (32 here) must be at least the
        // key's - a key restricted to salt 20 accepts it, one restricted to
        // salt 48 does not.
        let short_salt = pss_params(algorithm_oid::ID_SHA256, algorithm_oid::ID_SHA256, 20);
        verify_named(algo, &pss_spki(Some(short_salt)), b"hi", Signature(&sig)).unwrap();
        let long_salt = pss_params(algorithm_oid::ID_SHA256, algorithm_oid::ID_SHA256, 48);
        assert!(verify_named(algo, &pss_spki(Some(long_salt)), b"hi", Signature(&sig)).is_err());
    }

    /// X.509 verification honours the signature's `RSASSA-PSS-params`:
    /// the salt length is the signature's (not assumed equal to the
    /// digest), parameters naming another message digest are refused,
    /// parameters naming another MGF1 digest verify under that digest (and
    /// so fail for a plain-profile signature), and a restricted key bounds
    /// the salt from below.
    #[test]
    fn pss_verification_uses_the_signature_salt_length() {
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
            PssParams::new(
                straumr_crypto::rsa::PssDigests {
                    message: HashId::Sha256,
                    mask: HashId::Sha256,
                },
                salt_len,
            )
        };
        let unrestricted = pss_spki(None);
        for (sig, salt) in [(&sig32, 32), (&sig20, 20), (&sig0, 0)] {
            verify(
                &unrestricted,
                &SignatureAlgorithmIdentifier::rsa_pss(params(salt)),
                b"hi",
                Signature(sig),
            )
            .unwrap();
            assert!(
                verify(
                    &unrestricted,
                    &SignatureAlgorithmIdentifier::rsa_pss(params(salt)),
                    b"other",
                    Signature(sig)
                )
                .is_err()
            );
            for other in [0, 20, 32] {
                if other != salt {
                    assert!(
                        verify(
                            &unrestricted,
                            &SignatureAlgorithmIdentifier::rsa_pss(params(other)),
                            b"hi",
                            Signature(sig)
                        )
                        .is_err(),
                        "salt {salt} accepted as {other}"
                    );
                }
            }
        }
        // The TLS profile requires a digest-length salt.
        verify_named(algo, &unrestricted, b"hi", Signature(&sig32)).unwrap();
        assert!(verify_named(algo, &unrestricted, b"hi", Signature(&sig20)).is_err());
        // Parameters for another digest or MGF1 digest: refused.
        assert_eq!(
            verify(
                &unrestricted,
                &SignatureAlgorithmIdentifier::rsa_pss(PssParams::for_hash(HashId::Sha384)),
                b"hi",
                Signature(&sig32)
            )
            .err(),
            Some(Error::Rsa(straumr_crypto::rsa::VerifyError::Verification))
        );
        assert_eq!(
            verify(
                &unrestricted,
                &SignatureAlgorithmIdentifier::rsa_pss(PssParams::new(
                    straumr_crypto::rsa::PssDigests {
                        message: HashId::Sha256,
                        mask: HashId::Sha384
                    },
                    32
                )),
                b"hi",
                Signature(&sig32)
            )
            .err(),
            Some(Error::Rsa(straumr_crypto::rsa::VerifyError::Verification))
        );

        // Unsupported trailers cannot reach verification.
        let valid = pss_params(algorithm_oid::ID_SHA256, algorithm_oid::ID_SHA256, 32);
        let body = straumr_crypto::der::Reader::only_sequence(&valid).unwrap();
        let bad =
            straumr_crypto::der::encode_sequence(&[body.remaining(), &[0xa3, 3, 2, 1, 2]].concat());
        let id = straumr_crypto::der::algorithm_identifier(
            algorithm_oid::ID_RSASSA_PSS,
            straumr_crypto::der::Parameters::element(&bad).unwrap(),
        );
        assert!(SignatureAlgorithmIdentifier::from_der(&id).is_err());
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
            verify(
                &r32,
                &SignatureAlgorithmIdentifier::rsa_pss(params(20)),
                b"hi",
                Signature(&sig20)
            )
            .err(),
            Some(Error::KeyMismatch)
        );
        verify(
            &r20,
            &SignatureAlgorithmIdentifier::rsa_pss(params(20)),
            b"hi",
            Signature(&sig20),
        )
        .unwrap();
        verify(
            &r20,
            &SignatureAlgorithmIdentifier::rsa_pss(params(32)),
            b"hi",
            Signature(&sig32),
        )
        .unwrap();
        let wrong = straumr_crypto::der::encode_sequence(
            &[
                straumr_crypto::der::encode_oid(algorithm_oid::SHA256_WITH_RSA),
                params(32).encode(),
            ]
            .concat(),
        );
        assert!(SignatureAlgorithmIdentifier::from_der(&wrong).is_err());
    }

    /// RFC 8017 §8.1 / RFC 4055 §3.1: the MGF1 digest is a parameter of its
    /// own. A signature made with `<SHA-256, MGF1-SHA-384>` (and the
    /// Wycheproof `sha512_mgf1sha256_32` profile) verifies through the
    /// entry for its *message* digest under parameters naming that MGF1
    /// digest - for an unrestricted key and for a key restricted to exactly
    /// that pair - and under no other parameters; a key restricted to the
    /// plain profile refuses the pair, and the key-size probe accepts every
    /// SPKI that permits those parameters.
    #[test]
    fn pss_verification_honours_the_mgf1_digest() {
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
            PssParams::new(
                straumr_crypto::rsa::PssDigests {
                    message: HashId::Sha256,
                    mask: mgf1_hash,
                },
                32,
            )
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
        let rsa_spki = AnyPublicKey::Rsa(rsa_test_public_key());

        for spki in [&unrestricted, &r_mixed, &rsa_spki] {
            verify(
                spki,
                &SignatureAlgorithmIdentifier::rsa_pss(params(HashId::Sha384)),
                b"hi",
                Signature(&mixed),
            )
            .unwrap();
            assert!(
                verify(
                    spki,
                    &SignatureAlgorithmIdentifier::rsa_pss(params(HashId::Sha384)),
                    b"other",
                    Signature(&mixed)
                )
                .is_err()
            );
            // Another MGF1 digest: a verification failure for the keys
            // that permit it, a refused parameter set for the restricted one.
            assert!(
                verify(
                    spki,
                    &SignatureAlgorithmIdentifier::rsa_pss(params(HashId::Sha512)),
                    b"hi",
                    Signature(&mixed)
                )
                .is_err()
            );
        }
        assert_eq!(
            verify(
                &unrestricted,
                &SignatureAlgorithmIdentifier::rsa_pss(params(HashId::Sha512)),
                b"hi",
                Signature(&mixed)
            )
            .err(),
            Some(Error::Rsa(straumr_crypto::rsa::VerifyError::Verification))
        );
        // The plain-profile signature does not verify under the mixed
        // parameters, nor the mixed one under the plain parameters or the
        // parameterless default profile.
        assert_eq!(
            verify(
                &unrestricted,
                &SignatureAlgorithmIdentifier::rsa_pss(params(HashId::Sha384)),
                b"hi",
                Signature(&plain)
            )
            .err(),
            Some(Error::Rsa(straumr_crypto::rsa::VerifyError::Verification))
        );
        assert_eq!(
            verify(
                &unrestricted,
                &SignatureAlgorithmIdentifier::rsa_pss(params(HashId::Sha256)),
                b"hi",
                Signature(&mixed)
            )
            .err(),
            Some(Error::Rsa(straumr_crypto::rsa::VerifyError::Verification))
        );
        assert!(verify_named(algo, &unrestricted, b"hi", Signature(&mixed)).is_err());
        // Restrictions are honoured in both directions (RFC 4055 §3.3).
        assert_eq!(
            verify(
                &r_plain,
                &SignatureAlgorithmIdentifier::rsa_pss(params(HashId::Sha384)),
                b"hi",
                Signature(&mixed)
            )
            .err(),
            Some(Error::KeyMismatch)
        );
        assert_eq!(
            verify(
                &r_mixed,
                &SignatureAlgorithmIdentifier::rsa_pss(params(HashId::Sha256)),
                b"hi",
                Signature(&plain)
            )
            .err(),
            Some(Error::KeyMismatch)
        );
        assert_eq!(
            verify_named(algo, &r_mixed, b"hi", Signature(&plain)).err(),
            Some(Error::KeyMismatch)
        );
        assert_ne!(
            crate::signature_registry::AlgorithmId::PssPssSha384.algorithm(),
            crate::x509::SignatureAlgorithm::Pss(params(HashId::Sha384))
        );

        // SHA-512 message digest with MGF1-SHA-256 and a 32-octet salt: the
        // `rsa_pss_2048_sha512_mgf1sha256_32_params` Wycheproof profile.
        let sig = PssSpec::<Mgf1Scheme<Sha512, Sha256>>::new(PssSalt::Exact(32))
            .sign(&key, b"hi", &mut rng)
            .unwrap();
        let p = PssParams::new(
            straumr_crypto::rsa::PssDigests {
                message: HashId::Sha512,
                mask: HashId::Sha256,
            },
            32,
        );
        verify(
            &unrestricted,
            &SignatureAlgorithmIdentifier::rsa_pss(p),
            b"hi",
            Signature(&sig),
        )
        .unwrap();
        let r = pss_spki(Some(pss_params(
            algorithm_oid::ID_SHA512,
            algorithm_oid::ID_SHA256,
            32,
        )));
        verify(
            &r,
            &SignatureAlgorithmIdentifier::rsa_pss(p),
            b"hi",
            Signature(&sig),
        )
        .unwrap();
        assert!(
            verify(
                &r,
                &SignatureAlgorithmIdentifier::rsa_pss(p),
                b"other",
                Signature(&sig)
            )
            .is_err()
        );
        assert!(
            verify(
                &unrestricted,
                &SignatureAlgorithmIdentifier::rsa_pss(PssParams::for_hash(HashId::Sha512)),
                b"hi",
                Signature(&sig)
            )
            .is_err()
        );
        // The same through the identifier.
        let any = r;
        let alg = SignatureAlgorithmIdentifier::rsa_pss(PssParams::new(
            straumr_crypto::rsa::PssDigests {
                message: HashId::Sha512,
                mask: HashId::Sha256,
            },
            32,
        ));
        assert_eq!(
            resolve(&any, &alg)
                .map(|pair| crate::signature_registry::AlgorithmId::certificate(pair).unwrap())
                .unwrap(),
            crate::signature_registry::AlgorithmId::PssPssSha512
        );
        verify(&any, &alg, b"hi", Signature(&sig)).unwrap();
        assert!(verify(&any, &alg, b"hi", Signature(&plain)).is_err());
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
        verify_named(a384, &pss_spki(None), b"hi", Signature(&sig384)).unwrap();
        verify_named(a384, &r384, b"hi", Signature(&sig384)).unwrap();
        verify_named(a512, &pss_spki(None), b"hi", Signature(&sig512)).unwrap();
        verify_named(a512, &r512, b"hi", Signature(&sig512)).unwrap();
        // Wrong digest for the entry, or a key pinned elsewhere.
        assert!(verify_named(a384, &pss_spki(None), b"hi", Signature(&sig512)).is_err());
        assert!(verify_named(a384, &r256, b"hi", Signature(&sig384)).is_err());
        assert!(verify_named(a384, &r512, b"hi", Signature(&sig384)).is_err());
        assert!(verify_named(a512, &r256, b"hi", Signature(&sig512)).is_err());
        // The RSAE entries never accept a PSS-restricted key, whatever its
        // digest (RFC 8446 §4.2.3).
        assert!(
            verify_named(
                crate::signature_registry::AlgorithmId::PssRsaeSha384,
                &r384,
                b"hi",
                Signature(&sig384)
            )
            .is_err()
        );
        // The entry is the one for the signature's digest, if the key's
        // restriction permits it.
        let any = r384;
        let alg384 = SignatureAlgorithmIdentifier::rsa_pss(PssParams::for_hash(HashId::Sha384));
        let alg512 = SignatureAlgorithmIdentifier::rsa_pss(PssParams::for_hash(HashId::Sha512));
        assert_eq!(
            resolve(&any, &alg384)
                .map(|pair| crate::signature_registry::AlgorithmId::certificate(pair).unwrap())
                .unwrap(),
            crate::signature_registry::AlgorithmId::PssPssSha384
        );
        assert!(resolve(&any, &alg512).is_err());
        verify(&any, &alg384, b"hi", Signature(&sig384)).unwrap();
        assert!(verify(&any, &alg512, b"hi", Signature(&sig512)).is_err());
        assert!(verify(&any, &alg384, b"hi", Signature(&sig512)).is_err());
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
                verify_named(algo, &spki, b"hi", Signature(&sig)).is_err(),
                "{id} must refuse a PSS-restricted key"
            );
        }
        // The same signature under an `rsaEncryption` SPKI still verifies.
        let rsa_spki = AnyPublicKey::Rsa(rsa_test_public_key());
        verify_named(
            crate::signature_registry::AlgorithmId::Pkcs1Sha256,
            &rsa_spki,
            b"hi",
            Signature(&sig),
        )
        .unwrap();
    }

    #[test]
    fn pkcs1_sha256_verify_via_registry() {
        let key = rsa_test_key_a();
        let spki = AnyPublicKey::Rsa(rsa_test_public_key());
        let sig = key.sign_pkcs1v15::<Sha256>(b"hi").unwrap();

        let algo = crate::signature_registry::AlgorithmId::Pkcs1Sha256;
        verify_named(algo, &spki, b"hi", Signature(&sig)).unwrap();
        assert!(verify_named(algo, &spki, b"other", Signature(&sig)).is_err());
    }
}
