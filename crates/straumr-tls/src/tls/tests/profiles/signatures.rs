use super::*;

/// The message that a server signs.
fn by_server_signed(version: ProtocolVersion) -> Message {
    if version == TLSv1_2 {
        Message::ServerKeyExchange
    } else {
        Message::CertificateVerify
    }
}

/// The schemes that a peer can claim, each with a signature that is what it says where the
/// key can make one. Only what was offered counts, however good the signature is.
#[test]
fn a_handshake_signature_is_one_that_was_offered() {
    let ca = Party::new("ca", P384);
    let roots = roots_of(&ca.ca(&ca));
    let leaf = Party::new("leaf", P384);
    let stranger = Party::new("stranger", P384);
    // The others offer the schemes of the first.
    for policy in [Public, NoAuth, NoCurve256, Private] {
        let banned = policy != Public;
        for &(version, versions) in policy.ways() {
            if (policy, version) == (NoAuth, TLSv1_2) {
                // Its client has no suite for this key. The next test has one for RSA.
                continue;
            }
            // What 0x0403 comes to with a P-384 key. In TLS 1.2 it is one for any curve. A
            // client that offers TLS 1.3 besides cannot say it, though it would permit it.
            let sha256 = |by_client: bool| match (version == TLSv1_2, banned) {
                (false, false) => Err(MISFIT),
                (false, true) => Err(UNOFFERED),
                (true, true) if by_client && versions.len() > 1 => Err(UNOFFERED),
                (true, _) => Ok(Some(0x0403)),
            };
            let rsa = Err(if policy == Private { UNOFFERED } else { MISFIT });
            let (own, fine) = (leaf.key.as_ref(), Ok(Some(0x0503)));
            const WRONG: Refusal = |_| {
                Error::PeerSignatureInvalid(crate::x509::Error::Ec(
                    straumr_crypto::ec::VerificationFailed,
                ))
            };
            let (wrong, nothing) = (Err(WRONG), Err(UNOFFERED));
            let by_client = client(policy.client(versions), &roots).build().unwrap();
            let by_server = judging(policy.server(versions), &roots);
            for (scheme, key, client, server) in [
                (0x0503, own, fine, fine),
                (0x0403, own, sha256(true), sha256(false)),
                (0x0603, own, nothing, nothing),
                (0x0804, own, rsa, rsa),
                // Ed25519, Ed448 and SHA-1.
                (0x0807, None, nothing, nothing),
                (0x0808, None, nothing, nothing),
                (0x0904, None, nothing, nothing),
                (0x0905, None, nothing, nothing),
                (0x0906, None, nothing, nothing),
                (0x0203, None, nothing, nothing),
                // By somebody without the key of the certificate.
                (0x0503, stranger.key.as_ref(), wrong, wrong),
            ] {
                let what = format!("{policy:?} {version:?} of {versions:?}: {scheme:#06x}");
                let shown = Shown {
                    party: &leaf,
                    chain: vec![ca.leaf(&leaf)],
                    scheme,
                    key,
                };
                let client = client.map_err(|refusal| refusal(by_server_signed(version)));
                let server = server.map_err(|refusal| refusal(Message::CertificateVerify));
                assert_eq!(shown.to_client(&by_client, version), client, "{what}");
                assert_eq!(shown.to_server(&by_server, version), server, "{what}");
            }
            if version == TLSv1_3 {
                // A server that has nothing but P-256 and does everything right with it, but
                // that it was not asked for it.
                let p256 = Party::new("leaf", P256);
                let shown = Shown::by(&p256, vec![ca.leaf(&p256)]);
                let expected = if banned {
                    Err(UNOFFERED(Message::CertificateVerify))
                } else {
                    Ok(Some(0x0403))
                };
                let result = shown.to_client(&by_client, version);
                assert_eq!(result, expected, "{policy:?} of {versions:?}");
            }
        }
    }
}

/// With the ban on P-256 signatures alone a client of TLS 1.2 meets servers with RSA only.
#[test]
fn a_client_that_has_only_rsa_left_is_as_strict_with_it() {
    let ca = Party::new("ca", P384);
    let roots = roots_of(&ca.ca(&ca));
    let leaf = Party::new("leaf", Rsa);
    let stranger = Party::new("issuer", Rsa);
    let own = leaf.key.as_ref();
    for versions in [&[TLSv1_2][..], &[TLSv1_2, TLSv1_3]] {
        let by_client = client(NoAuth.client(versions), &roots).build().unwrap();
        let by_server = judging(NoAuth.server(versions), &roots);
        // The scheme for P-384 is there for TLS 1.3.
        let ecdsa = Err(if versions.len() > 1 {
            MISFIT
        } else {
            UNOFFERED
        });
        const WRONG: Refusal = |_| {
            Error::PeerSignatureInvalid(crate::x509::Error::Rsa(
                straumr_crypto::rsa::VerifyError::Verification,
            ))
        };
        for (scheme, key, client, server) in [
            (0x0804, own, Ok(Some(0x0804)), Ok(Some(0x0804))),
            (0x0401, own, Ok(Some(0x0401)), Ok(Some(0x0401))),
            (0x0501, own, Ok(Some(0x0501)), Ok(Some(0x0501))),
            (0x0601, own, Err(UNOFFERED), Err(UNOFFERED)),
            (0x0809, own, Err(MISFIT), Err(MISFIT)),
            (0x0403, own, Err(UNOFFERED), Err(MISFIT)),
            (0x0503, own, ecdsa, Err(MISFIT)),
            (0x0807, None, Err(UNOFFERED), Err(UNOFFERED)),
            (0x0804, stranger.key.as_ref(), Err(WRONG), Err(WRONG)),
        ] {
            let shown = Shown {
                party: &leaf,
                chain: vec![ca.leaf(&leaf)],
                scheme,
                key,
            };
            let what = format!("{versions:?}: {scheme:#06x}");
            let client = client.map_err(|refusal| refusal(Message::ServerKeyExchange));
            let server = server.map_err(|refusal| refusal(Message::CertificateVerify));
            assert_eq!(shown.to_client(&by_client, TLSv1_2), client, "{what}");
            assert_eq!(shown.to_server(&by_server, TLSv1_2), server, "{what}");
        }
    }
}

/// A server of TLS 1.2 names hashes and no curves. A key that it admits may use either of
/// the hashes, with the ban on P-256 too.
#[test]
fn a_tls12_server_judges_the_hash_and_the_key_together() {
    let ca = Party::new("ca", P384);
    let roots = roots_of(&ca.ca(&ca));
    for (policy, kinds) in [
        (Public, &[P256, P384][..]),
        (NoExchange, &[P256, P384]),
        (NoAuth, &[P384]),
        (NoCurve256, &[P384]),
    ] {
        for versions in [&[TLSv1_2][..], &[TLSv1_2, TLSv1_3]] {
            let judge = judging(policy.server(versions), &roots);
            for &kind in kinds {
                let leaf = Party::new("leaf", kind);
                for (scheme, expected) in [
                    (0x0403, Ok(Some(0x0403))),
                    (0x0503, Ok(Some(0x0503))),
                    (0x0603, Err(UNOFFERED(Message::CertificateVerify))),
                    (0x0807, Err(UNOFFERED(Message::CertificateVerify))),
                ] {
                    let shown = Shown {
                        scheme,
                        ..Shown::by(&leaf, vec![ca.leaf(&leaf)])
                    };
                    let result = shown.to_server(&judge, TLSv1_2);
                    assert_eq!(result, expected, "{policy:?} {kind:?} {scheme:#06x}");
                }
            }
        }
    }
}

/// Whoever judges the chain, or nobody, the server has to have the key of its leaf.
#[test]
fn a_client_that_checks_no_chain_still_checks_the_signature() {
    struct Anyone;
    impl crate::tls::CertificateVerifier for Anyone {
        fn verify(
            &self,
            _: &crate::tls::PeerCertificates<'_>,
        ) -> Result<(), crate::tls::VerifierError> {
            Ok(())
        }
    }
    let (ca, leaf) = (Party::new("ca", P384), Party::new("leaf", P384));
    let stranger = Party::new("stranger", P384);
    for &(version, versions) in Public.ways() {
        let bare = |policy: Policy| {
            ClientConfig::builder(policy.client(versions), Trust::in_a_stranger()).server_name(HOST)
        };
        for judge in [
            bare(Public).trust(Trust::dangerously_accept_invalid_certificates()),
            bare(NoCurve256).trust(Trust::dangerously_accept_invalid_certificates()),
            // The chain is its business, so only the public policy goes with it.
            bare(Public).trust(Trust::platform_verifier(Arc::new(Anyone))),
        ] {
            let judge = judge.build().unwrap();
            for (key, expected) in [
                (&leaf.key, Ok(Some(0x0503))),
                (
                    &stranger.key,
                    Err(Error::PeerSignatureInvalid(crate::x509::Error::Ec(
                        straumr_crypto::ec::VerificationFailed,
                    ))),
                ),
            ] {
                let shown = Shown {
                    key: key.as_ref(),
                    ..Shown::by(&leaf, vec![ca.leaf(&leaf)])
                };
                let result = shown.to_client(&judge, version);
                assert_eq!(result, expected, "{version:?} of {versions:?}");
            }
        }
    }
}

/// The offer and the leaf stop everything that a profile forbids, so what each engine asks
/// of the signature itself never shows. Here an engine offers more than its policy has: the
/// key is good for another hash, and only the pair of the two is not permitted.
#[test]
fn every_engine_holds_the_signature_to_its_own_policy() {
    let ca = Party::new("ca", P384);
    let roots = roots_of(&ca.ca(&ca));
    let leaf = Party::new("leaf", P256);
    // As if 0x0403 had been taken out to ban P-256.
    let pairs = SignaturePolicy::empty()
        .permit(AlgorithmId::EcdsaP256Sha384)
        .permit(AlgorithmId::EcdsaP384Sha384);
    let modern = SignaturePolicy::modern();
    let refusal = Error::DisallowedSignature {
        scheme: SignatureScheme::ECDSA_SECP256R1_SHA256,
        algorithm: AlgorithmId::EcdsaP256Sha256,
    };
    for version in [TLSv1_2, TLSv1_3] {
        let own = || leaf.under(&ca);
        let honest = server(ServerPolicy::public().versions(&[version]), own());
        let honest = honest.build().unwrap();
        let mut judge = peer(version, &roots).build().unwrap();
        let engines = Arc::clone(&judge.engines);
        for (policy, expected) in [(&modern, None), (&pairs, Some(refusal.clone()))] {
            judge.engines = Arc::new(ClientEngines {
                common: {
                    let mut common = (*engines.common).clone();
                    common.rules = crate::tls::pki::ChainRules::implicit(policy.clone());
                    Arc::new(common)
                },
                plan: Arc::clone(&engines.plan),
                signer: None,
                rng: Arc::clone(&engines.rng),
            });
            let (result, other) = meet(&judge, &honest, version);
            assert_eq!(other.is_ok(), expected.is_none());
            assert_eq!(result.err(), expected, "client, {version:?}");
        }

        let honest = peer(version, &roots).identity(own()).build().unwrap();
        let mut judge = asking(
            server(ServerPolicy::public().versions(&[version]), own()),
            &roots,
        );
        let engines = Arc::clone(&judge.engines);
        for (policy, expected) in [(&modern, None), (&pairs, Some(refusal.clone()))] {
            let mut common = (*engines.common).clone();
            common.rules = crate::tls::pki::ChainRules::implicit(policy.clone());
            let common = Arc::new(common);
            let identity = crate::tls::opts::EngineIdentity::new(
                judge.identity().identity(),
                crate::tls::policy::SigningSchemes::new(
                    Some(judge.identity().identity()),
                    crate::tls::Versions::Both,
                    &modern,
                ),
            );
            let identity = Arc::new(identity);
            let engine = if version == TLSv1_2 {
                let mut config = crate::tls::conn::ServerConfig12::new(
                    Arc::clone(&common),
                    identity,
                    &engines.plan,
                );
                config.request = Request12::new(&modern);
                ServerEngine::Tls12(Arc::new(config))
            } else {
                let mut config = crate::tls::conn::ServerConfig::new(
                    Arc::clone(&common),
                    identity,
                    &engines.plan,
                    None,
                    Vec::new(),
                );
                config.request = Request13::new(&modern, &IssuerPolicy::accept_p256());
                ServerEngine::Tls13(Arc::new(config))
            };
            judge.engines = Arc::new(ServerEngines {
                plan: engines.plan.clone(),
                common,
                engine,
                signer: None,
                rng: Arc::clone(&engines.rng),
            });
            let (other, result) = meet(&honest, &judge, version);
            // A client of TLS 1.3 is done before it is judged.
            assert!(expected.is_some() || other.is_ok());
            assert_eq!(result.err(), expected, "server, {version:?}");
        }
    }
}

/// Every scheme with every key, in both versions, by the sets of signatures that there are.
/// A policy says no to a signature that is good, and nothing else gets as far as a policy.
#[test]
fn a_signature_counts_by_scheme_key_and_version() {
    use crate::tls::crypto::verify_signature;
    use straumr_crypto::hash::HashId;
    use straumr_crypto::keys::PssRestriction;
    let party = |kind| Party::new("table", kind);
    let public = |party: &Party| party.signer().unwrap().public_key();
    let rsa = party(Rsa);
    let AnyPublicKey::Rsa(modulus) = public(&rsa) else {
        unreachable!()
    };
    let pss = |restriction| AnyPublicKey::RsaPss(modulus.clone(), restriction);
    let x25519 = AnyPublicKey::from_spki_der(&party(X25519Key).spki()).unwrap();
    let keys = [
        ("p256", public(&party(P256)), party(P256).key),
        ("p384", public(&party(P384)), party(P384).key),
        ("p521", public(&party(P521)), party(P521).key),
        ("rsa", public(&rsa), rsa.key.clone()),
        ("pss", pss(PssRestriction::Unrestricted), rsa.key.clone()),
        ("x25519", x25519, None),
        (
            "ml-dsa-44",
            public(&party(MlDsa(ParameterSet::MlDsa44))),
            party(MlDsa(ParameterSet::MlDsa44)).key,
        ),
        (
            "ml-dsa-65",
            public(&party(MlDsa(ParameterSet::MlDsa65))),
            party(MlDsa(ParameterSet::MlDsa65)).key,
        ),
        (
            "ml-dsa-87",
            public(&party(MlDsa(ParameterSet::MlDsa87))),
            party(MlDsa(ParameterSet::MlDsa87)).key,
        ),
        (
            "pss256",
            pss(PssRestriction::for_hash(HashId::Sha256)),
            rsa.key.clone(),
        ),
    ];
    const SIGNED: Message = Message::CertificateVerify;
    // What can be right at all, before anybody has a say.
    const RSAE: [u16; 3] = [0x0804, 0x0805, 0x0806];
    const PSS: [u16; 3] = [0x0809, 0x080a, 0x080b];
    const PKCS1: [u16; 3] = [0x0401, 0x0501, 0x0601];
    const ECDSA: [u16; 3] = [0x0403, 0x0503, 0x0603];
    let possible = |version, scheme: u16, key: &str| match key {
        "rsa" => RSAE.contains(&scheme) || version == TLSv1_2 && PKCS1.contains(&scheme),
        "pss" => PSS.contains(&scheme),
        "pss256" => scheme == 0x0809,
        "x25519" => false,
        "ml-dsa-44" => version == TLSv1_3 && scheme == 0x0904,
        "ml-dsa-65" => version == TLSv1_3 && scheme == 0x0905,
        "ml-dsa-87" => version == TLSv1_3 && scheme == 0x0906,
        curve if version == TLSv1_3 => {
            [("p256", 0x0403), ("p384", 0x0503), ("p521", 0x0603)].contains(&(curve, scheme))
        }
        _ => ECDSA.contains(&scheme),
    };
    // What the version has at all. The rest is unknown to it whatever the key is.
    const MLDSA: [u16; 3] = [0x0904, 0x0905, 0x0906];
    let known = |version, scheme: u16| {
        let own = if version == TLSv1_2 { PKCS1 } else { MLDSA };
        [ECDSA, RSAE, PSS, own].concat().contains(&scheme)
    };
    let modern = SignaturePolicy::modern;
    for (name, policy, keys_permitted, schemes_barred) in [
        // PKCS#1 with SHA-512, and SHA-512 with ECDSA, are for certificates.
        (
            "public",
            modern(),
            &["p256", "p384", "rsa", "pss", "pss256"][..],
            &[0x0601, 0x0603][..],
        ),
        (
            "without P-256",
            modern().without_curve(CurveId::P256),
            &["p384", "rsa", "pss", "pss256"],
            &[0x0601, 0x0603],
        ),
        (
            "large RSA",
            modern().with_min_rsa_bits(2049),
            &["p256", "p384"],
            &[0x0603],
        ),
        (
            "transition",
            Auth::P384OrMlDsa.signatures(),
            &["p384", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87"],
            &[0x0403, 0x0603],
        ),
        (
            "ML-DSA",
            Auth::MlDsa.signatures(),
            &["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"],
            &[],
        ),
        (
            "private",
            SignaturePolicy::private(),
            &["p384"],
            &[0x0403, 0x0603],
        ),
    ] {
        for version in [TLSv1_2, TLSv1_3] {
            let schemes = [
                &ECDSA[..],
                &RSAE,
                &PSS,
                &PKCS1,
                &[0x0807, 0x0808, 0x0203, 0x0904, 0x0905, 0x0906],
            ]
            .concat();
            for scheme in schemes {
                for (kind, public, key) in &keys {
                    let what = format!("{name} {version:?} {scheme:#06x} {kind}");
                    let signed = signature(key.as_ref(), scheme, b"message");
                    let judge = |signed: &[u8]| {
                        let scheme = SignatureScheme::numbered(scheme);
                        verify_signature(
                            version,
                            SIGNED,
                            scheme,
                            public,
                            b"message",
                            straumr_crypto::signature::Signature(signed),
                            &policy,
                        )
                    };
                    let permitted =
                        keys_permitted.contains(kind) && !schemes_barred.contains(&scheme);
                    let result = judge(&signed);
                    if !possible(version, scheme, kind) {
                        let fault = if known(version, scheme) {
                            ProtocolFault::SchemeKey(SIGNED)
                        } else {
                            ProtocolFault::SchemeVersion(SIGNED)
                        };
                        assert_eq!(result, Err(fault.into()), "{what}");
                    } else if permitted {
                        assert_eq!(result, Ok(()), "{what}");
                        let mut broken = signed.clone();
                        *broken.last_mut().unwrap() ^= 1;
                        let result = judge(&broken);
                        assert!(
                            matches!(result, Err(Error::PeerSignatureInvalid(_))),
                            "{what}: {result:?}"
                        );
                    } else {
                        let named = matches!(
                            result,
                            Err(Error::DisallowedSignature { scheme: s, .. }) if s.codepoint() == scheme
                        );
                        assert!(named, "{what}: {result:?}");
                    }
                }
            }
        }
    }
}
