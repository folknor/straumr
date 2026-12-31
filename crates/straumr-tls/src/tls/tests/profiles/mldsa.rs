use super::*;
use crate::tls::LocalSigner;

#[test]
fn mldsa_local_and_external_identities_match_the_private_profile() {
    for kind in [P256, P384, P521, Rsa, ML44, ML65, ML87] {
        let party = Party::new("leaf", kind);
        let chain = vec![party.leaf(&party)];
        let local = Identity::new(chain.clone(), party.key()).unwrap();
        let external =
            Identity::with_signer(chain, Arc::new(LocalSigner::new(party.key()).unwrap())).unwrap();
        for (exchange, _) in EXCHANGES {
            for (auth, schemes, _) in PRIVATE_AUTH {
                for id in [&local, &external] {
                    let allowed = schemes.contains(&party.scheme());
                    let c = client(
                        ClientPolicy::private_with(exchange, auth),
                        &crate::tls::trust::a_strangers_root(),
                    )
                    .identity(id.clone());
                    let s = server(ServerPolicy::private_with(exchange, auth), id.clone());
                    for error in [c.build().err(), s.build().err()] {
                        assert_eq!(
                            error,
                            (!allowed).then_some(ConfigError::IdentityNotPermitted(
                                crate::tls::IdentityRefusal::Tls13(
                                    crate::tls::IdentityExclusion::NoScheme
                                )
                            )),
                            "{kind:?} {auth:?}"
                        );
                    }
                }
            }
        }
        if matches!(kind, MlDsa(_)) {
            for id in [local, external] {
                let c = client(
                    ClientPolicy::public(),
                    &crate::tls::trust::a_strangers_root(),
                )
                .identity(id.clone());
                let s = server(ServerPolicy::public(), id);
                assert_eq!(
                    c.build().err(),
                    Some(ConfigError::IdentityNotPermitted(
                        crate::tls::IdentityRefusal::Both {
                            tls12: crate::tls::IdentityExclusion::SigningMode,
                            tls13: crate::tls::IdentityExclusion::NoScheme
                        }
                    ))
                );
                assert_eq!(
                    s.build().err(),
                    Some(ConfigError::IdentityNotPermitted(
                        crate::tls::IdentityRefusal::Both {
                            tls12: crate::tls::IdentityExclusion::SigningMode,
                            tls13: crate::tls::IdentityExclusion::NoScheme
                        }
                    ))
                );
            }
        }
    }
}

#[test]
fn mldsa_paths_and_peer_signatures_follow_the_selected_mode() {
    let transition = Auth::P384OrMlDsa;
    let exchange = Exchange::X25519MlKem768;
    let strict = ClientPolicy::private_with(exchange, Auth::MlDsa);
    let classic = Party::new("classic", P384);
    let pq = Party::new("pq", ML65);
    let ca = Party::new("issuer", ML44);
    let leaf = Party::new("leaf", ML87);
    let cross = vec![ca.leaf(&leaf), classic.ca(&ca), pq.ca(&ca)];
    let mut both = roots_of(&classic.ca(&classic));
    let by_classic = roots_of(&classic.ca(&classic));
    both.add_der(pq.ca(&pq)).unwrap();
    let pin = vec![classic.leaf(&leaf)];
    let reverse = vec![pq.leaf(&classic)];
    let check = |chain: &[Vec<u8>], roots: &RootCertStore, policy, party: &Party| {
        let judge = client(policy, roots).build().unwrap();
        Shown::by(party, chain.to_vec()).to_client(&judge, TLSv1_3)
    };
    assert_eq!(
        check(&cross, &both, strict.clone(), &leaf),
        Ok(Some(0x0906))
    );
    assert!(check(&cross, &by_classic, strict.clone(), &leaf).is_err());
    assert_eq!(
        check(&pin, &roots_of(&pin[0]), strict.clone(), &leaf),
        Ok(Some(0x0906))
    );
    assert_eq!(
        check(&reverse, &roots_of(&reverse[0]), strict, &classic),
        Err(UNOFFERED(Message::CertificateVerify))
    );
    for (chain, party) in [(&pin, &leaf), (&reverse, &classic)] {
        let policy = ClientPolicy::private_with(exchange, transition);
        assert_eq!(check(chain, &both, policy, party), Ok(Some(party.scheme())));
    }

    // The other end can sign correctly under the wrong declared set or
    // ignore a list that permits only one family. Check both engines.
    for (auth, schemes, own) in PRIVATE_AUTH {
        let root = Party::new("root", own);
        let roots = roots_of(&root.ca(&root));
        let judge = client(ClientPolicy::private_with(exchange, auth), &roots)
            .build()
            .unwrap();
        let server = asking(
            server(
                ServerPolicy::private_with(exchange, auth),
                Party::new("server", own).under(&root),
            ),
            &roots,
        );
        let party = Party::new("peer", own);
        for scheme in [0x0503, 0x0904, 0x0905, 0x0906] {
            let shown = Shown {
                party: &party,
                chain: vec![root.leaf(&party)],
                scheme,
                key: party.key.as_ref(),
            };
            let expected = if scheme == party.scheme() {
                Ok(Some(scheme))
            } else if schemes.contains(&scheme) {
                Err(MISFIT(Message::CertificateVerify))
            } else {
                Err(UNOFFERED(Message::CertificateVerify))
            };
            assert_eq!(shown.to_client(&judge, TLSv1_3), expected);
            let peer = client(ClientPolicy::private_with(exchange, transition), &roots)
                .identity(shown.hostile())
                .build()
                .unwrap();
            let mut judge = Connection::server(&server);
            let result = run(&mut Connection::client(&peer).unwrap(), &mut judge);
            assert_eq!(verdict(&judge, result.server, &result.client), expected);
        }
    }
}

#[test]
fn mldsa_manual_signers_receive_the_complete_input_and_must_sign_it() {
    let ca = Party::new("issuer", ML44);
    let roots = roots_of(&ca.ca(&ca));
    let leaf = Party::new("leaf", ML65);
    let SigningKey::MlDsa(key) = leaf.key() else {
        unreachable!()
    };
    let external =
        |schemes| Identity::new(vec![ca.leaf(&leaf)], SigningKey::External { schemes }).unwrap();
    let exchange = Exchange::X25519MlKem768;
    let policy = ServerPolicy::private_with(exchange, Auth::MlDsa);
    let wrong = external(vec![SignatureScheme::MLDSA44, SignatureScheme::MLDSA87]);
    assert_eq!(
        server(policy.clone(), wrong).build().err(),
        Some(ConfigError::IdentityNotPermitted(
            crate::tls::IdentityRefusal::Tls13(crate::tls::IdentityExclusion::NoScheme)
        ))
    );
    let id = external(vec![SignatureScheme::MLDSA87, SignatureScheme::MLDSA65]);
    let c = client(
        ClientPolicy::private_with(exchange, Auth::MlDsa).first_shares(&[]),
        &roots,
    )
    .identity(id.clone())
    .build()
    .unwrap();
    let s = asking(server(policy, id), &roots);
    for bad in [Some(true), Some(false), None] {
        let mut client = Connection::client(&c).unwrap();
        let mut server = Connection::server(&s);
        server.feed(&client.pop()).unwrap();
        client.feed(&server.pop()).unwrap();
        server.feed(&client.pop()).unwrap();
        let sign = |end: &mut Connection, is_server| {
            let request = end.signature_request().unwrap();
            assert_eq!(request.scheme, SignatureScheme::MLDSA65);
            assert_eq!(end.drive().err(), Some(Error::ManualSignatureRequired));
            assert!(end.handshake_info().is_none());
            assert_eq!(&request.message[..64], &[0x20; 64]);
            let context = if is_server {
                b"TLS 1.3, server CertificateVerify\0"
            } else {
                b"TLS 1.3, client CertificateVerify\0"
            };
            let hash_at = 64 + context.len();
            assert_eq!(&request.message[64..hash_at], context);
            assert!(matches!(request.message.len() - hash_at, 32 | 48));
            let mut sig = key
                .try_sign(&mut straumr_base::entropy::OsRng, &request.message)
                .unwrap()
                .into_bytes();
            if bad == Some(is_server) {
                sig[0] ^= 1;
                assert_eq!(end.provide_signature(sig), Err(Error::OwnSignatureInvalid));
                return false;
            }
            end.provide_signature(sig).unwrap();
            true
        };
        if !sign(&mut server, true) {
            continue;
        }
        client.feed(&server.pop()).unwrap();
        if !sign(&mut client, false) {
            continue;
        }
        let out = run(&mut client, &mut server);
        assert_eq!((out.client, out.server), (Ok(()), Ok(())));
        for end in [&client, &server] {
            let info = end.handshake_info().unwrap();
            assert!(info.retried());
            assert_eq!(info.peer_signature_scheme(), Some(SignatureScheme::MLDSA65));
        }
    }
}

#[test]
fn mldsa_signing_entropy_is_fallible_on_either_side() {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use straumr_base::entropy::EntropySource;
    use straumr_crypto::rng::RngError;
    struct FailOnSignature(AtomicUsize);
    impl EntropySource for FailOnSignature {
        fn try_fill(&self, dest: &mut [u8]) -> Result<(), straumr_base::entropy::EntropyError> {
            // The client draws scalar, seeds, random. The server draws
            // random, scalar and encapsulation randomness. Signing follows.
            if self.0.fetch_add(1, Ordering::Relaxed) == 3 {
                assert_eq!(dest.len(), 32);
                dest[..16].fill(3);
                return Err(straumr_base::entropy::EntropyError::Unavailable);
            }
            dest.fill(1);
            Ok(())
        }
    }
    let fail = || Arc::new(FailOnSignature(AtomicUsize::new(0)));
    let ca = Party::new("issuer", ML44);
    let leaf = Party::new("leaf", ML65);
    let exchange = Exchange::Secp384r1MlKem1024;
    let c = client(
        ClientPolicy::private_with(exchange, Auth::MlDsa),
        &roots_of(&ca.ca(&ca)),
    )
    .identity(leaf.under(&ca))
    .build()
    .unwrap();
    let s = server(
        ServerPolicy::private_with(exchange, Auth::MlDsa),
        leaf.under(&ca),
    )
    .rng(fail())
    .build()
    .unwrap();
    let error = Error::Entropy(RngError::Entropy(
        straumr_base::entropy::EntropyError::Unavailable,
    ));
    assert_eq!(
        Connection::client(&c.to_builder().rng(fail()).build().unwrap()).err(),
        Some(error.clone())
    );
    let mut c = Connection::client(&c).unwrap();
    assert_eq!(Connection::server(&s).feed(&c.pop()), Err(error.clone()));
    assert_eq!(
        LocalSigner::new(leaf.key())
            .unwrap()
            .start_sign(
                SignatureScheme::MLDSA65,
                b"m",
                &FailOnSignature(AtomicUsize::new(3))
            )
            .err()
            .and_then(|failure| core::error::Error::source(&failure)?
                .downcast_ref::<Error>()
                .cloned()),
        Some(error)
    );
}

#[test]
fn mldsa_issuers_and_delegated_responders_use_chain_permissions() {
    let exchange = Exchange::X25519MlKem768;
    let transition = ClientPolicy::private_with(exchange, Auth::P384OrMlDsa);
    let authority = |party: &Party| roots_of(&party.ca(party));
    for (auth, schemes, own) in PRIVATE_AUTH {
        let server_policy = ServerPolicy::private_with(exchange, auth);
        let client_policy = ClientPolicy::private_with(exchange, auth);
        let root = Party::new("root", own);
        let roots = authority(&root);
        let leaf = Party::new("leaf", own);
        let own_id = leaf.under(&root);
        let cert = |der| Certificate::from_der(der).unwrap();
        let good = ResponseData::good(
            &cert(own_id.chain().leaf().to_vec()),
            &cert(root.ca(&root)),
            now(),
            None,
        )
        .unwrap();
        for kind in [P256, P384, P521, Rsa, ML44, ML65, ML87] {
            let issuer = Party::new("issuer", kind);
            let permitted = schemes.contains(&issuer.scheme());
            let what = format!("{auth:?} with {kind:?}");
            let through = vec![issuer.leaf(&leaf), root.ca(&issuer)];
            let shown = Identity::new(through.clone(), leaf.key()).unwrap();
            let error = (!permitted).then_some(ConfigError::IdentityIssuerNotPermitted {
                index: crate::tls::IdentityIndex(0),
            });
            assert_eq!(
                server(server_policy.clone(), shown.clone()).build().err(),
                error,
                "{what}"
            );
            assert_eq!(
                client(client_policy.clone(), &roots)
                    .identity(shown)
                    .build()
                    .err(),
                error,
                "{what}"
            );
            for (chain, store) in [
                (through, roots.clone()),
                (vec![issuer.leaf(&leaf)], authority(&issuer)),
            ] {
                let shown = Shown::by(&leaf, chain);
                let c = client(client_policy.clone(), &store).build().unwrap();
                let result = shown.to_client(&c, TLSv1_3);
                assert_eq!(result.is_ok(), permitted, "{what} {result:?}");
                let s = asking(server(server_policy.clone(), own_id.clone()), &store);
                let peer = client(transition.clone(), &roots)
                    .identity(shown.hostile())
                    .build()
                    .unwrap();
                let result = meet(&peer, &s, TLSv1_3).1;
                assert_eq!(result.is_ok(), permitted, "{what} {result:?}");
            }

            let delegated = root.certify(
                &issuer,
                20,
                &[
                    extension::basic_constraints(crate::x509::DeclaredRole::EndEntity),
                    extension::extended_key_usage(&[oid::ID_KP_OCSP_SIGNING]).unwrap(),
                ],
            );
            let response = good
                .clone()
                .delegated_responder_cert(delegated)
                .sign(&issuer.signer().unwrap())
                .unwrap();
            let s = server(server_policy.clone(), own_id.clone())
                .staple(|own| own.stapled_ocsp_response(response.to_der().to_vec()))
                .build()
                .unwrap();
            let c = client(client_policy.clone(), &roots).build().unwrap();
            let result = meet(&c, &s, TLSv1_3).0;
            // A permitted ECDSA algorithm with an excluded curve is a key refusal.
            let reason = match kind {
                P256 | P521 if schemes.contains(&0x0503) => OcspCheckError::KeyPolicy,
                _ => OcspCheckError::SignaturePolicy,
            };
            let outside = Reason::OcspResponse(OcspRefusal::Check(reason));
            assert_eq!(
                result,
                if permitted {
                    Ok(())
                } else {
                    Err(stapled(
                        outside,
                        crate::tls::ChainIndex(0),
                        crate::tls::OcspIndex(0),
                    ))
                },
                "{what}"
            );
        }
    }
}
