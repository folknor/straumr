//! Identity suitability, request planning and effective offers.
use super::*;

/// What a server signs with is among what it asks of clients, in each version that it
/// serves. That is why the planner need not know whether it asks.
fn asks_for_what_it_has(server: &ServerConfig) {
    use crate::tls::config::compile::ServerEngine;
    let (new, old) = match &server.engines.engine {
        ServerEngine::Tls12(old) => (None, Some(old)),
        ServerEngine::Tls13(new) => (Some(new), None),
        ServerEngine::Both { tls13, tls12 } => (Some(tls13), Some(tls12)),
    };
    let policy = server.engines.common.rules.signatures();
    if let Some(old) = old {
        assert!(!old.request.certificate_types.is_empty());
    }
    for (version, request) in [
        (
            ProtocolVersion::TLSv1_3,
            new.map(|config| &config.request.schemes),
        ),
        (
            ProtocolVersion::TLSv1_2,
            old.map(|config| &config.request.schemes),
        ),
    ] {
        let Some(request) = request else { continue };
        let own = server.identity().identity().schemes(version, policy);
        assert!(!own.is_empty());
        assert!(own.iter().all(|scheme| request.contains(scheme)));
        assert!(
            request
                .iter()
                .any(|scheme| scheme.is_rsa() || scheme.is_ecdsa())
        );
    }
}

pub(super) fn serves(server: &ServerConfig) -> Vec<ProtocolVersion> {
    use crate::tls::config::compile::ServerEngine;
    match server.engines.engine {
        ServerEngine::Tls12(_) => vec![TLSv1_2],
        ServerEngine::Tls13(_) => vec![TLSv1_3],
        ServerEngine::Both { .. } => vec![TLSv1_3, TLSv1_2],
    }
}

/// Which versions an identity leaves to a server, and why there are none.
#[test]
fn a_server_serves_what_its_identity_can_sign() {
    use ConfigError::{NoUsableCipherSuites, NoUsableGroups};
    let public = ServerPolicy::public;
    let (p256, p384, p521) = (
        ecdsa(CurveId::P256),
        ecdsa(CurveId::P384),
        ecdsa(CurveId::P521),
    );
    let both = || Ok(vec![TLSv1_3, TLSv1_2]);
    let (new, old) = (|| Ok(vec![TLSv1_3]), || Ok(vec![TLSv1_2]));
    let (of_ecdsa, of_rsa) = (
        Suite::EcdheEcdsaAes128GcmSha256,
        Suite::EcdheRsaAes128GcmSha256,
    );
    for (policy, identity, expected) in [
        (public(), &p256, both()),
        (public(), &p384, both()),
        (public(), &rsa(), both()),
        (
            public(),
            &p521,
            Err(ConfigError::IdentityNotPermitted(
                crate::tls::IdentityRefusal::Both {
                    tls12: crate::tls::IdentityExclusion::NoScheme,
                    tls13: crate::tls::IdentityExclusion::NoScheme,
                },
            )),
        ),
        (
            public().min_rsa_bits(3072),
            &rsa(),
            Err(ConfigError::IdentityNotPermitted(
                crate::tls::IdentityRefusal::Both {
                    tls12: crate::tls::IdentityExclusion::NoScheme,
                    tls13: crate::tls::IdentityExclusion::NoScheme,
                },
            )),
        ),
        (public().min_rsa_bits(3072), &p256, both()),
        (
            public().no_256_bit_authentication(),
            &p256,
            Err(ConfigError::IdentityNotPermitted(
                crate::tls::IdentityRefusal::Both {
                    tls12: crate::tls::IdentityExclusion::NoScheme,
                    tls13: crate::tls::IdentityExclusion::NoScheme,
                },
            )),
        ),
        // Its own groups say nothing of its certificate.
        (public().no_256_bit_authentication(), &p384, both()),
        (public().key_exchange_groups(&[Secp384r1]), &p384, both()),
        (
            public().key_exchange_groups(&[X25519]),
            &p384,
            Err(beyond(PolicySetting::KeyExchangeGroups(X25519))),
        ),
        (public().hybrid_only(), &p384, new()),
        // Suites of the other kind are none in TLS 1.2.
        (public().cipher_suites(&[of_rsa]), &rsa(), old()),
        (
            public().cipher_suites(&[of_rsa]),
            &p384,
            Err(NoUsableCipherSuites),
        ),
        (
            public().cipher_suites(&[of_rsa, Suite::Aes128GcmSha256]),
            &p384,
            new(),
        ),
        (
            public().cipher_suites(&[of_ecdsa]).hybrid_only(),
            &p384,
            Err(NoUsableGroups),
        ),
        // It can sign in TLS 1.3, which has no suite then.
        (public(), &external(), new()),
        (
            public().versions(&[TLSv1_2]),
            &external(),
            Err(ConfigError::IdentityNotPermitted(
                crate::tls::IdentityRefusal::Tls12(crate::tls::IdentityExclusion::SigningMode),
            )),
        ),
        (
            public().cipher_suites(&[of_ecdsa]),
            &external(),
            Err(NoUsableCipherSuites),
        ),
        (ServerPolicy::private(), &p384, new()),
        (ServerPolicy::private(), &external(), new()),
        (
            ServerPolicy::private(),
            &p256,
            Err(ConfigError::IdentityNotPermitted(
                crate::tls::IdentityRefusal::Tls13(crate::tls::IdentityExclusion::NoScheme),
            )),
        ),
        (
            ServerPolicy::private(),
            &rsa(),
            Err(ConfigError::IdentityNotPermitted(
                crate::tls::IdentityRefusal::Tls13(crate::tls::IdentityExclusion::NoScheme),
            )),
        ),
        // P-256 is not among the groups of a server, so it cannot be named either.
        (
            public().key_exchange_groups(&[Secp256r1]),
            &p384,
            Err(beyond(PolicySetting::KeyExchangeGroups(Secp256r1))),
        ),
    ] {
        let what = format!("{policy:?}");
        let server = ServerConfig::builder(policy, identity.clone());
        // That it asks for certificates makes no difference to the versions.
        for asks in [false, true] {
            let mut server = ServerConfigBuilder {
                settings: server.settings.clone(),
                alpn_protocols: Vec::new(),
            };
            if asks {
                server = server.client_auth(
                    ClientAuth::new(
                        crate::tls::trust::a_strangers_root(),
                        crate::tls::ClientAuthMode::Required,
                    )
                    .unwrap(),
                );
            }
            let served = server.build().map(|server| {
                asks_for_what_it_has(&server);
                serves(&server)
            });
            assert_eq!(served, expected, "{what}");
        }
    }
}

/// The optional identity of a client turns a version off in which it could not sign. No
/// suite depends on it.
#[test]
fn a_client_offers_what_its_identity_can_sign() {
    let public = ClientPolicy::public;
    let offer = |policy: ClientPolicy, identity: &Identity| {
        let client =
            ClientConfig::builder(policy, Trust::in_a_stranger()).identity(identity.clone());
        client.build().map(|client| client.offer().clone())
    };
    let refused = Err(ConfigError::IdentityNotPermitted(
        crate::tls::IdentityRefusal::Both {
            tls12: crate::tls::IdentityExclusion::NoScheme,
            tls13: crate::tls::IdentityExclusion::NoScheme,
        },
    ));
    for identity in [ecdsa(CurveId::P256), ecdsa(CurveId::P384), rsa()] {
        assert_eq!(offer(public(), &identity), public().offer());
    }
    assert_eq!(offer(public(), &ecdsa(CurveId::P521)), refused);
    let strict = public().no_256_bit_authentication();
    assert_eq!(offer(strict.clone(), &ecdsa(CurveId::P256)), refused);
    assert_eq!(offer(strict.clone(), &ecdsa(CurveId::P384)), strict.offer());

    // Without TLS 1.2 there is no PKCS#1 for handshakes, and it stays for certificates.
    let one = offer(public(), &external()).unwrap();
    assert_eq!(one, public().tls13_only().offer().unwrap());
    let pkcs1 = SignatureScheme::RSA_PKCS1_SHA256;
    assert!(!one.signature_schemes.contains(&pkcs1));
    assert!(one.certificate_schemes().unwrap().contains(&pkcs1));
    // The advice on P-256 was for P-384 in TLS 1.2.
    let p256 = SignatureScheme::ECDSA_SECP256R1_SHA256;
    let advised = |offer: crate::tls::Offer| offer.certificate_schemes().unwrap().contains(&p256);
    assert!(advised(strict.offer().unwrap()));
    assert!(!advised(offer(strict, &external()).unwrap()));
}
