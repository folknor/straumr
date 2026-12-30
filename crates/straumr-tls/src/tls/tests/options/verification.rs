use super::*;

/// A wall clock good for one reading once wound: after that every fixture has
/// expired. Before it is wound it reads [`now`].
#[derive(Default)]
struct OneReading(std::sync::Mutex<Option<usize>>);

impl OneReading {
    fn wind(&self) {
        *self.0.lock().unwrap() = Some(0);
    }
}

// own clock: it counts the readings of the calendar, and jumps behind one.
impl crate::tls::WallClock for OneReading {
    fn unix(&self) -> Option<core::time::Duration> {
        let mut readings = self.0.lock().unwrap();
        if let Some(count) = readings.as_mut() {
            *count += 1;
            if *count > 1 {
                let late = crate::test_dates::expired().to_unix_checked()?;
                return Some(core::time::Duration::from_secs(late));
            }
        }
        Some(core::time::Duration::from_secs(now().to_unix_checked()?))
    }
}

/// A verifier that checks the server against the policy of a configuration
/// comes to the verdict that configuration comes to, staples included and at
/// the handshake's one reading of the clock.
#[test]
fn a_verifier_with_a_policy_judges_as_the_handshake_does() {
    use ProtocolVersion::{TLSv1_2, TLSv1_3};
    let ca = CaFixture::new(b"policy-ca");
    let stranger = CaFixture::new(b"policy-stranger");
    let expired = Validity::new(
        Time::utc(2020, 1, 1, 0, 0, 0),
        Time::utc(2021, 1, 1, 0, 0, 0),
    )
    .unwrap();
    let good = ca.issue(b"policy-leaf", HOST, 60, &validity());
    let old = ca.issue(b"policy-old", HOST, 61, &expired);
    let other = ca.issue(b"policy-other", "other.example", 62, &validity());
    let ocsp = |revoked| Some(ca.ocsp(&good.0, revoked));
    let crl = |serial| Some(ca.crl_der_revoking(serial));
    let none = crate::tls::CrlStore::new;
    let revoked = Err(refused(Reason::Revoked));
    for v in [TLSv1_2, TLSv1_3] {
        // TLS 1.2 has no place for a stapled CRL.
        let stapled_crl = if v == TLSv1_3 {
            revoked.clone()
        } else {
            Ok(())
        };
        for (what, identity, roots, crls, ocsp, stapled, expected) in [
            ("good", &good, ca.roots(), none(), None, None, Ok(())),
            (
                "staples",
                &good,
                ca.roots(),
                none(),
                ocsp(false),
                crl(9),
                Ok(()),
            ),
            (
                "issuer",
                &good,
                stranger.roots(),
                none(),
                None,
                None,
                Err(refused(Reason::UnknownIssuer)),
            ),
            (
                "expired",
                &old,
                ca.roots(),
                none(),
                None,
                None,
                Err(refused(Reason::Expired)),
            ),
            (
                "name",
                &other,
                ca.roots(),
                none(),
                None,
                None,
                Err(refused(Reason::NameMismatch)),
            ),
            (
                "configured CRL",
                &good,
                ca.roots(),
                ca.crl_revoking(60),
                None,
                None,
                revoked.clone(),
            ),
            (
                "stapled OCSP",
                &good,
                ca.roots(),
                none(),
                ocsp(true),
                None,
                Err(stapled(
                    Reason::Revoked,
                    crate::tls::ChainIndex(0),
                    crate::tls::OcspIndex(0),
                )),
            ),
            (
                "stapled CRL",
                &good,
                ca.roots(),
                none(),
                None,
                crl(60),
                stapled_crl.clone(),
            ),
            (
                "configured CRL beside a stapled one",
                &good,
                ca.roots(),
                ca.crl_revoking(60),
                None,
                crl(9),
                revoked.clone(),
            ),
            (
                "stapled CRL beside a configured one",
                &good,
                ca.roots(),
                ca.crl_revoking(9),
                None,
                crl(60),
                stapled_crl,
            ),
        ] {
            let mut server = server_builder(v, v, vec![identity.0.clone()], identity.1.clone());
            if let Some(der) = ocsp {
                server = server.staple(|own| own.stapled_ocsp_response(der));
            }
            if let Some(der) = stapled {
                server = server.staple(|own| own.stapled_crl(der));
                if v == TLSv1_2 {
                    assert_eq!(
                        server.check(),
                        Err(crate::tls::ConfigError::CrlWithoutTls13)
                    );
                    server = server.staple(|own| Ok(own.without_crl()));
                }
            }
            let server = server.build().unwrap();
            let connect = |client: ClientTargetBuilder| {
                let clock = alloc::sync::Arc::new(OneReading::default());
                let client = client
                    .clock(std::sync::Arc::<OneReading>::clone(&clock))
                    .request_stapled_crl(v == TLSv1_3)
                    .build()
                    .unwrap();
                let mut client = Connection::client(&client).unwrap();
                clock.wind();
                run(&mut client, &mut Connection::server(&server)).client
            };
            let direct =
                ClientConfig::builder(ClientPolicy::public(), Trust::roots(roots).unwrap())
                    .policy(|p| p.between(v, v))
                    .server_name(HOST)
                    .crls(crls)
                    .build()
                    .unwrap();
            let policy = direct.server_policy().unwrap();
            assert_eq!(
                connect(direct.to_builder()),
                expected,
                "{v:?} {what}: built-in"
            );

            let delegate = Delegate::new(policy);
            let result = connect(
                unverifying_client(v, v)
                    .certificate_verifier(std::sync::Arc::<Delegate>::clone(&delegate)),
            );
            assert_eq!(delegate.verdict(), Some(expected.clone()), "{v:?} {what}");
            // `?` in the verifier loses nothing of it.
            assert_eq!(result, expected, "{v:?} {what}");
        }

        // Only the handshake's own exemption leaves out the name. Turning
        // verification off is not one.
        let server = server_builder(v, v, vec![other.0.clone()], other.1.clone())
            .build()
            .unwrap();
        let trust = Trust::roots(ca.roots()).unwrap();
        let base = verifying_client(v, v, ca.roots())
            .trust(trust.dangerously_accept_invalid_hostnames())
            .build()
            .unwrap();
        let policy = base.server_policy().unwrap();
        for (client, expected) in [
            (base.to_builder(), Ok(())),
            (
                unverifying_client(v, v).verification_time(now()),
                Err(refused(Reason::NameMismatch)),
            ),
        ] {
            let delegate = Delegate::new(policy.clone());
            let client = client
                .certificate_verifier(std::sync::Arc::<Delegate>::clone(&delegate))
                .build()
                .unwrap();
            let mut client = Connection::client(&client).unwrap();
            let out = run(&mut client, &mut Connection::server(&server));
            assert_eq!(delegate.verdict(), Some(expected.clone()), "{v:?}");
            assert_eq!(out.client, expected, "{v:?}");
        }
    }
}

/// A verifier beside the built-in verification judges anew, on everything the
/// server sent: a pinned leaf needs no CRL of its issuer, the issuing CA does.
#[test]
fn a_verifier_with_a_policy_gets_the_staples_after_the_built_in_check() {
    let v = ProtocolVersion::TLSv1_3;
    let ca = CaFixture::new(b"policy-both-ca");
    let (leaf, key) = ca.issue(b"policy-both", HOST, 70, &validity());
    for (serial, expected) in [(9, Ok(())), (70, Err(refused(Reason::Revoked)))] {
        let server = server_builder(v, v, vec![leaf.clone()], key.clone())
            .staple(|own| own.stapled_crl(ca.crl_der_revoking(serial)))
            .build()
            .unwrap();
        let delegate = Delegate::new(crate::tls::CertificatePolicy::new(ca.roots()));
        for (verifier, result) in [
            (None, Ok(())),
            (
                Some(std::sync::Arc::<Delegate>::clone(&delegate)),
                if serial == 70 {
                    Err(refused(Reason::Revoked))
                } else {
                    Ok(())
                },
            ),
        ] {
            let mut client = verifying_client(v, v, roots_of(&leaf)).request_stapled_crl(true);
            if let Some(verifier) = verifier {
                client = client.certificate_verifier(verifier);
            }
            let mut client = Connection::client(&client.build().unwrap()).unwrap();
            let out = run(&mut client, &mut Connection::server(&server));
            assert_eq!(out.client, result, "{serial}");
        }
        assert_eq!(delegate.verdict(), Some(expected), "{serial}");
    }
}

/// The same for a client's certificates, which only the client-auth roots
/// certify.
#[test]
fn a_verifier_with_a_policy_judges_clients_too() {
    let ca = CaFixture::new(b"policy-client-ca");
    let stranger = CaFixture::new(b"policy-client-stranger");
    let (server_leaf, server_key) = ca.issue(b"policy-srv", HOST, 2, &validity());
    // Good for clients alone, so the purpose shows.
    let client_key = ecdsa_key(b"policy-cli");
    let client_leaf = Certificate::fixture(
        &CertSigner::Ecdsa(&ca.ca_key),
        &ca.ca_name,
        Ok(crate::x509::Profile::from_extensions(
            &DistinguishedName::common_name("client.example"),
            &straumr_crypto::keys::AnyPublicKey::Ecdsa(client_key.public_key()),
            &validity(),
            3,
            &[
                crate::x509::extension::extended_key_usage(&[crate::x509::oid::ID_KP_CLIENT_AUTH])
                    .unwrap(),
            ],
        )),
    )
    .unwrap()
    .to_der()
    .to_vec();
    let client_key = SigningKey::Ecdsa(client_key);
    for v in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        let config = server_builder(v, v, vec![server_leaf.clone()], server_key.clone())
            .client_auth(
                crate::tls::ClientAuth::new(ca.roots(), crate::tls::ClientAuthMode::Required)
                    .unwrap(),
            )
            .build()
            .unwrap();
        for (policy, expected) in [
            (config.client_policy(), Ok(())),
            (
                Some(crate::tls::CertificatePolicy::new(stranger.roots())),
                Err(refused(Reason::UnknownIssuer)),
            ),
            (
                config
                    .client_policy()
                    .map(|policy| policy.with_crls(ca.crl_revoking(3))),
                Err(refused(Reason::Revoked)),
            ),
        ] {
            let delegate = Delegate::new(policy.unwrap());
            let clock = alloc::sync::Arc::new(OneReading::default());
            let server = config
                .to_builder()
                .clock(std::sync::Arc::<OneReading>::clone(&clock))
                .certificate_verifier(std::sync::Arc::<Delegate>::clone(&delegate))
                .build()
                .unwrap();
            let client = unverifying_client(v, v)
                .identity(Identity::new(vec![client_leaf.clone()], client_key.clone()).unwrap())
                .build()
                .unwrap();
            let mut server = Connection::server(&server);
            clock.wind();
            let out = run(&mut Connection::client(&client).unwrap(), &mut server);
            assert_eq!(delegate.verdict(), Some(expected.clone()), "{v:?}");
            assert_eq!(out.server, expected, "{v:?}");
        }
    }
}

/// Without a time or without a name there is nothing to judge at or for, and
/// no other time or exemption takes its place.
#[test]
fn a_policy_does_not_supply_a_missing_time_or_name() {
    let ca = CaFixture::new(b"policy-gap-ca");
    let (leaf, _) = ca.issue(b"policy-gap", HOST, 5, &validity());
    let chain = crate::tls::CertChain::new(vec![leaf]).unwrap();
    let name = crate::tls::ReferenceName::parse(HOST).unwrap();
    let now = now();
    let policy = crate::tls::CertificatePolicy::new(ca.roots());
    for name_exempt in [false, true] {
        let peer = crate::tls::PeerCertificates {
            chain: &chain,
            role: crate::tls::config::PeerRole::Server(crate::tls::config::ServerEvidence {
                name: Some(&name),
                check: if name_exempt {
                    crate::tls::config::NameCheck::Exempt
                } else {
                    crate::tls::config::NameCheck::Required
                },
                verification: CertificateVerification::Unchecked,
                crl: None,
                time: Some(&now),
            }),
            judgement: crate::tls::pki::Judgement::begin(),
        };
        assert_eq!(peer.verify_with(&policy).unwrap().ocsp_checked, 0);
        let mut nameless = peer;
        let mut evidence = peer.server().unwrap();
        evidence.name = None;
        nameless.role = crate::tls::config::PeerRole::Server(evidence);
        assert_eq!(
            nameless.verify_with(&policy),
            Err(crate::tls::PeerCheckError::MissingServerName)
        );
        let mut timeless = peer;
        let mut evidence = peer.server().unwrap();
        evidence.time = None;
        timeless.role = crate::tls::config::PeerRole::Server(evidence);
        assert_eq!(
            timeless.verify_with(&policy),
            Err(crate::tls::PeerCheckError::NoVerificationTime)
        );
        let mut client = peer;
        client.role = crate::tls::config::PeerRole::Client(&now);
        assert_eq!(client.verification_time(), Some(&now));
        assert_eq!(client.server_name(), None);
        assert_eq!(client.verification(), CertificateVerification::Chain);
        assert!(
            client.ocsp_response(crate::tls::OcspIndex(0)).is_none()
                && client.stapled_crl().is_none()
        );
    }
}

/// A configuration hands out only a policy it judges with itself.
#[test]
fn a_configuration_gives_the_policies_it_uses() {
    struct Nobody;
    impl crate::tls::CertificateVerifier for Nobody {
        fn verify(
            &self,
            _: &crate::tls::PeerCertificates<'_>,
        ) -> Result<(), crate::tls::VerifierError> {
            Err(AlertDescription::UnknownCa.into())
        }
    }
    let ca = CaFixture::new(b"policy-mode-ca");
    let build = |b: crate::tls::ClientConfigBuilder| b.build().unwrap();
    let roots = || ClientConfig::builder(ClientPolicy::public(), Trust::roots(ca.roots()).unwrap());
    let strict = build(roots());
    assert!(strict.server_policy().is_some());
    let any_name = strict.trust().clone();
    let any_name = any_name.dangerously_accept_invalid_hostnames();
    assert!(build(roots().trust(any_name)).server_policy().is_some());
    let dangerous = build(roots().trust(Trust::dangerously_accept_invalid_certificates()));
    assert!(dangerous.server_policy().is_none());
    let platform = ClientConfig::builder(
        ClientPolicy::public(),
        Trust::platform_verifier(alloc::sync::Arc::new(Nobody)),
    );
    assert!(build(platform).server_policy().is_none());

    // The signature policy goes along.
    let without_p256 = crate::signature_registry::SignaturePolicy::empty()
        .permit(crate::signature_registry::AlgorithmId::EcdsaP384Sha384);
    let (leaf, _) = ca.issue(b"policy-mode", HOST, 6, &validity());
    let chain = [leaf];
    let own_key = crate::test_util::p384_key(b"policy-mode-own");
    let own = self_signed(&CertSigner::Ecdsa(&own_key), &validity());
    let own = Identity::new(vec![own], SigningKey::Ecdsa(own_key)).unwrap();
    let serve = |policy: ServerPolicy| {
        let server = ServerConfig::builder(policy, own.clone());
        // Without client authentication there is none to give.
        let quiet = server.build().unwrap();
        assert!(quiet.client_policy().is_none());
        let server = quiet.to_builder();
        let server = server.client_auth(
            crate::tls::ClientAuth::new(ca.roots(), crate::tls::ClientAuthMode::Required).unwrap(),
        );
        server.build().unwrap().client_policy().unwrap()
    };
    for (policy, ok) in [(Default::default(), true), (without_p256, false)] {
        let client = build(roots().policy(|p| p.with_signatures(policy.clone())));
        let of_servers = client.server_policy().unwrap();
        let of_clients = serve(ServerPolicy::public().with_signatures(policy));
        assert_eq!(of_servers.verify_server_path(&chain, &now()).is_ok(), ok);
        assert_eq!(of_clients.verify_client_chain(&chain, &now()).is_ok(), ok);
    }
    // So does the rule for issuers.
    let rule = crate::tls::IssuerPolicy::refuse_p256;
    let refusal = Err(Fault::from(Reason::P256Issuer).into());
    let of_servers = build(roots().policy(|p| p.issuers(rule())))
        .server_policy()
        .unwrap();
    assert_eq!(of_servers.verify_server_path(&chain, &now()), refusal);
    let of_clients = serve(ServerPolicy::public().issuers(rule()));
    assert_eq!(of_clients.verify_client_chain(&chain, &now()), refusal);
    // And where the path stays unknown, nobody promises to apply it.
    let opaque = |policy| {
        ClientConfig::builder(
            ClientPolicy::public().issuers(policy),
            Trust::platform_verifier(alloc::sync::Arc::new(Nobody)),
        )
        .build()
        .err()
    };
    use crate::tls::{ConfigError, IssuerPolicy};
    assert_eq!(opaque(IssuerPolicy::accept_p256()), None);
    for policy in [
        IssuerPolicy::refuse_p256(),
        IssuerPolicy::only_private_p256([]),
    ] {
        assert_eq!(
            opaque(policy),
            Some(ConfigError::PlatformVerifierConflict(
                crate::tls::PlatformConflict::IssuerPathUnavailable
            ))
        );
    }
}

/// Either role refuses a peer over the key of its issuer, in both versions, and
/// takes one below an authority that is named private.
#[test]
fn a_handshake_applies_the_issuer_policy() {
    use crate::tls::{ClientAuth, IssuerPolicy};
    let ca = CaFixture::new(b"issuer-policy-ca");
    let (leaf, key) = ca.issue(b"issuer-policy", HOST, 5, &validity());
    let private = IssuerPolicy::only_private_p256([crate::CertSha256::of_der(&ca.ca_der)]);
    let refusal = Error::from(Fault::from(Reason::P256Issuer));
    let told = Error::AlertReceived(AlertDescription::BadCertificate);
    for v in [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2] {
        let server = || {
            server_builder(v, v, vec![leaf.clone()], key.clone())
                .verification_time(now())
                .client_auth(
                    ClientAuth::new(ca.roots(), crate::tls::ClientAuthMode::Required).unwrap(),
                )
        };
        let client = || {
            verifying_client(v, v, ca.roots())
                .identity(Identity::new(vec![leaf.clone()], key.clone()).unwrap())
        };
        let run = |client: ClientTargetBuilder, server: ServerConfigBuilder| {
            let mut client = Connection::client(&client.build().unwrap()).unwrap();
            let mut server = Connection::server(&server.build().unwrap());
            let out = run(&mut client, &mut server);
            (out.client, out.server)
        };
        let accepted = (Ok(()), Ok(()));
        assert_eq!(run(client(), server()), accepted);
        let either = run(
            client().policy(|p| p.issuers(private.clone())),
            server().policy(|p| p.issuers(private.clone())),
        );
        assert_eq!(either, accepted);
        // Somebody else being private helps nobody.
        for strict in [
            IssuerPolicy::refuse_p256(),
            IssuerPolicy::only_private_p256([crate::CertSha256::of_der(&leaf)]),
        ] {
            for client in [
                client(),
                verifying_client(
                    ProtocolVersion::TLSv1_2,
                    ProtocolVersion::TLSv1_3,
                    ca.roots(),
                )
                .identity(Identity::new(vec![leaf.clone()], key.clone()).unwrap()),
            ] {
                assert_eq!(
                    run(client.policy(|p| p.issuers(strict.clone())), server()),
                    (Err(refusal.clone()), Err(told.clone())),
                    "{v:?}"
                );
            }
            assert_eq!(
                run(client(), server().policy(|p| p.issuers(strict))).1,
                Err(refusal.clone()),
                "{v:?}"
            );
        }
    }
}
