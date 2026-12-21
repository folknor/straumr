//! The `Connection` loopback harness seeds its configs from `rng::OsRng` and
//! the external-signer cases model a device over unix fds, so the suite as a
//! whole needs `std`. The engine itself does not.
use super::super::config::EntropySource;
use super::*;
use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
use crate::hash::Sha256;
use crate::rng::HmacDrbg;
use crate::signature_registry::SignatureScheme;
use crate::tls::AlertDescription;
use crate::tls::SupportedCipherSuite;
use crate::tls::conn::ResumptionSessionKind;
use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

/// Minimal TLS 1.3 server [`Config`] (P-256 ECDSA self-signed leaf for
/// `tls.example`). With `with_tickets`, a ticket key is installed so the
/// server issues `NewSessionTicket` (enabling resumption).
fn tls13_server_cfg(with_tickets: bool) -> Config {
    let mut rng = HmacDrbg::<Sha256>::new(b"tls13-conn-test", b"nonce", &[]);
    let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let name = DistinguishedName::common_name("tls.example");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &name,
        &validity,
        1,
        false,
        &["tls.example"],
    )
    .unwrap();
    let mut b = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .identity(
            alloc::vec![cert.to_der().to_vec()],
            super::super::config::SigningKey::Ecdsa(key),
        );
    if with_tickets {
        b = b.ticket_key([0x5a; 32]);
    }
    b.build().unwrap()
}

struct TestPlatform(bool);
impl crate::tls::CertificateVerifier for TestPlatform {
    fn verify(&self, peer: &crate::tls::PeerCertificates<'_>) -> Result<(), AlertDescription> {
        assert!(!peer.verified && peer.peer_is_server);
        assert_eq!(peer.server_name, Some("tls.example"));
        if self.0 {
            Ok(())
        } else {
            Err(AlertDescription::BadCertificate)
        }
    }
}

#[test]
fn pki_platform_requires_a_name_and_runs_before_resumption() {
    for version in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
        let mut server = tls13_server_cfg(true);
        server.edit(|c| c.min_version = version);
        server.edit(|c| c.max_version = version);
        let cfg = |ok| {
            Config::builder()
                .os_rng()
                .versions(version, version)
                .platform_verifier(Arc::new(TestPlatform(ok)))
        };
        assert!(matches!(
            Connection::client(&cfg(true).build().unwrap()),
            Err(Error::MissingServerName)
        ));
        for (name, ok) in [
            ("tls.example", true),
            ("other.example", true),
            ("tls.example", false),
        ] {
            let mut client =
                Connection::client(&cfg(ok).server_name(name).build().unwrap()).unwrap();
            let mut peer = Connection::server(&server).unwrap();
            if ok && name == "tls.example" {
                drive_pair(&mut client, &mut peer);
                assert!(client.take_session().is_none());
            } else {
                let expected = if ok {
                    Error::CertificateNameMismatch
                } else {
                    Error::CertificateRejected(AlertDescription::BadCertificate)
                };
                assert_eq!(try_drive_pair(&mut client, &mut peer).err(), Some(expected));
            }
        }
        // A conflicting trust input is refused at `build`, and again at
        // construction for a configuration edited after `build`.
        assert_eq!(
            cfg(true)
                .server_name("tls.example")
                .server_cert_type_preference(crate::tls::CertTypePreference::new(&[
                    crate::tls::CertType::RawPublicKey,
                    crate::tls::CertType::X509
                ]))
                .build()
                .err(),
            Some(ConfigError::PlatformVerifierConflict)
        );
        let mut conflict = cfg(true).server_name("tls.example").build().unwrap();
        conflict.edit(|c| {
            c.server_cert_type_preference = crate::tls::CertTypePreference::new(&[
                crate::tls::CertType::RawPublicKey,
                crate::tls::CertType::X509,
            ]);
        });
        assert!(matches!(
            Connection::client(&conflict),
            Err(Error::Config(ConfigError::PlatformVerifierConflict))
        ));
    }
}

#[test]
fn pki_ticket_revalidates_original_chain() {
    for version in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
        let mut server = tls13_server_cfg(true);
        server.edit(|c| c.min_version = version);
        server.edit(|c| c.max_version = version);
        let der = server.identity.as_ref().unwrap().cert_chain[0].clone();
        let mut roots = crate::tls::RootCertStore::new();
        roots.add_der(der.clone()).unwrap();
        let mut cfg = Config::builder()
            .os_rng()
            .versions(version, version)
            .server_name("tls.example")
            .roots(roots)
            .build()
            .unwrap();
        let mut client = Connection::client(&cfg).unwrap();
        drive_pair(&mut client, &mut Connection::server(&server).unwrap());
        let ticket = client.take_session().unwrap();
        let name = Some("tls.example");
        assert!(
            ticket.valid(&cfg, name, ticket.1.issued, true),
            "{version:?}"
        );
        assert!(!ticket.valid(&cfg, name, ticket.1.issued + 604800, true));
        assert!(!ticket.valid(&cfg, name, ticket.1.issued, false));
        assert!(!ticket.valid(&cfg, None, ticket.1.issued, true));
        cfg.edit(|c| c.resumption = Some(ticket));
        let mut resumed = Connection::client(&cfg).unwrap();
        drive_pair(&mut resumed, &mut Connection::server(&server).unwrap());
        assert!(resumed.resumed(), "{version:?}");
        if let Some(next) = resumed.take_session() {
            assert!(Arc::ptr_eq(&next.1, &cfg.resumption.as_ref().unwrap().1));
        } else {
            assert_eq!(version, ProtocolVersion::TLSv1_2);
        }
        let crate::tls::SigningKey::Ecdsa(key) = &server.identity.as_ref().unwrap().key else {
            unreachable!()
        };
        let signer = CertSigner::Ecdsa(key);
        let cert = Certificate::parse_der(&der).unwrap();
        let then = Time::utc(2025, 1, 1, 0, 0, 0);
        let mut crl = crate::x509::CrlBuilder::new(&cert.subject().unwrap(), then.clone(), None);
        crl.revoke(&[1], then.clone(), None);
        let crl = crl.sign(&signer).unwrap();
        let mut stapled = cfg.resumption.clone().unwrap();
        let staple = crate::x509::OcspResponseBuilder::good(
            &cert,
            &cert,
            then,
            Some(Time::utc(2027, 1, 1, 0, 0, 0)),
        )
        .unwrap()
        .sign(&signer)
        .unwrap();
        Arc::make_mut(&mut stapled.1).staple = Some(staple.to_der().to_vec());
        let mut checked = cfg.clone();
        checked.edit(|c| c.verification_time = Some(Time::utc(2026, 1, 1, 0, 0, 0)));
        assert!(stapled.valid(&checked, name, stapled.1.issued, true));
        checked.edit(|c| c.verification_time = Some(Time::utc(2028, 1, 1, 0, 0, 0)));
        assert!(!stapled.valid(&checked, name, stapled.1.issued, true));
        for change in 0..6 {
            let mut changed = cfg.clone();
            changed.edit(|changed| match change {
                0 => changed.verification_time = Some(Time::utc(2035, 1, 1, 0, 0, 0)),
                1 => changed.roots = crate::tls::RootCertStore::new(),
                2 => changed
                    .roots
                    .distrust_cert_sha256(crate::hash::sha256(&der)),
                3 => changed.server_name = Some("elsewhere.example".into()),
                4 => changed.crls.add_der(crl.to_der().to_vec()).unwrap(),
                _ => changed.certificate_verifier = Some(Arc::new(TestReject)),
            });
            let mut client = Connection::client(&changed).unwrap();
            let mut peer = Connection::server(&server).unwrap();
            assert!(try_drive_pair(&mut client, &mut peer).is_err(), "{change}");
            assert!(!client.resumed());
        }
    }
}
#[test]
fn pki_client_credentials_preclude_tickets() {
    use crate::tls::{ClientAuth, LocalSigner, RootCertStore, SigningKey};
    for version in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
        let mut server = tls13_server_cfg(true);
        server.edit(|c| c.min_version = version);
        server.edit(|c| c.max_version = version);
        let mut roots = RootCertStore::new();
        roots
            .add_der(server.identity.as_ref().unwrap().cert_chain[0].clone())
            .unwrap();
        let base = || {
            Config::builder()
                .os_rng()
                .versions(version, version)
                .server_name("tls.example")
                .roots(roots.clone())
        };
        let connect = |client: &Config, server: &Config| {
            let mut client = Connection::client(client).unwrap();
            let mut server = Connection::server(server).unwrap();
            drive_pair(&mut client, &mut server);
            assert!(!client.resumed() && !server.resumed());
            client.take_session()
        };
        let ticket = connect(&base().build().unwrap(), &server).unwrap();
        let mut trust = RootCertStore::new();
        for seed in [b"first", b"other"] {
            let (key, leaf) = ecdsa_identity(seed, "client.example");
            trust.add_der(leaf.clone()).unwrap();
            let client = base()
                .identity(vec![leaf.clone()], SigningKey::Ecdsa(key.clone()))
                .resumption_session(ticket.clone())
                .build()
                .unwrap();
            assert!(connect(&client, &server).is_none());
            if version == ProtocolVersion::TLSv1_3 {
                let external = base()
                    .private_key(
                        vec![leaf],
                        Arc::new(LocalSigner::new(SigningKey::Ecdsa(key))),
                    )
                    .resumption_session(ticket.clone())
                    .build()
                    .unwrap();
                assert!(connect(&external, &server).is_none());
            }
            for required in [false, true] {
                let mut mtls = server.clone();
                mtls.edit(|c| c.client_auth = Some(ClientAuth::new(trust.clone(), required)));
                assert!(connect(&client, &mtls).is_none());
                if !required {
                    let anonymous = base().resumption_session(ticket.clone()).build().unwrap();
                    assert!(connect(&anonymous, &mtls).is_none());
                } else {
                    let mut anonymous = Connection::client(
                        &base().resumption_session(ticket.clone()).build().unwrap(),
                    )
                    .unwrap();
                    let mut peer = Connection::server(&mtls).unwrap();
                    assert!(try_drive_pair(&mut anonymous, &mut peer).is_err());
                    assert!(!anonymous.resumed() && !peer.resumed());
                }
            }
        }
    }
}

struct TestReject;
impl crate::tls::CertificateVerifier for TestReject {
    fn verify(&self, _: &crate::tls::PeerCertificates<'_>) -> Result<(), AlertDescription> {
        Err(AlertDescription::BadCertificate)
    }
}

/// Matching TLS 1.3 client `Config` (verification off, SNI `tls.example`),
/// optionally primed with a resumption session.
fn tls13_client_cfg(session: Option<ResumptionSession>) -> Config {
    let mut b = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .server_name("tls.example")
        .verify_certificates(false);
    if let Some(s) = session {
        b = b.resumption_session(s);
    }
    b.build().unwrap()
}

/// `Config::cipher_suites` used to be inert on the server, which then
/// took the first suite of ITS built-in order the client offered - so a
/// client that cannot narrow its offer (Apple's Network.framework sends
/// both AES-GCM suites for either) could never be steered to
/// AES-256-GCM. It is now the server's accept-set in server preference
/// order (RFC 8446 §4.1.3: the suite is the server's choice among the
/// client's), and fails closed like the client's.
#[test]
fn tls13_server_honours_cipher_suites_preference() {
    const AES_128: SupportedCipherSuite = SupportedCipherSuite::Aes128GcmSha256;
    const AES_256: SupportedCipherSuite = SupportedCipherSuite::Aes256GcmSha384;
    const CHACHA20: SupportedCipherSuite = SupportedCipherSuite::ChaCha20Poly1305Sha256;
    for (server_list, client_list, expect) in [
        // Server preference wins among what the client offered.
        (&[AES_256, AES_128][..], &[AES_128, AES_256][..], AES_256),
        (&[CHACHA20][..], &[AES_128, AES_256, CHACHA20][..], CHACHA20),
        // A suite the engine lacks is skipped, not a fallback to all.
        (
            &[SupportedCipherSuite::EcdheRsaAes128GcmSha256, AES_256][..],
            &[AES_128, AES_256][..],
            AES_256,
        ),
    ] {
        let server_cfg = tls13_server_builder()
            .cipher_suites(server_list)
            .build()
            .unwrap();
        let client_cfg = tls13_client_builder()
            .cipher_suites(client_list)
            .build()
            .unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        drive_pair(&mut client, &mut server);
        assert_eq!(
            server.negotiated_cipher_suite(),
            Some(expect),
            "{server_list:?}"
        );
        assert_eq!(client.negotiated_cipher_suite(), Some(expect));
    }

    // No overlap between the server's accept-set and the client's offer:
    // the handshake is refused, not widened.
    let server_cfg = tls13_server_builder()
        .cipher_suites(&[AES_256])
        .build()
        .unwrap();
    let client_cfg = tls13_client_builder()
        .cipher_suites(&[AES_128])
        .build()
        .unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    let mut client = Connection::client(&client_cfg).unwrap();
    drop(client.drive());
    let ch = client.pop().unwrap();
    assert!(matches!(server.feed(&ch), Err(Error::HandshakeFailure)));

    // A list naming nothing the engine implements fails at `build`.
    assert_eq!(
        tls13_server_builder()
            .cipher_suites(&[SupportedCipherSuite::EcdheRsaAes128GcmSha256])
            .build()
            .err(),
        Some(ConfigError::NoUsableCipherSuites)
    );
}

/// The builder behind [`tls13_server_cfg`] (no ticket key), for tests
/// that add options of their own.
fn tls13_server_builder() -> super::super::ConfigBuilder {
    let mut rng = HmacDrbg::<Sha256>::new(b"tls13-conn-test", b"nonce", &[]);
    let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let name = DistinguishedName::common_name("tls.example");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &name,
        &validity,
        1,
        false,
        &["tls.example"],
    )
    .unwrap();
    Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .identity(
            alloc::vec![cert.to_der().to_vec()],
            super::super::config::SigningKey::Ecdsa(key),
        )
}

/// The builder behind [`tls13_client_cfg`] (no session).
fn tls13_client_builder() -> super::super::ConfigBuilder {
    Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .server_name("tls.example")
        .verify_certificates(false)
}

/// Drive two public [`Connection`]s to a completed handshake and then pump
/// a few extra rounds so post-handshake flights (e.g. NewSessionTicket)
/// are delivered. Panics if the handshake stalls.
fn drive_pair(client: &mut Connection, server: &mut Connection) {
    let mut completed = false;
    for _ in 0..64 {
        drop(client.drive());
        let c = client.pop().unwrap();
        if !c.is_empty() {
            server.feed(&c).unwrap();
        }
        drop(server.drive());
        let s = server.pop().unwrap();
        if !s.is_empty() {
            client.feed(&s).unwrap();
        }
        if client.is_handshake_complete() && server.is_handshake_complete() {
            if completed {
                return; // one extra round after completion flushed tickets
            }
            completed = true;
        }
    }
    if !completed {
        panic!("TLS 1.3 handshake did not complete");
    }
}

/// A caller that sends without ever popping is refused once the sealed
/// output reaches the cap, without queueing anything or poisoning the
/// connection; after a pop it sends again, and the peer reads every
/// accepted byte.
#[test]
fn send_without_pop_is_bounded() {
    let mut server = Connection::server(&tls13_server_cfg(false)).unwrap();
    let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
    drive_pair(&mut client, &mut server);
    let chunk = alloc::vec![0x61u8; 64 * 1024];
    let mut accepted = 0usize;
    loop {
        match client.send(&chunk) {
            Ok(()) => accepted += chunk.len(),
            Err(Error::OutputBufferFull) => break,
            Err(e) => panic!("{e:?}"),
        }
        assert!(accepted <= 2 * super::super::limits::MAX_PENDING_OUTPUT);
    }
    let queued = client.pending_output();
    assert!(queued <= super::super::limits::MAX_PENDING_OUTPUT + 4096);
    assert_eq!(client.send(&chunk), Err(Error::OutputBufferFull));
    assert_eq!(client.pending_output(), queued);
    let wire = client.pop().unwrap();
    assert_eq!(client.pending_output(), 0);
    client.send(&chunk).unwrap();
    accepted += chunk.len();
    let mut wire = wire;
    wire.extend_from_slice(&client.pop().unwrap());
    let mut read = 0;
    for piece in wire.chunks(64 * 1024) {
        server.feed(piece).unwrap();
        read += server.recv().unwrap().len();
    }
    assert_eq!(read, accepted);
}

/// Server `Config` whose version range spans TLS 1.2 and 1.3 (the
/// `Config::default` shape): `Connection::server` builds the deferred
/// `ServerTlsAuto` engine. P-256 ECDSA self-signed leaf for `tls.example`.
fn auto_server_cfg() -> Config {
    let mut rng = HmacDrbg::<Sha256>::new(b"tls-auto-test", b"nonce", &[]);
    let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let name = DistinguishedName::common_name("tls.example");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &name,
        &validity,
        1,
        false,
        &["tls.example"],
    )
    .unwrap();
    Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3)
        .identity(
            alloc::vec![cert.to_der().to_vec()],
            super::super::config::SigningKey::Ecdsa(key),
        )
        .build()
        .unwrap()
}

/// TLS 1.2-only client `Config` (verification off, SNI `tls.example`).
fn tls12_client_cfg() -> Config {
    Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_2)
        .server_name("tls.example")
        .verify_certificates(false)
        .build()
        .unwrap()
}

#[test]
fn client_rejects_unencodable_alpn() {
    for (min, max) in [
        (ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_2),
        (ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3),
        (ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3),
    ] {
        for protocols in [
            alloc::vec![alloc::vec![b'a'; 256]],
            alloc::vec![alloc::vec![b'a'; 255]; 256],
        ] {
            let config = tls13_client_builder()
                .versions(min, max)
                .alpn(protocols)
                .build()
                .unwrap();
            assert!(matches!(
                Connection::client(&config),
                Err(Error::HandshakeFailure)
            ));
        }
    }
}

#[test]
fn tls12_group_policy_covers_exchange_and_signing_curve() {
    use crate::tls::NamedGroup::{Secp256r1, Secp384r1, X25519};
    let mut c = tls12_client_cfg();
    let mut s = tls12_server_cfg();
    for (offer, accept) in [
        (alloc::vec![X25519], X25519),
        (alloc::vec![X25519, Secp256r1], Secp384r1),
    ] {
        c.edit(|c| c.key_exchange_groups = Some(offer));
        s.edit(|c| c.key_exchange_groups = Some(alloc::vec![accept]));
        let mut client = Connection::client(&c).unwrap();
        let mut server = Connection::server(&s).unwrap();
        assert_eq!(
            drive_until_error(&mut client, &mut server),
            Error::HandshakeFailure
        );
    }
    s.edit(|c| c.key_exchange_groups = Some(alloc::vec![X25519]));
    let mut client = Connection::client(&c).unwrap();
    let mut server = Connection::server(&s).unwrap();
    drive_pair(&mut client, &mut server);
    assert_eq!(client.negotiated_group(), Some(X25519));
}

#[test]
fn tls12_initial_record_uses_compatibility_version_only_for_client_hello() {
    for minor in [0, 1, 3, 255] {
        let mut client = Connection::client(&tls12_client_cfg()).unwrap();
        let mut server = Connection::server(&tls12_server_cfg()).unwrap();
        let mut ch = client.pop().unwrap();
        ch[2] = minor;
        server.feed(&ch).unwrap();
        drive_pair(&mut client, &mut server);
        client.send(b"x").unwrap();
        let mut record = client.pop().unwrap();
        record[2] = 1;
        assert_eq!(server.feed(&record), Err(Error::UnsupportedVersion));
    }
}

#[test]
fn large_feed_is_terminal_on_error_and_preserves_authenticated_prefix() {
    for (c, s) in [
        (tls12_client_cfg(), tls12_server_cfg()),
        (tls13_client_cfg(None), tls13_server_cfg(false)),
    ] {
        let mut client = Connection::client(&c).unwrap();
        let mut server = Connection::server(&s).unwrap();
        drive_pair(&mut client, &mut server);
        let payload = alloc::vec![0x41;65537];
        client.send(&payload).unwrap();
        let mut wire = client.pop().unwrap();
        wire.extend_from_slice(&[23, 3, 3, 0xff, 0xff]);
        assert_eq!(server.feed(&wire), Err(Error::RecordOverflow));
        assert_eq!(server.feed(&wire), Err(Error::InappropriateState));
        assert_eq!(server.recv().unwrap(), payload);
        assert!(server.recv().unwrap().is_empty());
        assert!(!server.pop().unwrap().is_empty());
    }
}

/// `ConfigBuilder::key_shares` narrows the first ClientHello's
/// `key_share` list without narrowing `supported_groups`, so a server
/// preferring another offered group gets it through a HelloRetryRequest.
#[test]
fn key_shares_limits_the_first_hello_and_hrr_recovers() {
    use crate::tls::NamedGroup;
    use crate::tls::codec::extension as ext;
    use crate::tls::codec::{ClientHello, ExtensionType};
    let client_cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .server_name("tls.example")
        .verify_certificates(false)
        .key_shares(&[NamedGroup::X25519])
        .build()
        .unwrap();
    let mut server_cfg = tls13_server_cfg(false);
    server_cfg.edit(|c| c.preferred_key_exchange_group = Some(NamedGroup::Secp256r1));
    let mut client = Connection::client(&client_cfg).unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();

    drop(client.drive());
    let ch1 = client.pop().unwrap();
    // One plaintext handshake record: 5-byte record header, then the
    // 4-byte handshake header, then the ClientHello structure.
    let hello = ClientHello::decode(&ch1[9..]).expect("ClientHello");
    let shares = ext::parse_client_key_shares(
        ext::find(&hello.extensions, ExtensionType::KEY_SHARE).expect("key_share"),
    )
    .expect("key shares");
    let groups: Vec<_> = shares.iter().map(|(g, _)| *g).collect();
    assert_eq!(groups, [NamedGroup::X25519.to_wire()]);
    let supported =
        ext::find(&hello.extensions, ExtensionType::SUPPORTED_GROUPS).expect("supported_groups");
    assert!(
        supported
            .windows(2)
            .any(|w| w == NamedGroup::Secp256r1.to_wire().0.to_be_bytes())
    );

    server.feed(&ch1).unwrap();
    drive_pair(&mut client, &mut server);
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
}

/// The negotiated-parameter accessors on a plain TLS 1.3 handshake, and
/// the client's `psk_key_exchange_modes` advertisement earning a ticket.
#[test]
fn negotiated_parameters_of_a_fresh_handshake() {
    use crate::tls::NamedGroup;
    let client_cfg = tls13_client_cfg(None);
    let server_cfg = tls13_server_cfg(true);
    let mut client = Connection::client(&client_cfg).unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    drive_pair(&mut client, &mut server);
    for c in [&client, &server] {
        assert_eq!(c.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
        // The client shares X25519MLKEM768 and the server prefers it.
        assert_eq!(c.negotiated_group(), Some(NamedGroup::X25519MlKem768));
        assert!(!c.hello_retry_request_used());
        assert!(!c.resumed());
        assert!(!c.early_data_offered());
        assert!(!c.early_data_accepted());
        assert_eq!(c.negotiated_server_cert_type(), crate::tls::CertType::X509);
        assert_eq!(c.negotiated_client_cert_type(), crate::tls::CertType::X509);
        assert!(!c.record_size_limit_negotiated());
        assert_eq!((c.sent_key_updates(), c.peer_key_updates()), (0, 0));
    }
    assert!(client.peer_ocsp_response().is_none());
    // A session was issued (the ticket rides on drive_pair's extra round).
    assert!(client.take_session().is_some());
}

#[test]
fn hybrid_only_groups_exclude_tls12_before_building_engines() {
    use crate::tls::codec::{ClientHello, ExtensionType, extension as ext};
    use ProtocolVersion::{TLSv1_2, TLSv1_3};
    let client = || {
        tls13_client_builder()
            .versions(TLSv1_2, TLSv1_3)
            .key_exchange_groups(&[NamedGroup::X25519MlKem768])
    };
    assert_eq!(
        client().max_version(TLSv1_2).build().err(),
        Some(ConfigError::NoGroups)
    );
    assert_eq!(
        client()
            .cipher_suites(&[SupportedCipherSuite::EcdheRsaAes128GcmSha256])
            .build()
            .err(),
        Some(ConfigError::NoGroups)
    );

    let client_cfg = client().build().unwrap();
    let server_cfg = tls13_server_builder()
        .versions(TLSv1_2, TLSv1_3)
        .key_exchange_groups(&[NamedGroup::X25519MlKem768])
        .build()
        .unwrap();
    for cfg in [&client_cfg, &server_cfg] {
        let plan = cfg.plan().unwrap();
        assert_eq!(plan.admitted, Versions::Tls13);
        assert_eq!(plan.usable, Versions::Tls13);
    }
    let mut client = Connection::client(&client_cfg).unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    let flight = client.pop().unwrap();
    let hello = ClientHello::decode(&flight[9..]).unwrap();
    assert_eq!(
        ext::find(&hello.extensions, ExtensionType::SUPPORTED_VERSIONS),
        Some(&[2, 3, 4][..])
    );
    assert!(
        hello
            .cipher_suites
            .iter()
            .all(|s| crate::tls::crypto::lookup_suite(*s).is_some())
    );
    server.feed(&flight).unwrap();
    drive_pair(&mut client, &mut server);
    assert_eq!(client.negotiated_group(), Some(NamedGroup::X25519MlKem768));
    assert_eq!(client.negotiated_version(), Some(TLSv1_3));
}

/// `ConfigBuilder::key_exchange_groups` on the client narrows both the
/// `supported_groups` offer and the shares to the listed groups, in
/// order; an empty list fails closed.
#[test]
fn key_exchange_groups_restricts_the_client_offer() {
    use crate::tls::NamedGroup;
    use crate::tls::codec::extension as ext;
    use crate::tls::codec::{ClientHello, ExtensionType};
    let client_cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .server_name("tls.example")
        .verify_certificates(false)
        .key_exchange_groups(&[NamedGroup::Secp384r1, NamedGroup::X25519])
        .build()
        .unwrap();
    let mut client = Connection::client(&client_cfg).unwrap();
    drop(client.drive());
    let ch1 = client.pop().unwrap();
    let hello = ClientHello::decode(&ch1[9..]).expect("ClientHello");
    let shares = ext::parse_client_key_shares(
        ext::find(&hello.extensions, ExtensionType::KEY_SHARE).expect("key_share"),
    )
    .expect("key shares");
    let share_groups: Vec<_> = shares.iter().map(|(g, _)| *g).collect();
    assert_eq!(
        share_groups,
        [
            NamedGroup::Secp384r1.to_wire(),
            NamedGroup::X25519.to_wire()
        ]
    );
    let supported = ext::parse_supported_groups(
        ext::find(&hello.extensions, ExtensionType::SUPPORTED_GROUPS).expect("supported_groups"),
    )
    .expect("supported groups");
    assert_eq!(
        supported,
        [
            NamedGroup::Secp384r1.to_wire(),
            NamedGroup::X25519.to_wire()
        ]
    );
    // The server selects in its own order (X25519 over the client's
    // first share), and both agree.
    let mut server = Connection::server(&tls13_server_cfg(false)).unwrap();
    server.feed(&ch1).unwrap();
    drive_pair(&mut client, &mut server);
    assert_eq!(client.negotiated_group(), Some(NamedGroup::X25519));
    assert_eq!(server.negotiated_group(), Some(NamedGroup::X25519));

    let empty = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .server_name("tls.example")
        .key_exchange_groups(&[])
        .build();
    assert_eq!(empty.err(), Some(ConfigError::NoGroups));
}

/// `ConfigBuilder::key_exchange_groups` on the server selects in the
/// server's order among the client's shares, and asks for a listed group
/// the client only advertised through a HelloRetryRequest.
#[test]
fn server_key_exchange_groups_selects_and_retries() {
    use crate::tls::NamedGroup;
    // The default client shares X25519MLKEM768, X25519 and P-256; a
    // server preferring P-256 takes it although the client listed it
    // last among its shares.
    let mut server_cfg = tls13_server_cfg(false);
    server_cfg.edit(|c| {
        c.key_exchange_groups = Some(alloc::vec![NamedGroup::Secp256r1, NamedGroup::X25519]);
    });
    let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    drive_pair(&mut client, &mut server);
    assert_eq!(client.negotiated_group(), Some(NamedGroup::Secp256r1));
    assert_eq!(server.negotiated_group(), Some(NamedGroup::Secp256r1));
    assert!(!server.hello_retry_request_used());

    // A client sharing only X25519 against a P-256-only server: HRR.
    let client_cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .server_name("tls.example")
        .verify_certificates(false)
        .key_shares(&[NamedGroup::X25519])
        .build()
        .unwrap();
    let mut server_cfg = tls13_server_cfg(false);
    server_cfg.edit(|c| c.key_exchange_groups = Some(alloc::vec![NamedGroup::Secp256r1]));
    let mut client = Connection::client(&client_cfg).unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    drive_pair(&mut client, &mut server);
    assert!(client.hello_retry_request_used());
    assert!(server.hello_retry_request_used());
    assert_eq!(client.negotiated_group(), Some(NamedGroup::Secp256r1));
    assert_eq!(server.negotiated_group(), Some(NamedGroup::Secp256r1));

    // A client that neither shares nor advertises the server's group
    // cannot be served.
    let client_cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .server_name("tls.example")
        .verify_certificates(false)
        .key_exchange_groups(&[NamedGroup::X25519])
        .build()
        .unwrap();
    let mut client = Connection::client(&client_cfg).unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    drop(client.drive());
    let ch = client.pop().unwrap();
    assert!(server.feed(&ch).is_err() || server.drive().is_err());
}

/// The default ClientHello advertises every implemented group but
/// carries shares only for the usual three (`DEFAULT_SHARE_GROUPS`): a
/// share for each RFC 10024 NIST-curve hybrid, for secp384r1 and for
/// secp521r1 would add some 3 kB and a 1.7 ms P-384 scalar
/// multiplication to every handshake. A server that wants one of the
/// share-less groups gets it through a HelloRetryRequest.
#[test]
fn default_offer_advertises_all_groups_but_shares_three() {
    use crate::tls::NamedGroup;
    use crate::tls::codec::extension as ext;
    use crate::tls::codec::{ClientHello, ExtensionType};
    let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
    drop(client.drive());
    let ch1 = client.pop().unwrap();
    let hello = ClientHello::decode(&ch1[9..]).expect("ClientHello");
    let supported = ext::parse_supported_groups(
        ext::find(&hello.extensions, ExtensionType::SUPPORTED_GROUPS).unwrap(),
    )
    .unwrap();
    let all: Vec<_> = NamedGroup::ALL.iter().map(|g| g.to_wire()).collect();
    assert_eq!(supported, all);
    let shares = ext::parse_client_key_shares(
        ext::find(&hello.extensions, ExtensionType::KEY_SHARE).unwrap(),
    )
    .unwrap();
    let share_groups: Vec<_> = shares.iter().map(|(g, _)| *g).collect();
    assert_eq!(share_groups, all[..3]);

    // Each share-less group is reachable through one HRR, on both the
    // server's preference knobs.
    {
        let g = NamedGroup::Secp384r1;
        let mut server_cfg = tls13_server_cfg(false);
        server_cfg.edit(|c| c.key_exchange_groups = Some(alloc::vec![g]));
        let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client, &mut server);
        assert!(client.hello_retry_request_used());
        assert_eq!(client.negotiated_group(), Some(g));
        assert_eq!(server.negotiated_group(), Some(g));

        let mut server_cfg = tls13_server_cfg(false);
        server_cfg.edit(|c| c.preferred_key_exchange_group = Some(g));
        let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client, &mut server);
        assert!(client.hello_retry_request_used());
        assert_eq!(client.negotiated_group(), Some(g));
        assert_eq!(server.negotiated_group(), Some(g));
    }

    // Listed explicitly, a group gets a share and no HRR is needed.
    {
        let g = NamedGroup::Secp384r1;
        let client_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .server_name("tls.example")
            .verify_certificates(false)
            .key_exchange_groups(&[g])
            .build()
            .unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&tls13_server_cfg(false)).unwrap();
        drive_pair(&mut client, &mut server);
        assert!(!client.hello_retry_request_used());
        assert_eq!(client.negotiated_group(), Some(g));
        assert_eq!(server.negotiated_group(), Some(g));
    }
}

/// `Connection::request_key_update` rolls both directions and the
/// counters see the request and the peer's reply.
#[test]
fn key_update_round_trips_and_is_counted() {
    let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
    let mut server = Connection::server(&tls13_server_cfg(false)).unwrap();
    drive_pair(&mut client, &mut server);
    client.request_key_update().unwrap();
    client.send(b"after rekey").unwrap();
    server.feed(&client.pop().unwrap()).unwrap();
    assert_eq!(server.recv().unwrap(), b"after rekey");
    assert_eq!(server.peer_key_updates(), 1);
    // The server owes a reply, sent with its next write.
    server.send(b"reply").unwrap();
    client.feed(&server.pop().unwrap()).unwrap();
    assert_eq!(client.recv().unwrap(), b"reply");
    assert_eq!(
        (client.sent_key_updates(), client.peer_key_updates()),
        (1, 1)
    );
    assert_eq!(
        (server.sent_key_updates(), server.peer_key_updates()),
        (1, 1)
    );
    // TLS 1.2 has no KeyUpdate.
    let mut c12 = Connection::client(&tls12_client_cfg()).unwrap();
    assert!(matches!(
        c12.request_key_update(),
        Err(Error::InappropriateState)
    ));
}

/// `resumed` / `early_data_*` follow a PSK resumption with 0-RTT.
#[test]
fn resumption_and_early_data_are_reported() {
    let server_cfg = {
        let mut c = tls13_server_cfg(true);
        c.edit(|c| c.max_early_data_size = 4096);
        c
    };
    let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    drive_pair(&mut client, &mut server);
    let session = client.take_session().expect("ticket");
    let mut client = Connection::client(&tls13_client_cfg(Some(session))).unwrap();
    client.write_early_data(b"0rtt").unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    drive_pair(&mut client, &mut server);
    for c in [&client, &server] {
        assert!(c.resumed());
        assert!(c.early_data_offered());
        assert!(c.early_data_accepted());
        assert!(!c.hello_retry_request_used());
    }
    assert_eq!(server.take_early_data().unwrap(), b"0rtt");
}

/// Drives a client and a server until one of them refuses a flight,
/// returning that error; panics when both finish or stall instead.
fn drive_until_error(client: &mut Connection, server: &mut Connection) -> Error {
    for _ in 0..16 {
        drop(client.drive());
        let c = client.pop().unwrap_or_default();
        if !c.is_empty()
            && let Err(e) = server.feed(&c)
        {
            return e;
        }
        drop(server.drive());
        let s = server.pop().unwrap_or_default();
        if !s.is_empty()
            && let Err(e) = client.feed(&s)
        {
            return e;
        }
        if client.is_handshake_complete() && server.is_handshake_complete() {
            panic!("the handshake completed");
        }
    }
    panic!("the handshake stalled");
}

/// A completed handshake, then one application record each way.
fn drive_and_exchange(client: &mut Connection, server: &mut Connection) {
    drive_pair(client, server);
    client.send(b"ping").unwrap();
    server.feed(&client.pop().unwrap()).unwrap();
    assert_eq!(server.recv().unwrap(), b"ping");
    server.send(b"pong").unwrap();
    client.feed(&server.pop().unwrap()).unwrap();
    assert_eq!(client.recv().unwrap(), b"pong");
}

/// RFC 8446 §4.2.9 `psk_ke`: when both sides allow PSK-only key
/// exchange the resumed handshake carries no `key_share`, the (EC)DHE
/// input of the key schedule is the zero string (§7.1) and 0-RTT works
/// as under `psk_dhe_ke`. The mode is the SERVER's preference among
/// the client's advertised ones, and a client that did not advertise
/// `psk_ke` is never served it.
#[test]
fn psk_ke_resumption_with_early_data() {
    use crate::tls::PskKeyExchangeMode::{self, PskDheKe, PskKe};
    let session_from = |server_cfg: &Config, client_cfg: &Config| {
        let mut client = Connection::client(client_cfg).unwrap();
        let mut server = Connection::server(server_cfg).unwrap();
        drive_pair(&mut client, &mut server);
        client.take_session().expect("ticket")
    };
    let server_cfg = |modes: &[PskKeyExchangeMode]| {
        let mut c = tls13_server_builder()
            .ticket_key([0x5a; 32])
            .psk_modes(modes)
            .build()
            .unwrap();
        c.edit(|c| c.max_early_data_size = 4096);
        c
    };
    let client_cfg = |modes: &[PskKeyExchangeMode], session: Option<ResumptionSession>| {
        let mut b = tls13_client_builder().psk_modes(modes);
        if let Some(s) = session {
            b = b.resumption_session(s);
        }
        b.build().unwrap()
    };
    for (server_modes, client_modes, expect) in [
        // The server prefers psk_ke; the client allows it.
        (&[PskKe, PskDheKe][..], &[PskDheKe, PskKe][..], PskKe),
        // The server allows only psk_ke; the client allows both.
        (&[PskKe][..], &[PskKe, PskDheKe][..], PskKe),
        // The server prefers psk_dhe_ke.
        (&[PskDheKe, PskKe][..], &[PskKe, PskDheKe][..], PskDheKe),
        // The client did not advertise psk_ke: the server may prefer
        // it, but "MUST NOT select a key exchange mode that is not
        // listed by the client".
        (&[PskKe, PskDheKe][..], &[PskDheKe][..], PskDheKe),
    ] {
        let scfg = server_cfg(server_modes);
        let session = session_from(&scfg, &client_cfg(client_modes, None));
        let mut client = Connection::client(&client_cfg(client_modes, Some(session))).unwrap();
        client.write_early_data(b"0rtt").unwrap();
        let mut server = Connection::server(&scfg).unwrap();
        drive_and_exchange(&mut client, &mut server);
        for c in [&client, &server] {
            assert!(c.resumed(), "{server_modes:?} / {client_modes:?}");
            assert!(c.early_data_accepted());
            assert_eq!(c.psk_key_exchange_mode(), Some(expect));
            assert_eq!(c.negotiated_group().is_none(), expect == PskKe);
            assert!(c.external_psk_identity().is_none());
        }
        assert_eq!(server.take_early_data().unwrap(), b"0rtt");
        // The resumed connection is itself resumable (a fresh ticket
        // came with it).
        assert!(client.take_session().is_some());
    }

    // No common mode: the server refuses the PSK and the handshake is a
    // full one - and a client that advertised only psk_ke can use no
    // ticket from a psk_dhe_ke-only server, so it is issued none
    // (§4.2.9). The full handshake itself is unaffected.
    let scfg = server_cfg(&[PskDheKe]);
    let mut client = Connection::client(&client_cfg(&[PskKe], None)).unwrap();
    let mut server = Connection::server(&scfg).unwrap();
    drive_and_exchange(&mut client, &mut server);
    assert!(client.take_session().is_none(), "no usable ticket");
    // With the ticket from a psk_ke-capable server and only psk_ke
    // advertised, a psk_dhe_ke-only server falls back to a full
    // handshake rather than pick a mode the client did not list.
    let session = session_from(&server_cfg(&[PskKe]), &client_cfg(&[PskKe], None));
    let mut client = Connection::client(&client_cfg(&[PskKe], Some(session))).unwrap();
    let mut server = Connection::server(&scfg).unwrap();
    drive_and_exchange(&mut client, &mut server);
    assert!(!client.resumed() && !server.resumed());
    assert_eq!(client.psk_key_exchange_mode(), None);
    // An empty mode list: no PSK offer, no ticket.
    let session = session_from(&server_cfg(&[PskKe]), &client_cfg(&[PskKe], None));
    let mut client = Connection::client(&client_cfg(&[], Some(session))).unwrap();
    let mut server = Connection::server(&server_cfg(&[PskKe, PskDheKe])).unwrap();
    drive_and_exchange(&mut client, &mut server);
    assert!(!client.resumed() && client.take_session().is_none());
}

/// A ServerHello without `key_share` is only acceptable when it selects
/// a PSK the client offered for `psk_ke`: a server that drops the
/// key_share against a client that only advertised `psk_dhe_ke` is
/// refused with `illegal_parameter` (RFC 8446 §4.2.9), and one that
/// does neither key exchange with `missing_extension` (§9.2).
#[test]
fn client_refuses_server_hello_without_key_share_unless_psk_ke_offered() {
    use crate::tls::PskKeyExchangeMode::{self, PskDheKe, PskKe};
    use crate::tls::codec::{ExtensionType, ReadCursor, ServerHello, read_handshake};
    // A real resumption ServerHello from a psk_ke server, captured.
    let server_cfg = tls13_server_builder()
        .ticket_key([0x5a; 32])
        .psk_modes(&[PskKe])
        .build()
        .unwrap();
    let client_cfg = |modes: &[PskKeyExchangeMode], s: Option<ResumptionSession>| {
        let mut b = tls13_client_builder().psk_modes(modes);
        if let Some(s) = s {
            b = b.resumption_session(s);
        }
        b.build().unwrap()
    };
    let mut client = Connection::client(&client_cfg(&[PskKe, PskDheKe], None)).unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    drive_pair(&mut client, &mut server);
    let session = client.take_session().unwrap();
    // The same session offered under psk_dhe_ke only; the psk_ke server
    // then runs a full handshake (no common mode) - so instead splice a
    // key_share-less ServerHello in front of this client by hand:
    // replay the CH of a psk_ke-capable client to the server, strip
    // the ServerHello's key exchange, and feed it to the strict one.
    let strict_cfg = client_cfg(&[PskDheKe], Some(session.clone()));
    let mut strict = Connection::client(&strict_cfg).unwrap();
    drop(strict.drive());
    let _ch = strict.pop().unwrap();
    let mut lax = Connection::client(&client_cfg(&[PskKe, PskDheKe], Some(session))).unwrap();
    drop(lax.drive());
    let ch = lax.pop().unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    server.feed(&ch).unwrap();
    let flight = server.pop().unwrap();
    // The flight is `ServerHello ‖ CCS ‖ encrypted...`; its first record
    // is the plaintext ServerHello.
    let sh_len = 5 + u16::from_be_bytes([flight[3], flight[4]]) as usize;
    let (sh_record, _rest) = flight.split_at(sh_len);
    let mut c = ReadCursor::new(&sh_record[5..]);
    let (_, body) = read_handshake(&mut c).unwrap();
    let sh = ServerHello::decode(body).unwrap();
    assert!(
        ext_find(&sh, ExtensionType::KEY_SHARE).is_none()
            && ext_find(&sh, ExtensionType::PRE_SHARED_KEY).is_some(),
        "a psk_ke ServerHello: pre_shared_key, no key_share"
    );
    fn ext_find(sh: &ServerHello, t: ExtensionType) -> Option<&[u8]> {
        crate::tls::codec::extension::find(&sh.extensions, t)
    }
    fn record(sh: &ServerHello) -> Vec<u8> {
        let mut out = Vec::new();
        crate::tls::codec::write_record(
            &mut out,
            crate::tls::ContentType::Handshake,
            crate::tls::ProtocolVersion::TLSv1_2,
            &sh.encode(),
        )
        .unwrap();
        out
    }
    // The strict client did not offer psk_ke (its binder differs, but
    // the SH is checked before any key is derived): illegal_parameter.
    // (Its own transcript differs from the captured one; the SH
    // extension check comes first.)
    let strict_sh = ServerHello {
        session_id: Vec::new(),
        ..sh.clone()
    };
    assert!(matches!(
        strict.feed(&record(&strict_sh)),
        Err(Error::IllegalParameter)
    ));
    // Neither PSK nor key_share: missing_extension.
    let mut none = sh.clone();
    none.extensions
        .retain(|(t, _)| *t != ExtensionType::PRE_SHARED_KEY);
    let mut client = Connection::client(&client_cfg(&[PskKe, PskDheKe], None)).unwrap();
    drop(client.drive());
    let _ = client.pop().unwrap();
    assert!(matches!(
        client.feed(&record(&none)),
        Err(Error::MissingExtension)
    ));
    // A selected_identity past the offered list: illegal_parameter.
    let mut out_of_range = sh.clone();
    for (t, body) in &mut out_of_range.extensions {
        if *t == ExtensionType::PRE_SHARED_KEY {
            *body = alloc::vec![0x00, 0x07];
        }
    }
    assert!(matches!(
        lax.feed(&record(&out_of_range)),
        Err(Error::IllegalParameter)
    ));
}

/// RFC 8446 §4.2.11 external PSKs: the same key on both sides
/// authenticates the handshake without any certificate, under
/// `psk_dhe_ke` or `psk_ke`, on a server with an identity or without
/// one; the client offers several and the server picks by identity; a
/// wrong key with a known identity is `decrypt_error`; an unknown
/// identity falls back to the certificate handshake.
#[test]
fn external_psk_handshakes() {
    use crate::tls::PskKeyExchangeMode::{PskDheKe, PskKe};
    use crate::tls::{ExternalPsk, HashAlg};
    let psk_a = ExternalPsk::new(b"client-a".to_vec(), alloc::vec![0xA1; 32]).unwrap();
    let psk_b = ExternalPsk::new(b"client-b".to_vec(), alloc::vec![0xB2; 48])
        .unwrap()
        .with_hash(HashAlg::Sha384);
    let wrong_b = ExternalPsk::new(b"client-b".to_vec(), alloc::vec![0xB3; 48])
        .unwrap()
        .with_hash(HashAlg::Sha384);

    for (server_modes, expect) in [(&[PskDheKe][..], PskDheKe), (&[PskKe][..], PskKe)] {
        // With a certificate, and without one.
        let with_identity = tls13_server_builder()
            .psk_modes(server_modes)
            .external_psk(psk_a.clone())
            .external_psk(psk_b.clone())
            .build()
            .unwrap();
        let psk_only = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .psk_modes(server_modes)
            .external_psk(psk_a.clone())
            .external_psk(psk_b.clone())
            .build()
            .unwrap();
        for server_cfg in [&with_identity, &psk_only] {
            for (offer, identity) in [
                (alloc::vec![psk_a.clone()], &b"client-a"[..]),
                // Both offered: the first known one is selected.
                (alloc::vec![psk_b.clone(), psk_a.clone()], &b"client-b"[..]),
            ] {
                // A client that verifies certificates against NO
                // roots: the PSK must be what authenticates.
                let mut b = tls13_client_builder()
                    .verify_certificates(true)
                    .psk_modes(&[PskKe, PskDheKe]);
                for p in offer {
                    b = b.external_psk(p);
                }
                let mut client = Connection::client(&b.build().unwrap()).unwrap();
                let mut server = Connection::server(server_cfg).unwrap();
                drive_and_exchange(&mut client, &mut server);
                for c in [&client, &server] {
                    assert_eq!(c.external_psk_identity(), Some(identity));
                    assert_eq!(c.psk_key_exchange_mode(), Some(expect));
                    assert!(!c.resumed(), "an external PSK resumes nothing");
                    assert!(c.peer_certificates().is_empty());
                    assert_eq!(c.negotiated_group().is_none(), expect == PskKe);
                }
                // SHA-384 PSK ⇒ a SHA-384 suite.
                if identity == b"client-b" {
                    assert_eq!(
                        client.negotiated_cipher_suite(),
                        Some(SupportedCipherSuite::Aes256GcmSha384)
                    );
                }
            }
        }
        // Known identity, wrong key: the binder does not validate and
        // "the server MUST abort the handshake" (decrypt_error).
        let mut client = Connection::client(
            &tls13_client_builder()
                .psk_modes(&[PskKe, PskDheKe])
                .external_psk(wrong_b.clone())
                .build()
                .unwrap(),
        )
        .unwrap();
        let mut server = Connection::server(&with_identity).unwrap();
        assert!(matches!(
            drive_until_error(&mut client, &mut server),
            Error::DecryptError
        ));
    }

    // An unknown identity: the server ignores it and the handshake is
    // an ordinary certificate one (here with verification off).
    let unknown = ExternalPsk::new(b"nobody".to_vec(), alloc::vec![0x11; 32]).unwrap();
    let mut client = Connection::client(
        &tls13_client_builder()
            .external_psk(unknown.clone())
            .build()
            .unwrap(),
    )
    .unwrap();
    let mut server = Connection::server(
        &tls13_server_builder()
            .external_psk(psk_a.clone())
            .ticket_key([0x5a; 32])
            .build()
            .unwrap(),
    )
    .unwrap();
    drive_and_exchange(&mut client, &mut server);
    assert!(client.external_psk_identity().is_none());
    assert!(!client.peer_certificates().is_empty());
    // ... but a PSK-only server has nothing else to offer it.
    let mut client = Connection::client(
        &tls13_client_builder()
            .external_psk(unknown)
            .build()
            .unwrap(),
    )
    .unwrap();
    let mut server = Connection::server(
        &Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .external_psk(psk_a.clone())
            .build()
            .unwrap(),
    )
    .unwrap();
    assert!(matches!(
        drive_until_error(&mut client, &mut server),
        Error::HandshakeFailure
    ));
    // A PSK-only server needs TLS 1.3 pinned: a version-spanning one
    // could be asked for a TLS 1.2 certificate handshake.
    assert!(matches!(
        Connection::server(
            &Config::builder()
                .external_psk(psk_a.clone())
                .build()
                .unwrap()
        ),
        Err(Error::Config(ConfigError::MissingIdentity))
    ));
    // A server that REQUIRES a client certificate accepts no external
    // PSK (a PSK handshake carries none).
    let mut roots = crate::tls::RootCertStore::new();
    roots
        .add_der(tls13_server_cfg(false).identity.unwrap().cert_chain[0].clone())
        .unwrap();
    let mut client = Connection::client(
        &tls13_client_builder()
            .external_psk(psk_a.clone())
            .build()
            .unwrap(),
    )
    .unwrap();
    let mut server = Connection::server(
        &tls13_server_builder()
            .external_psk(psk_a.clone())
            .client_auth(crate::tls::ClientAuth::new(roots, true))
            .build()
            .unwrap(),
    )
    .unwrap();
    assert!(matches!(
        drive_until_error(&mut client, &mut server),
        Error::CertificateRequired
    ));
    // The key is wiped with the config; it never shows in Debug.
    assert!(!alloc::format!("{psk_a:?}").contains("161"));
}

/// A version-spanning (auto) server negotiates TLS 1.3 with a 1.3 client.
#[test]
fn auto_server_completes_with_tls13_client() {
    let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
    let mut server = Connection::server(&auto_server_cfg()).unwrap();
    drive_pair(&mut client, &mut server);
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
    assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
}

/// The same auto server negotiates TLS 1.2 with a 1.2-only client - the
/// case that previously failed with `handshake_failure`.
#[test]
fn auto_server_completes_with_tls12_client() {
    let mut client = Connection::client(&tls12_client_cfg()).unwrap();
    let mut server = Connection::server(&auto_server_cfg()).unwrap();
    drive_pair(&mut client, &mut server);
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
    assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
    assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
    // The auto server reports the 1.2 ECDHE-ECDSA suite it negotiated.
    assert_eq!(
        server.negotiated_cipher_suite(),
        client.negotiated_cipher_suite()
    );
}

/// A version-spanning server `Config` whose identity is also offered as
/// an RFC 7250 raw public key, plus the bare SPKI clients pin.
fn rpk_auto_server_cfg() -> (Config, Vec<u8>) {
    let mut rng = HmacDrbg::<Sha256>::new(b"tls-auto-rpk", b"nonce", &[]);
    let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let spki = crate::x509::AnyPublicKey::Ecdsa(key.public_key()).to_spki_der();
    let name = DistinguishedName::common_name("tls.example");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &name,
        &validity,
        1,
        false,
        &["tls.example"],
    )
    .unwrap();
    let cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3)
        .identity(
            alloc::vec![cert.to_der().to_vec()],
            super::super::config::SigningKey::Ecdsa(key),
        )
        .raw_public_key_spki(spki.clone())
        .server_cert_type_preference(crate::tls::CertTypePreference::new(&[
            crate::tls::CertType::RawPublicKey,
            crate::tls::CertType::X509,
        ]))
        .build()
        .unwrap();
    (cfg, spki)
}

/// A client `Config` that accepts only a raw public key pinned to `pin`,
/// with X.509 verification off (the pin is its whole authentication),
/// offering TLS 1.2 up to `max`.
fn pinned_client_cfg(max: ProtocolVersion, pin: Vec<u8>) -> Config {
    Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_2, max)
        .server_name("tls.example")
        .verify_certificates(false)
        .server_cert_type_preference(crate::tls::CertTypePreference::new(&[
            crate::tls::CertType::RawPublicKey,
        ]))
        .add_expected_raw_public_key(pin)
        .build()
        .unwrap()
}

/// Like [`drive_pair`] but surfaces the first failure instead of
/// panicking, for handshakes that are expected to be refused.
fn try_drive_pair(client: &mut Connection, server: &mut Connection) -> Result<(), Error> {
    for _ in 0..64 {
        client.drive()?;
        let c = client.pop()?;
        if !c.is_empty() {
            server.feed(&c)?;
        }
        server.drive()?;
        let s = server.pop()?;
        if !s.is_empty() {
            client.feed(&s)?;
        }
        if client.is_handshake_complete() && server.is_handshake_complete() {
            return Ok(());
        }
    }
    panic!("handshake did not complete");
}

/// RFC 7250 through the public `Config`: a client that pins the server's
/// raw public key with `verify_certificates(false)` and is capped at
/// TLS 1.2 authenticates the server over TLS 1.2 exactly as it would
/// over 1.3 - a bare SPKI in the `Certificate`, checked against the pin
/// - and a wrong pin is refused instead of silently accepted.
#[test]
fn pinned_raw_public_key_authenticates_over_tls12() {
    let (server_cfg, spki) = rpk_auto_server_cfg();
    let mut client =
        Connection::client(&pinned_client_cfg(ProtocolVersion::TLSv1_2, spki.clone())).unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    try_drive_pair(&mut client, &mut server).unwrap();
    assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
    assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
    assert_eq!(client.peer_certificates(), core::slice::from_ref(&spki));
    for peer in [&client, &server] {
        assert_eq!(
            peer.negotiated_server_cert_type(),
            crate::tls::CertType::RawPublicKey
        );
        assert_eq!(
            peer.negotiated_client_cert_type(),
            crate::tls::CertType::X509
        );
    }

    let mut wrong = spki;
    let last = wrong.len() - 1;
    wrong[last] ^= 0x01;
    let mut client =
        Connection::client(&pinned_client_cfg(ProtocolVersion::TLSv1_2, wrong)).unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    assert!(matches!(
        try_drive_pair(&mut client, &mut server),
        Err(Error::BadCertificate)
    ));
    assert!(!client.is_handshake_complete());
}

/// The same pinned client, allowed up to TLS 1.3, still negotiates 1.3
/// with the same server - wiring RFC 7250 into the 1.2 engine changed
/// nothing about version selection or the 1.3 raw-key path.
#[test]
fn pinned_raw_public_key_still_negotiates_tls13_when_available() {
    let (server_cfg, spki) = rpk_auto_server_cfg();
    let mut client =
        Connection::client(&pinned_client_cfg(ProtocolVersion::TLSv1_3, spki.clone())).unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    try_drive_pair(&mut client, &mut server).unwrap();
    assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(client.peer_certificates(), core::slice::from_ref(&spki));
    for peer in [&client, &server] {
        assert_eq!(
            peer.negotiated_server_cert_type(),
            crate::tls::CertType::RawPublicKey
        );
        assert_eq!(
            peer.negotiated_client_cert_type(),
            crate::tls::CertType::X509
        );
    }
}

/// A server pinned to TLS 1.3 (`min == max == 1.3`) still refuses a
/// 1.2-only client - the auto path must not weaken the 1.3-only opt-out.
#[test]
fn pinned_tls13_server_rejects_tls12_client() {
    let mut client = Connection::client(&tls12_client_cfg()).unwrap();
    let mut server = Connection::server(&tls13_server_cfg(false)).unwrap();
    drop(client.drive());
    let ch = client.pop().unwrap();
    assert!(!ch.is_empty());
    // The pinned 1.3 engine cannot negotiate the 1.2-only ClientHello: it
    // rejects with handshake_failure (and emits a fatal alert) rather than
    // silently downgrading.
    assert!(matches!(server.feed(&ch), Err(Error::HandshakeFailure)));
}

/// The auto detector must not resolve on a partial ClientHello: feeding the
/// 1.2 client's opening flight one byte at a time stays unresolved (no
/// version, still handshaking) until the full ClientHello arrives, then the
/// handshake completes normally.
#[test]
fn auto_server_resolves_on_fragmented_client_hello() {
    let mut client = Connection::client(&tls12_client_cfg()).unwrap();
    let mut server = Connection::server(&auto_server_cfg()).unwrap();
    drop(client.drive());
    let ch = client.pop().unwrap();
    assert!(ch.len() > 8);
    // Feed all but the last byte one at a time: must never resolve early.
    for b in &ch[..ch.len() - 1] {
        server.feed(core::slice::from_ref(b)).unwrap();
        assert!(!server.is_handshake_complete());
        assert_eq!(server.negotiated_version(), None);
        assert!(server.pop().unwrap().is_empty());
    }
    // The final byte completes the ClientHello and resolves to TLS 1.2.
    server.feed(&ch[ch.len() - 1..]).unwrap();
    assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
    drive_pair(&mut client, &mut server);
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
}

/// Re-frames the single handshake record `rec` into records carrying
/// `chunk` payload bytes each.
fn refragment_handshake_record(rec: &[u8], chunk: usize) -> Vec<u8> {
    let parsed = super::super::codec::read_record(rec).unwrap().unwrap();
    assert_eq!(parsed.len, rec.len(), "expected exactly one record");
    let mut out = Vec::new();
    for frag in parsed.fragment.chunks(chunk) {
        super::super::codec::write_record(
            &mut out,
            crate::tls::ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            frag,
        )
        .unwrap();
    }
    out
}

/// TLS-CORE-5 - the deferred server used to re-parse its whole peek
/// buffer from offset 0 on every `feed`, so a ClientHello chopped into
/// one-byte-payload records and delivered a byte at a time cost
/// O(records²) header parses before it resolved. The peeker keeps a
/// cursor now; this drives that worst case end to end (a real 1.3
/// ClientHello is ~1.5 KB → ~1,500 records → ~9,000 one-byte feeds) and
/// checks the handshake still completes.
#[test]
fn auto_server_resolves_a_client_hello_in_one_byte_records_fed_bytewise() {
    let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
    let mut server = Connection::server(&auto_server_cfg()).unwrap();
    drop(client.drive());
    let ch = client.pop().unwrap();
    let wire = refragment_handshake_record(&ch, 1);
    assert!(wire.len() > 6 * 1000, "a fragmented CH of >1,000 records");

    let started = std::time::Instant::now();
    for b in &wire {
        server.feed(core::slice::from_ref(b)).unwrap();
    }
    assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
    // Generous even for a debug build; the quadratic version took
    // multiple seconds here.
    assert!(
        started.elapsed() < core::time::Duration::from_secs(5),
        "ClientHello resolution must be linear in the record count"
    );
    drive_pair(&mut client, &mut server);
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
}

/// TLS-CORE-5 - RFC 8446 §5.1: a zero-length handshake fragment is a
/// protocol violation; the deferred server refuses it instead of
/// spending parse budget on records that never advance the message.
#[test]
fn auto_server_rejects_zero_length_handshake_fragment() {
    let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
    let mut server = Connection::server(&auto_server_cfg()).unwrap();
    drop(client.drive());
    let ch = client.pop().unwrap();
    let mut wire = alloc::vec![22u8, 0x03, 0x01, 0x00, 0x00];
    wire.extend_from_slice(&ch);
    assert!(matches!(server.feed(&wire), Err(Error::UnexpectedMessage)));
    assert_eq!(server.negotiated_version(), None);
}

/// A version-spanning server `Config` (TLS 1.2..=1.3) with a
/// self-signed leaf for `tls.example` issued by `signer` over `key`.
fn auto_server_cfg_with_key(
    signer: &CertSigner<'_>,
    key: super::super::config::SigningKey,
) -> Config {
    let name = DistinguishedName::common_name("tls.example");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert =
        Certificate::self_signed_general(signer, &name, &validity, 1, false, &["tls.example"])
            .unwrap();
    Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3)
        .identity(alloc::vec![cert.to_der().to_vec()], key)
        .build()
        .unwrap()
}

/// Auto server with an **Ed25519** leaf serves a TLS 1.3 client and a
/// 1.2-only client alike: RFC 8422 §2.2 puts EdDSA under the
/// `ECDHE_ECDSA` suites, and the 1.2 engine signs the
/// `ServerKeyExchange` with `ed25519` (0x0807).
#[test]
fn auto_server_eddsa_serves_tls13_and_tls12() {
    let mut rng = HmacDrbg::<Sha256>::new(b"tls-auto-eddsa", b"nonce", &[]);
    let ed25519 = crate::ec::Ed25519PrivateKey::generate(&mut rng);
    let cfgs = [(
        auto_server_cfg_with_key(
            &CertSigner::Ed25519(&ed25519),
            super::super::config::SigningKey::Ed25519(ed25519.clone()),
        ),
        SignatureScheme::ED25519,
    )];
    for (cfg, scheme) in &cfgs {
        let mut c13 = Connection::client(&tls13_client_cfg(None)).unwrap();
        let mut s13 = Connection::server(cfg).unwrap();
        drive_pair(&mut c13, &mut s13);
        assert!(c13.is_handshake_complete() && s13.is_handshake_complete());
        assert_eq!(s13.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(c13.peer_signature_scheme(), Some(*scheme));

        let mut c12 = Connection::client(&tls12_client_cfg()).unwrap();
        let mut s12 = Connection::server(cfg).unwrap();
        drive_pair(&mut c12, &mut s12);
        assert!(c12.is_handshake_complete() && s12.is_handshake_complete());
        assert_eq!(s12.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
        // An ECDHE_ECDSA suite (RFC 8422 §2.2), signed under the key's
        // own scheme.
        assert_eq!(
            c12.negotiated_cipher_suite(),
            Some(SupportedCipherSuite::EcdheEcdsaAes128GcmSha256)
        );
        assert_eq!(c12.peer_signature_scheme(), Some(*scheme));
    }
}

/// A version-spanning (auto) client `Config`: default min 1.2 / max 1.3,
/// verification off, SNI `tls.example`. Builds a client version selector.
fn auto_client_cfg() -> Config {
    Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3)
        .server_name("tls.example")
        .verify_certificates(false)
        .build()
        .unwrap()
}

/// A pinned TLS 1.2-only server `Config` (ECDSA P-256 leaf for `tls.example`).
fn tls12_server_cfg() -> Config {
    let mut rng = HmacDrbg::<Sha256>::new(b"tls12-server-test", b"nonce", &[]);
    let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let name = DistinguishedName::common_name("tls.example");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &name,
        &validity,
        1,
        false,
        &["tls.example"],
    )
    .unwrap();
    Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_2)
        .identity(
            alloc::vec![cert.to_der().to_vec()],
            super::super::config::SigningKey::Ecdsa(key),
        )
        .build()
        .unwrap()
}

/// A version-spanning (auto) client negotiates TLS 1.3 with a 1.3 server.
#[test]
fn auto_client_completes_with_tls13_server() {
    let mut client = Connection::client(&auto_client_cfg()).unwrap();
    let mut server = Connection::server(&tls13_server_cfg(false)).unwrap();
    drive_pair(&mut client, &mut server);
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
    assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
}

/// The same auto client completes with a TLS 1.2-only server by downgrading
/// the engine (adopting the already-sent ClientHello) - the gap this fixes.
#[test]
fn auto_client_completes_with_tls12_server() {
    let mut client = Connection::client(&auto_client_cfg()).unwrap();
    let mut server = Connection::server(&tls12_server_cfg()).unwrap();
    drive_pair(&mut client, &mut server);
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
    assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
    assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
    assert_eq!(
        client.negotiated_cipher_suite(),
        server.negotiated_cipher_suite()
    );
}

/// RFC 5077 §3.1: the auto client's hybrid ClientHello requests a ticket,
/// so a 1.2 server with tickets enabled issues one and the downgraded
/// engine hands it back through `take_session`.
#[test]
fn auto_client_receives_a_tls12_session_ticket() {
    let mut server_cfg = tls12_server_cfg();
    server_cfg.edit(|c| c.ticket_key = Some([0x5a; 32].into()));
    let mut client = Connection::client(&auto_client_cfg()).unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    drive_pair(&mut client, &mut server);
    assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
    let session = client
        .take_session()
        .expect("a 1.2 server with tickets on must issue one");
    assert!(matches!(session.0, ResumptionSessionKind::Tls12(_)));
}

/// RFC 5077 §3.4 through the version-spanning client: a stored TLS 1.2
/// session keeps the 1.2 offer, presents its ticket with a fresh
/// `session_id`, and the downgraded engine completes an abbreviated
/// handshake. A 1.3 server handed the same hello ignores the ticket and
/// runs a full 1.3 handshake.
#[test]
fn auto_client_resumes_a_tls12_session() {
    fn resumed(c: &Connection) -> bool {
        c.negotiated_version() == Some(ProtocolVersion::TLSv1_2) && c.resumed()
    }
    let mut server_cfg = tls12_server_cfg();
    server_cfg.edit(|c| c.ticket_key = Some([0x5a; 32].into()));
    let mut client = Connection::client(&auto_client_cfg()).unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    drive_pair(&mut client, &mut server);
    assert!(!resumed(&client));
    let session = client.take_session().expect("1.2 ticket");

    let resumed_cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3)
        .server_name("tls.example")
        .verify_certificates(false)
        .resumption_session(session)
        .build()
        .unwrap();
    let mut client2 = Connection::client(&resumed_cfg).unwrap();
    let mut server2 = Connection::server(&server_cfg).unwrap();
    drive_pair(&mut client2, &mut server2);
    assert_eq!(client2.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
    assert!(resumed(&client2), "the 1.2 ticket must be resumed");
    let mut ce = [0u8; 16];
    let mut se = [0u8; 16];
    client2.tls_exporter(b"EXPORTER-r", b"", &mut ce).unwrap();
    server2.tls_exporter(b"EXPORTER-r", b"", &mut se).unwrap();
    assert_eq!(ce, se);

    // The same stored session against a 1.3 server: full 1.3 handshake.
    let mut client3 = Connection::client(&resumed_cfg).unwrap();
    let mut server3 = Connection::server(&tls13_server_cfg(false)).unwrap();
    drive_pair(&mut client3, &mut server3);
    assert_eq!(client3.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
}

/// A stored TLS 1.3 session no longer pins the version-spanning client to
/// a pure-1.3 hello: it resumes against a 1.3 server and still reaches a
/// 1.2-only one (full 1.2 handshake). A session that makes the client
/// offer 0-RTT fails against 1.2 instead, per RFC 8446 §4.2.10.
#[test]
fn auto_client_with_tls13_session_still_offers_tls12() {
    fn psk_accepted(c: &Connection) -> bool {
        c.negotiated_version() == Some(ProtocolVersion::TLSv1_3) && c.resumed()
    }
    let session_from = |server_cfg: &Config| {
        let mut client = Connection::client(&auto_client_cfg()).unwrap();
        let mut server = Connection::server(server_cfg).unwrap();
        drive_pair(&mut client, &mut server);
        assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
        client.take_session().expect("1.3 ticket")
    };
    let resuming = |session: ResumptionSession| {
        Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3)
            .server_name("tls.example")
            .verify_certificates(false)
            .resumption_session(session)
            .build()
            .unwrap()
    };

    let server13 = tls13_server_cfg(true);
    let cfg = resuming(session_from(&server13));
    let mut client = Connection::client(&cfg).unwrap();
    let mut server = Connection::server(&server13).unwrap();
    drive_pair(&mut client, &mut server);
    assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
    assert!(psk_accepted(&client), "the 1.3 session must resume");

    let mut client = Connection::client(&cfg).unwrap();
    let mut server = Connection::server(&tls12_server_cfg()).unwrap();
    drive_pair(&mut client, &mut server);
    assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_2));

    // 0-RTT-capable session: the hello offers early data, so a 1.2
    // ServerHello must fail the connection.
    let mut server13_0rtt = tls13_server_cfg(true);
    server13_0rtt.edit(|c| c.max_early_data_size = 1024);
    let cfg = resuming(session_from(&server13_0rtt));
    let mut client = Connection::client(&cfg).unwrap();
    let mut server = Connection::server(&tls12_server_cfg()).unwrap();
    drop(client.drive());
    server.feed(&client.pop().unwrap()).unwrap();
    drop(server.drive());
    assert!(matches!(
        client.feed(&server.pop().unwrap()),
        Err(Error::UnsupportedVersion)
    ));
}

/// Auto client ↔ auto server: both default configs interoperate, and 1.3 is
/// preferred (the server picks the 1.3 engine for the hybrid ClientHello).
#[test]
fn auto_client_auto_server_prefers_tls13() {
    let mut client = Connection::client(&auto_client_cfg()).unwrap();
    let mut server = Connection::server(&auto_server_cfg()).unwrap();
    drive_pair(&mut client, &mut server);
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
    assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
}

/// A client pinned to TLS 1.3 (`min == max == 1.3`) cannot complete with a
/// 1.2-only server - it offers no 1.2 suites, so there's no overlap.
#[test]
fn pinned_tls13_client_rejects_tls12_server() {
    let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
    let mut server = Connection::server(&tls12_server_cfg()).unwrap();
    // The pure-1.3 ClientHello offers no 1.2 suite, so the 1.2-only server
    // (or the client, on the server's alert) MUST error out - they cannot
    // negotiate. Drive a bounded loop and require that a feed fails.
    let mut errored = false;
    for _ in 0..16 {
        drop(client.drive());
        let c = client.pop().unwrap_or_default();
        if !c.is_empty() && server.feed(&c).is_err() {
            errored = true;
            break;
        }
        let s = server.pop().unwrap_or_default();
        if !s.is_empty() && client.feed(&s).is_err() {
            errored = true;
            break;
        }
        if c.is_empty() && s.is_empty() {
            break;
        }
    }
    assert!(
        errored,
        "a pinned TLS 1.3 client and a 1.2-only server must fail to negotiate"
    );
}

/// RFC 8446 §4.1.3 downgrade-attack guard: an auto client that offered 1.3
/// MUST abort if it receives a TLS 1.2 ServerHello bearing the `DOWNGRD`
/// sentinel. We obtain such a ServerHello from the (1.3-capable) auto server
/// when it is fed a stripped, 1.2-only ClientHello - exactly what an in-path
/// downgrade attacker would produce.
#[test]
fn auto_client_aborts_on_downgrade_sentinel() {
    // 1.3-capable server forced to 1.2 by a stripped (pure-1.2) ClientHello:
    // it negotiates 1.2 and sets the sentinel.
    let mut server = Connection::server(&auto_server_cfg()).unwrap();
    let mut stripped = Connection::client(&tls12_client_cfg()).unwrap();
    drop(stripped.drive());
    let ch12 = stripped.pop().unwrap();
    server.feed(&ch12).unwrap();
    let sh_flight = server.pop().unwrap();
    assert!(!sh_flight.is_empty());

    // A real auto client (which offered 1.3) must treat the sentinel-bearing
    // 1.2 ServerHello as a downgrade attack and abort.
    let mut client = Connection::client(&auto_client_cfg()).unwrap();
    drop(client.pop()); // drain our ClientHello
    assert!(matches!(
        client.feed(&sh_flight),
        Err(Error::IllegalParameter)
    ));
}

/// RFC 8446 §7.5: the exporter is a function of the (shared) master secret,
/// so both peers MUST derive identical material for the same label/context,
/// and different material for a different label.
#[test]
fn tls_exporter_agrees_across_peers() {
    let server_cfg = tls13_server_cfg(false);
    let client_cfg = tls13_client_cfg(None);
    let mut client = Connection::client(&client_cfg).unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    drive_pair(&mut client, &mut server);

    let mut ce = [0u8; 32];
    let mut se = [0u8; 32];
    client
        .tls_exporter(b"EXPORTER-test", b"ctx", &mut ce)
        .unwrap();
    server
        .tls_exporter(b"EXPORTER-test", b"ctx", &mut se)
        .unwrap();
    assert_eq!(ce, se, "exporter material must match across peers");

    let mut ce2 = [0u8; 32];
    client
        .tls_exporter(b"EXPORTER-other", b"ctx", &mut ce2)
        .unwrap();
    assert_ne!(ce, ce2, "different label must derive different material");
}

/// `take_session` yields `None` on a server engine and before any ticket;
/// `write_early_data` is rejected on a non-(TLS 1.3 client) engine.
#[test]
fn session_and_early_data_guards() {
    let server_cfg = tls13_server_cfg(true);
    let mut server = Connection::server(&server_cfg).unwrap();
    assert!(server.take_session().is_none());
    assert!(matches!(
        server.write_early_data(b"x"),
        Err(Error::InappropriateState)
    ));
}

/// End-to-end TLS 1.3 PSK resumption through the public API: a first
/// handshake yields a `ResumptionSession` via `take_session`; feeding it
/// back through `ConfigBuilder::resumption_session` drives a second
/// handshake that still completes and still agrees on an exporter.
#[test]
fn tls13_resumption_round_trip() {
    let server_cfg = tls13_server_cfg(true);
    let client_cfg = tls13_client_cfg(None);
    let mut client = Connection::client(&client_cfg).unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    drive_pair(&mut client, &mut server);
    let session = client
        .take_session()
        .expect("server should have issued a NewSessionTicket");

    // Second connection, primed with the stored session.
    let resumed_client_cfg = tls13_client_cfg(Some(session));
    let mut client2 = Connection::client(&resumed_client_cfg).unwrap();
    let mut server2 = Connection::server(&server_cfg).unwrap();
    drive_pair(&mut client2, &mut server2);
    assert!(client2.is_handshake_complete() && server2.is_handshake_complete());

    let mut ce = [0u8; 16];
    let mut se = [0u8; 16];
    client2.tls_exporter(b"EXPORTER-r", b"", &mut ce).unwrap();
    server2.tls_exporter(b"EXPORTER-r", b"", &mut se).unwrap();
    assert_eq!(ce, se);
}

/// A non-empty `cipher_suites` restriction that excludes every suite the
/// configured version supports must refuse construction. The old
/// behaviour silently fell back to the engine's full default set, so a
/// typo'd suite ID (or a list meant for the other protocol version)
/// re-enabled everything the caller had deliberately disabled.
#[test]
fn cipher_suite_restriction_with_no_match_fails_closed() {
    let client_cfg = |max: ProtocolVersion, suites: &[SupportedCipherSuite]| {
        Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(max, max)
            .verify_certificates(false)
            .server_name("example.test")
            .cipher_suites(suites)
            .build()
    };

    // A TLS-1.3-only list handed to the TLS 1.2 engine, and vice versa.
    for (v, suites) in [
        (
            ProtocolVersion::TLSv1_2,
            &[
                SupportedCipherSuite::Aes128GcmSha256,
                SupportedCipherSuite::Aes256GcmSha384,
                SupportedCipherSuite::ChaCha20Poly1305Sha256,
            ][..],
        ),
        (
            ProtocolVersion::TLSv1_3,
            &[
                SupportedCipherSuite::EcdheRsaAes128GcmSha256,
                SupportedCipherSuite::EcdheRsaAes256GcmSha384,
            ][..],
        ),
        // Explicitly empty is a vacuous restriction, not "defaults".
        (ProtocolVersion::TLSv1_2, &[][..]),
    ] {
        assert_eq!(
            client_cfg(v, suites).err(),
            Some(ConfigError::NoUsableCipherSuites),
            "{v:?}/{suites:?}: empty intersection must fail closed"
        );
        // The same list written into a built configuration is refused
        // by the constructor.
        let usable: &[SupportedCipherSuite] = if v == ProtocolVersion::TLSv1_3 {
            &[SupportedCipherSuite::Aes128GcmSha256]
        } else {
            &[SupportedCipherSuite::EcdheRsaAes128GcmSha256]
        };
        let mut edited = client_cfg(v, usable).unwrap();
        edited.edit(|c| c.cipher_suites = Some(suites.to_vec()));
        assert!(
            matches!(
                Connection::client(&edited),
                Err(Error::Config(ConfigError::NoUsableCipherSuites))
            ),
            "{v:?}/{suites:?}"
        );
    }
    let client_cfg = |max, suites| client_cfg(max, suites).unwrap();

    // A list that matches at least one suite of the engine's version
    // range still constructs - extra IDs from the other version are
    // simply not offered.
    let cfg = client_cfg(
        ProtocolVersion::TLSv1_2,
        &[
            SupportedCipherSuite::Aes128GcmSha256,
            SupportedCipherSuite::EcdheRsaAes128GcmSha256,
        ],
    );
    assert!(Connection::client(&cfg).is_ok(), "partial match must work");
    let cfg = client_cfg(
        ProtocolVersion::TLSv1_3,
        &[
            SupportedCipherSuite::Aes128GcmSha256,
            SupportedCipherSuite::EcdheRsaAes128GcmSha256,
        ],
    );
    assert!(Connection::client(&cfg).is_ok(), "partial match must work");

    // Unset (None) keeps meaning "offer the defaults".
    let cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .verify_certificates(false)
        .server_name("example.test")
        .build()
        .unwrap();
    assert!(cfg.cipher_suites.is_none());
    assert!(Connection::client(&cfg).is_ok());
}

/// `SupportedCipherSuite::offer_name` covers every suite the negotiator can pick,
/// plus the unknown-fallback case.
#[test]
fn cipher_suite_name_table() {
    assert_eq!(
        SupportedCipherSuite::offer_name(0x1301),
        "TLS_AES_128_GCM_SHA256"
    );
    assert_eq!(
        SupportedCipherSuite::offer_name(0x1302),
        "TLS_AES_256_GCM_SHA384"
    );
    assert_eq!(
        SupportedCipherSuite::offer_name(0x1303),
        "TLS_CHACHA20_POLY1305_SHA256"
    );
    assert_eq!(
        SupportedCipherSuite::offer_name(0xC02B),
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
    );
    assert_eq!(
        SupportedCipherSuite::offer_name(0xC02C),
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
    );
    assert_eq!(
        SupportedCipherSuite::offer_name(0xC02F),
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
    );
    assert_eq!(
        SupportedCipherSuite::offer_name(0xC030),
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
    );
    assert_eq!(
        SupportedCipherSuite::offer_name(0xCCA8),
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
    );
    assert_eq!(
        SupportedCipherSuite::offer_name(0xCCA9),
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
    );
    assert_eq!(SupportedCipherSuite::offer_name(0xFFFF), "UNKNOWN");
}

/// Before any wire bytes are exchanged the suite is undetermined on
/// every engine variant. (Once the handshake progresses far enough
/// the per-engine loopback tests in `tls::conn` verify the positive
/// case.)
#[test]
fn negotiated_cipher_suite_is_none_before_handshake() {
    let mut rng = HmacDrbg::<Sha256>::new(b"suite-none", b"nonce", &[]);
    let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &DistinguishedName::common_name("suite.example"),
        &validity,
        1,
        false,
        &["suite.example"],
    )
    .unwrap();

    // TLS 1.3 client (cipher selected from ServerHello - None
    // before any bytes flow in).
    let cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .tls_only()
        .server_name("suite.example")
        .build()
        .unwrap();
    let client = Connection::client(&cfg).unwrap();
    assert!(client.negotiated_cipher_suite().is_none());
    assert!(client.negotiated_cipher_suite_name().is_none());

    // TLS 1.3 server (cipher selected during ClientHello dispatch).
    let cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .tls_only()
        .identity(
            alloc::vec![cert.to_der().to_vec()],
            super::super::config::SigningKey::Ecdsa(key),
        )
        .build()
        .unwrap();
    let server = Connection::server(&cfg).unwrap();
    assert!(server.negotiated_cipher_suite().is_none());
}

#[test]
fn client_reports_entropy_failure_during_key_generation() {
    use crate::rng::RngError;

    struct Unavailable;
    impl EntropySource for Unavailable {
        fn fill(&self, _: &mut [u8]) {
            panic!("handshake called the infallible entropy API");
        }

        fn try_fill(&self, _: &mut [u8]) -> Result<(), RngError> {
            Err(RngError::Unavailable)
        }
    }

    for mut config in [tls13_client_cfg(None), tls12_client_cfg()] {
        config.edit(|c| c.rng = Some(Arc::new(Unavailable)));
        assert!(matches!(
            Connection::client(&config),
            Err(Error::Entropy(RngError::Unavailable))
        ));
    }
}

/// A caller-supplied [`EntropySource`] (here an HMAC-DRBG behind a mutex)
/// must feed every server-side random draw - server random, ephemeral
/// (EC)DHE key, signature salts - so a full TLS 1.3 handshake completes
/// with `Config::rng` set instead of the default `OsRng`.
#[test]
fn server_drives_handshake_from_injected_entropy_source() {
    struct DrbgSource(std::sync::Mutex<HmacDrbg<Sha256>>);
    impl EntropySource for DrbgSource {
        fn fill(&self, dest: &mut [u8]) {
            self.0.lock().unwrap().fill_bytes(dest);
        }
    }

    let mut kg = HmacDrbg::<Sha256>::new(b"rng-inject-leaf", b"nonce", &[]);
    let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut kg).unwrap();
    let name = DistinguishedName::common_name("rng.example");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &name,
        &validity,
        1,
        false,
        &["rng.example"],
    )
    .unwrap();

    let source: alloc::sync::Arc<dyn EntropySource> = alloc::sync::Arc::new(DrbgSource(
        std::sync::Mutex::new(HmacDrbg::<Sha256>::new(b"entropy-source", b"nonce", &[])),
    ));
    let server_cfg = Config::builder()
        .tls_only()
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .identity(
            alloc::vec![cert.to_der().to_vec()],
            super::super::config::SigningKey::Ecdsa(key),
        )
        .rng(source)
        .build()
        .unwrap();
    let client_cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .verify_certificates(false)
        .server_name("rng.example")
        .build()
        .unwrap();

    let mut server = Connection::server(&server_cfg).unwrap();
    let mut client = Connection::client(&client_cfg).unwrap();

    // Pump client <-> server until both sides finish (TLS 1.3 is 1-RTT, so
    // a handful of iterations is plenty).
    for _ in 0..16 {
        loop {
            let out = client.pop().unwrap();
            if out.is_empty() {
                break;
            }
            server.feed(&out).unwrap();
        }
        loop {
            let out = server.pop().unwrap();
            if out.is_empty() {
                break;
            }
            client.feed(&out).unwrap();
        }
        if client.is_handshake_complete() && server.is_handshake_complete() {
            break;
        }
    }
    assert!(
        client.is_handshake_complete() && server.is_handshake_complete(),
        "TLS 1.3 handshake must complete using the injected EntropySource"
    );
}

/// A self-signed ECDSA P-256 leaf + its key (seeded for reproducibility),
/// for external-signing tests. `cn` is used as both the subject CN and the
/// single DNS SAN.
fn ecdsa_identity(seed: &[u8], cn: &str) -> (BoxedEcdsaPrivateKey, Vec<u8>) {
    let mut kg = HmacDrbg::<Sha256>::new(seed, b"nonce", &[]);
    let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut kg).unwrap();
    let name = DistinguishedName::common_name(cn);
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &name,
        &validity,
        1,
        // This fixture uses a CA certificate trusted by exact fingerprint.
        true,
        &[cn],
    )
    .unwrap();
    (key, cert.to_der().to_vec())
}

/// A self-signed ECDSA P-256 leaf + its key, for external-signing tests.
fn ecdsa_p256_identity() -> (BoxedEcdsaPrivateKey, Vec<u8>) {
    ecdsa_identity(b"ext-sign-leaf", "ext.example")
}

/// A TLS 1.3 server using `SigningKey::External` completes the handshake
/// when the caller fulfils the `signature_request` out-of-band (here with
/// an in-process ECDSA key standing in for an HSM). Completion implies the
/// client verified the externally-produced CertificateVerify, so the
/// suspend/resume produces a wire-valid signature.
#[test]
fn server_external_signing_round_trips() {
    const ECDSA_SECP256R1_SHA256: SignatureScheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
    let (key, leaf) = ecdsa_p256_identity();

    let server_cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .identity(
            alloc::vec![leaf],
            super::super::config::SigningKey::External {
                schemes: alloc::vec![ECDSA_SECP256R1_SHA256],
            },
        )
        .build()
        .unwrap();
    let client_cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .verify_certificates(false)
        .server_name("ext.example")
        .build()
        .unwrap();

    let mut server = Connection::server(&server_cfg).unwrap();
    let mut client = Connection::client(&client_cfg).unwrap();

    let mut signed = false;
    for _ in 0..32 {
        loop {
            let out = client.pop().unwrap();
            if out.is_empty() {
                break;
            }
            server.feed(&out).unwrap();
        }
        // Fulfil a pending external signature: sign exactly as the in-process
        // ECDSA path would (P-256 → ECDSA-SHA256, DER-encoded).
        if let Some(req) = server.signature_request() {
            assert_eq!(req.scheme, ECDSA_SECP256R1_SHA256);
            let sig = key.sign::<Sha256>(&req.message).unwrap().to_der();
            server.provide_signature(sig).unwrap();
            signed = true;
        }
        loop {
            let out = server.pop().unwrap();
            if out.is_empty() {
                break;
            }
            client.feed(&out).unwrap();
        }
        if client.is_handshake_complete() && server.is_handshake_complete() {
            break;
        }
    }
    assert!(
        signed,
        "the server must have requested an external signature"
    );
    assert!(
        client.is_handshake_complete() && server.is_handshake_complete(),
        "external-signed TLS 1.3 handshake must complete and verify"
    );
}

/// mTLS with an **external client** key: the client's `CertificateVerify`
/// is produced out-of-band via the suspend/resume API, and the server (which
/// requires and verifies client auth) completes the handshake - proving the
/// externally-produced client signature verified.
#[test]
fn client_mtls_external_signing_round_trips() {
    const ECDSA_SECP256R1_SHA256: SignatureScheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
    let (server_key, server_leaf) = ecdsa_identity(b"mtls-server", "srv.example");
    let (client_key, client_leaf) = ecdsa_identity(b"mtls-client", "cli.example");

    // Server: inline identity; requires + verifies client auth against the
    // client's self-signed cert as trust anchor.
    let mut roots = crate::tls::RootCertStore::new();
    roots.add_der(client_leaf.clone()).unwrap();
    let server_cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .identity(
            alloc::vec![server_leaf],
            super::super::config::SigningKey::Ecdsa(server_key),
        )
        .client_auth(crate::tls::ClientAuth::new(roots, true))
        .build()
        .unwrap();

    // Client: external identity; does not verify the server here.
    let client_cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .verify_certificates(false)
        .server_name("srv.example")
        .identity(
            alloc::vec![client_leaf],
            super::super::config::SigningKey::External {
                schemes: alloc::vec![ECDSA_SECP256R1_SHA256],
            },
        )
        .build()
        .unwrap();

    let mut server = Connection::server(&server_cfg).unwrap();
    let mut client = Connection::client(&client_cfg).unwrap();

    let mut signed = false;
    for _ in 0..32 {
        loop {
            let out = client.pop().unwrap();
            if out.is_empty() {
                break;
            }
            server.feed(&out).unwrap();
        }
        loop {
            let out = server.pop().unwrap();
            if out.is_empty() {
                break;
            }
            client.feed(&out).unwrap();
        }
        // The client suspends to sign its own CertificateVerify.
        if let Some(req) = client.signature_request() {
            assert_eq!(req.scheme, ECDSA_SECP256R1_SHA256);
            let sig = client_key.sign::<Sha256>(&req.message).unwrap().to_der();
            client.provide_signature(sig).unwrap();
            signed = true;
        }
        if client.is_handshake_complete() && server.is_handshake_complete() {
            break;
        }
    }
    assert!(
        signed,
        "the client must have requested an external signature"
    );
    assert!(
        client.is_handshake_complete() && server.is_handshake_complete(),
        "external-signed client mTLS handshake must complete and verify"
    );
}

/// If the client offers no signature scheme the external key advertises,
/// the server aborts the handshake (handshake_failure) rather than stalling.
#[test]
fn server_external_signing_rejects_disjoint_schemes() {
    // The server has a valid P-256 scheme but the client only offers Ed25519.
    const UNOFFERED: SignatureScheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
    let (_key, leaf) = ecdsa_p256_identity();
    let server_cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .identity(
            alloc::vec![leaf],
            super::super::config::SigningKey::External {
                schemes: alloc::vec![UNOFFERED],
            },
        )
        .build()
        .unwrap();
    let client_cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .signature_policy(crate::signature_registry::SignaturePolicy::empty().permit("ed25519"))
        .verify_certificates(false)
        .server_name("ext.example")
        .build()
        .unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    let mut client = Connection::client(&client_cfg).unwrap();

    let ch = client.pop().unwrap();
    // The server rejects the ClientHello: no scheme its key can produce was
    // offered. It must error, not suspend awaiting a signature.
    let res = server.feed(&ch);
    assert!(
        res.is_err(),
        "disjoint signature schemes must fail the handshake"
    );
    assert!(server.signature_request().is_none());
}

/// `Connection::drive()` brokers an in-process key through the transparent
/// `HandshakeSigner` path (via `LocalSigner`) without ever yielding `WantSigner`:
/// the same loop a device key would use also completes a normal handshake.
#[test]
fn drive_with_local_signer_completes_without_signer_step() {
    use super::super::signer::LocalSigner;
    use alloc::sync::Arc;

    let (key, leaf) = ecdsa_p256_identity();
    let server_cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .private_key(
            alloc::vec![leaf],
            Arc::new(LocalSigner::new(super::super::config::SigningKey::Ecdsa(
                key,
            ))),
        )
        .build()
        .unwrap();
    let client_cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .verify_certificates(false)
        .server_name("ext.example")
        .build()
        .unwrap();

    let mut server = Connection::server(&server_cfg).unwrap();
    let mut client = Connection::client(&client_cfg).unwrap();

    // Drive the server via drive(); the client via the plain loop.
    let mut saw_signer_step = false;
    for _ in 0..32 {
        loop {
            let out = client.pop().unwrap();
            if out.is_empty() {
                break;
            }
            server.feed(&out).unwrap();
        }
        // Pump the server with drive() until it needs peer bytes / is done.
        loop {
            match server.drive().unwrap() {
                Step::WantWrite => {
                    let out = server.pop().unwrap();
                    if out.is_empty() {
                        break;
                    }
                    client.feed(&out).unwrap();
                }
                Step::WantSigner(_) => saw_signer_step = true,
                Step::WantRead | Step::Complete => break,
            }
        }
        if client.is_handshake_complete() && server.is_handshake_complete() {
            break;
        }
    }
    assert!(
        !saw_signer_step,
        "an in-process LocalSigner must never yield WantSigner"
    );
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
}

#[test]
fn local_signer_rejects_wrong_schemes_and_uses_supplied_entropy() {
    use crate::rng::RngError;
    use crate::tls::{HandshakeSigner, LocalSigner, SigningKey};
    struct Unavailable;
    impl EntropySource for Unavailable {
        fn fill(&self, _: &mut [u8]) {
            panic!("unexpected infallible entropy draw")
        }
        fn try_fill(&self, _: &mut [u8]) -> Result<(), RngError> {
            Err(RngError::Unavailable)
        }
    }
    let ec = LocalSigner::new(SigningKey::Ecdsa(ecdsa_p256_identity().0));
    let ed = LocalSigner::new(SigningKey::Ed25519(
        crate::ec::Ed25519PrivateKey::from_bytes([1; 32]),
    ));
    let rsa = LocalSigner::new(SigningKey::Rsa(
        crate::rsa::BoxedRsaPrivateKey::from_pkcs1_der(
            &crate::test_util::rsa_test_key_a().to_pkcs1_der(),
        )
        .unwrap(),
    ));
    for (signer, scheme) in [
        (&ec, 0x0503),
        (&ec, 0x0807),
        (&ed, 0x0403),
        (&rsa, 0x0401),
        (&rsa, 0xffff),
    ] {
        assert_eq!(
            signer
                .start_sign(SignatureScheme(scheme), b"message", &Unavailable)
                .err(),
            Some(Error::UnsupportedSignatureScheme(scheme))
        );
    }
    assert_eq!(
        rsa.start_sign(SignatureScheme(0x0806), b"message", &Unavailable)
            .err(),
        Some(Error::Entropy(RngError::Unavailable))
    );
}

/// A `LocalSigner` around an RSA key advertises both RSA-PSS families,
/// and the server engine narrows them to the one the leaf's SPKI form
/// permits (RFC 8446 §4.2.3): installed with an `id-RSASSA-PSS` leaf
/// pinned to SHA-384 the server signs `rsa_pss_pss_sha384`, with an
/// `rsaEncryption` leaf the client can select any PSS digest. It verifies the
/// CertificateVerify under the leaf key - which refuses the other
/// family - so a completed handshake pins the choice.
#[test]
fn local_signer_rsa_follows_the_leaf_spki_form() {
    use super::super::signer::{HandshakeSigner, LocalSigner};
    use crate::rsa::BoxedRsaPrivateKey;
    use crate::x509::{CertSigner, Certificate, DistinguishedName, PssHash, Time, Validity};
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicUsize, Ordering};

    struct CountingEntropy(AtomicUsize);
    impl EntropySource for CountingEntropy {
        fn fill(&self, dest: &mut [u8]) {
            self.try_fill(dest).unwrap();
        }

        fn try_fill(&self, dest: &mut [u8]) -> Result<(), crate::rng::RngError> {
            self.0.fetch_add(1, Ordering::Relaxed);
            crate::rng::OsRng.try_fill_bytes(dest)
        }
    }

    let key = crate::test_util::rsa_test_key_a();
    let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
    let name = DistinguishedName::common_name("ext.example");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let pss_leaf = Certificate::self_signed_general(
        &CertSigner::RsaPss(&boxed, PssHash::Sha384),
        &name,
        &validity,
        1,
        false,
        &["ext.example"],
    )
    .unwrap()
    .to_der()
    .to_vec();
    let rsae_leaf = Certificate::self_signed_general(
        &CertSigner::Rsa(&boxed),
        &name,
        &validity,
        2,
        false,
        &["ext.example"],
    )
    .unwrap()
    .to_der()
    .to_vec();
    let signer: Arc<dyn HandshakeSigner> = Arc::new(LocalSigner::new(
        super::super::config::SigningKey::Rsa(boxed),
    ));
    assert_eq!(
        signer.schemes(),
        [0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B].map(SignatureScheme)
    );

    use crate::signature_registry::SignaturePolicy;
    for (leaf, policy, expected) in [
        (pss_leaf, SignaturePolicy::modern(), 0x080a),
        (rsae_leaf.clone(), SignaturePolicy::modern(), 0x0804),
        (
            rsae_leaf.clone(),
            SignaturePolicy::empty().permit("rsa-pss-rsae-sha384"),
            0x0805,
        ),
        (
            rsae_leaf,
            SignaturePolicy::empty().permit("rsa-pss-rsae-sha512"),
            0x0806,
        ),
    ] {
        let entropy = Arc::new(CountingEntropy(AtomicUsize::new(0)));
        let source = Arc::clone(&entropy);
        let server_cfg = Config::builder()
            .rng(source)
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .try_private_key(alloc::vec![leaf], Arc::clone(&signer))
            .unwrap()
            .build()
            .unwrap();
        let client_cfg = Config::builder()
            .rng(Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .signature_policy(policy)
            .verify_certificates(false)
            .server_name("ext.example")
            .build()
            .unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        // The server side goes through `drive()`, which brokers the
        // signer; the client through the plain loop.
        let mut observed_signature = false;
        for _ in 0..32 {
            loop {
                let out = client.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                server.feed(&out).unwrap();
            }
            loop {
                let signing = server.signature_request().is_some();
                let before = entropy.0.load(Ordering::Relaxed);
                let step = server.drive().unwrap();
                if signing {
                    observed_signature = true;
                    assert!(entropy.0.load(Ordering::Relaxed) > before);
                }
                match step {
                    Step::WantWrite => {
                        let out = server.pop().unwrap();
                        if out.is_empty() {
                            break;
                        }
                        client.feed(&out).unwrap();
                    }
                    Step::WantSigner(_) => panic!("LocalSigner never yields WantSigner"),
                    Step::WantRead | Step::Complete => break,
                }
            }
            if client.is_handshake_complete() && server.is_handshake_complete() {
                break;
            }
        }
        assert!(observed_signature);
        assert_eq!(
            client.peer_signature_scheme(),
            Some(SignatureScheme(expected))
        );
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
    }
}

/// A device-backed `HandshakeSigner` whose `SignOp` returns `Pending` once
/// (exposing a real, readable fd) before producing the signature drives a
/// full handshake through `drive()` - exercising the `WantSigner` path and
/// `Readiness::wait()`. The "device" is an in-process ECDSA key behind a
/// `UnixStream` whose peer end is pre-armed so `wait()` returns at once.
#[cfg(unix)]
#[test]
fn drive_with_device_signer_round_trips() {
    use super::super::signer::{HandshakeSigner, Readiness, SignOp, SignProgress};
    use alloc::sync::Arc;
    use std::os::fd::{AsFd, AsRawFd};
    use std::os::unix::net::UnixStream;

    const ECDSA_SECP256R1_SHA256: SignatureScheme = SignatureScheme::ECDSA_SECP256R1_SHA256;

    struct DeviceKey {
        key: BoxedEcdsaPrivateKey,
    }
    struct DeviceOp {
        key: BoxedEcdsaPrivateKey,
        message: Vec<u8>,
        // `near` is the fd we expose; `_far` keeps the peer end (and its
        // pre-written byte) alive so `near` stays readable.
        near: Readiness,
        _far: UnixStream,
        polled: bool,
    }
    impl HandshakeSigner for DeviceKey {
        fn schemes(&self) -> Vec<SignatureScheme> {
            alloc::vec![ECDSA_SECP256R1_SHA256]
        }
        #[expect(
            clippy::unwrap_in_result,
            reason = "A failing local socket pair indicates a fixture failure rather than a signature verdict"
        )]
        fn start_sign(
            &self,
            _scheme: SignatureScheme,
            message: &[u8],
            _entropy: &dyn EntropySource,
        ) -> Result<Box<dyn SignOp>, Error> {
            use std::io::Write;
            let (near, mut far) = UnixStream::pair().unwrap();
            // Pre-arm: a byte already waiting makes `near` readable, so the
            // test's wait() returns immediately (no real device latency).
            far.write_all(b"x").unwrap();
            Ok(Box::new(DeviceOp {
                key: self.key.clone(),
                message: message.to_vec(),
                near: Readiness::new(near.into()),
                _far: far,
                polled: false,
            }))
        }
    }
    impl SignOp for DeviceOp {
        #[expect(
            clippy::unwrap_in_result,
            reason = "Failure of the fixture signer to produce a signature must fail the test"
        )]
        fn resume(&mut self) -> Result<SignProgress, Error> {
            if !self.polled {
                // First step: not ready yet - make the caller wait.
                self.polled = true;
                return Ok(SignProgress::Pending);
            }
            let sig = self.key.sign::<Sha256>(&self.message).unwrap().to_der();
            Ok(SignProgress::Done(sig))
        }
        fn readiness(&self) -> Option<Readiness> {
            Some(self.near.clone())
        }
    }

    let (key, leaf) = ecdsa_p256_identity();
    // Retain a reactor token past the lifetime of the device operation.
    let device = DeviceKey { key: key.clone() };
    let op = device
        .start_sign(ECDSA_SECP256R1_SHA256, b"test", &crate::rng::OsRng)
        .unwrap();
    let token = op.readiness().unwrap();
    drop(op);
    let mut byte = [0];
    let mut socket = UnixStream::from(token.as_fd().try_clone_to_owned().unwrap());
    std::io::Read::read_exact(&mut socket, &mut byte).unwrap();
    assert_eq!(&byte, b"x");
    let server_cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .private_key(alloc::vec![leaf], Arc::new(DeviceKey { key }))
        .build()
        .unwrap();
    let client_cfg = Config::builder()
        .rng(alloc::sync::Arc::new(crate::rng::OsRng))
        .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
        .verify_certificates(false)
        .server_name("ext.example")
        .build()
        .unwrap();

    let mut server = Connection::server(&server_cfg).unwrap();
    let mut client = Connection::client(&client_cfg).unwrap();

    let mut waited = false;
    for _ in 0..32 {
        loop {
            let out = client.pop().unwrap();
            if out.is_empty() {
                break;
            }
            server.feed(&out).unwrap();
        }
        loop {
            match server.drive().unwrap() {
                Step::WantWrite => {
                    let out = server.pop().unwrap();
                    if out.is_empty() {
                        break;
                    }
                    client.feed(&out).unwrap();
                }
                Step::WantSigner(r) => {
                    if let Some(r) = r {
                        // Exercise the async-facing seam too: the std fd
                        // traits must yield the same valid descriptor an
                        // `AsyncFd`/`SourceFd` would register.
                        assert!(r.as_raw_fd() >= 0);
                        assert_eq!(r.as_fd().as_raw_fd(), r.as_raw_fd());
                        // Then the sync path: block until readable.
                        r.wait().unwrap();
                        waited = true;
                    }
                }
                Step::WantRead | Step::Complete => break,
            }
        }
        if client.is_handshake_complete() && server.is_handshake_complete() {
            break;
        }
    }
    assert!(waited, "the device SignOp must have suspended on its fd");
    assert!(
        client.is_handshake_complete() && server.is_handshake_complete(),
        "device-signed handshake must complete and verify"
    );
}

#[test]
fn malformed_alert_level_sends_decode_error_on_every_engine() {
    let malformed = [21, 3, 3, 0, 2, 7, 90];
    for mut peer in [
        Connection::client(&tls12_client_cfg()).unwrap(),
        Connection::client(&tls13_client_cfg(None)).unwrap(),
        Connection::server(&tls12_server_cfg()).unwrap(),
        Connection::server(&tls13_server_cfg(false)).unwrap(),
    ] {
        // Drain the ClientHello, if any.
        drop(peer.pop());
        assert_eq!(peer.feed(&malformed), Err(Error::Decode));
        let reply = peer.pop().unwrap();
        assert_eq!(reply[0], 21);
        assert_eq!(&reply[3..], &[0, 2, 2, 50]);
        assert!(!peer.received_close_notify());
        assert!(peer.drive().is_err());
    }
}

/// A plaintext `close_notify` record injected before the handshake
/// completes must be a hard error on every engine, and must never make
/// the connection report a completed (i.e. peer-authenticated) handshake
/// - not even when the caller ignores the error and drives again.
#[test]
fn injected_close_notify_before_handshake_never_completes() {
    // A warning-level close_notify in a TLS 1.2 plaintext record.
    const CLOSE_NOTIFY: &[u8] = &[21, 0x03, 0x03, 0, 2, 1, 0];

    let clients = [
        ("client-1.2", tls12_client_cfg()),
        ("client-1.3", tls13_client_cfg(None)),
        ("client-auto", auto_client_cfg()),
    ];
    for (name, cfg) in clients {
        let mut c = Connection::client(&cfg).unwrap();
        // Drain the ClientHello so `drive` cannot report `WantWrite`.
        let _ = c.pop().unwrap();
        assert!(
            matches!(
                c.feed(CLOSE_NOTIFY),
                Err(Error::AlertReceived(AlertDescription::CloseNotify))
            ),
            "{name}: pre-handshake close_notify must be fatal"
        );
        assert!(!c.is_handshake_complete(), "{name}");
        assert!(!c.received_close_notify(), "{name}");
        assert!(c.peer_certificates().is_empty(), "{name}");
        // A caller that ignores the error must not be told all is well.
        assert!(c.drive().is_err(), "{name}");
        assert!(c.send(b"secret").is_err(), "{name}");
    }

    let servers = [
        ("server-1.2", tls12_server_cfg()),
        ("server-1.3", tls13_server_cfg(false)),
    ];
    for (name, cfg) in servers {
        let mut s = Connection::server(&cfg).unwrap();
        assert!(
            matches!(
                s.feed(CLOSE_NOTIFY),
                Err(Error::AlertReceived(AlertDescription::CloseNotify))
            ),
            "{name}: pre-handshake close_notify must be fatal"
        );
        assert!(!s.is_handshake_complete(), "{name}");
        assert!(!s.received_close_notify(), "{name}");
        assert!(s.drive().is_err(), "{name}");
        assert!(s.send(b"secret").is_err(), "{name}");
    }

    // The version-spanning server never even resolves an engine: it must
    // report neither completion nor progress.
    let mut auto = Connection::server(&auto_server_cfg()).unwrap();
    drop(auto.feed(CLOSE_NOTIFY));
    assert!(!auto.is_handshake_complete());
    assert!(auto.send(b"secret").is_err());
}

/// The same injection *mid-handshake* (after the ServerHello flight, while
/// the client is still waiting for the server's Finished) is equally fatal.
#[test]
fn close_notify_mid_handshake_is_fatal() {
    const CLOSE_NOTIFY: &[u8] = &[21, 0x03, 0x03, 0, 2, 1, 0];
    let mut client = Connection::client(&tls12_client_cfg()).unwrap();
    let mut server = Connection::server(&tls12_server_cfg()).unwrap();
    drop(client.drive());
    let ch = client.pop().unwrap();
    server.feed(&ch).unwrap();
    let flight = server.pop().unwrap();
    client.feed(&flight).unwrap();
    assert!(!client.is_handshake_complete());
    assert!(matches!(
        client.feed(CLOSE_NOTIFY),
        Err(Error::AlertReceived(AlertDescription::CloseNotify))
    ));
    assert!(!client.is_handshake_complete());
    // `drive` flushes whatever output the failed connection still has
    // buffered (reporting WantWrite, never progress); once drained it
    // must refuse.
    while client.pending_output() > 0 {
        assert!(matches!(client.drive(), Ok(Step::WantWrite)));
        drop(client.pop().unwrap());
    }
    assert!(client.drive().is_err());
    assert!(!client.is_handshake_complete());
}

/// A close_notify *after* the handshake completed is still the graceful
/// shutdown it always was.
#[test]
fn close_notify_after_handshake_is_graceful() {
    let mut client = Connection::client(&tls12_client_cfg()).unwrap();
    let mut server = Connection::server(&tls12_server_cfg()).unwrap();
    drive_pair(&mut client, &mut server);
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
    server.close().unwrap();
    let bye = server.pop().unwrap();
    client.feed(&bye).unwrap();
    assert!(client.received_close_notify());
    // Completion reporting is sticky: the handshake really did complete.
    assert!(client.is_handshake_complete());
}
