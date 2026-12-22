use super::*;
use crate::tls::refusal::expect::*;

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
        assert!(matches!(
            Connection::client(&cfg(true).server_name("").build().unwrap()),
            Err(Error::MissingServerName)
        ));
        for (name, ok) in [
            ("tls.example", true),
            ("TLS.Example.", true),
            ("other.example", true),
            ("tls.example", false),
        ] {
            let mut client =
                Connection::client(&cfg(ok).server_name(name).build().unwrap()).unwrap();
            let mut peer = Connection::server(&server).unwrap();
            if ok && matches!(name, "tls.example" | "TLS.Example.") {
                drive_pair(&mut client, &mut peer);
                assert_eq!(peer.peer_server_name(), Some("tls.example"));
                assert!(client.take_session().is_none());
            } else {
                let expected = if ok {
                    refused(Reason::NameMismatch)
                } else {
                    by_alert(AlertDescription::BadCertificate)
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

/// Under the hostname exemption a platform verifier decides without the name
/// comparison. Choosing the verifier again brings the comparison back.
#[test]
fn platform_verifier_hostname_exemption() {
    struct Exempt(Result<(), AlertDescription>);
    impl crate::tls::CertificateVerifier for Exempt {
        fn verify(
            &self,
            peer: &crate::tls::PeerCertificates<'_>,
        ) -> Result<(), crate::tls::VerifierError> {
            assert!(peer.name_exempt && peer.peer_is_server);
            assert_eq!(
                peer.verification,
                crate::tls::CertificateVerification::Unchecked
            );
            assert_eq!(
                peer.server_name,
                crate::tls::ReferenceName::parse("alias.example").as_ref()
            );
            Ok(self.0?)
        }
    }
    for version in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
        let mut server = tls13_server_cfg(true);
        server.edit(|c| c.min_version = version);
        server.edit(|c| c.max_version = version);
        let connect = |builder: crate::tls::ConfigBuilder| {
            let config = builder.build().unwrap();
            let mut client = Connection::client(&config).unwrap();
            let mut peer = Connection::server(&server).unwrap();
            let result = try_drive_pair(&mut client, &mut peer).err();
            assert!(client.take_session().is_none());
            (
                result,
                peer.peer_server_name().map(alloc::string::String::from),
            )
        };
        let exempt = |verdict| {
            Config::builder()
                .os_rng()
                .versions(version, version)
                .server_name("alias.example")
                .platform_verifier(Arc::new(Exempt(verdict)))
                .dangerously_accept_invalid_hostnames()
        };
        assert_eq!(
            connect(exempt(Ok(()))),
            (None, Some("alias.example".into()))
        );
        for alert in [
            AlertDescription::BadCertificate,
            AlertDescription::UnknownCa,
        ] {
            assert!(connect(exempt(Err(alert))).0.is_some());
        }
        assert_eq!(
            why_err(
                connect(exempt(Ok(())).platform_verifier(Arc::new(Exempt(Ok(())))))
                    .0
                    .unwrap()
            ),
            Fault::at(Reason::NameMismatch, 0)
        );
    }
}

/// A session is offered only where its certificate is valid for the name,
/// exemption or not. A mismatch let through once does not come back as a
/// resumption, in a strict configuration least of all.
#[test]
fn hostname_exemption_does_not_reach_resumption() {
    for version in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
        let mut server = tls13_server_cfg(true);
        server.edit(|c| c.min_version = version);
        server.edit(|c| c.max_version = version);
        let leaf = server.identity.as_ref().unwrap().cert_chain.as_ref();
        let mut roots = crate::tls::RootCertStore::new();
        roots.add_der(leaf.unwrap().leaf().to_vec()).unwrap();
        let strict = |name: &str| {
            Config::builder()
                .os_rng()
                .versions(version, version)
                .server_name(name)
                .roots(roots.clone())
        };
        let exempt = |name: &str| strict(name).dangerously_accept_invalid_hostnames();
        let session = |builder: crate::tls::ConfigBuilder| {
            let mut client = Connection::client(&builder.build().unwrap()).unwrap();
            drive_pair(&mut client, &mut Connection::server(&server).unwrap());
            client.take_session().unwrap()
        };
        let resume = |builder: crate::tls::ConfigBuilder, session| {
            let config = builder.resumption_session(session).build().unwrap();
            let mut client = Connection::client(&config).unwrap();
            let mut peer = Connection::server(&server).unwrap();
            let result = try_drive_pair(&mut client, &mut peer).err();
            (result, client.resumed())
        };
        let mismatched = session(exempt("alias.example"));
        assert_eq!(
            resume(strict("alias.example"), mismatched.clone()),
            (Some(refused(Reason::NameMismatch)), false)
        );
        assert_eq!(resume(exempt("alias.example"), mismatched), (None, false));
        // Good evidence is good evidence, wherever it was gathered.
        let matching = session(exempt("tls.example"));
        assert_eq!(
            resume(strict("tls.example"), matching.clone()),
            (None, true)
        );
        assert_eq!(resume(exempt("tls.example"), matching), (None, true));
    }
}

#[test]
fn pki_ticket_revalidates_original_chain() {
    for version in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
        let mut server = tls13_server_cfg(true);
        server.edit(|c| c.min_version = version);
        server.edit(|c| c.max_version = version);
        let der = server
            .identity
            .as_ref()
            .unwrap()
            .cert_chain
            .as_ref()
            .unwrap()
            .leaf()
            .to_vec();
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
        assert!(
            ticket.valid(
                &cfg,
                ticket.1.issued,
                crate::tls::config::ChainStatus::Verified
            ),
            "{version:?}"
        );
        assert!(!ticket.valid(
            &cfg,
            ticket.1.issued + 604800,
            crate::tls::config::ChainStatus::Verified
        ));
        assert!(!ticket.valid(
            &cfg,
            ticket.1.issued,
            crate::tls::config::ChainStatus::Unchecked
        ));
        let unnamed = cfg.to_builder().server_name("").build().unwrap();
        assert!(!ticket.valid(
            &unnamed,
            ticket.1.issued,
            crate::tls::config::ChainStatus::Verified
        ));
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
        Arc::make_mut(&mut stapled.1).ocsp = alloc::vec![Some(staple.to_der().to_vec())];
        let mut checked = cfg.clone();
        checked.edit(|c| c.verification_time = Some(Time::utc(2026, 1, 1, 0, 0, 0)));
        assert!(stapled.valid(
            &checked,
            stapled.1.issued,
            crate::tls::config::ChainStatus::Verified
        ));
        checked.edit(|c| c.verification_time = Some(Time::utc(2028, 1, 1, 0, 0, 0)));
        assert!(!stapled.valid(
            &checked,
            stapled.1.issued,
            crate::tls::config::ChainStatus::Verified
        ));
        for change in 0..6 {
            let mut changed = cfg.clone();
            changed.edit(|changed| match change {
                0 => changed.verification_time = Some(Time::utc(2035, 1, 1, 0, 0, 0)),
                1 => changed.roots = crate::tls::RootCertStore::new(),
                2 => changed
                    .roots
                    .distrust_cert_sha256(crate::hash::sha256(&der)),
                3 => changed.server_name = crate::tls::ReferenceName::parse("elsewhere.example"),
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
            .add_der(
                server
                    .identity
                    .as_ref()
                    .unwrap()
                    .cert_chain
                    .as_ref()
                    .unwrap()
                    .leaf()
                    .to_vec(),
            )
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
                    assert!(c.peer_certificates().is_none());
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
    assert!(client.peer_certificates().is_some());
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
        .add_der(
            tls13_server_cfg(false)
                .identity
                .unwrap()
                .cert_chain
                .as_ref()
                .unwrap()
                .leaf()
                .to_vec(),
        )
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
    server13_0rtt.edit(|c| c.max_early_data_size = core::num::NonZeroU32::new(1024));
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
