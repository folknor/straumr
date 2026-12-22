use super::*;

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
    assert!(client.peer_ocsp_response(0).is_none());
    // A session was issued (the ticket rides on drive_pair's extra round).
    assert!(client.take_session().is_some());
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
    assert_eq!(empty.err(), Some(ConfigError::NoUsableGroups));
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
            crate::tls::config::SigningKey::Ecdsa(key),
        )
        .build()
        .unwrap();
    let server = Connection::server(&cfg).unwrap();
    assert!(server.negotiated_cipher_suite().is_none());
}

#[test]
fn all_four_engines_share_configured_inputs_until_edited() {
    use alloc::sync::Arc;

    let mut cfg = auto_server_cfg()
        .to_builder()
        .server_name("tls.example")
        .build()
        .unwrap();
    drop(Connection::client(&cfg).unwrap());
    drop(Connection::server(&cfg).unwrap());
    let common = translate::common(&cfg);
    for inputs in [
        &cfg.engines.client12.get().unwrap().common,
        &cfg.engines.client13.get().unwrap().common,
        &cfg.engines.server12.get().unwrap().as_ref().unwrap().common,
        &cfg.engines.server13.get().unwrap().as_ref().unwrap().common,
    ] {
        assert!(Arc::ptr_eq(inputs, &common));
    }
    let original = cfg.clone();
    cfg.edit(|c| c.server_name = None);
    assert!(!Arc::ptr_eq(&translate::common(&cfg), &common));
    assert!(Arc::ptr_eq(&translate::common(&original), &common));
}

#[test]
fn selected_server_preserves_the_engine_config_error() {
    for (cfg, expected) in [
        (tls12_client_cfg(), ConfigError::MissingIdentity),
        (tls13_client_cfg(None), ConfigError::NoUsableGroups),
    ] {
        let mut server = select::ServerSelector::new(select::PendingServer {
            tls12: Err(ConfigError::MissingIdentity.into()),
            tls13: Err(ConfigError::NoUsableGroups.into()),
            rng: config_rng(&cfg).unwrap(),
        });
        let mut client = Connection::client(&cfg).unwrap();
        drop(client.drive());
        let hello = client.pop().unwrap();
        assert_eq!(server.feed(&hello), Err(Error::Config(expected)));
    }
}
