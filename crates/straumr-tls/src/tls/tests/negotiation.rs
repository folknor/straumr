use super::*;
use crate::tls::ConfigBuilder;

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

/// The negotiated-parameter accessors on a plain TLS 1.3 handshake.
#[test]
fn negotiated_parameters_of_a_fresh_handshake() {
    use crate::tls::NamedGroup;
    let client_cfg = tls13_client_cfg();
    let server_cfg = tls13_server_cfg();
    let mut client = Connection::client(&client_cfg).unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    drive_pair(&mut client, &mut server);
    for c in [&client, &server] {
        assert_eq!(c.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
        // The client shares X25519MLKEM768 and the server prefers it.
        assert_eq!(c.negotiated_group(), Some(NamedGroup::X25519MlKem768));
        assert!(!c.hello_retry_request_used());
        assert_eq!(
            c.handshake_info(),
            Some(crate::tls::HandshakeInfo {
                version: ProtocolVersion::TLSv1_3,
                cipher_suite: c.negotiated_cipher_suite().unwrap(),
                group: NamedGroup::X25519MlKem768,
                retried: false,
                peer_signature_scheme: c.peer_signature_scheme(),
            })
        );
        assert!(!c.record_size_limit_negotiated());
        assert_eq!((c.sent_key_updates(), c.peer_key_updates()), (0, 0));
    }
    assert!(client.peer_ocsp_response(0).is_none());
    // Only the server signed.
    assert_eq!(
        client.handshake_info().unwrap().peer_signature_scheme,
        Some(SignatureScheme::ECDSA_SECP256R1_SHA256)
    );
    assert_eq!(server.handshake_info().unwrap().peer_signature_scheme, None);
}

/// Nothing is reported while the handshake can still fail, though the group is
/// settled by then.
#[test]
fn handshake_info_waits_for_the_end() {
    let mut client = Connection::client(&tls13_client_cfg()).unwrap();
    let mut server = Connection::server(&tls13_server_cfg()).unwrap();
    assert_eq!(client.handshake_info(), None);
    server.feed(&client.pop().unwrap()).unwrap();
    assert!(server.negotiated_group().is_some());
    assert_eq!(server.handshake_info(), None);
    client.feed(&server.pop().unwrap()).unwrap();
    assert!(client.handshake_info().is_some());
    server.feed(&client.pop().unwrap()).unwrap();
    assert!(server.handshake_info().is_some());
}

/// The groups in `supported_groups` and in `key_share` of a ClientHello record.
fn offered(record: &[u8]) -> (Vec<NamedGroup>, Option<Vec<NamedGroup>>) {
    use crate::tls::codec::{ClientHello, ExtensionType, extension as ext};
    let public = |g| NamedGroup::from_wire(g).unwrap();
    let hello = ClientHello::decode(&record[9..]).unwrap();
    let groups = ext::find(&hello.extensions, ExtensionType::SUPPORTED_GROUPS).unwrap();
    let shares = ext::find(&hello.extensions, ExtensionType::KEY_SHARE).map(|body| {
        let shares = ext::parse_client_key_shares(body).unwrap();
        shares.into_iter().map(|(g, _)| public(g)).collect()
    });
    let groups = ext::parse_supported_groups(groups).unwrap();
    (groups.into_iter().map(public).collect(), shares)
}

/// What a client puts on the wire by default, in each range of versions. The
/// hello for both has one list, which serves both.
#[test]
fn default_hellos_have_exactly_these_groups_and_shares() {
    use NamedGroup::{Secp256r1, Secp384r1, X25519, X25519MlKem768};
    let first = |config: &Config| offered(&Connection::client(config).unwrap().pop().unwrap());
    let all = alloc::vec![X25519MlKem768, Secp384r1, X25519, Secp256r1];
    let shares = Some(alloc::vec![X25519MlKem768, Secp384r1]);
    assert_eq!(first(&tls13_client_cfg()), (all.clone(), shares.clone()));
    assert_eq!(first(&auto_client_cfg()), (all, shares));
    assert_eq!(
        first(&tls12_client_cfg()),
        (alloc::vec![Secp384r1, X25519, Secp256r1], None)
    );
}

/// Which group each pair of versions gets by default, and one without a common
/// group in TLS 1.2, where nothing can be asked again.
#[test]
fn default_peers_agree_on_the_best_group() {
    use NamedGroup::{Secp256r1, Secp384r1, X25519, X25519MlKem768};
    for (client, server, group) in [
        (auto_client_cfg(), auto_server_cfg(), X25519MlKem768),
        (auto_client_cfg(), tls12_server_cfg(), Secp384r1),
        (tls12_client_cfg(), auto_server_cfg(), Secp384r1),
    ] {
        let mut client = Connection::client(&client).unwrap();
        let mut server = Connection::server(&server).unwrap();
        drive_pair(&mut client, &mut server);
        for side in [&client, &server] {
            let info = side.handshake_info().unwrap();
            assert_eq!((info.group, info.retried), (group, false));
        }
    }
    let offering = |groups: &[NamedGroup]| {
        let config = tls12_client_cfg().to_builder().key_exchange_groups(groups);
        Connection::client(&config.build().unwrap()).unwrap()
    };
    // The server's order counts, not the client's.
    let mut client = offering(&[Secp256r1, X25519, Secp384r1]);
    let mut server = Connection::server(&tls12_server_cfg()).unwrap();
    drive_pair(&mut client, &mut server);
    assert_eq!(client.negotiated_group(), Some(Secp384r1));
    let mut client = offering(&[Secp256r1]);
    let mut server = Connection::server(&tls12_server_cfg()).unwrap();
    assert_eq!(
        drive_until_error(&mut client, &mut server),
        Error::HandshakeFailure
    );
}

/// `ConfigBuilder::key_exchange_groups` on the client is the offer, in its
/// order, and decides the shares with it. An empty list fails closed.
#[test]
fn key_exchange_groups_restricts_the_client_offer() {
    use NamedGroup::{Secp256r1, Secp384r1, X25519};
    let offering = |groups: &[NamedGroup]| tls13_client_builder().key_exchange_groups(groups);
    for (groups, shares) in [
        (&[X25519, Secp384r1][..], &[Secp384r1][..]),
        (&[X25519, Secp256r1], &[X25519]),
        (&[Secp256r1], &[Secp256r1]),
    ] {
        let mut client = Connection::client(&offering(groups).build().unwrap()).unwrap();
        let hello = client.pop().unwrap();
        assert_eq!(offered(&hello), (groups.to_vec(), Some(shares.to_vec())));
    }
    assert_eq!(
        offering(&[]).build().err(),
        Some(ConfigError::NoUsableGroups)
    );
}

/// `ConfigBuilder::key_shares` picks among the groups of the offer, and keeps
/// their order. A changed offer keeps the choice only if it still fits.
#[test]
fn key_shares_are_chosen_from_the_offer() {
    use NamedGroup::{Secp256r1, Secp384r1, X25519, X25519MlKem768};
    let sharing = |shares: &[NamedGroup]| tls13_client_builder().key_shares(shares);
    for (chosen, expected) in [
        (&[X25519, X25519MlKem768][..], &[X25519MlKem768, X25519][..]),
        (&[Secp256r1], &[Secp256r1]),
        (&[], &[]),
    ] {
        let mut client = Connection::client(&sharing(chosen).build().unwrap()).unwrap();
        let (_, shares) = offered(&client.pop().unwrap());
        assert_eq!(shares.unwrap(), expected);
    }
    let narrowed = |builder: ConfigBuilder| builder.key_exchange_groups(&[Secp384r1, X25519]);
    let refused = Some(ConfigError::KeyShareNotOffered);
    assert_eq!(narrowed(sharing(&[Secp256r1])).build().err(), refused);
    // Whether TLS 1.3 is on makes no difference to that.
    let tls12 = ProtocolVersion::TLSv1_2;
    let old = |builder: ConfigBuilder| narrowed(builder).versions(tls12, tls12).build();
    assert_eq!(old(sharing(&[Secp256r1])).err(), refused);
    old(sharing(&[X25519])).unwrap();
    // The defaults were never written into the configuration.
    let config = tls13_client_cfg();
    drop(Connection::client(&config).unwrap());
    let config = narrowed(config.to_builder()).build().unwrap();
    let mut client = Connection::client(&config).unwrap();
    let (_, shares) = offered(&client.pop().unwrap());
    assert_eq!(shares.unwrap(), [Secp384r1]);
}

/// One configuration serves both roles, each with its own defaults, whichever is
/// used first.
#[test]
fn a_shared_configuration_has_the_defaults_of_each_role() {
    use NamedGroup::Secp256r1;
    for client_first in [false, true] {
        let both = auto_server_cfg()
            .to_builder()
            .server_name("tls.example")
            .verify_certificates(false)
            .build()
            .unwrap();
        if client_first {
            drop(Connection::client(&both).unwrap());
        }
        let p256 = tls13_client_builder().key_exchange_groups(&[Secp256r1]);
        let mut client = Connection::client(&p256.build().unwrap()).unwrap();
        let mut server = Connection::server(&both).unwrap();
        assert_eq!(
            server.feed(&client.pop().unwrap()),
            Err(Error::HandshakeFailure)
        );
        let (groups, _) = offered(&Connection::client(&both).unwrap().pop().unwrap());
        assert!(groups.contains(&Secp256r1));
    }
}

/// `ConfigBuilder::key_exchange_groups` on the server is its order of
/// preference, which a retry follows too.
#[test]
fn server_key_exchange_groups_selects_and_retries() {
    use NamedGroup::{Secp256r1, Secp384r1, X25519, X25519MlKem768};
    for (accepted, group, retried) in [
        // Against the default client, which shares the hybrid and P-384.
        (&[Secp384r1, X25519MlKem768][..], Secp384r1, false),
        (&[X25519, X25519MlKem768], X25519, true),
        // Not by default, but it can be had.
        (&[Secp256r1], Secp256r1, true),
    ] {
        let server_cfg = tls13_server_builder().key_exchange_groups(accepted);
        let mut client = Connection::client(&tls13_client_cfg()).unwrap();
        let mut server = Connection::server(&server_cfg.build().unwrap()).unwrap();
        drive_pair(&mut client, &mut server);
        for side in [&client, &server] {
            let info = side.handshake_info().unwrap();
            assert_eq!((info.group, info.retried), (group, retried));
        }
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
        &cfg.engines.client12.get().unwrap().as_ref().unwrap().common,
        &cfg.engines.client13.get().unwrap().as_ref().unwrap().common,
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
        (tls13_client_cfg(), ConfigError::NoUsableGroups),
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
