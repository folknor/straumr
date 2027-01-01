use super::*;
use crate::test_dates::validity;

/// The suites of a policy used to be inert on the server, which then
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
            .policy(|p| p.cipher_suites(server_list))
            .build()
            .unwrap();
        let client_cfg = tls13_client_builder()
            .policy(|p| p.cipher_suites(client_list))
            .build()
            .unwrap();
        let mut server = Connection::server(&server_cfg);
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
        .policy(|p| p.cipher_suites(&[AES_256]))
        .build()
        .unwrap();
    let client_cfg = tls13_client_builder()
        .policy(|p| p.cipher_suites(&[AES_128]))
        .build()
        .unwrap();
    let mut server = Connection::server(&server_cfg);
    let mut client = Connection::client(&client_cfg).unwrap();
    let ch = client.pop();
    assert_eq!(
        server.feed(&ch),
        Err(Error::NothingInCommon(Mismatch::CipherSuite))
    );

    // A list naming nothing the engine implements fails at `build`.
    assert_eq!(
        tls13_server_builder()
            .policy(|p| p.cipher_suites(&[SupportedCipherSuite::EcdheRsaAes128GcmSha256]))
            .build()
            .err(),
        Some(ConfigError::NoUsableCipherSuites)
    );
}

/// What cannot be put into a hello fails before there is one. The most that is accepted can be
/// sent with the longest name, the widest share offer and a maximum retry cookie.
#[test]
fn a_hello_has_room_for_every_accepted_alpn_list() {
    let name =
        "a".repeat(63) + "." + &"b".repeat(63) + "." + &"c".repeat(63) + "." + &"d".repeat(61);
    use crate::tls::limits::{MAX_ALPN_BYTES, MAX_CLIENT_HELLO, MAX_HRR_COOKIE_LEN};
    let most = MAX_ALPN_BYTES;
    let names = |mut bytes: usize| {
        let mut names = Vec::new();
        while bytes > 0 {
            // A one-byte tail has no room for a nonempty name and its length.
            let take = if bytes == 257 { 255 } else { bytes.min(256) };
            names.push(alloc::vec![b'a'; take - 1]);
            bytes -= take;
        }
        names
    };
    let full = names(most);
    for versions in [
        &[ProtocolVersion::TLSv1_2][..],
        &[ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3],
        &[ProtocolVersion::TLSv1_3],
    ] {
        let build = |protocols: Vec<Vec<u8>>| {
            ClientConfig::builder(
                ClientPolicy::public().versions(versions),
                Trust::dangerously_accept_invalid_certificates(),
            )
            .server_name(name.as_str())
            .alpn(protocols)
            .build()
        };
        let config = build(full.clone()).unwrap();
        let hello = Connection::client(&config).unwrap().pop();
        assert!(hello.len() > most);
        if versions.contains(&ProtocolVersion::TLSv1_3) {
            use crate::tls::codec::{self, ClientHello, ExtensionType, extension};
            let config = ClientConfig::builder(
                ClientPolicy::public()
                    .versions(versions)
                    .with_groups(&NamedGroup::ALL),
                Trust::dangerously_accept_invalid_certificates(),
            )
            .server_name(name.as_str())
            .alpn(full.clone())
            .build()
            .unwrap();
            let mut client = Connection::client(&config).unwrap();
            // The limit covers the extension body, including its u16 length.
            let cookie = alloc::vec![7; MAX_HRR_COOKIE_LEN.max() - 2];
            let retry = retry_with_cookie(&cookie);
            client.pop();
            client.feed(&retry).unwrap();
            let second = client.pop();
            let mut wire = second.as_slice();
            let mut handshake = Vec::new();
            while !wire.is_empty() {
                let record = codec::read_record(wire).unwrap().unwrap();
                assert_eq!(record.content_type, crate::tls::ContentType::Handshake);
                handshake.extend_from_slice(record.fragment);
                wire = &wire[record.len..];
            }
            let (kind, body) = codec::read_handshake(&handshake).unwrap();
            assert_eq!(kind, crate::tls::HandshakeMessage::ClientHello);
            assert!(body.len() <= MAX_CLIENT_HELLO.max());
            let hello = ClientHello::decode(body).unwrap();
            let get = |ty| extension::find(&hello.extensions, ty).unwrap();
            assert_eq!(&get(ExtensionType::COOKIE)[2..], cookie.as_slice());
            let shares = extension::parse_client_key_shares(get(ExtensionType::KEY_SHARE)).unwrap();
            assert_eq!(shares.len(), config.offer().first_shares.len());
            assert_eq!(get(ExtensionType::ALPN).len(), most + 2);
        }
        let over = names(most + 1);
        assert_eq!(
            build(over.clone()).err(),
            Some(ConfigError::AlpnOffer {
                size: most + 1,
                maximum: most
            })
        );
        // A server names one of them at a time.
        tls13_server_builder().alpn(over).build().unwrap();
        for protocols in [alloc::vec![alloc::vec![b'a'; 256]], alloc::vec![Vec::new()]] {
            let expected = Some(ConfigError::AlpnName {
                index: 1,
                length: protocols[0].len(),
            });
            let mut protocols = protocols;
            protocols.insert(0, b"one".to_vec());
            assert_eq!(build(protocols.clone()).err(), expected);
            let server = tls13_server_builder().alpn(protocols).build();
            assert_eq!(server.err(), expected);
        }
    }
}

/// A listener with other protocols. It answers by its own list on every way that a server takes
/// to its engine, also after a retry, and the configuration it is from by the one that it had.
#[test]
fn a_configuration_can_be_shared_under_another_alpn_list() {
    use ProtocolVersion::{TLSv1_2, TLSv1_3};
    // None of them is skipped in TLS 1.2.
    let list =
        |names: &[&str]| -> Vec<Vec<u8>> { names.iter().map(|n| n.as_bytes().to_vec()).collect() };
    let (first, second) = (list(&["one", "two"]), list(&["two", "one"]));
    let retrying = tls13_server_builder().policy(|p| p.with_groups(&[NamedGroup::Secp256r1]));
    for (server, versions, retried) in [
        (tls13_server_cfg(), &[TLSv1_3][..], false),
        (retrying.build().unwrap(), &[TLSv1_3], true),
        (tls12_server_cfg(), &[TLSv1_2], false),
        (auto_server_cfg(), &[TLSv1_2, TLSv1_3], false),
    ] {
        let server = server.with_alpn(first.clone()).unwrap();
        let other = server.with_alpn(second.clone()).unwrap();
        let none = other.with_alpn(Vec::new()).unwrap();
        assert!(Arc::ptr_eq(&server.engines, &other.engines));
        assert!(Arc::ptr_eq(&server.settings, &other.settings));
        for &version in versions {
            let client = ClientConfig::builder(
                ClientPolicy::public().versions(&[version]),
                Trust::dangerously_accept_invalid_certificates(),
            );
            let client = client
                .alpn(list(&["one", "two"]))
                .build()
                .unwrap()
                .unnamed()
                .unwrap();
            for (config, chosen) in [
                (&server, Some(&b"one"[..])),
                (&other, Some(b"two")),
                (&none, None),
                (&server, Some(b"one")),
            ] {
                let mut client = Connection::client(&client).unwrap();
                let mut server = Connection::server(config);
                drive_pair(&mut client, &mut server);
                assert_eq!(server.hello_retry_request_used(), retried);
                assert_eq!(client.alpn_selected(), chosen, "{version:?}");
                assert_eq!(server.alpn_selected(), chosen, "{version:?}");
            }
        }
        // What is made of it later keeps the list.
        let identity = other.identity().clone();
        let renewed = other.to_builder().identity(identity).build().unwrap();
        assert_eq!(renewed.alpn_protocols(), second);
        assert_eq!(server.alpn_protocols(), first);
        for bad in [Vec::new(), alloc::vec![b'a'; 256]] {
            let length = bad.len();
            let refused = server.with_alpn(alloc::vec![bad]).err();
            assert_eq!(
                refused,
                Some(crate::tls::InvalidAlpnName { index: 0, length })
            );
        }
    }
}

/// Nobody is asked for another share who would be refused for the protocol all the same.
#[test]
fn a_client_without_a_common_protocol_is_refused_before_a_retry() {
    let retrying = tls13_server_builder().policy(|p| p.with_groups(&[NamedGroup::Secp256r1]));
    let server = retrying.alpn(alloc::vec![b"one".to_vec()]).build().unwrap();
    let server = server.with_alpn(alloc::vec![b"two".to_vec()]).unwrap();
    let client = tls13_client_builder().alpn(alloc::vec![b"one".to_vec()]);
    let mut client = Connection::client(&client.build().unwrap()).unwrap();
    let mut server = Connection::server(&server);
    let refused = server.feed(&client.pop());
    assert_eq!(refused, Err(Error::NoApplicationProtocol));
    assert!(!server.hello_retry_request_used());
    let told = client.feed(&server.pop()).unwrap_err();
    let alert = Some(crate::tls::AlertDescription::NoApplicationProtocol);
    assert_eq!(told.peer_alert(), alert);
}

/// The negotiated-parameter accessors on a plain TLS 1.3 handshake.
#[test]
fn negotiated_parameters_of_a_fresh_handshake() {
    use crate::tls::NamedGroup;
    let client_cfg = tls13_client_cfg();
    let server_cfg = tls13_server_cfg();
    let mut client = Connection::client(&client_cfg).unwrap();
    let mut server = Connection::server(&server_cfg);
    drive_pair(&mut client, &mut server);
    for c in [&client, &server] {
        assert_eq!(c.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
        // The client shares X25519MLKEM768 and the server prefers it.
        assert_eq!(c.negotiated_group(), Some(NamedGroup::X25519MlKem768));
        assert!(!c.hello_retry_request_used());
        let info = c.handshake_info().unwrap();
        assert_eq!(info.version(), ProtocolVersion::TLSv1_3);
        assert_eq!(info.cipher_suite(), c.negotiated_cipher_suite().unwrap());
        assert_eq!(info.group(), NamedGroup::X25519MlKem768);
        assert!(!info.retried());
        assert_eq!(info.peer_signature_scheme(), c.peer_signature_scheme());
        assert!(!c.record_size_limit_negotiated());
        assert_eq!((c.sent_key_updates(), c.peer_key_updates()), (0, 0));
    }
    assert!(
        client
            .peer_ocsp_response(crate::tls::OcspIndex(0))
            .is_none()
    );
    // Only the server signed.
    assert_eq!(
        client.handshake_info().unwrap().peer_signature_scheme(),
        Some(SignatureScheme::ECDSA_SECP256R1_SHA256)
    );
    assert_eq!(
        server.handshake_info().unwrap().peer_signature_scheme(),
        None
    );
}

/// Nothing is reported while the handshake can still fail, though the group is
/// settled by then.
#[test]
fn handshake_info_waits_for_the_end() {
    let mut client = Connection::client(&tls13_client_cfg()).unwrap();
    let mut server = Connection::server(&tls13_server_cfg());
    assert_eq!(client.handshake_info(), None);
    server.feed(&client.pop()).unwrap();
    assert!(server.negotiated_group().is_some());
    assert_eq!(server.handshake_info(), None);
    client.feed(&server.pop()).unwrap();
    assert!(client.handshake_info().is_some());
    server.feed(&client.pop()).unwrap();
    assert!(server.handshake_info().is_some());
}

/// The groups in `supported_groups` and in `key_share` of a ClientHello record.
fn offered(record: &[u8]) -> (Vec<NamedGroup>, Option<Vec<NamedGroup>>) {
    use crate::tls::HandshakeMessage;
    use crate::tls::codec::{ClientHello, ExtensionType, extension as ext};
    let public = |g| NamedGroup::from_wire(g).unwrap();
    let hello = ClientHello::decode(&record[9..]).unwrap();
    let groups = ext::find(&hello.extensions, ExtensionType::SUPPORTED_GROUPS).unwrap();
    let shares = ext::find(&hello.extensions, ExtensionType::KEY_SHARE).map(|body| {
        let shares = ext::parse_client_key_shares(body).unwrap();
        shares.into_iter().map(|(g, _)| public(g)).collect()
    });
    let groups = ext::parse_supported_groups(groups, HandshakeMessage::ClientHello).unwrap();
    (groups.into_iter().map(public).collect(), shares)
}

/// What a client puts on the wire by default, in each range of versions. The
/// hello for both has one list, which serves both.
#[test]
fn default_hellos_have_exactly_these_groups_and_shares() {
    use NamedGroup::{Secp256r1, Secp384r1, X25519, X25519MlKem768};
    let first =
        |config: &crate::tls::ClientTarget| offered(&Connection::client(config).unwrap().pop());
    let all = alloc::vec![
        X25519MlKem768,
        NamedGroup::Secp384r1MlKem1024,
        Secp384r1,
        X25519,
        Secp256r1
    ];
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
        let mut server = Connection::server(&server);
        drive_pair(&mut client, &mut server);
        for side in [&client, &server] {
            let info = side.handshake_info().unwrap();
            assert_eq!((info.group(), info.retried()), (group, false));
        }
    }
    let offering = |groups: &[NamedGroup]| {
        let config = tls12_client_cfg()
            .to_builder()
            .policy(|p| p.with_groups(groups));
        Connection::client(&config.build().unwrap()).unwrap()
    };
    // The server's order counts, not the client's.
    let mut client = offering(&[Secp256r1, X25519, Secp384r1]);
    let mut server = Connection::server(&tls12_server_cfg());
    drive_pair(&mut client, &mut server);
    assert_eq!(client.negotiated_group(), Some(Secp384r1));
    let mut client = offering(&[Secp256r1]);
    let mut server = Connection::server(&tls12_server_cfg());
    assert_eq!(
        pair::run(&mut client, &mut server)
            .refused_by(End::Server, AlertDescription::HandshakeFailure),
        Error::NothingInCommon(Mismatch::Group)
    );
}

/// The groups of a policy are the offer, in their
/// order, and decide the shares with it. An empty list fails closed.
#[test]
fn key_exchange_groups_restricts_the_client_offer() {
    use NamedGroup::{Secp256r1, Secp384r1, X25519};
    let offering = |groups: &[NamedGroup]| tls13_client_builder().policy(|p| p.with_groups(groups));
    for (groups, shares) in [
        (&[X25519, Secp384r1][..], &[Secp384r1][..]),
        (&[X25519, Secp256r1], &[X25519]),
        (&[Secp256r1], &[Secp256r1]),
    ] {
        let mut client = Connection::client(&offering(groups).build().unwrap()).unwrap();
        let hello = client.pop();
        assert_eq!(offered(&hello), (groups.to_vec(), Some(shares.to_vec())));
    }
    assert_eq!(
        offering(&[]).build().err(),
        Some(ConfigError::NoUsableGroups)
    );
}

/// The groups of a server are its order of
/// preference, which a retry follows too.
#[test]
fn server_key_exchange_groups_selects_and_retries() {
    use NamedGroup::{Secp256r1, Secp384r1, X25519, X25519MlKem768};
    for (accepted, group, retried) in [
        // Against the default client, which shares the hybrid and P-384.
        (&[Secp384r1, X25519MlKem768][..], Secp384r1, false),
        (&[X25519, X25519MlKem768], X25519, true),
        // In no profile. The engine could.
        (&[Secp256r1], Secp256r1, true),
    ] {
        let server_cfg = tls13_server_builder().policy(|p| p.with_groups(accepted));
        let mut client = Connection::client(&tls13_client_cfg()).unwrap();
        let mut server = Connection::server(&server_cfg.build().unwrap());
        drive_pair(&mut client, &mut server);
        for side in [&client, &server] {
            let info = side.handshake_info().unwrap();
            assert_eq!((info.group(), info.retried()), (group, retried));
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
        ClientConfig::builder(
            ClientPolicy::public(),
            Trust::dangerously_accept_invalid_certificates(),
        )
        .policy(|p| p.versions(&[max]))
        .server_name("example.test")
        .policy(|p| p.cipher_suites(suites))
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
    let cfg = ClientConfig::builder(
        ClientPolicy::public(),
        Trust::dangerously_accept_invalid_certificates(),
    )
    .policy(|p| p.versions(&[ProtocolVersion::TLSv1_3]))
    .server_name("example.test")
    .build()
    .unwrap();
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
    let mut rng = straumr_test_crypto::drbg(b"suite-none", b"nonce");
    let key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let validity = validity();
    let cert = Certificate::fixture_self_hosts(
        &CertSigner::Ecdsa(&key),
        &DistinguishedName::common_name("suite.example"),
        &validity,
        1,
        crate::x509::DeclaredRole::EndEntity,
        &["suite.example"],
    )
    .unwrap();

    // TLS 1.3 client (cipher selected from ServerHello - None
    // before any bytes flow in).
    let cfg = ClientConfig::builder(ClientPolicy::public(), Trust::in_a_stranger())
        .server_name("suite.example")
        .build()
        .unwrap();
    let client = Connection::client(&cfg).unwrap();
    assert!(client.negotiated_cipher_suite().is_none());
    assert!(client.negotiated_cipher_suite_name().is_none());

    // TLS 1.3 server (cipher selected during ClientHello dispatch).
    let cfg = ServerConfig::builder(
        ServerPolicy::public(),
        Identity::new(
            alloc::vec![cert.to_der().to_vec()],
            crate::tls::SigningKey::Ecdsa(key),
        )
        .unwrap(),
    )
    .build()
    .unwrap();
    let server = Connection::server(&cfg);
    assert!(server.negotiated_cipher_suite().is_none());
}

/// Everything is worked out when the configuration is built, and once.
#[test]
fn connections_share_what_their_configuration_worked_out() {
    use crate::tls::config::compile::ServerEngine;
    use alloc::sync::Arc;

    let client = auto_client_cfg();
    let named = client.with_server_name(crate::tls::ReferenceName::parse("b.example").unwrap());
    assert!(Arc::ptr_eq(&named.engines, &client.engines));
    assert!(Arc::ptr_eq(&client.clone().engines, &client.engines));
    let changed = client.to_builder().build().unwrap();
    assert!(!Arc::ptr_eq(&changed.engines, &client.engines));

    let server = auto_server_cfg();
    let ServerEngine::Both { tls13, tls12 } = &server.engines.engine else {
        panic!("one version")
    };
    for common in [&tls13.common, &tls12.common] {
        assert!(Arc::ptr_eq(common, &server.engines.common));
    }
}

#[test]
fn both_offered_negotiates() {
    run(
        &[
            CipherSuite::AES_128_GCM_SHA256,
            CipherSuite::AES_256_GCM_SHA384,
        ],
        &[GroupCode::X25519, GroupCode::SECP256R1],
    );
}

#[test]
fn alpn_negotiates_h2() {
    let (client, server) = connected_with(
        V13,
        |c| c.alpn(names(&[b"http/1.1", b"h2"])),
        |s| s.alpn(names(&[b"h2", b"http/1.1"])),
    );
    assert_eq!(client.alpn_selected(), Some(&b"h2"[..]));
    assert_eq!(server.alpn_selected(), Some(&b"h2"[..]));
}

/// ALPN: no overlap → server aborts with `no_application_protocol`.
#[test]
fn alpn_no_overlap_rejected() {
    let (mut client, mut server) = ends_with(
        V13,
        |c| c.alpn(names(&[b"http/1.1"])),
        |s| s.alpn(names(&[b"h3"])),
    );
    assert_eq!(
        pair::run(&mut client, &mut server)
            .refused_by(End::Server, AlertDescription::NoApplicationProtocol),
        Error::NoApplicationProtocol
    );
}

const AES: CipherSuite = CipherSuite::AES_128_GCM_SHA256;

/// A client of TLS 1.3 that has said hello, with one suite and a share for one group.
fn offering_one(group: GroupCode) -> Peer {
    let client = client_of(V13, RootCertStore::new()).offering(&[AES], &[group]);
    let mut client = Peer::client(client);
    client.pop();
    client
}

/// A ServerHello that selects TLS 1.3 with a `key_share` for `group`.
fn hello_with(suite: CipherSuite, group: GroupCode, key: &[u8]) -> Vec<u8> {
    let random = crate::tls::codec::ServerRandom([0x44; 32]);
    hello13(random, suite, alloc::vec![server_share(group, key)])
}

/// Duplicate extensions in a ServerHello are rejected per RFC 8446 §4.2
/// with `illegal_parameter`: here there are two `supported_versions` blocks.
#[test]
fn rejects_duplicate_extensions_in_server_hello() {
    let mut client = offering_one(GroupCode::X25519);
    let mut hello = server_hello(&hello_with(AES, GroupCode::X25519, &[0; 32]));
    hello.extensions.insert(0, hello.extensions[0].clone());
    let twice = ProtocolFault::Extension(
        Message::ServerHello,
        ExtensionType::SUPPORTED_VERSIONS,
        ExtensionRule::Twice,
    );
    assert_eq!(client.feed(&said(&hello.encode())), Err(twice.into()));
}

/// RFC 8446 §4.1.3: a ServerHello selecting a cipher_suite the client did
/// NOT offer MUST be aborted with `illegal_parameter`. The
/// key_share names the offered group, so the cipher_suite is the only
/// un-offered parameter.
#[test]
fn rejects_unoffered_cipher_suite_in_server_hello() {
    let mut client = offering_one(GroupCode::X25519);
    let hello = hello_with(CipherSuite::AES_256_GCM_SHA384, GroupCode::X25519, &[0; 32]);
    assert_eq!(
        client.feed(&hello),
        Err(ProtocolFault::UnofferedSuite(Message::ServerHello).into())
    );
}

/// RFC 8446 §4.1.3: a ServerHello whose key_share names a group the client
/// did NOT offer MUST be aborted with `illegal_parameter`. The cipher_suite
/// is offered, so the key_share group is the only un-offered parameter.
#[test]
fn rejects_unoffered_key_share_group_in_server_hello() {
    let mut client = offering_one(GroupCode::X25519);
    // The group is rejected before
    // the public key is ever used, so a placeholder body suffices.
    let hello = hello_with(AES, GroupCode::SECP256R1, &[0; 65]);
    assert_eq!(
        client.feed(&hello),
        Err(ProtocolFault::UnsharedGroup.into())
    );
}

/// RFC 8446 §4.2.8: without a HelloRetryRequest the server must select
/// one of the `KeyShareEntry` values the client actually sent. The
/// default client lists P-256 and X25519 in `supported_groups` but ships no
/// share for them; a ServerHello answering with either is
/// `illegal_parameter`, however good its key, and no key agreement runs.
/// (Reached through an HRR they are fine - see
/// `the_default_client_answers_a_retry_for_every_group_it_did_not_share`.)
#[test]
fn rejects_server_hello_key_share_for_a_group_without_a_client_share() {
    use straumr_crypto::ec::{EcdhPrivateKey, P256, X25519PrivateKey};
    let mut rng = straumr_test_crypto::drbg(b"no-share-group", b"nonce");
    let p256 = EcdhPrivateKey::<P256>::try_generate(&mut rng).unwrap();
    let x25519 = X25519PrivateKey::try_generate(&mut rng).unwrap();
    for (group, key) in [
        (GroupCode::SECP256R1, p256.public_key().to_sec1()),
        (GroupCode::X25519, x25519.public_key().as_bytes().to_vec()),
    ] {
        let (mut client, _) = ends(V13);
        client.pop();
        assert_eq!(
            client.feed(&hello_with(AES, group, &key)),
            Err(ProtocolFault::UnsharedGroup.into())
        );
        assert_eq!(client.negotiated_group(), None);
    }
}

/// After a retry for one group only that one will do, though the first hello had a
/// share for another. After one with only a cookie, only the groups shared then.
#[test]
fn the_server_hello_after_a_retry_keeps_to_the_shares() {
    use straumr_crypto::ec::{EcdhPrivateKey, P384, X25519PrivateKey};
    const P: GroupCode = GroupCode::SECP384R1;
    const X: GroupCode = GroupCode::X25519;
    let mut rng = straumr_test_crypto::drbg(b"after-retry", b"nonce");
    let p384 = EcdhPrivateKey::<P384>::try_generate(&mut rng).unwrap();
    let p384 = p384.public_key().to_sec1();
    let x25519 = X25519PrivateKey::try_generate(&mut rng).unwrap();
    let x25519 = x25519.public_key().as_bytes().to_vec();
    let asked = retry_for(AES, X);
    let cookie = retry_with_cookie(b"cookie");
    // The default client shares P-384 and not X25519.
    for (retry, group, key, accepted) in [
        (&asked, X, &x25519, true),
        (&asked, P, &p384, false),
        (&cookie, P, &p384, true),
        (&cookie, X, &x25519, false),
    ] {
        let (mut client, _) = ends(V13);
        client.pop();
        client.feed(retry).unwrap();
        client.pop();
        let result = client.feed(&hello_with(AES, group, key));
        if accepted {
            assert_eq!(result, Ok(()));
            assert!(!client.ended());
            // It has the keys by then.
            client.enter_handshake();
        } else {
            assert_eq!(result, Err(ProtocolFault::UnsharedGroup.into()));
            assert_eq!(client.negotiated_group(), None);
        }
    }
}

/// The vector is well framed but the selected group requires another length
/// (RFC 10024 §4.2). Neither role may report a framing error.
#[test]
fn hybrid_share_lengths_are_illegal_parameters() {
    let length = |message| Err(ProtocolFault::KeyShare(message, KeyShareRule::Length).into());
    for (group, client_len, server_len) in [
        (GroupCode::X25519MLKEM768, 1216usize, 1120usize),
        (GroupCode::SECP384R1MLKEM1024, 1665, 1665),
    ] {
        for delta in [-1, 1] {
            let client = client_of(V13, RootCertStore::new()).offering(&[AES], &[group]);
            let mut client = Peer::client(client);
            let wire = rewrite_shares(&client.pop(), |shares| {
                assert_eq!(shares[0].1.len(), client_len);
                let len = client_len.checked_add_signed(delta).unwrap();
                shares[0].1.resize(len, 0);
            });
            let mut server = Peer::server(rsa_server(V13).0);
            assert_eq!(server.feed(&wire), length(Message::ClientHello));
            let key = alloc::vec![1; server_len.checked_add_signed(delta).unwrap()];
            assert_eq!(
                client.feed(&hello_with(AES, group, &key)),
                length(Message::ServerHello)
            );
        }
    }
}

/// RFC 8446 §4.2.8.2: a hostile `key_share` for a NIST curve aborts the
/// handshake with `illegal_parameter` on whichever side receives it - the
/// server on a tampered ClientHello share, the client on a tampered
/// ServerHello share - never with a panic or a `decode_error`. The tampering
/// flips one byte of the ECDH point (off the curve), truncates the
/// share, or zeroes it (no `0x04` tag).
#[test]
fn hostile_shares_for_the_nist_groups_are_illegal_parameters() {
    type Tamper = fn(&mut Vec<u8>);
    let tamperings: [(Tamper, KeyShareRule); 4] = [
        (|share| share[40] ^= 1, KeyShareRule::Point),
        (
            |share| share.truncate(share.len() - 1),
            KeyShareRule::Length,
        ),
        (|share| share.fill(0), KeyShareRule::Form),
        // Neither the length nor the form. The length is told.
        (
            |share| {
                share.fill(0);
                share.push(0);
            },
            KeyShareRule::Length,
        ),
    ];
    for group in [GroupCode::SECP256R1, GroupCode::SECP384R1] {
        for (tamper, rule) in tamperings {
            let client = client_of(V13, RootCertStore::new()).offering(&[AES], &[group]);
            let mut client = Peer::client(client);
            let mut share = Vec::new();
            let hello = rewrite_shares(&client.pop(), |shares| {
                assert_eq!((shares.len(), shares[0].0), (1, group));
                tamper(&mut shares[0].1);
                share.clone_from(&shares[0].1);
            });
            let mut server = Peer::server(rsa_server(V13).0);
            let expected = ProtocolFault::KeyShare(Message::ClientHello, rule);
            let heard = server.feed(&hello);
            assert_eq!(heard, Err(expected.into()), "{group:?}: server");

            // A ServerHello whose share is a tampered copy
            // of the client's own (right group, wrong contents).
            let expected = ProtocolFault::KeyShare(Message::ServerHello, rule);
            let heard = client.feed(&hello_with(AES, group, &share));
            assert_eq!(heard, Err(expected.into()), "{group:?}: client");
        }
    }
}

/// The client offers the suites of its policy and no others, so the server
/// negotiates the one that is left instead of its top default.
#[test]
fn tls12_cipher_suite_restriction_is_honoured() {
    // The server's default top pick would be
    // AES-128-GCM, so seeing 0xC030 proves the restriction took effect.
    let only = SupportedCipherSuite::EcdheRsaAes256GcmSha384;
    let (client, _) = connected(V12);
    assert_ne!(client.negotiated_cipher_suite(), Some(only));
    let (client, _) = connected_with(V12, |c| c.policy(|p| p.cipher_suites(&[only])), |s| s);
    assert_eq!(client.negotiated_cipher_suite(), Some(only));
}

/// A client offering only an unknown cipher suite is rejected with
/// `NothingInCommon`.
#[test]
fn tls12_rejects_client_with_no_overlap_suite() {
    // The client offers TLS 1.2 suites, but they're all in the ECDSA half
    // (no RSA match for an RSA-keyed server). The server picks none →
    // NothingInCommon.
    let ecdsa = [
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    ];
    let (mut client, mut server) = ends(V12);
    let hello = rewrite_hello(&client.pop(), |hello| hello.cipher_suites = ecdsa.to_vec());
    assert_eq!(
        server.feed(&hello),
        Err(Error::NothingInCommon(Mismatch::CipherSuite))
    );
}

/// RFC 8446 §4.1.2: a TLS 1.3 ClientHello's
/// `legacy_compression_methods` MUST be exactly `[0]`; the server MUST
/// abort with `illegal_parameter` otherwise. The list was decoded and
/// discarded.
#[test]
fn tls13_server_rejects_non_null_compression_methods() {
    let (mut client, mut server) = ends(V13);
    let hello = client.pop();
    assert_eq!(hello[5 + 38], 0, "this client offers an empty session id");
    let hello = ClientHello::replace_compression(&hello[5..], &[0, 1]);
    assert_eq!(
        server.feed(&said(&hello)),
        Err(ProtocolFault::CompressionMethods.into())
    );
}
