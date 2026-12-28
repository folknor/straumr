use super::*;

#[test]
fn hybrid_only_groups_exclude_tls12_before_building_engines() {
    use crate::tls::codec::{ClientHello, ExtensionType, extension as ext};
    use ProtocolVersion::{TLSv1_2, TLSv1_3};
    let hybrid = &[NamedGroup::X25519MlKem768];
    let client = || {
        auto_client_cfg()
            .to_builder()
            .policy(|p| p.key_exchange_groups(hybrid))
    };
    assert_eq!(
        client().policy(|p| p.versions(&[TLSv1_2])).build().err(),
        Some(ConfigError::NoUsableGroups)
    );
    assert_eq!(
        client()
            .policy(|p| p.cipher_suites(&[SupportedCipherSuite::EcdheRsaAes128GcmSha256]))
            .build()
            .err(),
        Some(ConfigError::NoUsableGroups)
    );

    let client_cfg = client().build().unwrap();
    let server_cfg = auto_server_cfg()
        .to_builder()
        .policy(|p| p.key_exchange_groups(hybrid))
        .build()
        .unwrap();
    assert_eq!(client_cfg.offer().versions, [TLSv1_3]);
    assert_eq!(server_cfg.versions(), &[TLSv1_3]);
    assert!(server_cfg.cipher_suites().all(|s| s.version() == TLSv1_3));
    assert!(matches!(
        server_cfg.engines.engine,
        translate::ServerEngine::Tls13(_)
    ));
    let mut client = Connection::client(&client_cfg).unwrap();
    let mut server = Connection::server(&server_cfg);
    let flight = client.pop();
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

/// A list of suites for one version turns the other off, for both roles: a client
/// does not offer what it could only fail with, and a server says with the
/// downgrade sentinel what it could have done.
#[test]
fn suites_decide_the_versions_of_both_roles() {
    use crate::tls::codec::{ClientHello, ExtensionType, extension as ext};
    use ProtocolVersion::{TLSv1_2, TLSv1_3};
    const OLD: &[SupportedCipherSuite] = &[SupportedCipherSuite::EcdheEcdsaAes128GcmSha256];
    const NEW: &[SupportedCipherSuite] = &[SupportedCipherSuite::Aes128GcmSha256];
    let (both_client, both_server) = (auto_client_cfg(), auto_server_cfg());
    let limited = |suites| {
        let client = both_client.to_builder();
        client.policy(|p| p.cipher_suites(suites)).build().unwrap()
    };
    let (old_client, new_client) = (limited(OLD), limited(NEW));
    let old_server = both_server.to_builder();
    let old_server = old_server.policy(|p| p.cipher_suites(OLD)).build().unwrap();
    // The last eight bytes of the random, behind the headers and the version.
    let sentinel = |flight: &[u8]| &flight[35..43] == b"DOWNGRD\x01";
    const BOTH: &[u8] = &[4, 3, 4, 3, 3];
    for (client, offer, server, version, marked) in [
        // The server could do more, which this client knows of itself.
        (&old_client, None, &both_server, TLSv1_2, true),
        (&both_client, Some(BOTH), &old_server, TLSv1_2, false),
        (&both_client, Some(BOTH), &both_server, TLSv1_3, false),
        (
            &new_client,
            Some(&[2, 3, 4][..]),
            &both_server,
            TLSv1_3,
            false,
        ),
    ] {
        let mut client = Connection::client(client).unwrap();
        let mut server = Connection::server(server);
        let first = client.pop();
        let hello = ClientHello::decode(&first[9..]).unwrap();
        let versions = ext::find(&hello.extensions, ExtensionType::SUPPORTED_VERSIONS);
        assert_eq!(versions, offer);
        server.feed(&first).unwrap();
        let flight = server.pop();
        assert_eq!(sentinel(&flight), marked);
        client.feed(&flight).unwrap();
        drive_pair(&mut client, &mut server);
        assert_eq!(client.handshake_info().unwrap().version, version);
    }
    let mut client = Connection::client(&new_client).unwrap();
    let mut server = Connection::server(&old_server);
    server.feed(&client.pop()).unwrap_err();
    assert_eq!(
        both_client
            .to_builder()
            .policy(|p| p.cipher_suites(OLD))
            .policy(|p| p.with_groups(&[NamedGroup::X25519MlKem768]))
            .build()
            .err(),
        Some(ConfigError::NoUsableGroups)
    );
}

/// A version-spanning (auto) server negotiates TLS 1.3 with a 1.3 client.
#[test]
fn auto_server_completes_with_tls13_client() {
    let mut client = Connection::client(&tls13_client_cfg()).unwrap();
    let mut server = Connection::server(&auto_server_cfg());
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
    let mut server = Connection::server(&auto_server_cfg());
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

/// A server pinned to TLS 1.3 (`min == max == 1.3`) still refuses a
/// 1.2-only client - the auto path must not weaken the 1.3-only opt-out.
#[test]
fn pinned_tls13_server_rejects_tls12_client() {
    let mut client = Connection::client(&tls12_client_cfg()).unwrap();
    let mut server = Connection::server(&tls13_server_cfg());
    drop(client.drive());
    let ch = client.pop();
    assert!(!ch.is_empty());
    // The pinned 1.3 engine cannot negotiate the 1.2-only ClientHello: it
    // rejects with protocol_version rather than silently downgrading. The suites have
    // nothing in common either, but that is only a consequence.
    assert_eq!(
        server.feed(&ch),
        Err(crate::tls::VersionFault::NoTls13Offered.into())
    );
}

/// The auto detector must not resolve on a partial ClientHello: feeding the
/// 1.2 client's opening flight one byte at a time stays unresolved (no
/// version, still handshaking) until the full ClientHello arrives, then the
/// handshake completes normally.
#[test]
fn auto_server_resolves_on_fragmented_client_hello() {
    let mut client = Connection::client(&tls12_client_cfg()).unwrap();
    let mut server = Connection::server(&auto_server_cfg());
    drop(client.drive());
    let ch = client.pop();
    assert!(ch.len() > 8);
    // Feed all but the last byte one at a time: must never resolve early.
    for b in &ch[..ch.len() - 1] {
        server.feed(core::slice::from_ref(b)).unwrap();
        assert!(!server.is_handshake_complete());
        assert_eq!(server.negotiated_version(), None);
        assert!(server.pop().is_empty());
    }
    // The final byte completes the ClientHello and resolves to TLS 1.2.
    server.feed(&ch[ch.len() - 1..]).unwrap();
    assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
    drive_pair(&mut client, &mut server);
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
}

/// RFC 8446 §5.1: a zero-length handshake fragment is a
/// protocol violation; the deferred server refuses it instead of
/// spending parse budget on records that never advance the message.
#[test]
fn auto_server_rejects_zero_length_handshake_fragment() {
    let mut client = Connection::client(&tls13_client_cfg()).unwrap();
    let mut server = Connection::server(&auto_server_cfg());
    drop(client.drive());
    let ch = client.pop();
    let mut wire = alloc::vec![22u8, 0x03, 0x01, 0x00, 0x00];
    wire.extend_from_slice(&ch);
    assert_eq!(
        server.feed(&wire),
        Err(crate::tls::RecordRule::EmptyHandshake.into())
    );
    assert_eq!(server.negotiated_version(), None);
}

/// A version-spanning (auto) client negotiates TLS 1.3 with a 1.3 server.
#[test]
fn auto_client_completes_with_tls13_server() {
    let mut client = Connection::client(&auto_client_cfg()).unwrap();
    let mut server = Connection::server(&tls13_server_cfg());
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
    let mut server = Connection::server(&tls12_server_cfg());
    drive_pair(&mut client, &mut server);
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
    assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
    assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
    assert_eq!(
        client.negotiated_cipher_suite(),
        server.negotiated_cipher_suite()
    );
}

/// Auto client ↔ auto server: both default configs interoperate, and 1.3 is
/// preferred (the server picks the 1.3 engine for the hybrid ClientHello).
#[test]
fn auto_client_auto_server_prefers_tls13() {
    let mut client = Connection::client(&auto_client_cfg()).unwrap();
    let mut server = Connection::server(&auto_server_cfg());
    drive_pair(&mut client, &mut server);
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
    assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
}

/// A client pinned to TLS 1.3 (`min == max == 1.3`) cannot complete with a
/// 1.2-only server - it offers no 1.2 suites, so there's no overlap.
#[test]
fn pinned_tls13_client_rejects_tls12_server() {
    let mut client = Connection::client(&tls13_client_cfg()).unwrap();
    let mut server = Connection::server(&tls12_server_cfg());
    // The pure-1.3 ClientHello offers no 1.2 suite, so the 1.2-only server
    // (or the client, on the server's alert) MUST error out - they cannot
    // negotiate. Drive a bounded loop and require that a feed fails.
    let mut errored = false;
    for _ in 0..16 {
        drop(client.drive());
        let c = client.pop();
        if !c.is_empty() && server.feed(&c).is_err() {
            errored = true;
            break;
        }
        let s = server.pop();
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
    let mut server = Connection::server(&auto_server_cfg());
    let mut stripped = Connection::client(&tls12_client_cfg()).unwrap();
    drop(stripped.drive());
    let ch12 = stripped.pop();
    server.feed(&ch12).unwrap();
    let sh_flight = server.pop();
    assert!(!sh_flight.is_empty());

    // A real auto client (which offered 1.3) must treat the sentinel-bearing
    // 1.2 ServerHello as a downgrade attack and abort.
    let mut client = Connection::client(&auto_client_cfg()).unwrap();
    drop(client.pop()); // drain our ClientHello
    assert_eq!(
        client.feed(&sh_flight),
        Err(crate::tls::ProtocolFault::DowngradeSentinel.into())
    );
}
