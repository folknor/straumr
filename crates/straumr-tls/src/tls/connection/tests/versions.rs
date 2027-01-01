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
    assert_eq!(client_cfg.offer().versions(), [TLSv1_3]);
    assert_eq!(server_cfg.versions(), &[TLSv1_3]);
    assert!(server_cfg.cipher_suites().all(|s| s.version() == TLSv1_3));
    assert!(matches!(
        server_cfg.engines.engine,
        crate::tls::config::compile::ServerEngine::Tls13(_)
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
        assert_eq!(client.handshake_info().unwrap().version(), version);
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

/// The same client completes with a TLS 1.2-only server using its original hello.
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
/// 1.2-only server, which finds no TLS 1.2 among the versions it offers.
#[test]
fn pinned_tls13_client_rejects_tls12_server() {
    let mut client = Connection::client(&tls13_client_cfg()).unwrap();
    let mut server = Connection::server(&tls12_server_cfg());
    let error = pair::run(&mut client, &mut server)
        .refused_by(End::Server, AlertDescription::ProtocolVersion);
    assert_eq!(error, crate::tls::VersionFault::NoTls12Offered.into());
    assert!(!client.is_handshake_complete() && !server.is_handshake_complete());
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

/// A TLS-1.3-capable deployment that negotiates TLS 1.2 MUST overwrite the last 8 bytes of
/// `server_random` with the RFC 8446 §4.1.3 downgrade sentinel.
#[test]
fn tls12_server_writes_downgrade_sentinel() {
    let (der, key) = rsa_identity();
    let identity = Identity::new(alloc::vec![der], key).unwrap();
    let server_config = ServerConfig::builder(ServerPolicy::public(), identity);
    let mut server = Peer::server(server_config);

    // The client knows TLS 1.2 alone, as far as the server can tell.
    let ch = ClientHello {
        legacy_version: ProtocolVersion::TLSv1_2.into(),
        random: crate::tls::codec::ClientRandom([7; 32]),
        session_id: Default::default(),
        cipher_suites: alloc::vec![CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        extensions: alloc::vec![
            ext::server_name(LOOPBACK),
            ext::signature_algorithms(),
            ext::supported_groups_list(&[GroupCode::SECP384R1]),
            ext::ec_point_formats(),
            ext::extended_master_secret_empty(),
            ext::renegotiation_info_empty(),
        ],
    }
    .encode();
    let rec = record(ContentType::Handshake, &ch);
    server.feed(&rec).unwrap();

    // Parse the first emitted record - it should be the SH. Its body's
    // `random` last 8 bytes must equal `DOWNGRD\x01`.
    let out = server.pop();
    let parsed = read_record(&out).unwrap().unwrap();
    let (ty, body) = read_handshake(parsed.fragment).unwrap();
    assert_eq!(ty, Message::ServerHello);
    let sh = ServerHello::decode(body).unwrap();
    assert_eq!(
        &sh.random.0[24..],
        &[0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01],
        "server must embed the RFC 8446 §4.1.3 downgrade sentinel",
    );
}

/// RFC 5746 §3.6: a client that signals secure renegotiation with the
/// `TLS_EMPTY_RENEGOTIATION_INFO_SCSV` pseudo-suite alone - no
/// `renegotiation_info` extension, as OpenSSL clients before 3.2 do on
/// an initial handshake - must still get an empty `renegotiation_info`
/// back in the ServerHello; such a client otherwise aborts with "unsafe
/// legacy renegotiation disabled".
#[test]
fn tls12_server_echoes_renegotiation_info_for_the_scsv() {
    check_scsv(false);
}

/// RFC 7507 §3 permits a fallback to the server's maximum version.
#[test]
fn tls12_server_accepts_fallback_at_its_maximum() {
    check_scsv(true);
}

fn check_scsv(fallback: bool) {
    let (server_config, _cert_der) = rsa_server(V12);
    let mut server = Peer::server(server_config);

    let mut ch = ClientHello {
        legacy_version: ProtocolVersion::TLSv1_2.into(),
        random: crate::tls::codec::ClientRandom([7; 32]),
        session_id: Default::default(),
        cipher_suites: alloc::vec![
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            CipherSuite::numbered(0x00ff),
        ],
        extensions: alloc::vec![
            ext::server_name(LOOPBACK),
            ext::signature_algorithms(),
            ext::supported_groups_list(&[GroupCode::X25519]),
            ext::ec_point_formats(),
            ext::extended_master_secret_empty(),
        ],
    };
    if fallback {
        ch.cipher_suites.insert(0, CipherSuite::TLS_FALLBACK_SCSV);
    }
    let ch = ch.encode();
    let rec = record(ContentType::Handshake, &ch);
    server.feed(&rec).unwrap();

    let out = server.pop();
    let parsed = read_record(&out).unwrap().unwrap();
    let (ty, body) = read_handshake(parsed.fragment).unwrap();
    assert_eq!(ty, Message::ServerHello);
    let sh = ServerHello::decode(body).unwrap();
    let reneg = ext::find(
        &sh.extensions,
        crate::tls::codec::ExtensionType::RENEGOTIATION_INFO,
    )
    .expect("renegotiation_info echoed for the SCSV");
    assert_eq!(reneg, &[0u8], "empty renegotiated_connection");
}

/// A `HelloRequest` (RFC 5246 §7.4.1.1) is a renegotiation prompt. The
/// TLS 1.2 client refuses renegotiation entirely: during the handshake it is
/// ignored and excluded from the transcript, after `Connected` it is ignored and
/// answered with a warning-level `no_renegotiation` alert (RFC 5746
/// §4.2), the connection staying open.
#[test]
fn tls12_client_rejects_hello_request_post_handshake() {
    // ---- Phase 1: mid-handshake plaintext HR ----
    let (server_config1, server_cert_der1) = rsa_server(V12);
    let mut roots1 = RootCertStore::new();
    roots1.add_der(server_cert_der1).unwrap();
    let mut client1 = Peer::client(client_of(V12, roots1).offering(
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[GroupCode::X25519],
    ));
    let mut server1 = Peer::server(server_config1);
    let hr = message(hs_type::HELLO_REQUEST, &[]);
    let rec = record(ContentType::Handshake, &hr);
    client1.feed(&rec).unwrap();
    drive_pair(&mut client1, &mut server1);

    // ---- Phase 2: post-Connected encrypted HR ----
    let (server_config2, server_cert_der2) = rsa_server(V12);
    let mut roots2 = RootCertStore::new();
    roots2.add_der(server_cert_der2).unwrap();
    let mut client2 = Peer::client(client_of(V12, roots2).offering(
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[GroupCode::X25519],
    ));
    let mut server2 = Peer::server(server_config2);
    drive_pair(&mut client2, &mut server2);
    // Have the server emit an AEAD-encrypted HelloRequest under its
    // outbound crypter. The client ignores it (RFC 5246 §7.4.1.1 "MAY
    // ignore") and answers with a warning `no_renegotiation` alert
    // (RFC 5746 §4.2) instead of failing the connection.
    let hr = message(hs_type::HELLO_REQUEST, &[]);
    server2.forge(ContentType::Handshake, &hr);
    let s = server2.pop();
    client2.feed(&s).unwrap();
    assert!(!client2.received_close_notify());

    // Exactly one alert record went out: content type `alert`, carrying
    // a 2-byte body under AES-128-GCM (8-byte explicit nonce + 2 + 16-byte
    // tag = 26).
    let reply = client2.pop();
    let rec = crate::tls::codec::read_record(&reply).unwrap().unwrap();
    assert_eq!(rec.content_type, ContentType::Alert);
    assert_eq!(rec.fragment.len(), 8 + 2 + 16);
    assert_eq!(rec.len, reply.len(), "a single record");
    // The server accepts it as a benign warning (RFC 5246 §7.2.1) - a
    // fatal-level alert would have closed it - and the session keeps
    // carrying data both ways.
    server2.feed(&reply).unwrap();
    assert!(!server2.received_close_notify());
    server2.send(b"still here").unwrap();
    client2.feed(&server2.pop()).unwrap();
    assert_eq!(client2.recv(), b"still here");
    client2.send(b"and back").unwrap();
    server2.feed(&client2.pop()).unwrap();
    assert_eq!(server2.recv(), b"and back");

    // Further prompts are ignored silently: one warning per connection.
    for _ in 0..3 {
        server2.forge(ContentType::Handshake, &hr);
    }
    client2.feed(&server2.pop()).unwrap();
    assert!(
        client2.pop().is_empty(),
        "repeated HelloRequests must not queue more alerts"
    );

    // A HelloRequest with a body is malformed (`struct { }`), even
    // post-handshake.
    server2.forge(ContentType::Handshake, &[0u8, 0, 0, 1, 0xAA]);
    let body = Message::HelloRequest.field(Field::Body);
    assert_eq!(
        client2.feed(&server2.pop()),
        Err(body.breaks(FormRule::NotEmpty))
    );
}

/// RFC 7507 §4: a fresh TLS 1.2 client does NOT emit `TLS_FALLBACK_SCSV`
/// on its first attempt.
#[test]
fn tls12_client_omits_fallback_scsv() {
    // Default: SCSV is absent from the CH suite list.
    let cfg = client_of(V12, RootCertStore::new());
    let mut client = Peer::client(cfg);
    let bytes = client.pop();
    let rec = read_record(&bytes).unwrap().unwrap();
    let (_ty, body) = read_handshake(rec.fragment).unwrap();
    let ch = ClientHello::decode(body).unwrap();
    assert!(
        !ch.cipher_suites.contains(&CipherSuite::TLS_FALLBACK_SCSV),
        "default client must NOT advertise TLS_FALLBACK_SCSV",
    );
}

/// RFC 7507 §3 is about a client that asks for less than the server supports.
/// One that is offered and gets TLS 1.3 has fallen back from nothing.
#[test]
fn tls13_passes_over_the_fallback_scsv() {
    let (mut client, mut server) = ends(V13);
    let hello = rewrite_hello(&client.pop(), |hello| {
        hello
            .cipher_suites
            .insert(0, CipherSuite::TLS_FALLBACK_SCSV);
    });
    server.feed(&hello).unwrap();
    assert_eq!(server.negotiated_version(), Some(V13));
}

#[test]
fn tls12_ems_handshake_negotiates_extension() {
    let (client, server) = connected(V12);
    assert!(
        client.extended_master_secret().unwrap(),
        "client must see EMS echoed"
    );
    assert!(
        server.extended_master_secret().unwrap(),
        "server must have echoed EMS"
    );
    let (cm, sm) = (client.master_secret(), server.master_secret());
    assert_eq!(cm, sm, "EMS-derived master must agree across peers");
}

/// When both peers offer EMS, the handshake completes under the EMS
/// derivation. This is essentially `tls12_ems_handshake_negotiates_extension`
/// retained as a separate guard against regressions in the "both sides
/// agree on a key block under EMS" path.
#[test]
fn tls12_ems_required_when_offered_by_both() {
    let (client, server) = connected(V12);
    assert!(client.extended_master_secret().unwrap());
    assert!(server.extended_master_secret().unwrap());
    // Application data flows under the EMS-derived keys.
    let mut c = client;
    let mut s = server;
    c.send(b"ems-ping").unwrap();
    let out = c.pop();
    s.feed(&out).unwrap();
    assert_eq!(s.recv(), b"ems-ping");
}

/// A server that does not know the extension leaves it out of its hello. Both ends are told to
/// accept that, and then complete with the master secret of RFC 5246.
#[test]
fn tls12_legacy_fallback_when_server_omits_ems() {
    let (mut client, mut server) = connected_without_ems();
    assert_eq!(client.extended_master_secret(), Some(false));
    assert_eq!(server.extended_master_secret(), Some(false));
    // Both have it from the randoms alone, and nothing else would agree.
    assert_eq!(client.master_secret(), server.master_secret());
    exchange(&mut client, &mut server);
}

#[test]
fn tls12_no_ems_carries_data_and_exports_nothing() {
    let (mut client, mut server) = connected_without_ems();
    let mut out = [0; 32];
    assert_eq!(
        client.tls_exporter(b"test", None, &mut out),
        Err(crate::tls::Error::Exporter(
            crate::tls::ExporterFault::NoExtendedMasterSecret
        ))
    );
    assert!(server.tls_exporter(b"test", None, &mut out).is_err());
    client.send(b"hello").unwrap();
    server.feed(&client.pop()).unwrap();
    assert_eq!(server.recv(), b"hello");
}
