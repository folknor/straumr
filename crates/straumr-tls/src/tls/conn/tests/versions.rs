use super::*;

/// A TLS-1.3-capable deployment that negotiates TLS 1.2 (its 1.2 engine is
/// marked `supports_tls13`) MUST overwrite the last 8 bytes of
/// `server_random` with the RFC 8446 §4.1.3 downgrade sentinel. (A pinned
/// 1.2-only server, `supports_tls13 == false`, must NOT - covered by
/// `server12::tests::server12_downgrade_sentinel_gated_on_tls13_support`.)
#[test]
fn tls12_server_writes_downgrade_sentinel() {
    let (server_config, _cert_der) = rsa_server12();
    let server_config = server_config.with_supports_tls13(true);
    let srng = HmacDrbg::<Sha256>::new(b"dg-sentinel-s", b"nonce", &[]);
    let mut server = ServerConnection12::new(server_config, srng);

    // A version-spanning offer must actually permit TLS 1.2.
    let mut crng = HmacDrbg::<Sha256>::new(b"dg-sentinel-c", b"nonce", &[]);
    let mut random = [0u8; 32];
    crng.try_fill_bytes(&mut random).unwrap();
    let ch = ClientHello {
        legacy_version: 0x0303,
        random,
        session_id: Vec::new(),
        cipher_suites: alloc::vec![CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        extensions: alloc::vec![
            ext::server_name("loopback.example"),
            ext::signature_algorithms(),
            ext::supported_groups_list(&[NamedGroup::X25519]),
            ext::ec_point_formats(),
            ext::extended_master_secret_empty(),
            ext::renegotiation_info_empty(),
            ext::client_supported_versions_with_tls12(),
        ],
    }
    .encode();
    let mut rec: Vec<u8> = Vec::new();
    crate::tls::codec::write_record(
        &mut rec,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &ch,
    )
    .unwrap();
    server.read_tls(&rec);
    server.process_new_packets().unwrap();

    // Parse the first emitted record - it should be the SH. Its body's
    // `random` last 8 bytes must equal `DOWNGRD\x01`.
    let out = server.write_tls();
    let parsed = read_record(&out).unwrap().unwrap();
    let mut cur = ReadCursor::new(parsed.fragment);
    let (ty, body) = read_handshake(&mut cur).unwrap();
    assert_eq!(ty, hs_type::SERVER_HELLO);
    let sh = ServerHello::decode(body).unwrap();
    assert_eq!(
        &sh.random[24..],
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
    let (server_config, _cert_der) = rsa_server12();
    let srng = HmacDrbg::<Sha256>::new(b"scsv-echo-s", b"nonce", &[]);
    let mut server = ServerConnection12::new(server_config, srng);

    let mut crng = HmacDrbg::<Sha256>::new(b"scsv-echo-c", b"nonce", &[]);
    let mut random = [0u8; 32];
    crng.try_fill_bytes(&mut random).unwrap();
    let ch = ClientHello {
        legacy_version: 0x0303,
        random,
        session_id: Vec::new(),
        cipher_suites: alloc::vec![
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            CipherSuite(0x00ff),
        ],
        extensions: alloc::vec![
            ext::server_name("loopback.example"),
            ext::signature_algorithms(),
            ext::supported_groups_list(&[NamedGroup::X25519]),
            ext::ec_point_formats(),
            ext::extended_master_secret_empty(),
        ],
    }
    .encode();
    let mut rec: Vec<u8> = Vec::new();
    crate::tls::codec::write_record(
        &mut rec,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &ch,
    )
    .unwrap();
    server.read_tls(&rec);
    server.process_new_packets().unwrap();

    let out = server.write_tls();
    let parsed = read_record(&out).unwrap().unwrap();
    let mut cur = ReadCursor::new(parsed.fragment);
    let (ty, body) = read_handshake(&mut cur).unwrap();
    assert_eq!(ty, hs_type::SERVER_HELLO);
    let sh = ServerHello::decode(body).unwrap();
    let reneg = ext::find(
        &sh.extensions,
        crate::tls::codec::ExtensionType::RENEGOTIATION_INFO,
    )
    .expect("renegotiation_info echoed for the SCSV");
    assert_eq!(reneg, &[0u8], "empty renegotiated_connection");
}

/// A TLS 1.2 client opted into the strict policy (via
/// `with_accept_downgrade_sentinel(false)`) MUST abort with
/// `IllegalParameter` when the `server_random` tail is the RFC 8446
/// §4.1.3 downgrade sentinel. (The default policy here is permissive
/// because this is a pure TLS 1.2 client and the sentinel is only
/// meaningful inside a higher-version fallback chain.)
#[test]
fn tls12_client_rejects_downgrade_sentinel() {
    let (server_config, server_cert_der) = rsa_server12();
    let mut roots = RootCertStore::new();
    roots.add_der(server_cert_der).unwrap();

    let mut crng = HmacDrbg::<Sha256>::new(b"sentinel-rej-c", b"nonce", &[]);
    let cfg = client_config12(roots).with_accept_downgrade_sentinel(false);
    let mut client = ClientConnection12::new(cfg, loopback(), &mut crng).unwrap();
    // Drain the CH so the client is in `WaitServerHello`.
    let _ch_bytes = client.write_tls();

    // Hand-craft an SH whose server_random ends with the 1.3-↓-1.2
    // sentinel. We don't need to drive a real server: the sentinel check
    // fires before suite/extension validation paths that would touch
    // crypto state.
    let mut sr = [0xAAu8; 32];
    sr[24..].copy_from_slice(&[0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01]);
    let sh = ServerHello {
        random: sr,
        session_id: Vec::new(),
        cipher_suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        extensions: alloc::vec![ext::renegotiation_info_empty()],
    }
    .encode();
    let _ = server_config; // suppress unused warning; we just needed the cert.
    let mut rec: Vec<u8> = Vec::new();
    crate::tls::codec::write_record(
        &mut rec,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &sh,
    )
    .unwrap();
    client.read_tls(&rec);
    assert!(matches!(
        client.process_new_packets(),
        Err(Error::IllegalParameter)
    ));
}

/// A `HelloRequest` (RFC 5246 §7.4.1.1) is a renegotiation prompt. The
/// TLS 1.2 client refuses renegotiation entirely: during the handshake it is
/// ignored and excluded from the transcript, after `Connected` it is ignored and
/// answered with a warning-level `no_renegotiation` alert (RFC 5746
/// §4.2), the connection staying open.
#[test]
fn tls12_client_rejects_hello_request_post_handshake() {
    // ---- Phase 1: mid-handshake plaintext HR ----
    let (server_config1, server_cert_der1) = rsa_server12();
    let mut roots1 = RootCertStore::new();
    roots1.add_der(server_cert_der1).unwrap();
    let mut crng = HmacDrbg::<Sha256>::new(b"hr-mid-c", b"nonce", &[]);
    let mut client1 = ClientConnection12::new_with_offer(
        client_config12(roots1),
        loopback(),
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server1 = ServerConnection12::new(
        server_config1,
        HmacDrbg::<Sha256>::new(b"hr-mid-s", b"nonce", &[]),
    );
    let hr = HelloRequest.encode();
    let mut rec: Vec<u8> = Vec::new();
    crate::tls::codec::write_record(
        &mut rec,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &hr,
    )
    .unwrap();
    client1.read_tls(&rec);
    client1.process_new_packets().unwrap();
    pump12_with(&mut client1, &mut server1, |_, _| {}).unwrap();
    assert!(client1.is_handshake_complete() && server1.is_handshake_complete());

    // ---- Phase 2: post-Connected encrypted HR ----
    let (server_config2, server_cert_der2) = rsa_server12();
    let mut roots2 = RootCertStore::new();
    roots2.add_der(server_cert_der2).unwrap();
    let mut crng = HmacDrbg::<Sha256>::new(b"hr-post-c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"hr-post-s", b"nonce", &[]);
    let mut client2 = ClientConnection12::new_with_offer(
        client_config12(roots2),
        loopback(),
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server2 = ServerConnection12::new(server_config2, srng);
    drive_pair(&mut client2, &mut server2);
    assert!(!client2.is_handshaking() && !server2.is_handshaking());
    // Have the server emit an AEAD-encrypted HelloRequest under its
    // outbound crypter. The client ignores it (RFC 5246 §7.4.1.1 "MAY
    // ignore") and answers with a warning `no_renegotiation` alert
    // (RFC 5746 §4.2) instead of failing the connection.
    let hr = HelloRequest.encode();
    server2
        .test_emit_encrypted(ContentType::Handshake, &hr)
        .unwrap();
    let s = server2.write_tls();
    client2.read_tls(&s);
    client2.process_new_packets().unwrap();
    assert!(!client2.is_handshaking(), "the connection stays open");
    assert!(!client2.received_close_notify());

    // Exactly one alert record went out: content type `alert`, carrying
    // a 2-byte body under AES-128-GCM (8-byte explicit nonce + 2 + 16-byte
    // tag = 26).
    let reply = client2.write_tls();
    let rec = crate::tls::codec::read_record(&reply).unwrap().unwrap();
    assert_eq!(rec.content_type, ContentType::Alert);
    assert_eq!(rec.fragment.len(), 8 + 2 + 16);
    assert_eq!(rec.len, reply.len(), "a single record");
    // The server accepts it as a benign warning (RFC 5246 §7.2.1) - a
    // fatal-level alert would have closed it - and the session keeps
    // carrying data both ways.
    server2.read_tls(&reply);
    server2.process_new_packets().unwrap();
    assert!(!server2.received_close_notify());
    server2.send_application_data(b"still here").unwrap();
    client2.read_tls(&server2.write_tls());
    client2.process_new_packets().unwrap();
    assert_eq!(client2.take_received_plaintext(), b"still here");
    client2.send_application_data(b"and back").unwrap();
    server2.read_tls(&client2.write_tls());
    server2.process_new_packets().unwrap();
    assert_eq!(server2.take_received_plaintext(), b"and back");

    // Further prompts are ignored silently: one warning per connection.
    for _ in 0..3 {
        server2
            .test_emit_encrypted(ContentType::Handshake, &hr)
            .unwrap();
    }
    client2.read_tls(&server2.write_tls());
    client2.process_new_packets().unwrap();
    assert!(
        client2.write_tls().is_empty(),
        "repeated HelloRequests must not queue more alerts"
    );

    // A HelloRequest with a body is malformed (`struct { }`), even
    // post-handshake.
    server2
        .test_emit_encrypted(ContentType::Handshake, &[0u8, 0, 0, 1, 0xAA])
        .unwrap();
    client2.read_tls(&server2.write_tls());
    assert!(matches!(client2.process_new_packets(), Err(Error::Decode)));
}

/// RFC 7507 §4: a fresh TLS 1.2 client does NOT emit `TLS_FALLBACK_SCSV`
/// (`0x5600`) by default. Opting in via `with_fallback_scsv(true)`
/// prepends it to the offered suite list. Our 1.2-only server ignores it
/// (it would only matter to a server that also speaks 1.3).
#[test]
fn tls12_fallback_scsv_default_off_and_opt_in() {
    // Default: SCSV is absent from the CH suite list.
    let mut crng = HmacDrbg::<Sha256>::new(b"scsv-off", b"nonce", &[]);
    let cfg = client_config12(RootCertStore::new());
    let mut client = ClientConnection12::new(cfg, host("example.com"), &mut crng).unwrap();
    let bytes = client.write_tls();
    let rec = read_record(&bytes).unwrap().unwrap();
    let mut cur = ReadCursor::new(rec.fragment);
    let (_ty, body) = read_handshake(&mut cur).unwrap();
    let ch = ClientHello::decode(body).unwrap();
    assert!(
        !ch.cipher_suites.iter().any(|s| s.0 == 0x5600),
        "default client must NOT advertise TLS_FALLBACK_SCSV",
    );

    // Opted in: 0x5600 is the FIRST suite on the wire.
    let mut crng = HmacDrbg::<Sha256>::new(b"scsv-on", b"nonce", &[]);
    let cfg = client_config12(RootCertStore::new()).with_fallback_scsv(true);
    let mut client = ClientConnection12::new(cfg, host("example.com"), &mut crng).unwrap();
    let bytes = client.write_tls();
    let rec = read_record(&bytes).unwrap().unwrap();
    let mut cur = ReadCursor::new(rec.fragment);
    let (_ty, body) = read_handshake(&mut cur).unwrap();
    let ch = ClientHello::decode(body).unwrap();
    assert_eq!(
        ch.cipher_suites.first().map(|s| s.0),
        Some(0x5600),
        "with_fallback_scsv(true) must prepend TLS_FALLBACK_SCSV",
    );

    // The server still accepts an SCSV-bearing CH (we are at our cap).
    let (server_config, server_cert_der) = rsa_server12();
    let mut roots = RootCertStore::new();
    roots.add_der(server_cert_der).unwrap();
    let mut crng = HmacDrbg::<Sha256>::new(b"scsv-full-c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"scsv-full-s", b"nonce", &[]);
    let mut client = ClientConnection12::new(
        client_config12(roots).with_fallback_scsv(true),
        loopback(),
        &mut crng,
    )
    .unwrap();
    let mut server = ServerConnection12::new(server_config, srng);
    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking() && !server.is_handshaking());
}

/// RFC 7507 §3 is about a client that asks for less than the server supports.
/// One that is offered and gets TLS 1.3 has fallen back from nothing.
#[test]
fn tls13_passes_over_the_fallback_scsv() {
    run(
        &[CipherSuite(0x5600), CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
}

#[test]
fn tls12_ems_handshake_negotiates_extension() {
    let (client, server) = drive_ems_handshake();
    assert!(client.ems_negotiated(), "client must see EMS echoed");
    assert!(server.ems_negotiated(), "server must have echoed EMS");
    let cm = client.master_secret().expect("client master");
    let sm = server.master_secret().expect("server master");
    assert_eq!(cm, sm, "EMS-derived master must agree across peers");
}

/// When both peers offer EMS, the handshake completes under the EMS
/// derivation. This is essentially `tls12_ems_handshake_negotiates_extension`
/// retained as a separate guard against regressions in the "both sides
/// agree on a key block under EMS" path.
#[test]
fn tls12_ems_required_when_offered_by_both() {
    let (client, server) = drive_ems_handshake();
    assert!(client.ems_negotiated());
    assert!(server.ems_negotiated());
    // Application data flows under the EMS-derived keys.
    let mut c = client;
    let mut s = server;
    c.send_application_data(b"ems-ping").unwrap();
    let out = c.write_tls();
    s.read_tls(&out);
    s.process_new_packets().unwrap();
    assert_eq!(s.take_received_plaintext(), b"ems-ping");
}

/// Legacy fallback: the server is pinned NOT to echo EMS. The client
/// offers EMS but completes the handshake under the legacy
/// (randoms-only) derivation. Documents the "preserve existing
/// behaviour" policy; a future commit may enforce EMS.
#[test]
fn tls12_legacy_fallback_when_server_omits_ems() {
    let (server_config, cert_der) = rsa_server12();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();
    let mut crng = HmacDrbg::<Sha256>::new(b"ems-fallback-c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"ems-fallback-s", b"nonce", &[]);
    // Both peers opt out of the EMS requirement so the legacy
    // randoms-only PRF path can complete (test documents that path).
    let mut client = ClientConnection12::new_with_offer(
        client_config12(roots).configure(|opts| opts.require_extended_master_secret = false),
        loopback(),
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let server_config = server_config.configure(|opts| opts.require_extended_master_secret = false);
    let mut server = ServerConnection12::new(server_config, srng);
    // Server pretends it doesn't support EMS - silently skips the echo.
    server.test_force_no_ems = true;

    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert!(!client.ems_negotiated());
    assert!(!server.ems_negotiated());
    // The master_secrets still agree - both peers used the same legacy
    // PRF inputs.
    assert_eq!(client.master_secret(), server.master_secret());
}

#[test]
fn tls12_no_ems_carries_data_and_exports_nothing() {
    // Both peers opt out of the EMS requirement; the server
    // also forces NO EMS so the handshake stays legacy. The
    // client still offers EMS, but the server doesn't echo.
    let (server_config, cert_der) = rsa_server12();
    let server_config = server_config.configure(|opts| opts.require_extended_master_secret = false);
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der.clone()).unwrap();
    let mut crng = HmacDrbg::<Sha256>::new(b"legacy-rt-1c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"legacy-rt-1s", b"nonce", &[]);
    let mut client = ClientConnection12::new_with_offer(
        client_config12(roots).configure(|opts| opts.require_extended_master_secret = false),
        loopback(),
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection12::new(server_config, srng);
    server.test_force_no_ems = true;
    drive_pair(&mut client, &mut server);
    assert!(!client.ems_negotiated() && !server.ems_negotiated());
    assert!(!client.is_handshaking() && !server.is_handshaking());
    let mut out = [0; 32];
    assert!(client.tls_exporter(b"test", None, &mut out).is_err());
    assert!(server.tls_exporter(b"test", None, &mut out).is_err());
    client.send_application_data(b"hello").unwrap();
    server.read_tls(&client.write_tls());
    server.process_new_packets().unwrap();
    assert_eq!(server.take_received_plaintext(), b"hello");
}
