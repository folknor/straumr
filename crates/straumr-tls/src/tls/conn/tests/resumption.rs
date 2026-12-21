use super::*;

/// A server-emitted `NewSessionTicket` post-handshake is parsed and
/// stashed in `ClientConnection::last_session_ticket()`. This mirrors the
/// Cloudflare / real-world case where the peer sends one or more NSTs
/// immediately after `Finished`.
#[test]
fn accepts_post_handshake_new_session_ticket() {
    use crate::tls::codec::ExtensionType;
    use crate::tls::codec::NewSessionTicket;

    let (server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = HmacDrbg::<Sha256>::new(b"nst-client", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"nst-server", b"nonce", &[]);
    let mut client =
        ClientConnection::new(client_config(roots), "loopback.example", &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);

    // Complete the handshake.
    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking());
    assert!(!server.is_handshaking());

    // Server emits a NewSessionTicket carrying an early_data extension.
    let nst = NewSessionTicket {
        ticket_lifetime: 3600,
        ticket_age_add: 0xdeadbeef,
        ticket_nonce: alloc::vec![1, 2, 3, 4],
        ticket: alloc::vec![0xab; 32],
        extensions: alloc::vec![(ExtensionType(0x002a), alloc::vec![0x00, 0x00, 0x40, 0x00],)],
    };
    server.emit_post_handshake(&nst.encode());
    let s = server.write_tls();
    client.read_tls(&s);
    client.process_new_packets().unwrap();

    let got = client.last_session_ticket().expect("ticket stored");
    assert_eq!(got.lifetime_seconds, 3600);
    assert_eq!(got.age_add, 0xdeadbeef);
    assert_eq!(got.nonce, alloc::vec![1u8, 2, 3, 4]);
    assert_eq!(got.ticket, alloc::vec![0xab; 32]);
    assert_eq!(got.max_early_data_size, core::num::NonZeroU32::new(16384));

    // The handshake state is unaffected; we can still exchange app data.
    server.send_application_data(b"after ticket").unwrap();
    let s = server.write_tls();
    client.read_tls(&s);
    client.process_new_packets().unwrap();
    assert_eq!(client.take_received_plaintext(), b"after ticket");
}

/// PSK session resumption end-to-end.
///
/// Phase 1: a fresh handshake completes; the server emits one
/// NewSessionTicket; the client takes the resulting `StoredSession`.
///
/// Phase 2: a new client connection seeds itself with that session,
/// presents `pre_shared_key`, and resumes - bypassing
/// Certificate / CertificateVerify in the server flight.
// Session tickets / PSK resumption need a wall clock: without `std`,
// `now()` is 0, no ticket is issued and the age check never runs.
#[test]
fn psk_resumption_two_phase() {
    let (server_config, cert_der) = rsa_server();
    let server_config = server_config
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0xa5u8; 32])));
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    // Phase 1.
    let mut crng = HmacDrbg::<Sha256>::new(b"psk-client-1", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"psk-server-1", b"nonce", &[]);
    let mut client = ClientConnection::new_with_offer(
        client_config(roots),
        "loopback.example",
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection::new(server_config, srng);

    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert!(!server.psk_used(), "first handshake is fresh");
    assert!(!client.psk_accepted(), "first handshake is fresh");

    let session = client
        .take_session()
        .expect("server should have emitted a NewSessionTicket");
    assert_eq!(session.psk.len(), 32);
    assert_eq!(session.hash(), Some(crate::tls::HashAlg::Sha256));

    // Phase 2: a new handshake using the stored session.
    let (server_config2, cert_der2) = rsa_server();
    let server_config2 = server_config2
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0xa5u8; 32])));
    let mut roots2 = RootCertStore::new();
    roots2.add_der(cert_der2).unwrap();

    let mut crng2 = HmacDrbg::<Sha256>::new(b"psk-client-2", b"nonce", &[]);
    let srng2 = HmacDrbg::<Sha256>::new(b"psk-server-2", b"nonce", &[]);
    let mut client2 = ClientConnection::new_with_offer(
        client_config(roots2).with_session(session),
        "loopback.example",
        &mut crng2,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server2 = ServerConnection::new(server_config2, srng2);

    drive_pair(&mut client2, &mut server2);
    assert!(!client2.is_handshaking() && !server2.is_handshaking());
    assert!(
        server2.psk_used(),
        "second handshake should be a resumption"
    );
    assert!(client2.psk_accepted(), "client should see PSK acceptance");

    // App data still flows in both directions under the resumed keys.
    client2.send_application_data(b"resumed-ping").unwrap();
    let c = client2.write_tls();
    server2.read_tls(&c);
    server2.process_new_packets().unwrap();
    assert_eq!(server2.take_received_plaintext(), b"resumed-ping");

    server2.send_application_data(b"resumed-pong").unwrap();
    let s = server2.write_tls();
    client2.read_tls(&s);
    client2.process_new_packets().unwrap();
    assert_eq!(client2.take_received_plaintext(), b"resumed-pong");
}

/// RFC 8446 §4.6.1 / RFC 6066 §3: a ticket issued for one server name
/// does not resume a connection to another, even when the client
/// presents it (here: a session whose name was rewritten) and the
/// certificate covers both names. The server quietly runs a full
/// handshake instead.
#[test]
fn tls13_ticket_does_not_resume_under_another_sni() {
    let mut krng = HmacDrbg::<Sha256>::new(b"sni-bind-key", b"nonce", &[]);
    let key = Ed25519PrivateKey::generate(&mut krng);
    let cert = Certificate::self_signed_general(
        &CertSigner::Ed25519(&key),
        &DistinguishedName::common_name("loopback.example"),
        &Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        ),
        1,
        false,
        &["loopback.example", "other.example"],
    )
    .unwrap();
    let cert_der = cert.to_der().to_vec();
    let run = |name: &str,
               session: Option<super::StoredSession>,
               seed: &[u8]|
     -> (ClientConnection, ServerConnection<HmacDrbg<Sha256>>) {
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der.clone()).unwrap();
        let mut cfg = client_config(roots);
        if let Some(s) = session {
            cfg = cfg.with_session(s);
        }
        let server_config = ServerConfig::with_ed25519(alloc::vec![cert_der.clone()], key.clone())
            .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0xa6u8; 32])));
        let mut crng = HmacDrbg::<Sha256>::new(seed, b"c", &[]);
        let mut client = ClientConnection::new_with_offer(
            cfg,
            name,
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server =
            ServerConnection::new(server_config, HmacDrbg::<Sha256>::new(seed, b"s", &[]));
        drive_pair(&mut client, &mut server);
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
        (client, server)
    };

    let (mut c1, _) = run("loopback.example", None, b"sni-bind-1");
    let session = c1.take_session().expect("ticket issued");
    // Same name: resumes.
    let (_, s2) = run("loopback.example", Some(session.clone()), b"sni-bind-2");
    assert!(s2.psk_used(), "same SNI must resume");
    // Another name: the ticket does not open, full handshake.
    let mut moved = session;
    moved.scope.server_name = "other.example".into();
    let (_, s3) = run("other.example", Some(moved), b"sni-bind-3");
    assert!(!s3.psk_used(), "a ticket must not resume under another SNI");
}

/// A PSK binder that's been tampered with: the server must reject with
/// `decrypt_error` (RFC 8446 §4.2.11.2).
// Session tickets / PSK resumption need a wall clock: without `std`,
// `now()` is 0, no ticket is issued and the age check never runs.
#[test]
fn psk_binder_mismatch_rejected() {
    let (server_config, cert_der) = rsa_server();
    let server_config = server_config
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0x77u8; 32])));
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    // Phase 1: get a real ticket.
    let mut crng = HmacDrbg::<Sha256>::new(b"badpsk-client-1", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"badpsk-server-1", b"nonce", &[]);
    let mut client = ClientConnection::new_with_offer(
        client_config(roots),
        "loopback.example",
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection::new(server_config, srng);
    drive_pair(&mut client, &mut server);
    let session = client.take_session().expect("ticket");

    // Phase 2: build the resumption CH, then tamper with its trailing
    // binder byte before feeding it to a fresh server.
    let (server_config2, cert_der2) = rsa_server();
    let server_config2 = server_config2
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0x77u8; 32])));
    let mut roots2 = RootCertStore::new();
    roots2.add_der(cert_der2).unwrap();
    let mut crng2 = HmacDrbg::<Sha256>::new(b"badpsk-client-2", b"nonce", &[]);
    let srng2 = HmacDrbg::<Sha256>::new(b"badpsk-server-2", b"nonce", &[]);
    let mut client2 = ClientConnection::new_with_offer(
        client_config(roots2).with_session(session),
        "loopback.example",
        &mut crng2,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server2 = ServerConnection::new(server_config2, srng2);

    // Pull the CH bytes, flip the last byte (which is part of the binder)
    // and feed the tampered record to the server.
    let ch_record = client2.write_tls();
    assert!(!ch_record.is_empty());
    let mut tampered = ch_record.clone();
    *tampered.last_mut().unwrap() ^= 0x01;
    server2.read_tls(&tampered);
    let err = server2.process_new_packets().unwrap_err();
    assert!(
        matches!(err, crate::tls::Error::DecryptError),
        "expected DecryptError, got {err:?}"
    );
}

/// RFC 8446 §4.1.4: a HelloRetryRequest whose `legacy_session_id_echo`
/// is not the verbatim echo of the ClientHello's `legacy_session_id`
/// (empty for this client) is rejected with `illegal_parameter`, the
/// same check the real-ServerHello path performs.
#[test]
fn rejects_hrr_nonempty_session_id_echo() {
    use crate::tls::codec::{ExtensionType, ServerHello, put_u16};

    let (_server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = HmacDrbg::<Sha256>::new(b"hrr-sid-client", b"nonce", &[]);
    let mut client = ClientConnection::new_with_offer(
        client_config(roots),
        "loopback.example",
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519, NamedGroup::SECP256R1],
    );
    let _ch1 = client.write_tls();

    // Same shape as `synthetic_hrr_record`, but with a non-empty
    // legacy_session_id_echo.
    let hrr_random: [u8; 32] = [
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8,
        0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8,
        0x33, 0x9c,
    ];
    let mut ks_body = Vec::new();
    put_u16(&mut ks_body, NamedGroup::SECP256R1.0);
    let sh = ServerHello {
        random: hrr_random,
        session_id: alloc::vec![0xAA; 32],
        cipher_suite: CipherSuite::AES_128_GCM_SHA256,
        extensions: alloc::vec![
            (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
            (ExtensionType::KEY_SHARE, ks_body),
        ],
    };
    let body = sh.encode();
    let mut hrr = Vec::new();
    crate::tls::codec::write_record(
        &mut hrr,
        crate::tls::ContentType::Handshake,
        crate::tls::ProtocolVersion::TLSv1_2,
        &body,
    )
    .unwrap();

    client.read_tls(&hrr);
    let err = client.process_new_packets().unwrap_err();
    assert!(matches!(err, crate::tls::Error::IllegalParameter));
}

/// A malformed `NewSessionTicket` (empty ticket field) is rejected with a
/// decode error; the client closes the connection rather than papering over
/// it.
#[test]
fn rejects_malformed_new_session_ticket() {
    use crate::tls::codec::hs_type;

    let (server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = HmacDrbg::<Sha256>::new(b"badnst-client", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"badnst-server", b"nonce", &[]);
    let mut client =
        ClientConnection::new(client_config(roots), "loopback.example", &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);

    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking());

    // Manually craft a NewSessionTicket message body with ticket length = 0,
    // which RFC 8446 §4.6.1 forbids (`ticket<1..2^16-1>`).
    let mut body = alloc::vec::Vec::new();
    body.extend_from_slice(&3600u32.to_be_bytes()); // ticket_lifetime
    body.extend_from_slice(&0u32.to_be_bytes()); // ticket_age_add
    body.push(0); // ticket_nonce<0..255> = empty
    body.extend_from_slice(&[0, 0]); // ticket<...> length = 0  (illegal)
    body.extend_from_slice(&[0, 0]); // extensions<...> length = 0

    // Wrap as a Handshake message: type ‖ u24 length ‖ body.
    let mut msg = alloc::vec::Vec::new();
    msg.push(hs_type::NEW_SESSION_TICKET);
    let blen = u32::try_from(body.len()).unwrap();
    msg.extend_from_slice(&blen.to_be_bytes()[1..]);
    msg.extend_from_slice(&body);

    server.emit_post_handshake(&msg);
    let s = server.write_tls();
    client.read_tls(&s);
    // The client must error out (no stored ticket).
    assert!(client.process_new_packets().is_err());
    assert!(client.last_session_ticket().is_none());
}

// ----- RFC 5077 session tickets (commit 5) -----

/// Two-phase resumption: a fresh handshake yields a session, a second
/// connection resumes via the abbreviated flow.
// Session tickets / PSK resumption need a wall clock: without `std`,
// `now()` is 0, no ticket is issued and the age check never runs.
#[test]
fn tls12_resumption_round_trip() {
    let (server_config, server_cert_der) = rsa_server12();
    let mut roots = RootCertStore::new();
    roots.add_der(server_cert_der.clone()).unwrap();

    let ticket_key = [0x77u8; 32];
    let server_config = server_config
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new(ticket_key)));

    // Phase 1: fresh handshake - server issues a NST.
    let mut crng = HmacDrbg::<Sha256>::new(b"tls12-resume-1c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"tls12-resume-1s", b"nonce", &[]);
    let mut client = ClientConnection12::new_with_offer(
        client_config12(roots),
        "loopback.example",
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection12::new(server_config, srng);

    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert!(!client.did_resume(), "first handshake must be fresh");
    let session = client
        .take_session()
        .expect("client must have received a ticket");

    // Phase 2: resume. We need a fresh server config (and a fresh client
    // root store, since RootCertStore isn't Clone) sharing the same
    // ticket_key and same cert chain.
    let (server_config2, _) = rsa_server12();
    let server_config2 = server_config2
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new(ticket_key)));
    let mut roots2 = RootCertStore::new();
    roots2.add_der(server_cert_der).unwrap();
    let mut crng = HmacDrbg::<Sha256>::new(b"tls12-resume-2c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"tls12-resume-2s", b"nonce", &[]);
    let mut client2 = ClientConnection12::new_with_offer(
        client_config12(roots2).with_session(session),
        "loopback.example",
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server2 = ServerConnection12::new(server_config2, srng);

    drive_pair(&mut client2, &mut server2);
    assert!(!client2.is_handshaking() && !server2.is_handshaking());
    assert!(client2.did_resume(), "second handshake must resume");
    assert!(server2.did_resume(), "server must see this as a resume");

    // App data both ways on the resumed session.
    client2.send_application_data(b"resumed-ping").unwrap();
    let c = client2.write_tls();
    server2.read_tls(&c);
    server2.process_new_packets().unwrap();
    assert_eq!(server2.take_received_plaintext(), b"resumed-ping");
}

#[test]
fn tls12_future_ticket_skew_and_full_handshake_fallback() {
    let (config, cert) = rsa_server12();
    let mut roots = RootCertStore::new();
    roots.add_der(cert).unwrap();
    let issue = 1_800_000_000;
    let mut crng = HmacDrbg::<Sha256>::new(b"skew-client", b"nonce", &[]);
    let mut connect = |mut config: ServerConfig12, now, session: Option<super::StoredSession12>| {
        config.options().clock = alloc::sync::Arc::new(super::resume::FixedClock(Some(now)));
        let mut cfg = client_config12(roots.clone());
        if let Some(session) = session {
            cfg = cfg.with_session(session);
        }
        let mut client = ClientConnection12::new_with_offer(
            cfg,
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let srng = HmacDrbg::<Sha256>::new(b"skew-server", &now.to_be_bytes(), &[]);
        let mut server = ServerConnection12::new(
            config.configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0x45; 32]))),
            srng,
        );
        try_drive_pair(&mut client, &mut server).unwrap();
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
        assert_eq!(client.did_resume(), server.did_resume());
        client
    };
    let session = connect(config, issue, None).take_session().unwrap();
    for (ahead, resumed) in [(60, true), (61, false)] {
        let client = connect(rsa_server12().0, issue - ahead, Some(session.clone()));
        assert_eq!(client.did_resume(), resumed);
    }
}

/// A tampered ticket falls back to a fresh full handshake (the server's
/// AEAD decrypt fails and it ignores the ticket).
// Session tickets / PSK resumption need a wall clock: without `std`,
// `now()` is 0, no ticket is issued and the age check never runs.
#[test]
fn tls12_resumption_falls_back_on_bad_ticket() {
    let (server_config, server_cert_der) = rsa_server12();
    let mut roots = RootCertStore::new();
    roots.add_der(server_cert_der.clone()).unwrap();
    let ticket_key = [0x77u8; 32];
    let server_config = server_config
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new(ticket_key)));

    // Phase 1: get a ticket.
    let mut crng = HmacDrbg::<Sha256>::new(b"tls12-bad-1c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"tls12-bad-1s", b"nonce", &[]);
    let mut client = ClientConnection12::new_with_offer(
        client_config12(roots),
        "loopback.example",
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection12::new(server_config, srng);
    drive_pair(&mut client, &mut server);
    let mut session = client.take_session().expect("ticket issued");
    // Tamper a byte in the middle of the ticket.
    let i = session.scope.ticket.len() / 2;
    session.scope.ticket[i] ^= 0x01;

    // Phase 2: tampered ticket -> server falls back to fresh handshake.
    let (server_config2, _) = rsa_server12();
    let server_config2 = server_config2
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new(ticket_key)));
    let mut roots2 = RootCertStore::new();
    roots2.add_der(server_cert_der).unwrap();
    let mut crng = HmacDrbg::<Sha256>::new(b"tls12-bad-2c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"tls12-bad-2s", b"nonce", &[]);
    let mut client2 = ClientConnection12::new_with_offer(
        client_config12(roots2).with_session(session),
        "loopback.example",
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server2 = ServerConnection12::new(server_config2, srng);

    drive_pair(&mut client2, &mut server2);
    assert!(!client2.is_handshaking() && !server2.is_handshaking());
    // Tampered ticket: client offered it, server rejected and ran a
    // fresh handshake. Both `did_resume()` calls must report false.
    assert!(
        !server2.did_resume(),
        "server must have fallen back to a fresh handshake",
    );
    assert!(!client2.did_resume(), "client must see a fresh handshake");
}

/// RFC 5077 §3.4: a client holding a session must not assume the server
/// resumed just because the ServerHello lacks the `session_ticket`
/// extension - a server without ticket support omits it too. Resumption
/// is signalled by the server echoing the `session_id` the client sent
/// with the ticket; without that echo the client runs the full handshake.
// Session tickets need a wall clock: without `std` no ticket is issued.
#[test]
fn tls12_stale_session_falls_back_when_server_has_no_tickets() {
    let (server_config, server_cert_der) = rsa_server12();
    let mut roots = RootCertStore::new();
    roots.add_der(server_cert_der.clone()).unwrap();
    let server_config = server_config
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0x77u8; 32])));

    // Phase 1: obtain a ticket from a ticket-enabled server.
    let mut crng = HmacDrbg::<Sha256>::new(b"tls12-notk-1c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"tls12-notk-1s", b"nonce", &[]);
    let mut client = ClientConnection12::new_with_offer(
        client_config12(roots),
        "loopback.example",
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection12::new(server_config, srng);
    drive_pair(&mut client, &mut server);
    let session = client.take_session().expect("ticket issued");

    // Phase 2: the same session against a server with NO ticket key. It
    // neither resumes nor echoes `session_ticket` in its ServerHello.
    let (server_config2, _) = rsa_server12();
    let mut roots2 = RootCertStore::new();
    roots2.add_der(server_cert_der).unwrap();
    let mut crng = HmacDrbg::<Sha256>::new(b"tls12-notk-2c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"tls12-notk-2s", b"nonce", &[]);
    let mut client2 = ClientConnection12::new_with_offer(
        client_config12(roots2).with_session(session),
        "loopback.example",
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server2 = ServerConnection12::new(server_config2, srng);
    drive_pair(&mut client2, &mut server2);
    assert!(
        !client2.is_handshaking() && !server2.is_handshaking(),
        "client must complete a full handshake against a ticket-less server"
    );
    assert!(!client2.did_resume());
    assert!(!server2.did_resume());
    client2.send_application_data(b"full-ping").unwrap();
    let c = client2.write_tls();
    server2.read_tls(&c);
    server2.process_new_packets().unwrap();
    assert_eq!(server2.take_received_plaintext(), b"full-ping");
}

/// RFC 5077 §3.4: the client sends a non-empty `session_id` with its
/// ticket and a resuming server MUST echo it in the ServerHello (a full
/// handshake echoes nothing - the server keeps no session-id cache).
// Session tickets need a wall clock: without `std` no ticket is issued.
#[test]
fn tls12_resumption_echoes_the_client_session_id() {
    use crate::tls::codec::{ClientHello, ReadCursor, ServerHello, hs_type, read_record};
    fn hello_session_id(record: &[u8], expect_type: u8) -> Vec<u8> {
        let rec = read_record(record).unwrap().unwrap();
        let mut cur = ReadCursor::new(rec.fragment);
        assert_eq!(cur.u8().unwrap(), expect_type);
        let body = cur.vec_u24().unwrap();
        if expect_type == hs_type::CLIENT_HELLO {
            ClientHello::decode(body).unwrap().session_id
        } else {
            ServerHello::decode(body).unwrap().session_id
        }
    }

    let (server_config, server_cert_der) = rsa_server12();
    let mut roots = RootCertStore::new();
    roots.add_der(server_cert_der.clone()).unwrap();
    let ticket_key = [0x77u8; 32];
    let server_config = server_config
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new(ticket_key)));

    // Phase 1: fresh handshake. No ticket offered → empty id, no echo.
    let mut crng = HmacDrbg::<Sha256>::new(b"tls12-sid-1c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"tls12-sid-1s", b"nonce", &[]);
    let mut client = ClientConnection12::new_with_offer(
        client_config12(roots),
        "loopback.example",
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection12::new(server_config, srng);
    let ch = client.write_tls();
    assert!(hello_session_id(&ch, hs_type::CLIENT_HELLO).is_empty());
    server.read_tls(&ch);
    server.process_new_packets().unwrap();
    let flight = server.write_tls();
    assert!(hello_session_id(&flight, hs_type::SERVER_HELLO).is_empty());
    client.read_tls(&flight);
    client.process_new_packets().unwrap();
    drive_pair(&mut client, &mut server);
    let session = client.take_session().expect("ticket issued");

    // Phase 2: ticket presented → random 32-byte id, echoed verbatim.
    let (server_config2, _) = rsa_server12();
    let server_config2 = server_config2
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new(ticket_key)));
    let mut roots2 = RootCertStore::new();
    roots2.add_der(server_cert_der).unwrap();
    let mut crng = HmacDrbg::<Sha256>::new(b"tls12-sid-2c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"tls12-sid-2s", b"nonce", &[]);
    let mut client2 = ClientConnection12::new_with_offer(
        client_config12(roots2).with_session(session),
        "loopback.example",
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server2 = ServerConnection12::new(server_config2, srng);
    let ch = client2.write_tls();
    let sid = hello_session_id(&ch, hs_type::CLIENT_HELLO);
    assert_eq!(sid.len(), 32);
    server2.read_tls(&ch);
    server2.process_new_packets().unwrap();
    let flight = server2.write_tls();
    assert_eq!(
        hello_session_id(&flight, hs_type::SERVER_HELLO),
        sid,
        "a resuming server must echo the client's session_id"
    );
    client2.read_tls(&flight);
    client2.process_new_packets().unwrap();
    drive_pair(&mut client2, &mut server2);
    assert!(!client2.is_handshaking() && !server2.is_handshaking());
    assert!(client2.did_resume() && server2.did_resume());
}

/// RFC 7627 §5.3 happy path: an EMS-bound session resumes under EMS.
// Session tickets / PSK resumption need a wall clock: without `std`,
// `now()` is 0, no ticket is issued and the age check never runs.
#[test]
fn tls12_resumption_ems_to_ems() {
    let ticket_key = [0x77u8; 32];

    // Phase 1: fresh EMS handshake; harvest a session ticket.
    let (server_config, cert_der) = rsa_server12();
    let server_config = server_config
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new(ticket_key)));
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der.clone()).unwrap();
    let mut crng = HmacDrbg::<Sha256>::new(b"ems-rt-1c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"ems-rt-1s", b"nonce", &[]);
    let mut client = ClientConnection12::new_with_offer(
        client_config12(roots),
        "loopback.example",
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection12::new(server_config, srng);
    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert!(client.ems_negotiated() && server.ems_negotiated());
    let session = client.take_session().expect("ticket issued");
    assert!(session.ems_used, "stored session must record EMS");

    // Phase 2: resume.
    let (server_config2, _) = rsa_server12();
    let server_config2 = server_config2
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new(ticket_key)));
    let mut roots2 = RootCertStore::new();
    roots2.add_der(cert_der).unwrap();
    let mut crng2 = HmacDrbg::<Sha256>::new(b"ems-rt-2c", b"nonce", &[]);
    let srng2 = HmacDrbg::<Sha256>::new(b"ems-rt-2s", b"nonce", &[]);
    let mut client2 = ClientConnection12::new_with_offer(
        client_config12(roots2).with_session(session),
        "loopback.example",
        &mut crng2,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server2 = ServerConnection12::new(server_config2, srng2);
    drive_pair(&mut client2, &mut server2);
    assert!(!client2.is_handshaking() && !server2.is_handshaking());
    assert!(client2.did_resume() && server2.did_resume());
    assert!(client2.ems_negotiated() && server2.ems_negotiated());
}

/// RFC 7627 §5.3: an EMS-bound session that resumes against a server
/// stripping the EMS echo MUST abort with `IllegalParameter`. This is
/// the cross-EMS-resumption guard.
// Session tickets / PSK resumption need a wall clock: without `std`,
// `now()` is 0, no ticket is issued and the age check never runs.
#[test]
fn tls12_resumption_cross_ems_aborts() {
    let ticket_key = [0x77u8; 32];

    // Phase 1: fresh EMS handshake.
    let (server_config, cert_der) = rsa_server12();
    let server_config = server_config
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new(ticket_key)));
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der.clone()).unwrap();
    let mut crng = HmacDrbg::<Sha256>::new(b"cross-ems-1c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"cross-ems-1s", b"nonce", &[]);
    let mut client = ClientConnection12::new_with_offer(
        client_config12(roots),
        "loopback.example",
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection12::new(server_config, srng);
    drive_pair(&mut client, &mut server);
    let session = client.take_session().expect("ticket");
    assert!(session.ems_used);

    // Phase 2: server NOW pretends to not support EMS. The client
    // presents an EMS-bound ticket; the server's stripping flips the
    // expected EMS bit, the gate fires, and the handshake aborts.
    let (server_config2, _) = rsa_server12();
    let server_config2 = server_config2
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new(ticket_key)));
    let mut roots2 = RootCertStore::new();
    roots2.add_der(cert_der).unwrap();
    let mut crng2 = HmacDrbg::<Sha256>::new(b"cross-ems-2c", b"nonce", &[]);
    let srng2 = HmacDrbg::<Sha256>::new(b"cross-ems-2s", b"nonce", &[]);
    let mut client2 = ClientConnection12::new_with_offer(
        client_config12(roots2).with_session(session),
        "loopback.example",
        &mut crng2,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server2 = ServerConnection12::new(server_config2, srng2);
    server2.test_force_no_ems = true;

    // Drive until either side errors.
    let mut client_err: Option<crate::tls::Error> = None;
    let mut server_err: Option<crate::tls::Error> = None;
    for _ in 0..16 {
        let c = client2.write_tls();
        if !c.is_empty() {
            server2.read_tls(&c);
            if let Err(e) = server2.process_new_packets() {
                server_err = Some(e);
                break;
            }
        }
        let s = server2.write_tls();
        if !s.is_empty() {
            client2.read_tls(&s);
            if let Err(e) = client2.process_new_packets() {
                client_err = Some(e);
                break;
            }
        }
        if c.is_empty() && s.is_empty() {
            break;
        }
    }
    // The client detects the mismatch first (server's SH is the message
    // that omits EMS, and the client's `on_server_hello` runs the gate).
    assert!(
        matches!(client_err, Some(crate::tls::Error::IllegalParameter))
            || matches!(server_err, Some(crate::tls::Error::IllegalParameter)),
        "expected IllegalParameter, got client={client_err:?} server={server_err:?}",
    );
}

/// TLS-CORE-1 - RFC 5077 §3.3 permits exactly one `NewSessionTicket`
/// per handshake. The TLS 1.2 client used to accept repeats in
/// `WaitServerFinished` with no once-only flag, appending each to the
/// uncapped transcript buffer: an on-path peer could stream 60 KiB
/// tickets and grow the client's heap 1:1 with what it sent, forever.
#[test]
fn tls12_client_refuses_a_second_new_session_ticket() {
    use crate::tls::codec::{NewSessionTicket12, write_record};
    use crate::tls::conn::{ClientConnection12, ServerConfig12, ServerConnection12};
    use crate::tls::{ContentType, ProtocolVersion};

    let key = rsa_test_key_a();
    let name = DistinguishedName::common_name("loopback.example");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::rsa_server_cert(&key, &name, &validity, "loopback.example");
    let der = cert.to_der().to_vec();
    let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
    let server_config = ServerConfig12::with_rsa(alloc::vec![der.clone()], boxed);
    let mut roots = RootCertStore::new();
    roots.add_der(der).unwrap();

    let mut crng = HmacDrbg::<Sha256>::new(b"nst12-dup-c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"nst12-dup-s", b"nonce", &[]);
    let mut client =
        ClientConnection12::new(client_config12(roots), "loopback.example", &mut crng).unwrap();
    let mut server = ServerConnection12::new(server_config, srng);

    // Full server flight; the client answers with CKE+CCS+Finished and
    // parks in `WaitServerFinished`.
    let ch = client.write_tls();
    server.read_tls(&ch);
    server.process_new_packets().unwrap();
    let flight = server.write_tls();
    client.read_tls(&flight);
    client.process_new_packets().unwrap();
    assert!(!client.write_tls().is_empty(), "client flight expected");

    // One plaintext NewSessionTicket is legal here.
    let nst = NewSessionTicket12 {
        lifetime: 7200,
        ticket: alloc::vec![0x41u8; 60_000],
    }
    .encode();
    let mut rec = Vec::new();
    for chunk in nst.chunks(16 * 1024) {
        write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            chunk,
        )
        .unwrap();
    }
    client.read_tls(&rec);
    client.process_new_packets().unwrap();
    assert!(client.is_handshaking());

    // A second one must be refused, not appended to the transcript.
    client.read_tls(&rec);
    assert!(
        matches!(client.process_new_packets(), Err(Error::UnexpectedMessage)),
        "a repeated NewSessionTicket must be rejected"
    );
    assert!(!client.is_handshaking(), "the connection must be dead");
}

/// TLS-CORE-7(d) - RFC 8446 §4.6.1: `ticket_lifetime == 0` means the
/// ticket must be discarded immediately. It was cached and offered on
/// the next connection like any other.
#[test]
fn client_does_not_cache_a_zero_lifetime_ticket() {
    use crate::tls::codec::NewSessionTicket;

    let (server_config, cert_der) = rsa_server();
    let (mut client, _server) = connected_pair_with_identity(server_config, cert_der, b"nst-zero");
    assert!(client.take_session().is_none(), "no ticket key configured");

    let nst = |lifetime: u32| {
        NewSessionTicket {
            ticket_lifetime: lifetime,
            ticket_age_add: 7,
            ticket_nonce: alloc::vec![0u8; 4],
            ticket: alloc::vec![0x41u8; 32],
            extensions: Vec::new(),
        }
        .encode()
    };
    client.handle_handshake_for_test(&nst(0)).unwrap();
    assert!(
        client.take_session().is_none(),
        "a zero-lifetime ticket must not be cached"
    );
    // Control: a positive lifetime is cached as before.
    client.handle_handshake_for_test(&nst(3600)).unwrap();
    assert!(client.take_session().is_some());
}

/// TLS-CORE-7(e) - the resumption secrets must not leak through
/// `Debug` (log lines, panic messages, `{:?}` in error paths).
#[test]
fn stored_sessions_redact_secrets_in_debug() {
    use super::resume::client::SessionScope;
    use crate::tls::conn::{StoredSession, StoredSession12};

    let s = StoredSession {
        scope: SessionScope {
            server_name: "h".into(),
            ticket: alloc::vec![0xAB; 16],
            lifetime_seconds: 60,
            received_at: 0,
            chain_status: crate::tls::config::ChainStatus::Verified,
        },
        psk: crate::zeroize::Zeroizing::new(alloc::vec![0xCD; 32]),
        age_add: 0,
        max_early_data_size: None,
        early_record_limit: None,
        negotiated_alpn: None,
        cipher_suite: Some(crate::tls::SupportedCipherSuite::Aes128GcmSha256),
    };
    let d = alloc::format!("{s:?}");
    assert!(d.contains("redacted"), "{d}");
    assert!(!d.contains("205") && !d.contains("cd"), "psk leaked: {d}");
    assert!(
        !d.contains("171") && !d.contains("ab"),
        "ticket leaked: {d}"
    );

    let s12 = StoredSession12 {
        scope: SessionScope {
            ticket: alloc::vec![0xAB; 16],
            received_at: crate::tls::connection::clock().unwrap(),
            server_name: alloc::string::String::from("example.com"),
            chain_status: crate::tls::config::ChainStatus::Verified,
            lifetime_seconds: 0,
        },
        master_secret: [0xEE; 48].into(),
        cipher_suite: Some(crate::tls::SupportedCipherSuite::EcdheRsaAes128GcmSha256),
        alpn: None,
        ems_used: true,
    };
    let d = alloc::format!("{s12:?}");
    assert!(d.contains("redacted"), "{d}");
    assert!(
        !d.contains("238") && !d.contains("ee"),
        "master secret leaked: {d}"
    );
    assert!(!d.contains("171"), "ticket leaked: {d}");
}

/// TLS-CORE-4(c) - TLS 1.3: a ticket minted by a listener that did not
/// authenticate the client used to resume on an mTLS-required listener
/// sharing the ticket key, skipping `CertificateRequest` entirely. The
/// ticket now records the client-auth status; an mTLS-required listener
/// ignores a no-auth ticket and runs a full handshake, which still
/// demands (and validates) the client certificate.
// Session tickets / PSK resumption need a wall clock: without `std`,
// `now()` is 0, no ticket is issued and the age check never runs.
#[test]
fn tls13_no_auth_ticket_does_not_resume_on_mtls_required_listener() {
    use crate::tls::opts::EngineIdentity;

    let ticket_key = [0x4au8; 32];
    let (client_cert_der, client_key) = ed25519_client_cert(b"core4-13");

    // Phase 1: a no-auth listener issues a ticket.
    let (server_config, cert_der) = rsa_server();
    let (mut client, server) = connected_pair_with_identity(
        server_config
            .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new(ticket_key))),
        cert_der.clone(),
        b"c4-13-1",
    );
    assert!(server.peer_certificates().is_none());
    let session = client.take_session().expect("ticket issued");

    let mtls_server = |tag: &[u8]| {
        let mut server_roots = RootCertStore::new();
        server_roots.add_der(client_cert_der.clone()).unwrap();
        let (cfg, _) = rsa_server();
        let cfg = cfg
            .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new(ticket_key)))
            .configure(|opts| {
                opts.client_auth = Some(crate::tls::ClientAuth::new(server_roots, true));
            });
        ServerConnection::new(cfg, HmacDrbg::<Sha256>::new(tag, b"s", &[]))
    };
    let client_with = |tag: &[u8], cc: Option<EngineIdentity>| {
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der.clone()).unwrap();
        let mut cfg = client_config(roots).with_session(session.clone());
        if let Some(cc) = cc {
            cfg = cfg.configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc)));
        }
        let mut crng = HmacDrbg::<Sha256>::new(tag, b"c", &[]);
        ClientConnection::new_with_offer(
            cfg,
            "loopback.example",
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        )
    };

    // Phase 2a: the ticket on an mTLS-required listener, client has no
    // certificate → the server ignores the ticket, asks for one, and
    // refuses the empty Certificate.
    let mut server2 = mtls_server(b"c4-13-2");
    let mut client2 = client_with(b"c4-13-2", None);
    assert!(matches!(
        try_drive_pair(&mut client2, &mut server2),
        Err(Error::CertificateRequired)
    ));
    assert!(!server2.psk_used(), "the no-auth ticket must not resume");

    // Phase 2b: same ticket, client does hold a certificate → a full,
    // client-authenticated handshake (not a resumption).
    let mut server3 = mtls_server(b"c4-13-3");
    let cc = EngineIdentity::with_ed25519(alloc::vec![client_cert_der.clone()], client_key);
    let mut client3 = client_with(b"c4-13-3", Some(cc));
    try_drive_pair(&mut client3, &mut server3).unwrap();
    assert!(!client3.is_handshaking() && !server3.is_handshaking());
    assert!(!server3.psk_used() && !client3.psk_accepted());
    assert_eq!(
        server3.peer_certificates().unwrap().as_slice(),
        &[client_cert_der.clone()][..]
    );
}

/// TLS-CORE-4(c) - TLS 1.3: a ticket from a client-authenticated
/// handshake resumes on an mTLS-required listener and restores the
/// client leaf into `peer_certificates()`.
// Session tickets / PSK resumption need a wall clock: without `std`,
// `now()` is 0, no ticket is issued and the age check never runs.
#[test]
fn tls13_mtls_ticket_resumes_and_restores_peer_certificates() {
    use crate::tls::opts::EngineIdentity;

    let ticket_key = [0x4bu8; 32];
    // `ed25519_client_cert` is deterministic: the same seed yields the
    // same cert + key, so each connection gets its own config.
    let (client_cert_der, _) = ed25519_client_cert(b"core4-13m");
    let cc = || {
        let (der, key) = ed25519_client_cert(b"core4-13m");
        EngineIdentity::with_ed25519(alloc::vec![der], key)
    };
    let (server_cfg, cert_der) = rsa_server();

    let mtls_cfg = |cfg: ServerConfig| {
        let mut server_roots = RootCertStore::new();
        server_roots.add_der(client_cert_der.clone()).unwrap();
        cfg.configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new(ticket_key)))
            .configure(|opts| {
                opts.client_auth = Some(crate::tls::ClientAuth::new(server_roots, true));
            })
    };
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der.clone()).unwrap();

    // Phase 1: mTLS handshake, ticket issued.
    let mut crng = HmacDrbg::<Sha256>::new(b"c4-13m-1", b"c", &[]);
    let mut client = ClientConnection::new_with_offer(
        client_config(roots).configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc()))),
        "loopback.example",
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection::new(
        mtls_cfg(server_cfg),
        HmacDrbg::<Sha256>::new(b"c4-13m-1", b"s", &[]),
    );
    try_drive_pair(&mut client, &mut server).unwrap();
    assert_eq!(
        server.peer_certificates().unwrap().as_slice(),
        &[client_cert_der.clone()][..]
    );
    let session = client.take_session().expect("ticket issued");

    // Phase 2: resume on another mTLS-required listener.
    let (server_cfg2, _) = rsa_server();
    let mut roots2 = RootCertStore::new();
    roots2.add_der(cert_der).unwrap();
    let mut crng2 = HmacDrbg::<Sha256>::new(b"c4-13m-2", b"c", &[]);
    let mut client2 = ClientConnection::new_with_offer(
        client_config(roots2)
            .configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc())))
            .with_session(session),
        "loopback.example",
        &mut crng2,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server2 = ServerConnection::new(
        mtls_cfg(server_cfg2),
        HmacDrbg::<Sha256>::new(b"c4-13m-2", b"s", &[]),
    );
    try_drive_pair(&mut client2, &mut server2).unwrap();
    assert!(server2.psk_used() && client2.psk_accepted(), "must resume");
    assert_eq!(
        server2.peer_certificates().unwrap().as_slice(),
        &[client_cert_der][..],
        "the issuing handshake's client identity is restored"
    );
}

/// TLS-CORE-4(c) - TLS 1.2 twin of
/// `tls13_no_auth_ticket_does_not_resume_on_mtls_required_listener`.
// Session tickets / PSK resumption need a wall clock: without `std`,
// `now()` is 0, no ticket is issued and the age check never runs.
#[test]
fn tls12_no_auth_ticket_does_not_resume_on_mtls_required_listener() {
    use crate::tls::conn::{ClientConnection12, ServerConnection12};
    use crate::tls::opts::EngineIdentity;

    let ticket_key = [0x4cu8; 32];
    let (client_cert_der, client_key) = ed25519_client_cert(b"core4-12");

    // Phase 1: no-auth listener issues a ticket.
    let (cfg, server_der) = server12_cfg(ticket_key, None);
    let mut roots = RootCertStore::new();
    roots.add_der(server_der.clone()).unwrap();
    let mut crng = HmacDrbg::<Sha256>::new(b"c4-12-1", b"c", &[]);
    let mut client = ClientConnection12::new_with_offer(
        client_config12(roots),
        "loopback.example",
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection12::new(cfg, HmacDrbg::<Sha256>::new(b"c4-12-1", b"s", &[]));
    try_drive_pair(&mut client, &mut server).unwrap();
    let session = client.take_session().expect("ticket issued");

    let client_with = |tag: &[u8], cc: Option<EngineIdentity>| {
        let mut roots = RootCertStore::new();
        roots.add_der(server_der.clone()).unwrap();
        let mut cfg = client_config12(roots).with_session(session.clone());
        if let Some(cc) = cc {
            cfg = cfg.configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc)));
        }
        let mut crng = HmacDrbg::<Sha256>::new(tag, b"c", &[]);
        ClientConnection12::new_with_offer(
            cfg,
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        )
    };

    // Phase 2a: mTLS-required listener, client without a certificate.
    let (cfg2, _) = server12_cfg(ticket_key, Some(&client_cert_der));
    let mut server2 = ServerConnection12::new(cfg2, HmacDrbg::<Sha256>::new(b"c4-12-2", b"s", &[]));
    let mut client2 = client_with(b"c4-12-2", None);
    assert!(matches!(
        try_drive_pair(&mut client2, &mut server2),
        Err(Error::CertificateRequired)
    ));
    assert!(!server2.did_resume(), "the no-auth ticket must not resume");

    // Phase 2b: same ticket, client holds a certificate → full mTLS
    // handshake, not a resumption.
    let (cfg3, _) = server12_cfg(ticket_key, Some(&client_cert_der));
    let mut server3 = ServerConnection12::new(cfg3, HmacDrbg::<Sha256>::new(b"c4-12-3", b"s", &[]));
    let cc = EngineIdentity::with_ed25519(alloc::vec![client_cert_der.clone()], client_key);
    let mut client3 = client_with(b"c4-12-3", Some(cc));
    try_drive_pair(&mut client3, &mut server3).unwrap();
    assert!(!server3.did_resume() && !client3.did_resume());
    assert_eq!(
        server3.peer_certificates().unwrap().as_slice(),
        &[client_cert_der][..]
    );
}

/// TLS-CORE-4(c) - TLS 1.2 twin of
/// `tls13_mtls_ticket_resumes_and_restores_peer_certificates`.
// Session tickets / PSK resumption need a wall clock: without `std`,
// `now()` is 0, no ticket is issued and the age check never runs.
#[test]
fn tls12_mtls_ticket_resumes_and_restores_peer_certificates() {
    use crate::tls::conn::{ClientConnection12, ServerConnection12};
    use crate::tls::opts::EngineIdentity;

    let ticket_key = [0x4du8; 32];
    let (client_cert_der, _) = ed25519_client_cert(b"core4-12m");

    let run = |tag: &[u8], session: Option<crate::tls::conn::StoredSession12>| {
        let (cfg, server_der) = server12_cfg(ticket_key, Some(&client_cert_der));
        let mut roots = RootCertStore::new();
        roots.add_der(server_der).unwrap();
        // Deterministic: same seed → same cert + key as `client_cert_der`.
        let (der, key) = ed25519_client_cert(b"core4-12m");
        let cc = EngineIdentity::with_ed25519(alloc::vec![der], key);
        let mut ccfg = client_config12(roots)
            .configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc)));
        if let Some(s) = session {
            ccfg = ccfg.with_session(s);
        }
        let mut crng = HmacDrbg::<Sha256>::new(tag, b"c", &[]);
        let mut client = ClientConnection12::new_with_offer(
            ccfg,
            "loopback.example",
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(cfg, HmacDrbg::<Sha256>::new(tag, b"s", &[]));
        try_drive_pair(&mut client, &mut server).unwrap();
        (client, server)
    };

    let (mut client, server) = run(b"c4-12m-1", None);
    assert!(!server.did_resume());
    assert_eq!(
        server.peer_certificates().unwrap().as_slice(),
        &[client_cert_der.clone()][..]
    );
    let session = client.take_session().expect("ticket issued");

    let (client2, server2) = run(b"c4-12m-2", Some(session));
    assert!(server2.did_resume() && client2.did_resume(), "must resume");
    assert_eq!(
        server2.peer_certificates().unwrap().as_slice(),
        &[client_cert_der][..],
        "the issuing handshake's client identity is restored"
    );
}

/// RFC 8446 §4.2.11.2 / §4.1.4: resumption survives a HelloRetryRequest.
/// The CH2 binder is computed over `message_hash(CH1) ‖ HRR ‖ truncated
/// CH2` on the client and verified over the same transcript on the
/// server; the PSK is selected in CH2 and the handshake completes as a
/// resumption.
// Session tickets / PSK resumption need a wall clock: without `std`,
// `now()` is 0, no ticket is issued and the age check never runs.
#[test]
fn psk_resumption_survives_hello_retry_request() {
    use crate::tls::codec::{ExtensionType, extension as ext};

    let (session, cert_der) = hrr_psk_session(b"hrr-psk", 0);
    let (mut client, mut server) = hrr_psk_pair(b"hrr-psk", session, cert_der, 0);
    let ch2_rec = hrr_psk_ch2(&mut client, &mut server);

    let ch2 = decode_ch_record(&ch2_rec);
    assert!(
        ext::find(&ch2.extensions, ExtensionType::PRE_SHARED_KEY).is_some(),
        "CH2 must still offer the PSK"
    );
    let shares =
        ext::parse_client_key_shares(ext::find(&ch2.extensions, ExtensionType::KEY_SHARE).unwrap())
            .unwrap();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0].0, NamedGroup::SECP256R1);

    server.read_tls(&ch2_rec);
    server
        .process_new_packets()
        .expect("server must accept the HRR-transcript-bound CH2 binder");
    try_drive_pair(&mut client, &mut server).unwrap();
    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert!(server.psk_used(), "server must resume in CH2");
    assert!(client.psk_accepted(), "client must see PSK acceptance");

    client.send_application_data(b"hrr-resumed").unwrap();
    let c = client.write_tls();
    server.read_tls(&c);
    server.process_new_packets().unwrap();
    assert_eq!(server.take_received_plaintext(), b"hrr-resumed");
    server.send_application_data(b"ack").unwrap();
    let s = server.write_tls();
    client.read_tls(&s);
    client.process_new_packets().unwrap();
    assert_eq!(client.take_received_plaintext(), b"ack");
}

/// The pre-fix client computed the CH2 binder over `Hash(truncated CH2)`
/// alone. Rebuild that binder by hand into the real CH2 and confirm the
/// server rejects it with `decrypt_error` - the binder must be bound to
/// the HRR-inclusive transcript.
// Session tickets / PSK resumption need a wall clock: without `std`,
// `now()` is 0, no ticket is issued and the age check never runs.
#[test]
fn hrr_ch2_with_ch2_only_binder_is_rejected() {
    use crate::hash::Hmac;
    use crate::tls::crypto::{HashAlg, KeySchedule, finished_key};

    let (session, cert_der) = hrr_psk_session(b"hrr-psk-old", 0);
    let psk = session.psk.clone();
    assert_eq!(session.hash(), Some(HashAlg::Sha256));
    let (mut client, mut server) = hrr_psk_pair(b"hrr-psk-old", session, cert_der, 0);
    let mut ch2_rec = hrr_psk_ch2(&mut client, &mut server);

    // One identity, SHA-256 binder: the trailer is
    // `u16 binders_len ‖ u8 binder_len ‖ binder(32)` = 35 bytes.
    let msg_start = 5;
    let truncated_len = ch2_rec.len() - 35;
    let ks = KeySchedule::with_psk(HashAlg::Sha256, &psk);
    let fk = finished_key(HashAlg::Sha256, &ks.binder_key(b"res binder"));
    let th = HashAlg::Sha256.hash(&ch2_rec[msg_start..truncated_len]);
    let old_binder = Hmac::<Sha256>::mac(crate::hash::HmacKey::new(fk.as_slice()), th.as_slice());
    let n = ch2_rec.len();
    assert_ne!(
        &ch2_rec[n - 32..],
        old_binder.as_ref(),
        "the fixed client must not produce the CH2-only binder"
    );
    ch2_rec[n - 32..].copy_from_slice(old_binder.as_ref());

    server.read_tls(&ch2_rec);
    assert!(
        matches!(server.process_new_packets(), Err(Error::DecryptError)),
        "a binder over the truncated CH2 alone must be rejected"
    );
}

/// RFC 8446 §4.2.11: `ServerHello.pre_shared_key.selected_identity` is
/// the index of the identity the server actually resumed. The server used
/// to echo `0` whichever identity's ticket decrypted, so a client offering
/// several PSKs with an unusable one first would seed its key schedule
/// from the wrong PSK and fail at Finished.
// Session tickets / PSK resumption need a wall clock: without `std`,
// `now()` is 0, no ticket is issued and the age check never runs.
#[test]
fn server_echoes_the_index_of_the_selected_psk_identity() {
    use crate::hash::Hmac;
    use crate::tls::codec::{
        ExtensionType, ReadCursor, ServerHello, extension as ext, read_handshake, read_record,
    };
    use crate::tls::crypto::{HashAlg, KeySchedule, finished_key};

    let (session, cert_der) = hrr_psk_session(b"psk-idx", 0);
    let psk = session.psk.clone();
    assert_eq!(session.hash(), Some(HashAlg::Sha256));
    let (server_config, _) = rsa_server();
    let server_config = server_config
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0x7cu8; 32])));
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();
    let mut crng = HmacDrbg::<Sha256>::new(b"psk-idx", b"c2", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"psk-idx", b"s2", &[]);
    let mut client = ClientConnection::new_with_offer(
        client_config(roots).with_session(session),
        "loopback.example",
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection::new(server_config, srng);

    // Rebuild the client's hello with two identities - junk first, the
    // real ticket second - and the real binder recomputed over the new
    // truncated hello (the junk binder is never checked: its ticket does
    // not decrypt).
    let ch1_rec = client.write_tls();
    let mut ch = decode_ch_record(&ch1_rec);
    let (ty, body) = ch.extensions.pop().expect("pre_shared_key is last");
    assert_eq!(ty, ExtensionType::PRE_SHARED_KEY);
    let (identities, _) = ext::parse_client_pre_shared_key(&body).unwrap();
    let (real_ticket, age) = identities[0].clone();
    let junk = alloc::vec![0x5au8; real_ticket.len()];
    let (psk_ext, binders_len) =
        ext::client_pre_shared_key_placeholder(&[(junk, 0, 32), (real_ticket, age, 32)]).unwrap();
    ch.extensions.push(psk_ext);
    let mut msg = ch.encode();
    let truncated_len = msg.len() - binders_len;
    let ks = KeySchedule::with_psk(HashAlg::Sha256, &psk);
    let fk = finished_key(HashAlg::Sha256, &ks.binder_key(b"res binder"));
    let th = HashAlg::Sha256.hash(&msg[..truncated_len]);
    let binder = Hmac::<Sha256>::mac(crate::hash::HmacKey::new(fk.as_slice()), th.as_slice());
    let n = msg.len();
    msg[n - 32..].copy_from_slice(binder.as_ref());
    let mut rec = alloc::vec![0x16u8, 0x03, 0x03];
    rec.extend_from_slice(&u16::try_from(msg.len()).unwrap().to_be_bytes());
    rec.extend_from_slice(&msg);

    server.read_tls(&rec);
    server
        .process_new_packets()
        .expect("the second identity must resume");
    assert!(server.psk_used());
    let flight = server.write_tls();
    let sh_rec = read_record(&flight).unwrap().unwrap();
    let mut c = ReadCursor::new(sh_rec.fragment);
    let (ty, body) = read_handshake(&mut c).unwrap();
    assert_eq!(ty, crate::tls::codec::hs_type::SERVER_HELLO);
    let sh = ServerHello::decode(body).unwrap();
    let selected = ext::parse_server_pre_shared_key(
        ext::find(&sh.extensions, ExtensionType::PRE_SHARED_KEY).expect("PSK accepted"),
    )
    .unwrap();
    assert_eq!(
        selected, 1,
        "selected_identity must name the identity whose ticket resumed"
    );
}

/// TLS 1.2 server config (RSA) with a ticket key, optionally
/// mTLS-required against `client_root`.
// Only the `std`-gated resumption cases use this.
fn server12_cfg(
    ticket_key: [u8; 32],
    client_root: Option<&[u8]>,
) -> (crate::tls::conn::ServerConfig12, Vec<u8>) {
    use crate::tls::conn::ServerConfig12;
    let key = rsa_test_key_a();
    let name = DistinguishedName::common_name("loopback.example");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::rsa_server_cert(&key, &name, &validity, "loopback.example");
    let der = cert.to_der().to_vec();
    let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
    let mut cfg = ServerConfig12::with_rsa(alloc::vec![der.clone()], boxed)
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new(ticket_key)));
    if let Some(root) = client_root {
        let mut roots = RootCertStore::new();
        roots.add_der(root.to_vec()).unwrap();
        cfg =
            cfg.configure(|opts| opts.client_auth = Some(crate::tls::ClientAuth::new(roots, true)));
    }
    (cfg, der)
}
