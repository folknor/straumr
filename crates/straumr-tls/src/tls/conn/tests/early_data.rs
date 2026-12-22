use super::*;

/// 0-RTT round-trip: phase 1 establishes a ticket with
/// `max_early_data_size > 0`; phase 2 writes early data which the server
/// reads under the early traffic key, before the handshake completes.
// Session tickets / PSK resumption need a wall clock: without `std`,
// `now()` is 0, no ticket is issued and the age check never runs.
#[test]
fn zero_rtt_echo() {
    zero_rtt_with_limits(None, None, false);
}

#[test]
fn early_records_follow_the_issuing_handshake_limit() {
    zero_rtt_with_limits(Some(128), Some(64), false);
    zero_rtt_with_limits(Some(64), Some(128), false);
    zero_rtt_with_limits(Some(64), Some(128), true);
}

/// A pinned `verification_time` is a clock that never advances, so the
/// RFC 8446 §8.2 ticket-age check against it cannot bound replay: a
/// captured 0-RTT flight would stay "fresh" forever. Such a server must
/// refuse early data (with or without a `ReplayWindow`, whose entries
/// only outlive the freshness horizon), must not advertise it in its own
/// tickets, and must still resume over 1-RTT. The live-clock acceptance
/// path is covered by `zero_rtt_echo`.
#[test]
fn zero_rtt_refused_under_pinned_verification_time() {
    fn connect(
        server_config: ServerConfig,
        cert_der: Vec<u8>,
        session: Option<super::StoredSession>,
        early: Option<&[u8]>,
        label: &[u8],
    ) -> (ClientConnection, ServerConnection<HmacDrbg<Sha256>>) {
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut config = client_config(roots);
        if let Some(session) = session {
            config = config.with_session(session);
        }
        let mut crng = HmacDrbg::<Sha256>::new(label, b"client", &[]);
        let srng = HmacDrbg::<Sha256>::new(label, b"server", &[]);
        let mut client = ClientConnection::new_with_offer(
            config,
            loopback(),
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);
        if let Some(early) = early {
            client.write_early_data(early).unwrap();
        }
        drive_pair(&mut client, &mut server);
        (client, server)
    }
    // The pinned time is the real "now", so a ticket the live-clock
    // server issues a moment earlier is in its lifetime *and* inside the
    // ±10 s age tolerance: before the fix this flight was accepted.
    let pinned_now = || {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        Time::from_unix(secs)
    };
    const KEY: [u8; 32] = [0x3au8; 32];

    for with_window in [false, true] {
        // A live-clock server hands out a ticket advertising 0-RTT.
        let (live, cert_der) = rsa_server();
        let live = live
            .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new(KEY)))
            .with_max_early_data(16384);
        let (mut client, _server) = connect(live, cert_der, None, None, b"pinned-0rtt-issue");
        let session = client.take_session().expect("ticket");
        assert_eq!(
            session.max_early_data_size,
            core::num::NonZeroU32::new(16384)
        );

        // The same ticket + early data against a pinned-clock server.
        let (pinned, cert_der) = rsa_server();
        let mut pinned = pinned
            .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new(KEY)))
            .with_max_early_data(16384)
            .configure(|opts| opts.verification_time = Some(pinned_now()));
        if with_window {
            pinned = pinned.with_replay_window(super::ReplayWindow::new());
        }
        let (mut client, mut server) = connect(
            pinned,
            cert_der,
            Some(session),
            Some(b"replayable"),
            b"pinned-0rtt-offer",
        );
        assert!(server.early_data_offered());
        assert!(
            !server.early_data_accepted(),
            "pinned clock must refuse 0-RTT (replay window: {with_window})"
        );
        assert!(!client.early_data_accepted());
        assert!(server.take_early_data().is_empty());
        // ... but the handshake is a 1-RTT *resumption*, not a full one.
        assert!(server.psk_used(), "resumption must survive a pinned clock");
        assert!(client.psk_accepted());
        client.send_application_data(b"one-rtt").unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"one-rtt");
        assert!(server.take_early_data().is_empty());

        // The pinned server's own ticket does not invite early data,
        // and resumes.
        let session = client.take_session().expect("ticket from pinned server");
        assert!(
            session.max_early_data_size.is_none(),
            "a server that never accepts 0-RTT must not advertise it"
        );
        let (pinned, cert_der) = rsa_server();
        let pinned = pinned
            .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new(KEY)))
            .with_max_early_data(16384)
            .configure(|opts| opts.verification_time = Some(pinned_now()));
        let (client, server) =
            connect(pinned, cert_der, Some(session), None, b"pinned-0rtt-resume");
        assert!(server.psk_used() && client.psk_accepted());
        assert!(!server.early_data_accepted());
    }
}

/// RFC 8446 §4.2.10: the server MUST refuse 0-RTT when the ALPN
/// protocol selected on the new connection differs from the one in
/// use on the connection that issued the ticket. The refusal is NOT
/// an abort - the 1-RTT resumption handshake completes normally.
// Session tickets / PSK resumption need a wall clock: without `std`,
// `now()` is 0, no ticket is issued and the age check never runs.
#[test]
fn zero_rtt_rejected_on_alpn_mismatch() {
    // Phase 1: establish a ticket on a connection that negotiated "h2".
    let (server_config, cert_der) = rsa_server();
    let server_config = server_config
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0x44u8; 32])))
        .with_max_early_data(16384)
        .configure(|opts| opts.alpn_protocols = alloc::vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = HmacDrbg::<Sha256>::new(b"alpn0rtt-client-1", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"alpn0rtt-server-1", b"nonce", &[]);
    let mut client = ClientConnection::new_with_offer(
        client_config(roots).configure(|opts| opts.alpn_protocols = alloc::vec![b"h2".to_vec()]),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection::new(server_config, srng);
    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking() && !server.is_handshaking());
    let session = client.take_session().expect("ticket");
    assert_eq!(session.negotiated_alpn.as_deref(), Some(b"h2".as_slice()));
    assert_eq!(
        session.max_early_data_size,
        core::num::NonZeroU32::new(16384)
    );

    // Phase 2: resume offering ONLY "http/1.1". The session still
    // advertises 0-RTT capability, so the ClientHello carries the
    // early_data extension; the server must select "http/1.1", spot
    // the mismatch against the ticket's "h2", and refuse 0-RTT while
    // letting the PSK handshake complete.
    let (server_config2, cert_der2) = rsa_server();
    let server_config2 = server_config2
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0x44u8; 32])))
        .with_max_early_data(16384)
        .configure(|opts| opts.alpn_protocols = alloc::vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    let mut roots2 = RootCertStore::new();
    roots2.add_der(cert_der2).unwrap();

    let mut crng2 = HmacDrbg::<Sha256>::new(b"alpn0rtt-client-2", b"nonce", &[]);
    let srng2 = HmacDrbg::<Sha256>::new(b"alpn0rtt-server-2", b"nonce", &[]);
    let mut client2 = ClientConnection::new_with_offer(
        client_config(roots2)
            .configure(|opts| opts.alpn_protocols = alloc::vec![b"http/1.1".to_vec()])
            .with_session(session),
        loopback(),
        &mut crng2,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server2 = ServerConnection::new(server_config2, srng2);

    drive_pair(&mut client2, &mut server2);
    assert!(
        !client2.is_handshaking() && !server2.is_handshaking(),
        "ALPN mismatch must refuse 0-RTT, not abort the handshake"
    );
    assert!(
        !server2.early_data_accepted(),
        "server must refuse 0-RTT when ALPN differs from the ticket's"
    );
    assert!(!client2.early_data_accepted());
    assert_eq!(server2.alpn_protocol(), Some(b"http/1.1".as_slice()));

    // 1-RTT application data still flows.
    client2.send_application_data(b"post-reject").unwrap();
    let c = client2.write_tls();
    server2.read_tls(&c);
    server2.process_new_packets().unwrap();
    assert_eq!(server2.take_received_plaintext(), b"post-reject");
}

/// RFC 8446 §8.2: the server compares the client's reported ticket age
/// (de-obfuscated with the ticket's `ticket_age_add`) against its own
/// expected age and refuses 0-RTT when they deviate beyond the window.
/// Tampering with the session's `age_add` skews the reported age by
/// ~60 s; 0-RTT must be refused while the resumption handshake itself
/// completes.
// Session tickets / PSK resumption need a wall clock: without `std`,
// `now()` is 0, no ticket is issued and the age check never runs.
#[test]
fn zero_rtt_rejected_on_stale_ticket_age() {
    let (server_config, cert_der) = rsa_server();
    let server_config = server_config
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0x55u8; 32])))
        .with_max_early_data(16384);
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    // Phase 1: establish a ticket.
    let mut crng = HmacDrbg::<Sha256>::new(b"age0rtt-client-1", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"age0rtt-server-1", b"nonce", &[]);
    let mut client = ClientConnection::new_with_offer(
        client_config(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection::new(server_config, srng);
    drive_pair(&mut client, &mut server);
    let mut session = client.take_session().expect("ticket");
    // Skew the obfuscator: the client now reports an age ~60 s larger
    // than the server's expected age, well outside the ~10 s window.
    session.age_add = session.age_add.wrapping_add(60_000);

    // Phase 2: resume with the skewed age. 0-RTT must be refused;
    // the PSK handshake completes.
    let (server_config2, cert_der2) = rsa_server();
    let server_config2 = server_config2
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0x55u8; 32])))
        .with_max_early_data(16384);
    let mut roots2 = RootCertStore::new();
    roots2.add_der(cert_der2).unwrap();

    let mut crng2 = HmacDrbg::<Sha256>::new(b"age0rtt-client-2", b"nonce", &[]);
    let srng2 = HmacDrbg::<Sha256>::new(b"age0rtt-server-2", b"nonce", &[]);
    let mut client2 = ClientConnection::new_with_offer(
        client_config(roots2).with_session(session),
        loopback(),
        &mut crng2,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server2 = ServerConnection::new(server_config2, srng2);

    drive_pair(&mut client2, &mut server2);
    assert!(
        !client2.is_handshaking() && !server2.is_handshaking(),
        "stale ticket age must refuse 0-RTT, not abort the handshake"
    );
    assert!(
        !server2.early_data_accepted(),
        "server must refuse 0-RTT when the reported ticket age is stale"
    );
    assert!(!client2.early_data_accepted());

    // 1-RTT application data still flows.
    client2.send_application_data(b"post-stale").unwrap();
    let c = client2.write_tls();
    server2.read_tls(&c);
    server2.process_new_packets().unwrap();
    assert_eq!(server2.take_received_plaintext(), b"post-stale");
}

/// 0-RTT replay detection: when a ReplayWindow is shared across two
/// servers, a second connection presenting the same binder is refused
/// 0-RTT (the handshake still completes via the regular PSK path, so
/// the replayed early data is silently dropped).
#[test]
fn zero_rtt_replay_detected() {
    zero_rtt_replay_across_two_servers(Some(&crate::tls::ReplayWindow::new()));
}

/// Two servers configured separately, neither given a window, still
/// refuse each other's replays: both use the process-wide window.
#[test]
fn zero_rtt_replay_detected_without_a_configured_window() {
    use crate::tls::ReplayWindow;
    assert!(ReplayWindow::shared().same_as(&ReplayWindow::shared()));
    zero_rtt_replay_across_two_servers(None);
}

/// E-1 (HIGH #5) - RFC 8446 §4.2.10: a 0-RTT client that pushes more
/// plaintext under the early-data key than the server's
/// `max_early_data_size` budget MUST be terminated with
/// `unexpected_message`. Regression guard for the byte-budget enforcement
/// that lives in `process_new_packets`.
// Session tickets / PSK resumption need a wall clock: without `std`,
// `now()` is 0, no ticket is issued and the age check never runs.
#[test]
fn server_rejects_excess_early_data() {
    // Phase 1: establish a session with a tight 0-RTT budget.
    const BUDGET: u32 = 100;
    let (server_config, cert_der) = rsa_server();
    let server_config = server_config
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0x5au8; 32])))
        .with_max_early_data(BUDGET);
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = HmacDrbg::<Sha256>::new(b"0rtt-budget-c1", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"0rtt-budget-s1", b"nonce", &[]);
    let mut client = ClientConnection::new_with_offer(
        client_config(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection::new(server_config, srng);
    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking() && !server.is_handshaking());
    let session = client.take_session().expect("ticket");
    assert_eq!(
        session.max_early_data_size,
        core::num::NonZeroU32::new(BUDGET)
    );

    // A dishonest peer ignores the advertised allowance. Change only
    // its local view, leaving the authenticated ticket untouched.
    let mut session = session;
    session.max_early_data_size = core::num::NonZeroU32::new(2 * BUDGET);

    // Phase 2: client offers 0-RTT and sends 200 bytes - over the
    // server's 100-byte limit. The server must terminate the
    // handshake with `unexpected_message`.
    let (server_config2, cert_der2) = rsa_server();
    let server_config2 = server_config2
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0x5au8; 32])))
        .with_max_early_data(BUDGET);
    let mut roots2 = RootCertStore::new();
    roots2.add_der(cert_der2).unwrap();

    let mut crng2 = HmacDrbg::<Sha256>::new(b"0rtt-budget-c2", b"nonce", &[]);
    let srng2 = HmacDrbg::<Sha256>::new(b"0rtt-budget-s2", b"nonce", &[]);
    let mut client2 = ClientConnection::new_with_offer(
        client_config(roots2).with_session(session),
        loopback(),
        &mut crng2,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server2 = ServerConnection::new(server_config2, srng2);

    // 200 bytes of 0-RTT data - 2x the server's budget. The client
    // packs this into a single ApplicationData record under the
    // early-data key (fits well below the 2^14 record cap).
    let payload = alloc::vec![0xCDu8; (BUDGET as usize) * 2];
    client2.write_early_data(&payload).unwrap();

    let bytes = client2.write_tls();
    server2.read_tls(&bytes);
    let err = server2.process_new_packets().unwrap_err();
    assert!(
        matches!(err, crate::tls::Error::UnexpectedMessage),
        "expected UnexpectedMessage on early-data budget overflow, got {err:?}"
    );
    // The server must have emitted a fatal alert.
    let alert_bytes = server2.write_tls();
    assert!(!alert_bytes.is_empty(), "server should emit a fatal alert");
}

/// E-1 negative control: when 0-RTT data is split into multiple records
/// whose plaintexts sum to exactly the budget, the server still accepts
/// them (boundary case - `consumed == remaining`).
// Session tickets / PSK resumption need a wall clock: without `std`,
// `now()` is 0, no ticket is issued and the age check never runs.
#[test]
fn server_accepts_early_data_exactly_at_budget() {
    const BUDGET: u32 = 64;
    // Phase 1.
    let (server_config, cert_der) = rsa_server();
    let server_config = server_config
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0x77u8; 32])))
        .with_max_early_data(BUDGET);
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();
    let mut crng = HmacDrbg::<Sha256>::new(b"0rtt-exact-c1", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"0rtt-exact-s1", b"nonce", &[]);
    let mut client = ClientConnection::new_with_offer(
        client_config(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection::new(server_config, srng);
    drive_pair(&mut client, &mut server);
    let session = client.take_session().expect("ticket");

    // An excess write queues nothing and leaves the full balance available.
    for split in [0, 17] {
        let mut peer = ClientConnection::new_with_offer(
            client_config(RootCertStore::new()).with_session(session.clone()),
            loopback(),
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let data = [1; BUDGET as usize + 1];
        if split != 0 {
            peer.write_early_data(&data[..split]).unwrap();
        }
        let _ = peer.write_tls();
        assert_eq!(
            peer.write_early_data(&data[split..]),
            Err(crate::tls::Error::EarlyDataLimit)
        );
        assert!(peer.write_tls().is_empty());
        peer.write_early_data(&data[split..BUDGET as usize])
            .unwrap();
        assert_eq!(
            peer.write_early_data(&[1]),
            Err(crate::tls::Error::EarlyDataLimit)
        );
    }

    // Phase 2: send exactly BUDGET bytes.
    let (server_config2, cert_der2) = rsa_server();
    let _ = cert_der2;
    let server_config2 = server_config2
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0x77u8; 32])))
        .with_max_early_data(BUDGET);
    let mut crng2 = HmacDrbg::<Sha256>::new(b"0rtt-exact-c2", b"nonce", &[]);
    let srng2 = HmacDrbg::<Sha256>::new(b"0rtt-exact-s2", b"nonce", &[]);
    let mut client2 = ClientConnection::new_with_offer(
        client_config(RootCertStore::new()).with_session(session),
        loopback(),
        &mut crng2,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server2 = ServerConnection::new(server_config2, srng2);

    let payload = alloc::vec![0x11u8; BUDGET as usize];
    client2.write_early_data(&payload[..17]).unwrap();
    client2.write_early_data(&payload[17..]).unwrap();
    drive_pair(&mut client2, &mut server2);
    assert!(!client2.is_handshaking() && !server2.is_handshaking());
    assert!(server2.early_data_accepted());
    assert!(server2.take_received_plaintext().is_empty());
    assert_eq!(server2.take_early_data(), payload);
}

/// After the client's `EndOfEarlyData` rotates the server onto the
/// client-handshake read key (and zeroes the early-data budget), an
/// `ApplicationData` record arriving in `WaitClientFinished` - i.e.
/// before the client `Finished` is verified - MUST be rejected with
/// `unexpected_message`, not buffered into the regular receive path.
///
/// The pre-`Connected` accept gate is the core's read epoch, not the
/// sticky `early_data_accepted` flag, so this window is closed once EOED
/// moves the read side to the handshake key.
// Session tickets / PSK resumption need a wall clock: without `std`,
// `now()` is 0, no ticket is issued and the age check never runs.
#[test]
fn server_rejects_app_data_after_eoed_before_finished() {
    use crate::tls::ContentType;
    use crate::tls::codec::read_record;
    use crate::tls::crypto::{AeadAlg, HashAlg, RecordCrypter, Secret};

    // Phase 1: establish a resumable session that permits 0-RTT.
    let (server_config, cert_der) = rsa_server();
    let server_config = server_config
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0x9eu8; 32])))
        .with_max_early_data(16384);
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();
    let mut crng = HmacDrbg::<Sha256>::new(b"eoed-gap-c1", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"eoed-gap-s1", b"nonce", &[]);
    let mut client = ClientConnection::new_with_offer(
        client_config(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection::new(server_config, srng);
    drive_pair(&mut client, &mut server);
    let session = client.take_session().expect("ticket");

    // Phase 2: resume with 0-RTT. Drive only until the client emits its
    // final flight (EndOfEarlyData + Finished) - do NOT hand that flight
    // to the server yet.
    let (server_config2, _cert2) = rsa_server();
    let server_config2 = server_config2
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0x9eu8; 32])))
        .with_max_early_data(16384);
    let mut crng2 = HmacDrbg::<Sha256>::new(b"eoed-gap-c2", b"nonce", &[]);
    let srng2 = HmacDrbg::<Sha256>::new(b"eoed-gap-s2", b"nonce", &[]);
    let mut client2 = ClientConnection::new_with_offer(
        client_config(RootCertStore::new()).with_session(session),
        loopback(),
        &mut crng2,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server2 = ServerConnection::new(server_config2, srng2);

    client2.write_early_data(b"zero-rtt-bytes").unwrap();

    // CH + early data → server flight → client processes it and queues
    // its final flight.
    let ch = client2.write_tls();
    server2.read_tls(&ch);
    server2.process_new_packets().unwrap();
    let sflight = server2.write_tls();
    client2.read_tls(&sflight);
    client2.process_new_packets().unwrap();
    assert!(client2.early_data_accepted(), "0-RTT accepted");

    // The client's final flight: [EndOfEarlyData][Finished], each its own
    // ApplicationData record. Split it at record boundaries.
    let flight = client2.write_tls();
    let mut records: Vec<Vec<u8>> = Vec::new();
    let mut rest = flight.as_slice();
    while let Some(rec) = read_record(rest).unwrap() {
        records.push(rest[..rec.len].to_vec());
        rest = &rest[rec.len..];
    }
    assert!(
        records.len() >= 2,
        "expected at least EOED + Finished records, got {}",
        records.len()
    );
    // Feed every record up to (but excluding) the LAST one - the last is
    // the client Finished. Everything before it (any middlebox CCS, then
    // EndOfEarlyData) is processed normally and rotates the server onto
    // the client-handshake read key with the early-data budget cleared.
    let finished_idx = records.len() - 1;

    // Forge an ApplicationData record encrypted under the SAME
    // client-handshake key the server will install on EOED, at seq 0 -
    // exactly where the server expects the client Finished.
    let chts = client2
        .client_handshake_traffic_secret()
        .expect("client handshake secret");
    let mut crypter = RecordCrypter::new(HashAlg::Sha256, AeadAlg::Aes128Gcm, &Secret::new(&chts));
    let forged = crypter
        .encrypt(ContentType::ApplicationData, b"smuggled-1rtt")
        .expect("encrypt forged record");

    // Feed everything up to the client Finished (rotates the server's
    // read key and clears the early-data budget), then the forged
    // ApplicationData record. The server must reject it.
    for rec in &records[..finished_idx] {
        server2.read_tls(rec);
        server2.process_new_packets().unwrap();
    }
    server2.read_tls(&forged);
    let err = server2.process_new_packets().unwrap_err();
    assert!(
        matches!(err, crate::tls::Error::UnexpectedMessage),
        "app data after EOED before Finished must be rejected, got {err:?}"
    );
    // The connection is torn down: a fatal alert was emitted and the
    // handshake never reaches `Connected`, so the application never
    // obtains the smuggled plaintext through a usable connection.
    assert!(!server2.write_tls().is_empty(), "fatal alert emitted");
}

/// MEDIUM 3 - RFC 8446 §4.2.10: a server that declines a 0-RTT offer must
/// skip past the early-data records (they cannot be deprotected under the
/// handshake key) and complete a normal 1-RTT handshake. Before the fix
/// the first `bad_record_mac` was fatal, so every intended fallback -
/// stale ticket, rotated ticket key, replay-window hit, load-balanced
/// pool - was a hard connection failure.
// Session tickets / PSK resumption need a wall clock: without `std`,
// `now()` is 0, no ticket is issued and the age check never runs.
#[test]
fn rejected_early_data_falls_back_to_one_rtt() {
    // Phase 1: a server that grants 0-RTT issues a ticket.
    let (server_config, cert_der) = rsa_server();
    let server_config = server_config
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0xc3u8; 32])))
        .with_max_early_data(16384);
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der.clone()).unwrap();
    let mut crng = HmacDrbg::<Sha256>::new(b"skip-ed-c1", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"skip-ed-s1", b"nonce", &[]);
    let mut client = ClientConnection::new_with_offer(
        client_config(roots.clone()),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection::new(server_config, srng);
    drive_pair(&mut client, &mut server);
    let session = client.take_session().expect("ticket");

    // Phase 2: the same ticket, but this server does NOT grant early
    // data (the ticket key still matches, so PSK resumption works). The
    // client sends 0-RTT records the server has no key for.
    let (server_config2, _) = rsa_server();
    let server_config2 = server_config2
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0xc3u8; 32])));
    let srng2 = HmacDrbg::<Sha256>::new(b"skip-ed-s2", b"nonce", &[]);
    let mut server2 = ServerConnection::new(server_config2, srng2);
    let mut crng2 = HmacDrbg::<Sha256>::new(b"skip-ed-c2", b"nonce", &[]);
    let mut client2 = ClientConnection::new_with_offer(
        client_config(roots).with_session(session),
        loopback(),
        &mut crng2,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    client2
        .write_early_data(b"0-RTT payload the server cannot read")
        .unwrap();
    drive_pair(&mut client2, &mut server2);

    assert!(
        !server2.early_data_accepted(),
        "this server does not grant early data"
    );
    assert!(
        !client2.is_handshaking() && !server2.is_handshaking(),
        "rejected 0-RTT must fall back to 1-RTT, not kill the connection"
    );
    assert!(
        server2.take_early_data().is_empty(),
        "the skipped records must never surface as early data"
    );

    // 1-RTT traffic flows normally in both directions afterwards.
    client2.send_application_data(b"one-rtt ping").unwrap();
    let c = client2.write_tls();
    server2.read_tls(&c);
    server2.process_new_packets().unwrap();
    assert_eq!(server2.take_received_plaintext(), b"one-rtt ping");
}

/// LOW 9 - RFC 8446 §4.5: when the server accepted early data the client
/// MUST send `EndOfEarlyData` before its `Finished`. It was treated as
/// optional, and taking the Finished straight off the early key left the
/// 0-RTT routing armed, so the client's authenticated 1-RTT stream landed
/// in the replayable early-data quarantine. The gate must fire before the
/// Finished MAC is even considered.
// Session tickets / PSK resumption need a wall clock: without `std`,
// `now()` is 0, no ticket is issued and the age check never runs.
#[test]
fn server_requires_end_of_early_data_before_finished() {
    // Phase 1: obtain a 0-RTT-capable ticket.
    let (server_config, cert_der) = rsa_server();
    let server_config = server_config
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0xe5u8; 32])))
        .with_max_early_data(16384);
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();
    let mut crng = HmacDrbg::<Sha256>::new(b"eoed-req-c1", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"eoed-req-s1", b"nonce", &[]);
    let mut client = ClientConnection::new_with_offer(
        client_config(roots.clone()),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection::new(server_config, srng);
    drive_pair(&mut client, &mut server);
    let session = client.take_session().expect("ticket");

    // Phase 2: 0-RTT is accepted, so the server sits in
    // `WaitClientFinished` expecting EndOfEarlyData.
    let (server_config2, _) = rsa_server();
    let server_config2 = server_config2
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0xe5u8; 32])))
        .with_max_early_data(16384);
    let srng2 = HmacDrbg::<Sha256>::new(b"eoed-req-s2", b"nonce", &[]);
    let mut server2 = ServerConnection::new(server_config2, srng2);
    let mut crng2 = HmacDrbg::<Sha256>::new(b"eoed-req-c2", b"nonce", &[]);
    let mut client2 = ClientConnection::new_with_offer(
        client_config(roots).with_session(session),
        loopback(),
        &mut crng2,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    client2.write_early_data(b"replayable").unwrap();
    let c = client2.write_tls();
    server2.read_tls(&c);
    server2.process_new_packets().unwrap();
    assert!(server2.early_data_accepted());

    // A `Finished` that skips EndOfEarlyData is `unexpected_message` -
    // and specifically NOT `handshake_failure`, which would mean the gate
    // never ran and the MAC check rejected it instead.
    let mut finished = alloc::vec![20u8, 0, 0, 32];
    finished.extend_from_slice(&[0u8; 32]);
    assert!(
        matches!(
            server2.handle_handshake_for_test(&finished),
            Err(Error::UnexpectedMessage)
        ),
        "Finished without EndOfEarlyData must be refused"
    );
}

/// LOW 9 - after the client's `Finished`, 1-RTT application data must
/// land in the regular receive buffer. Leaving the 0-RTT routing armed
/// diverted fully-authenticated bytes into the replayable early-data
/// quarantine: `recv()` returned nothing while `take_early_data()`
/// returned 1-RTT data mislabelled as replayable.
// Session tickets / PSK resumption need a wall clock: without `std`,
// `now()` is 0, no ticket is issued and the age check never runs.
#[test]
fn accepted_early_data_does_not_capture_the_one_rtt_stream() {
    let (server_config, cert_der) = rsa_server();
    let server_config = server_config
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0xd4u8; 32])))
        .with_max_early_data(16384);
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();
    let mut crng = HmacDrbg::<Sha256>::new(b"eoed-c1", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"eoed-s1", b"nonce", &[]);
    let mut client = ClientConnection::new_with_offer(
        client_config(roots.clone()),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection::new(server_config, srng);
    drive_pair(&mut client, &mut server);
    let session = client.take_session().expect("ticket");

    let (server_config2, _) = rsa_server();
    let server_config2 = server_config2
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0xd4u8; 32])))
        .with_max_early_data(16384);
    let srng2 = HmacDrbg::<Sha256>::new(b"eoed-s2", b"nonce", &[]);
    let mut server2 = ServerConnection::new(server_config2, srng2);
    let mut crng2 = HmacDrbg::<Sha256>::new(b"eoed-c2", b"nonce", &[]);
    let mut client2 = ClientConnection::new_with_offer(
        client_config(roots).with_session(session),
        loopback(),
        &mut crng2,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    client2.write_early_data(b"replayable").unwrap();
    drive_pair(&mut client2, &mut server2);
    assert!(server2.early_data_accepted(), "0-RTT should be accepted");
    assert_eq!(server2.take_early_data(), b"replayable");

    client2
        .send_application_data(b"authenticated 1-RTT")
        .unwrap();
    let c = client2.write_tls();
    server2.read_tls(&c);
    server2.process_new_packets().unwrap();
    assert!(
        server2.take_early_data().is_empty(),
        "1-RTT bytes must not be quarantined as replayable early data"
    );
    assert_eq!(server2.take_received_plaintext(), b"authenticated 1-RTT");
}

/// RFC 8446 §4.2.10: a 0-RTT offer that meets a HelloRetryRequest. The
/// early-data records already on the wire are skipped by the server, CH2
/// carries no `early_data` extension and goes out in plaintext, further
/// early writes are refused, and the handshake still resumes (1-RTT).
// Session tickets / PSK resumption need a wall clock: without `std`,
// `now()` is 0, no ticket is issued and the age check never runs.
#[test]
fn zero_rtt_offer_then_hello_retry_request_resumes_without_early_data() {
    use crate::tls::codec::{ExtensionType, extension as ext};

    let (session, cert_der) = hrr_psk_session(b"hrr-0rtt", 16384);
    assert_eq!(
        session.max_early_data_size,
        core::num::NonZeroU32::new(16384)
    );
    let (mut client, mut server) = hrr_psk_pair(b"hrr-0rtt", session, cert_der, 16384);

    // Early data rides right behind CH1 - before the HRR can arrive.
    client.write_early_data(b"replayable-0rtt").unwrap();
    let ch2_rec = hrr_psk_ch2(&mut client, &mut server);

    let ch2 = decode_ch_record(&ch2_rec);
    assert!(
        ext::find(&ch2.extensions, ExtensionType::EARLY_DATA).is_none(),
        "CH2 MUST NOT carry early_data after an HRR"
    );
    assert!(
        ext::find(&ch2.extensions, ExtensionType::PRE_SHARED_KEY).is_some(),
        "CH2 must still offer the PSK"
    );
    assert!(
        matches!(
            client.write_early_data(b"late"),
            Err(Error::InappropriateState)
        ),
        "no early data may be written after an HRR"
    );
    // The server answers CH2, which no longer asked for early data.
    let mut ee = alloc::vec![
        crate::tls::codec::hs_type::ENCRYPTED_EXTENSIONS,
        0,
        0,
        6,
        0,
        4
    ];
    ee.extend_from_slice(&ExtensionType::EARLY_DATA.0.to_be_bytes());
    ee.extend_from_slice(&[0, 0]);
    assert_eq!(
        client.on_encrypted_extensions(crate::tls::codec::hs_type::ENCRYPTED_EXTENSIONS, &ee),
        Err(Error::UnsupportedExtension)
    );

    server.read_tls(&ch2_rec);
    server.process_new_packets().unwrap();
    try_drive_pair(&mut client, &mut server).unwrap();
    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert!(server.psk_used() && client.psk_accepted(), "must resume");
    assert!(!server.early_data_accepted(), "0-RTT is refused after HRR");
    assert!(!client.early_data_accepted(), "0-RTT is refused after HRR");
    assert!(server.take_early_data().is_empty());

    client.send_application_data(b"1-rtt").unwrap();
    let c = client.write_tls();
    server.read_tls(&c);
    server.process_new_packets().unwrap();
    assert_eq!(server.take_received_plaintext(), b"1-rtt");
}

/// RFC 8446 §4.2.10: early data was written for the protocol of the session it
/// came from. A server that takes it and settles on another protocol has read
/// it as something else, which the client does not let pass.
#[test]
fn accepted_early_data_goes_with_the_protocol_of_its_session() {
    const H2: Option<&[u8]> = Some(b"h2");
    const HTTP1: Option<&[u8]> = Some(b"http/1.1");
    // What both sides speak on both connections, so that the server takes the
    // early data, and what the client is made to remember of the first.
    for (case, spoken, remembered) in [
        (0u8, None, None),
        (1, None, H2),
        (2, H2, H2),
        (3, H2, None),
        (4, H2, HTTP1),
    ] {
        let accepted = spoken == remembered;
        let protocols: Vec<Vec<u8>> = spoken.iter().map(|p| p.to_vec()).collect();
        let connect = |session: Option<crate::tls::conn::StoredSession>| {
            let (server_config, cert_der) = rsa_server();
            let server_config = server_config
                .configure(|opts| {
                    opts.ticket_key = Some(crate::tls::Secret32::new([0x7cu8; 32]));
                    opts.alpn_protocols.clone_from(&protocols);
                })
                .with_max_early_data(16384);
            let mut roots = RootCertStore::new();
            roots.add_der(cert_der).unwrap();
            // A seed for each case: servers share a replay window, which
            // refuses one session twice.
            let seed = [b'a', case, u8::from(session.is_some())];
            let mut crng = HmacDrbg::<Sha256>::new(&seed, b"client", &[]);
            let srng = HmacDrbg::<Sha256>::new(&seed, b"server", &[]);
            let config =
                client_config(roots).configure(|opts| opts.alpn_protocols.clone_from(&protocols));
            let config = match session {
                Some(session) => config.with_session(session),
                None => config,
            };
            let client = ClientConnection::new_with_offer(
                config,
                loopback(),
                &mut crng,
                &[CipherSuite::AES_128_GCM_SHA256],
                &[NamedGroup::X25519],
            );
            (client, ServerConnection::new(server_config, srng))
        };
        let (mut client, mut server) = connect(None);
        try_drive_pair(&mut client, &mut server).unwrap();
        let mut session = client.take_session().unwrap();
        assert_eq!(session.negotiated_alpn.as_deref(), spoken);
        session.negotiated_alpn = remembered.map(<[u8]>::to_vec);

        let (mut client, mut server) = connect(Some(session));
        client.write_early_data(b"early").unwrap();
        if accepted {
            try_drive_pair(&mut client, &mut server).unwrap();
        } else {
            assert_eq!(
                drive_until_client_error(&mut client, &mut server),
                Error::IllegalParameter
            );
        }
        assert!(server.early_data_accepted());
        assert_eq!(client.early_data_accepted(), accepted, "case {case}");
    }
}

fn zero_rtt_with_limits(original: Option<u16>, current: Option<u16>, oversized: bool) {
    let (server_config, cert_der) = rsa_server();
    let server_config = server_config
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0x33u8; 32])))
        .with_max_early_data(16384);
    let server_config = match original {
        Some(limit) => server_config.configure(|opts| {
            opts.record_size_limit = Some(crate::tls::RecordSizeLimit::new(limit).unwrap());
        }),
        None => server_config,
    };
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    // Phase 1.
    let mut crng = HmacDrbg::<Sha256>::new(b"0rtt-client-1", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"0rtt-server-1", b"nonce", &[]);
    let mut client = ClientConnection::new_with_offer(
        client_config(roots).configure(|opts| {
            opts.record_size_limit = Some(crate::tls::RecordSizeLimit::new(256).unwrap());
        }),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection::new(server_config, srng);
    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking() && !server.is_handshaking());
    let session = client.take_session().expect("ticket");
    assert_eq!(
        session.max_early_data_size,
        core::num::NonZeroU32::new(16384)
    );
    assert_eq!(
        session
            .early_record_limit
            .map(crate::tls::RecordSizeLimit::bytes),
        original
    );

    // Phase 2: send 0-RTT data right after CH.
    let (server_config2, cert_der2) = rsa_server();
    let server_config2 = server_config2
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0x33u8; 32])))
        .with_max_early_data(16384);
    let server_config2 = match current {
        Some(limit) => server_config2.configure(|opts| {
            opts.record_size_limit = Some(crate::tls::RecordSizeLimit::new(limit).unwrap());
        }),
        None => server_config2,
    };
    let mut roots2 = RootCertStore::new();
    roots2.add_der(cert_der2).unwrap();

    // Each case needs a different binder in the shared replay window.
    let mut crng2 = HmacDrbg::<Sha256>::new(b"0rtt-client-2", b"nonce", &[u8::from(oversized)]);
    let srng2 = HmacDrbg::<Sha256>::new(b"0rtt-server-2", b"nonce", &[]);
    let mut client2 = ClientConnection::new_with_offer(
        client_config(roots2)
            .configure(|opts| {
                opts.record_size_limit = Some(crate::tls::RecordSizeLimit::new(256).unwrap());
            })
            .with_session(session),
        loopback(),
        &mut crng2,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server2 = ServerConnection::new(server_config2, srng2);

    // Write early data immediately.
    let data = [0x42; 100];
    if oversized {
        client2.emit_unfragmented_application_data_for_test(&data);
        server2.read_tls(&client2.write_tls());
        assert_eq!(
            server2.process_new_packets(),
            Err(crate::tls::Error::RecordOverflow)
        );
        assert!(server2.take_early_data().is_empty());
        return;
    }
    client2.write_early_data(&data).unwrap();

    // Drive the handshake.
    drive_pair(&mut client2, &mut server2);
    assert!(!client2.is_handshaking() && !server2.is_handshaking());
    assert!(server2.early_data_accepted(), "server accepted 0-RTT");
    assert_eq!(server2.record_size_limit_negotiated(), current.is_some());
    assert!(client2.early_data_accepted(), "client saw 0-RTT acceptance");

    // Replayable 0-RTT bytes arrive ONLY via `take_early_data`; the
    // regular receive path must never deliver them.
    assert_eq!(
        server2.take_received_plaintext(),
        b"",
        "0-RTT bytes must not leak into take_received_plaintext"
    );
    let received = server2.take_early_data();
    assert_eq!(received, data, "server received 0-RTT data");
    // Drained once; a second take is empty.
    assert!(server2.take_early_data().is_empty());

    // Post-handshake 1-RTT data still flows through the regular path
    // and stays out of the early-data buffer.
    client2.send_application_data(b"after-eoed").unwrap();
    let c = client2.write_tls();
    server2.read_tls(&c);
    server2.process_new_packets().unwrap();
    assert!(server2.take_early_data().is_empty());
    assert_eq!(server2.take_received_plaintext(), b"after-eoed");
}

fn zero_rtt_replay_across_two_servers(window: Option<&crate::tls::ReplayWindow>) {
    let with_window = |config: ServerConfig| match window {
        Some(window) => config.with_replay_window(window.clone()),
        None => config,
    };

    // Phase 1: establish a ticket with 0-RTT capability.
    let (server_config, cert_der) = rsa_server();
    let server_config = server_config
        .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0xb2u8; 32])))
        .with_max_early_data(16384);
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = HmacDrbg::<Sha256>::new(b"rep-client-1", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::new(b"rep-server-1", b"nonce", &[]);
    let mut client = ClientConnection::new_with_offer(
        client_config(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection::new(server_config, srng);
    drive_pair(&mut client, &mut server);
    let session = client.take_session().expect("ticket");

    // Phase 2a: first resumption with 0-RTT - accepted.
    let mut server_a = {
        let (server_config_a, cert_der_a) = rsa_server();
        let _ = cert_der_a;
        let server_config_a = server_config_a
            .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0xb2u8; 32])))
            .with_max_early_data(16384);
        let server_config_a = with_window(server_config_a);
        let srng_a = HmacDrbg::<Sha256>::new(b"rep-server-2a", b"nonce", &[]);
        ServerConnection::new(server_config_a, srng_a)
    };
    let mut crng_a = HmacDrbg::<Sha256>::new(b"rep-client-2a", b"nonce", &[]);
    let mut client_a = ClientConnection::new_with_offer(
        client_config(RootCertStore::new()).with_session(session.clone()),
        loopback(),
        &mut crng_a,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    client_a.write_early_data(b"replay-bait").unwrap();
    let ch_records_a = client_a.write_tls();
    server_a.read_tls(&ch_records_a);
    server_a.process_new_packets().unwrap();
    assert!(
        server_a.early_data_accepted(),
        "first attempt accepts 0-RTT"
    );

    // Phase 2b: replay the SAME ClientHello + early-data records to a
    // fresh server that shares the replay window. The window blocks
    // the binder; 0-RTT is refused and the early data is dropped.
    let mut server_b = {
        let (server_config_b, cert_der_b) = rsa_server();
        let _ = cert_der_b;
        let server_config_b = server_config_b
            .configure(|opts| opts.ticket_key = Some(crate::tls::Secret32::new([0xb2u8; 32])))
            .with_max_early_data(16384);
        let server_config_b = with_window(server_config_b);
        let srng_b = HmacDrbg::<Sha256>::new(b"rep-server-2b", b"nonce", &[]);
        ServerConnection::new(server_config_b, srng_b)
    };
    server_b.read_tls(&ch_records_a);
    // The server will fail to decrypt the early-data records (because
    // it never installed the early-read key) or - more cleanly - it
    // will continue without accepting them. Either way, 0-RTT is NOT
    // accepted.
    drop(server_b.process_new_packets());
    assert!(
        !server_b.early_data_accepted(),
        "replayed binder must NOT accept 0-RTT"
    );
}
