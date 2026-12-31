use super::*;

/// `received_close_notify()` distinguishes a graceful TLS shutdown from an
/// abrupt transport close. The flag turns true only after processing the
/// peer's `close_notify`. Until then, transport EOF means truncation.
#[test]
fn close_notify_sets_received_flag() {
    let (server_config, cert_der) = p384_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();
    let mut crng = crate::test_util::drbg(b"loopback-cn-client", b"nonce");
    let srng = crate::test_util::drbg(b"loopback-cn-server", b"nonce");
    let mut client = ClientConnection::new_with_offer(
        client_config(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[GroupCode::X25519],
    );
    let mut server = ServerConnection::new(server_config, srng);
    drive_pair(&mut client, &mut server);

    // An EOF here would be a truncation: no close_notify seen yet.
    assert!(!client.received_close_notify());
    assert!(!server.received_close_notify());

    // Server initiates a graceful shutdown.
    server.send_close_notify().unwrap();
    let s = server.write_tls();
    assert!(!s.is_empty());
    client.read_tls(&s);
    client.process_new_packets().unwrap();
    assert!(client.received_close_notify());
    assert!(!server.received_close_notify());

    // The server can still read until the client closes its own direction.
    assert!(!client.records().reply_required());
    client.send_application_data(b"last words").unwrap();
    server.read_tls(&client.write_tls());
    server.process_new_packets().unwrap();
    assert_eq!(server.take_received_plaintext(), b"last words");

    // Client responds in kind.
    client.send_close_notify().unwrap();
    let c = client.write_tls();
    server.read_tls(&c);
    server.process_new_packets().unwrap();
    assert!(server.received_close_notify());
}

/// Both TLS 1.2 engines report `received_close_notify()` as false until
/// they process the peer's `close_notify`, then true. Earlier transport
/// EOF means truncation.
#[test]
fn close_notify_sets_received_flag_12() {
    let (server_config, cert_der) = ecdsa_server12();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();
    let mut crng = crate::test_util::drbg(b"loopback12-cn-client", b"nonce");
    let srng = crate::test_util::drbg(b"loopback12-cn-server", b"nonce");
    let mut client = ClientConnection12::new_with_offer(
        client_config12(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256],
        &[GroupCode::X25519, GroupCode::SECP256R1],
    );
    let mut server = ServerConnection12::new(server_config, srng);
    drive_pair(&mut client, &mut server);

    assert!(!client.received_close_notify());
    assert!(!server.received_close_notify());

    server.send_close_notify().unwrap();
    let s = server.write_tls();
    assert!(!s.is_empty());
    client.read_tls(&s);
    client.process_new_packets().unwrap();
    assert!(client.received_close_notify());
    assert!(!server.received_close_notify());
    assert!(client.records().reply_required());
    assert!(matches!(
        client.send_application_data(b"too late"),
        Err(Error::InappropriateState)
    ));

    client.send_close_notify().unwrap();
    let c = client.write_tls();
    server.read_tls(&c);
    server.process_new_packets().unwrap();
    assert!(server.received_close_notify());
}

/// RFC 5246 §7.2.1: after sending `close_notify` the sender MUST NOT
/// send any more data. Both TLS 1.2 engines refuse
/// `send_application_data` with `InappropriateState` once their own
/// `close_notify` is queued, keep reading (half-close), and treat a
/// second `send_close_notify` as a no-op.
#[test]
fn tls12_send_after_own_close_notify_is_refused() {
    let (server_config, cert_der) = rsa_server12();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();
    let mut crng = crate::test_util::drbg(b"close12-c", b"nonce");
    let srng = crate::test_util::drbg(b"close12-s", b"nonce");
    let mut client = ClientConnection12::new_with_offer(
        client_config12(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[GroupCode::X25519],
    );
    let mut server = ServerConnection12::new(server_config, srng);
    drive_pair(&mut client, &mut server);

    client.send_close_notify().unwrap();
    assert!(matches!(
        client.send_application_data(b"too late"),
        Err(Error::InappropriateState)
    ));
    let flight = client.write_tls();
    let rec = crate::tls::codec::read_record(&flight).unwrap().unwrap();
    assert_eq!(rec.content_type, ContentType::Alert);
    assert_eq!(
        rec.len,
        flight.len(),
        "exactly one record: the close_notify"
    );
    // Half-close: the client still reads what the server sends first.
    server.send_application_data(b"last words").unwrap();
    client.read_tls(&server.write_tls());
    client.process_new_packets().unwrap();
    assert_eq!(client.take_received_plaintext(), b"last words");
    server.read_tls(&flight);
    server.process_new_packets().unwrap();
    assert!(server.received_close_notify());

    server.send_close_notify().unwrap();
    assert!(matches!(
        server.send_application_data(b"too late"),
        Err(Error::InappropriateState)
    ));
    let _ = server.write_tls();
    server.send_close_notify().unwrap();
    assert!(
        server.write_tls().is_empty(),
        "second close_notify is a no-op"
    );
}

/// RFC 5246 §7.2.1: nothing follows our own close_notify, not even a
/// refusal to renegotiate or the alert for a record we cannot accept.
#[test]
fn no_alert_follows_our_close_notify() {
    use crate::tls::codec::hs_type;
    let junk: &[u8] = &[23, 3, 3, 0, 5, 1, 2, 3, 4, 5];
    for closed in [false, true] {
        let (mut client, mut server) = drive_ems_handshake();
        // Seal the prompts first so they cross the closing alerts.
        server
            .test_emit_encrypted(ContentType::Handshake, &[hs_type::HELLO_REQUEST, 0, 0, 0])
            .unwrap();
        client
            .test_emit_encrypted(ContentType::Handshake, &[hs_type::CLIENT_HELLO, 0, 0, 0])
            .unwrap();
        let (to_client, to_server) = (server.write_tls(), client.write_tls());
        if closed {
            client.send_close_notify().unwrap();
            server.send_close_notify().unwrap();
            client.write_tls();
            server.write_tls();
        }
        client.read_tls(&to_client);
        client.process_new_packets().unwrap();
        server.read_tls(&to_server);
        server.process_new_packets().unwrap();
        assert_eq!(client.write_tls().is_empty(), closed);
        assert_eq!(server.write_tls().is_empty(), closed);

        client.read_tls(junk);
        assert!(client.process_new_packets().is_err());
        server.read_tls(junk);
        assert!(server.process_new_packets().is_err());
        assert_eq!(client.write_tls().is_empty(), closed);
        assert_eq!(server.write_tls().is_empty(), closed);
    }
}

#[test]
fn input_after_close_notify_is_ignored() {
    // An application_data record no key could open.
    let junk: &[u8] = &[23, 3, 3, 0, 5, 1, 2, 3, 4, 5];

    let (mut client, mut server) = drive_ems_handshake();
    client.send_close_notify().unwrap();
    let mut wire = client.write_tls();
    wire.extend_from_slice(junk);
    server.read_tls(&wire);
    server.process_new_packets().unwrap();
    assert!(server.received_close_notify());
    server.process_new_packets().unwrap();
    server.read_tls(junk);
    server.process_new_packets().unwrap();
    assert!(
        server.write_tls().is_empty(),
        "no fatal alert after a clean close"
    );
    // Our own close_notify still goes out.
    server.send_close_notify().unwrap();
    assert!(!server.write_tls().is_empty());

    let (mut client, mut server) = drive_ems_handshake();
    server.send_close_notify().unwrap();
    let mut wire = server.write_tls();
    wire.extend_from_slice(junk);
    client.read_tls(&wire);
    client.process_new_packets().unwrap();
    assert!(client.received_close_notify());
    client.read_tls(junk);
    client.process_new_packets().unwrap();
    assert!(
        client.write_tls().is_empty(),
        "no fatal alert after a clean close"
    );
}

/// RFC 8446 §6.1: "Any data received after a closure alert has been
/// received MUST be ignored." Records coalesced behind the peer's
/// `close_notify` - or fed after it - used to be decrypted and handed to
/// the application, and a handshake message there even produced an
/// alert.
#[test]
fn data_after_close_notify_is_ignored() {
    let (server_config, cert_der) = rsa_server();
    let (mut client, mut server) =
        connected_pair_with_identity(server_config, cert_der, b"after-close");

    // Server: close_notify, then (illegally) more application data and
    // a KeyUpdate, all in one flight. `send_application_data` itself
    // refuses after close_notify (RFC 8446 §6.1), so the illegal record
    // is forced out through the raw test hook.
    server.send_close_notify().unwrap();
    server.forge_after_close(ContentType::ApplicationData, b"after close");
    assert_eq!(server.request_key_update(), Err(Error::InappropriateState));
    server.forge_after_close(ContentType::Handshake, &[24, 0, 0, 1, 1]);
    let flight = server.write_tls();
    client.read_tls(&flight);
    client.process_new_packets().unwrap();
    assert!(client.received_close_notify());
    assert!(
        client.take_received_plaintext().is_empty(),
        "data behind close_notify must not reach the application"
    );
    assert!(
        client.write_tls().is_empty(),
        "nothing behind close_notify may be answered (no KeyUpdate reply, no alert)"
    );

    // Later bytes are ignored just the same.
    server.emit_unfragmented_application_data_for_test(b"still after close");
    client.read_tls(&server.write_tls());
    client.process_new_packets().unwrap();
    assert!(client.take_received_plaintext().is_empty());
    assert!(client.write_tls().is_empty());

    // And symmetrically on the server.
    let (server_config, cert_der) = rsa_server();
    let (mut client, mut server) =
        connected_pair_with_identity(server_config, cert_der, b"after-close-s");
    client.send_close_notify().unwrap();
    client.emit_unfragmented_application_data_for_test(b"after close");
    client.read_tls(&[]);
    server.read_tls(&client.write_tls());
    server.process_new_packets().unwrap();
    assert!(server.received_close_notify());
    assert!(server.take_received_plaintext().is_empty());
    assert!(server.write_tls().is_empty());
}

/// RFC 8446 §6.1 / RFC 5246 §7.2.1: after sending `close_notify` the
/// sender MUST NOT send any more data. `send_application_data` refuses
/// with `InappropriateState` on every engine once our own `close_notify`
/// is queued, while the read side stays open (half-close): data the peer
/// sends before its own `close_notify` is still delivered.
#[test]
fn send_after_own_close_notify_is_refused() {
    // ---- TLS 1.3, both roles ----
    let (server_config, cert_der) = rsa_server();
    let (mut client, mut server) =
        connected_pair_with_identity(server_config, cert_der, b"close-then-send");
    client.send_close_notify().unwrap();
    assert!(matches!(
        client.send_application_data(b"too late"),
        Err(Error::InappropriateState)
    ));
    assert_eq!(client.request_key_update(), Err(Error::InappropriateState));
    // Only the close_notify went out.
    let flight = client.write_tls();
    let rec = crate::tls::codec::read_record(&flight).unwrap().unwrap();
    assert_eq!(
        rec.len,
        flight.len(),
        "exactly one record: the close_notify"
    );
    // Half-close: the client still reads what the server sends.
    server.request_key_update().unwrap();
    server.send_application_data(b"last words").unwrap();
    client.read_tls(&server.write_tls());
    client.process_new_packets().unwrap();
    assert_eq!(client.take_received_plaintext(), b"last words");
    assert!(client.write_tls().is_empty());
    server.read_tls(&flight);
    server.process_new_packets().unwrap();
    assert!(server.received_close_notify());
    server.send_close_notify().unwrap();
    assert!(matches!(
        server.send_application_data(b"too late"),
        Err(Error::InappropriateState)
    ));
    assert_eq!(server.request_key_update(), Err(Error::InappropriateState));
    // Idempotent: a second close_notify queues nothing further.
    let _ = server.write_tls();
    server.send_close_notify().unwrap();
    assert!(server.write_tls().is_empty());
}

/// A received fatal alert returned `AlertReceived` from the
/// TLS 1.2 engines without parking them in `Closed`, so they kept
/// processing records and reporting `is_handshaking()`. The 1.3 core
/// closes; the 1.2 client must too.
#[test]
fn tls12_client_closes_on_fatal_alert() {
    use crate::tls::codec::write_record;
    use crate::tls::conn::ClientConnection12;
    use crate::tls::{AlertDescription, ContentType, ProtocolVersion};

    let mut crng = crate::test_util::drbg(b"alert12-c", b"nonce");
    let mut client =
        ClientConnection12::new(client_config12(RootCertStore::new()), loopback(), &mut crng)
            .unwrap();
    let _ch = client.write_tls();

    let mut rec = Vec::new();
    write_record(
        &mut rec,
        ContentType::Alert,
        ProtocolVersion::TLSv1_2,
        &[2, AlertDescription::HandshakeFailure.as_u8()],
    )
    .unwrap();
    client.read_tls(&rec);
    assert!(matches!(
        client.process_new_packets(),
        Err(Error::AlertReceived(AlertDescription::HandshakeFailure))
    ));
    assert!(!client.is_handshaking(), "a fatal alert ends the handshake");
    assert!(matches!(
        client.send_application_data(b"x"),
        Err(Error::InappropriateState)
    ));

    // Nothing further is processed: even a well-formed handshake record
    // is refused now that the engine is closed.
    let mut hs = Vec::new();
    write_record(
        &mut hs,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &[0u8, 0, 0, 0], // HelloRequest
    )
    .unwrap();
    client.read_tls(&hs);
    assert!(client.process_new_packets().is_err());
}

/// Server-side twin of `tls12_client_closes_on_fatal_alert`.
#[test]
fn tls12_server_closes_on_fatal_alert() {
    use crate::tls::codec::write_record;
    use crate::tls::conn::ServerConnection12;
    use crate::tls::{AlertDescription, ContentType, ProtocolVersion};

    let (server_config, _) = rsa_server12();
    let srng = crate::test_util::drbg(b"alert12-s", b"nonce");
    let mut server = ServerConnection12::new(server_config, srng);

    let mut rec = Vec::new();
    write_record(
        &mut rec,
        ContentType::Alert,
        ProtocolVersion::TLSv1_2,
        &[2, AlertDescription::InternalError.as_u8()],
    )
    .unwrap();
    server.read_tls(&rec);
    assert!(matches!(
        server.process_new_packets(),
        Err(Error::AlertReceived(AlertDescription::InternalError))
    ));
    assert!(!server.is_handshaking());
    assert!(matches!(
        server.send_application_data(b"x"),
        Err(Error::InappropriateState)
    ));

    // A ClientHello arriving afterwards must not start a handshake.
    let mut crng = crate::test_util::drbg(b"alert12-c2", b"nonce");
    let mut client = crate::tls::conn::ClientConnection12::new(
        crate::tls::conn::CompiledClient::trusting12(RootCertStore::new()),
        loopback(),
        &mut crng,
    )
    .unwrap();
    server.read_tls(&client.write_tls());
    assert_eq!(server.process_new_packets(), Err(Error::InappropriateState));
    assert!(server.write_tls().is_empty());
}

/// RFC 5246 §7.2.1: whoever has said goodbye during the handshake answers no message of it
/// any more, neither with a flight nor with an alert. TLS 1.3 has this from its own loop.
#[test]
fn tls12_no_flight_follows_an_early_close_notify() {
    let pair = || {
        let (config, der) = rsa_server12();
        let config = config.configure(|opts| {
            opts.client_auth = Some(
                crate::tls::ClientAuth::new(
                    crate::tls::trust::a_strangers_root(),
                    crate::tls::ClientAuthMode::Optional,
                )
                .unwrap(),
            );
        });
        let mut roots = RootCertStore::new();
        roots.add_der(der).unwrap();
        let mut crng = crate::test_util::drbg(b"early-close-c", b"nonce");
        let srng = crate::test_util::drbg(b"early-close-s", b"nonce");
        let client = ClientConnection12::new(client_config12(roots), loopback(), &mut crng);
        (client.unwrap(), ServerConnection12::new(config, srng))
    };
    let goodbye = [21, 3, 3, 0, 2, 1, 0];

    let (mut client, mut server) = pair();
    server.read_tls(&client.write_tls());
    server.process_new_packets().unwrap();
    client.send_close_notify().unwrap();
    client.read_tls(&server.write_tls());
    assert_eq!(client.process_new_packets(), Err(Error::HandshakeCancelled));
    assert_eq!(client.write_tls(), goodbye);
    assert!(!client.is_handshaking() && !client.is_handshake_complete());

    let (mut client, mut server) = pair();
    server.read_tls(&client.write_tls());
    server.process_new_packets().unwrap();
    client.read_tls(&server.write_tls());
    client.process_new_packets().unwrap();
    server.send_close_notify().unwrap();
    server.read_tls(&client.write_tls());
    assert_eq!(server.process_new_packets(), Err(Error::HandshakeCancelled));
    assert_eq!(server.write_tls(), goodbye);
    assert!(!server.is_handshaking() && !server.is_handshake_complete());
}

/// RFC 5246 section 6.2.1 permits both coalescing and fragmentation.
#[test]
fn tls12_alerts_follow_message_boundaries() {
    use crate::tls::{Alert, AlertDescription};

    let canceled = Alert::warning(AlertDescription::UserCanceled).encode();
    let close = Alert::warning(AlertDescription::CloseNotify).encode();
    let fatal = Alert::fatal(AlertDescription::InternalError).encode();
    let (mut client, mut server) = drive_ems_handshake();
    server
        .test_emit_encrypted(ContentType::Alert, &[canceled, close].concat())
        .unwrap();
    client.read_tls(&server.write_tls());
    client.process_new_packets().unwrap();
    assert!(client.received_close_notify());

    let (mut client, mut server) = drive_ems_handshake();
    for fragment in [&canceled[..1], &[canceled[1], fatal[0]]] {
        client
            .test_emit_encrypted(ContentType::Alert, fragment)
            .unwrap();
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        assert!(!server.received_close_notify());
    }
    client
        .test_emit_encrypted(ContentType::Alert, &fatal[1..])
        .unwrap();
    server.read_tls(&client.write_tls());
    assert_eq!(
        server.process_new_packets(),
        Err(Error::AlertReceived(AlertDescription::InternalError))
    );
    assert!(server.write_tls().is_empty());
}

#[test]
fn tls12_alerts_count_each_warning_in_a_record() {
    let (mut client, mut server) = drive_ems_handshake();
    server.send_application_data(b"ready").unwrap();
    let warnings = [1, 90].repeat(usize::from(crate::tls::limits::MAX_QUIET_MESSAGES.max()));
    server
        .test_emit_encrypted(ContentType::Alert, &warnings)
        .unwrap();
    client.read_tls(&server.write_tls());
    client.process_new_packets().unwrap();
    server
        .test_emit_encrypted(ContentType::Alert, &[1, 90])
        .unwrap();
    client.read_tls(&server.write_tls());
    assert_eq!(
        client.process_new_packets(),
        Err(Error::Limit(crate::tls::TlsLimit::QuietMessages))
    );
}

#[test]
fn tls12_protected_messages_cannot_be_interrupted() {
    use crate::tls::RecordRule::{AlertInterrupted, HandshakeInterrupted};
    use ContentType::{Alert, ApplicationData, Handshake};
    for (first, next, fault) in [
        (Alert, Handshake, AlertInterrupted),
        (Alert, ApplicationData, AlertInterrupted),
        (Handshake, Alert, HandshakeInterrupted),
        (Handshake, ApplicationData, HandshakeInterrupted),
    ] {
        let (mut client, mut server) = drive_ems_handshake();
        server.test_emit_encrypted(first, &[1]).unwrap();
        server.test_emit_encrypted(next, &[1, 90]).unwrap();
        client.read_tls(&server.write_tls());
        assert_eq!(client.process_new_packets(), Err(fault.into()));
        assert!(client.take_received_plaintext().is_empty());
    }
}
