use super::*;
use crate::tls::RecordRule;

#[test]
fn malformed_alert_level_before_any_hello_sends_decode_error() {
    let malformed = [21, 3, 3, 0, 2, 7, 90];
    for mut peer in [
        Connection::client(&tls12_client_cfg()).unwrap(),
        Connection::client(&tls13_client_cfg()).unwrap(),
        Connection::server(&tls12_server_cfg()),
        Connection::server(&tls13_server_cfg()),
    ] {
        // Drain the ClientHello, if any.
        drop(peer.pop());
        assert_eq!(peer.feed(&malformed), Err(RecordRule::AlertLevel.into()));
        let reply = peer.pop();
        assert_eq!(reply[0], 21);
        assert_eq!(&reply[3..], &[0, 2, 2, 50]);
        assert!(!peer.received_close_notify());
        assert!(peer.drive().is_err());
    }
}

/// A plaintext `close_notify` record injected before the handshake
/// has begun must be a hard error at every end, and must never make
/// the connection report a completed (i.e. peer-authenticated) handshake
/// - not even when the caller ignores the error and drives again.
#[test]
fn injected_close_notify_before_handshake_never_completes() {
    // A warning-level close_notify in a TLS 1.2 plaintext record.
    const CLOSE_NOTIFY: &[u8] = &[21, 0x03, 0x03, 0, 2, 1, 0];

    let clients = [
        ("client-1.2", tls12_client_cfg()),
        ("client-1.3", tls13_client_cfg()),
        ("client-auto", auto_client_cfg()),
    ];
    for (name, cfg) in clients {
        let mut c = Connection::client(&cfg).unwrap();
        // Drain the ClientHello so `drive` cannot report `WantWrite`.
        let _ = c.pop();
        let error = c.feed(CLOSE_NOTIFY).unwrap_err();
        assert_eq!(
            error.peer_alert(),
            Some(AlertDescription::CloseNotify),
            "{name}"
        );
        assert!(!c.is_handshake_complete(), "{name}");
        assert!(!c.received_close_notify(), "{name}");
        assert!(c.peer_certificates().is_none(), "{name}");
        // A caller that ignores the error must not be told all is well.
        assert!(c.drive().is_err(), "{name}");
        assert!(c.send(b"secret").is_err(), "{name}");
    }

    let servers = [
        ("server-1.2", tls12_server_cfg()),
        ("server-1.3", tls13_server_cfg()),
    ];
    for (name, cfg) in servers {
        let mut s = Connection::server(&cfg);
        assert!(
            matches!(
                s.feed(CLOSE_NOTIFY),
                Err(Error::AlertReceived(AlertDescription::CloseNotify))
            ),
            "{name}: pre-handshake close_notify must be fatal"
        );
        assert!(!s.is_handshake_complete(), "{name}");
        assert!(!s.received_close_notify(), "{name}");
        assert!(s.drive().is_err(), "{name}");
        assert!(s.send(b"secret").is_err(), "{name}");
    }

    // The version-spanning server never even resolves an engine: it must
    // report neither completion nor progress.
    let mut auto = Connection::server(&auto_server_cfg());
    assert_eq!(
        auto.feed(CLOSE_NOTIFY),
        Err(Error::AlertReceived(AlertDescription::CloseNotify))
    );
    assert!(!auto.is_handshake_complete());
    assert!(auto.send(b"secret").is_err());
}

/// The same injection *mid-handshake* (after the ServerHello flight, while
/// the client is still waiting for the server's Finished) is equally fatal.
#[test]
fn close_notify_mid_handshake_is_fatal() {
    const CLOSE_NOTIFY: &[u8] = &[21, 0x03, 0x03, 0, 2, 1, 0];
    let mut client = Connection::client(&tls12_client_cfg()).unwrap();
    let mut server = Connection::server(&tls12_server_cfg());
    let ch = client.pop();
    server.feed(&ch).unwrap();
    let flight = server.pop();
    client.feed(&flight).unwrap();
    assert!(!client.is_handshake_complete());
    assert!(matches!(
        client.feed(CLOSE_NOTIFY),
        Err(Error::AlertReceived(AlertDescription::CloseNotify))
    ));
    assert!(!client.is_handshake_complete());
    // `drive` flushes whatever output the failed connection still has
    // buffered (reporting WantWrite, never progress); once drained it
    // must refuse.
    while client.pending_output() > 0 {
        assert!(matches!(client.drive(), Ok(Step::WantWrite)));
        drop(client.pop());
    }
    assert!(client.drive().is_err());
    assert!(!client.is_handshake_complete());
}

/// A close_notify *after* the handshake completed is still the graceful
/// shutdown it always was.
#[test]
fn close_notify_after_handshake_is_graceful() {
    let mut client = Connection::client(&tls12_client_cfg()).unwrap();
    let mut server = Connection::server(&tls12_server_cfg());
    drive_pair(&mut client, &mut server);
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
    server.close().unwrap();
    let bye = server.pop();
    client.feed(&bye).unwrap();
    assert!(client.received_close_notify());
    // Completion reporting is sticky: the handshake really did complete.
    assert!(client.is_handshake_complete());
}

/// A client that ends the handshake before it has read the server's hello has no key and
/// says so in plaintext. The server hears it, whether its flight was sent, is still queued
/// or waits for its signature, and sends nothing more.
#[test]
fn a_client_that_gives_up_early_is_heard_and_sent_nothing() {
    let (_, leaf) = ecdsa_p256_identity();
    let manual = {
        let key = crate::tls::SigningKey::External {
            schemes: alloc::vec![SignatureScheme::ECDSA_SECP256R1_SHA256],
        };
        let identity = Identity::new(alloc::vec![leaf.clone()], key).unwrap();
        ServerConfig::builder(ServerPolicy::public(), identity)
            .build()
            .unwrap()
    };
    let servers = [
        (tls13_server_cfg(), false),
        (auto_server_cfg(), false),
        (manual, true),
    ];
    // Whether the alert comes together with the hello, whether the flight was sent before
    // it, and whether it all comes byte by byte.
    let ways = [
        (true, false, false),
        (true, false, true),
        (false, false, false),
        (false, true, false),
        (false, true, true),
    ];
    let check = |config: &ServerConfig, signs, client: &crate::tls::ClientTarget, alert, way| {
        let (together, sent, bytewise) = way;
        let mut client = Connection::client(client).unwrap();
        let mut server = Connection::server(config);
        let hello = client.pop();
        if alert == AlertDescription::CloseNotify {
            client.close().unwrap();
        } else {
            client.abort_with_alert(alert);
        }
        let mut wire = client.pop();
        assert_eq!((wire[0], wire.len()), (21, 7));
        if together {
            wire.splice(..0, hello);
        } else {
            server.feed(&hello).unwrap();
            assert_eq!(server.signature_request().is_some(), signs);
            if sent {
                server.pop();
            }
        }
        let (rest, last) = wire.split_at(if bytewise { wire.len() - 1 } else { 0 });
        for byte in rest.chunks(1) {
            server.feed(byte).unwrap();
        }
        assert_eq!(server.feed(last), Err(Error::AlertReceived(alert)));
        assert_eq!(server.pending_output(), 0);
        assert!(server.signature_request().is_none());
        assert!(!server.received_close_notify() && !server.is_handshake_complete());
        server.close().unwrap();
        assert!(server.drive().is_err() && server.pop().is_empty());
    };
    for (config, signs) in servers {
        for client in [tls13_client_cfg(), auto_client_cfg()] {
            for alert in [
                AlertDescription::HandshakeFailure,
                AlertDescription::CloseNotify,
            ] {
                for way in ways {
                    check(&config, signs, &client, alert, way);
                }
            }
        }
    }
}

/// What was queued for a peer is not sent once it has ended the connection with an alert,
/// and nothing follows the gap that this leaves. What the peer sent first can be read.
#[test]
fn an_alert_of_the_peer_drops_what_was_queued() {
    let over = |conn: &mut Connection| {
        assert_eq!(conn.pending_output(), 0);
        conn.close().unwrap();
        conn.abort_with_alert(AlertDescription::InternalError);
        assert!(conn.request_key_update().is_err() && conn.feed(&[]).is_err());
        assert!(conn.drive().is_err() && conn.pop().is_empty());
    };
    for (client, server) in [
        (tls12_client_cfg(), tls12_server_cfg()),
        (tls13_client_cfg(), tls13_server_cfg()),
    ] {
        for at_server in [false, true] {
            let mut client = Connection::client(&client).unwrap();
            let mut server = Connection::server(&server);
            drive_pair(&mut client, &mut server);
            let (own, peer) = if at_server {
                (&mut server, &mut client)
            } else {
                (&mut client, &mut server)
            };
            own.send(b"too late").unwrap();
            peer.send(b"last words").unwrap();
            peer.abort_with_alert(AlertDescription::InternalError);
            assert_eq!(
                own.feed(&peer.pop()),
                Err(Error::AlertReceived(AlertDescription::InternalError))
            );
            assert_eq!(own.recv(), b"last words");
            over(own);
        }
    }

    // A client whose second hello is queued as it is turned away.
    let client = ClientConfig::builder(
        ClientPolicy::public().tls13_only().first_shares(&[]),
        Trust::dangerously_accept_invalid_certificates(),
    )
    .server_name("tls.example")
    .build()
    .unwrap();
    let mut client = Connection::client(&client).unwrap();
    let mut server = Connection::server(&tls13_server_cfg());
    server.feed(&client.pop()).unwrap();
    server.abort_with_alert(AlertDescription::HandshakeFailure);
    let error = client.feed(&server.pop()).unwrap_err();
    let Error::OfferRefused(refusal) = error else {
        panic!("{error:?}")
    };
    assert!(refusal.after_retry().is_some());
    over(&mut client);
}

/// A cancellation alone ends nothing, though anybody can have sent it in plaintext, but only
/// so many of them are passed over.
#[test]
fn a_server_goes_on_after_a_cancellation_in_plaintext() {
    const CANCELED: [u8; 7] = [21, 3, 3, 0, 2, 1, 90];
    let greeted = || {
        let mut client = Connection::client(&tls13_client_cfg()).unwrap();
        let mut server = Connection::server(&tls13_server_cfg());
        server.feed(&client.pop()).unwrap();
        (client, server)
    };
    // The hello counts as well.
    let most = usize::from(crate::tls::limits::MAX_QUIET_MESSAGES.max()) - 1;

    let (mut client, mut server) = greeted();
    server.feed(&CANCELED).unwrap();
    drive_pair(&mut client, &mut server);
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
    assert_eq!(
        server.feed(&CANCELED),
        Err(RecordRule::PlaintextAlert.into())
    );

    let (_, mut server) = greeted();
    server.pop();
    server.feed(&CANCELED.repeat(most)).unwrap();
    assert_eq!(server.pending_output(), 0);
    assert_eq!(
        server.feed(&CANCELED),
        Err(Error::Limit(crate::tls::TlsLimit::QuietMessages))
    );
    assert!(server.pending_output() > 0, "the client is told");
}

/// `received_close_notify()` distinguishes a graceful TLS shutdown from an
/// abrupt transport close. The flag turns true only after processing the
/// peer's `close_notify`. Until then, transport EOF means truncation.
#[test]
fn close_notify_sets_received_flag() {
    let (server_config, cert_der) = p384_server(V13);
    let roots = roots_of(&cert_der);
    let mut client = Peer::client(
        client_of(V13, roots).offering(&[CipherSuite::AES_128_GCM_SHA256], &[GroupCode::X25519]),
    );
    let mut server = Peer::server(server_config);
    drive_pair(&mut client, &mut server);

    // An EOF here would be a truncation: no close_notify seen yet.
    assert!(!client.received_close_notify());
    assert!(!server.received_close_notify());

    // Server initiates a graceful shutdown.
    server.close().unwrap();
    let s = server.pop();
    assert!(!s.is_empty());
    client.feed(&s).unwrap();
    assert!(client.received_close_notify());
    assert!(!server.received_close_notify());

    // The server can still read until the client closes its own direction.
    assert!(!client.reply_required());
    client.send(b"last words").unwrap();
    server.feed(&client.pop()).unwrap();
    assert_eq!(server.recv(), b"last words");

    // Client responds in kind.
    client.close().unwrap();
    let c = client.pop();
    server.feed(&c).unwrap();
    assert!(server.received_close_notify());
}

/// Both TLS 1.2 engines report `received_close_notify()` as false until
/// they process the peer's `close_notify`, then true. Earlier transport
/// EOF means truncation.
#[test]
fn close_notify_sets_received_flag_12() {
    let (server_config, cert_der) = p256_server(V12);
    let roots = roots_of(&cert_der);
    let mut client = Peer::client(client_of(V12, roots).offering(
        &[CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256],
        &[GroupCode::X25519, GroupCode::SECP256R1],
    ));
    let mut server = Peer::server(server_config);
    drive_pair(&mut client, &mut server);

    assert!(!client.received_close_notify());
    assert!(!server.received_close_notify());

    server.close().unwrap();
    let s = server.pop();
    assert!(!s.is_empty());
    client.feed(&s).unwrap();
    assert!(client.received_close_notify());
    assert!(!server.received_close_notify());
    assert!(client.reply_required());
    assert!(client.peer_closed_writes());
    assert!(matches!(
        client.send(b"too late"),
        Err(Error::InappropriateState)
    ));

    client.close().unwrap();
    let c = client.pop();
    server.feed(&c).unwrap();
    assert!(server.received_close_notify());
    assert!(client.peer_closed_writes());
    assert!(!server.peer_closed_writes());
}

/// RFC 5246 §7.2.1: after sending `close_notify` the sender MUST NOT
/// send any more data. Both TLS 1.2 engines refuse
/// `send_application_data` with `InappropriateState` once their own
/// `close_notify` is queued, keep reading (half-close), and treat a
/// second `send_close_notify` as a no-op.
#[test]
fn tls12_send_after_own_close_notify_is_refused() {
    let (mut client, mut server) = connected(V12);

    client.close().unwrap();
    assert!(matches!(
        client.send(b"too late"),
        Err(Error::InappropriateState)
    ));
    let flight = client.pop();
    let rec = crate::tls::codec::read_record(&flight).unwrap().unwrap();
    assert_eq!(rec.content_type, ContentType::Alert);
    assert_eq!(
        rec.len,
        flight.len(),
        "exactly one record: the close_notify"
    );
    // Half-close: the client still reads what the server sends first.
    server.send(b"last words").unwrap();
    client.feed(&server.pop()).unwrap();
    assert_eq!(client.recv(), b"last words");
    server.feed(&flight).unwrap();
    assert!(server.received_close_notify());

    server.close().unwrap();
    assert!(matches!(
        server.send(b"too late"),
        Err(Error::InappropriateState)
    ));
    let _ = server.pop();
    server.close().unwrap();
    assert!(server.pop().is_empty(), "second close_notify is a no-op");
}

/// RFC 5246 §7.2.1: nothing follows our own close_notify, not even a
/// refusal to renegotiate or the alert for a record we cannot accept.
#[test]
fn no_alert_follows_our_close_notify() {
    let junk: &[u8] = &[23, 3, 3, 0, 5, 1, 2, 3, 4, 5];
    for closed in [false, true] {
        let (mut client, mut server) = connected(V12);
        // Seal the prompts first so they cross the closing alerts.
        server.forge(ContentType::Handshake, &[hs_type::HELLO_REQUEST, 0, 0, 0]);
        client.forge(ContentType::Handshake, &[hs_type::CLIENT_HELLO, 0, 0, 0]);
        let (to_client, to_server) = (server.pop(), client.pop());
        if closed {
            client.close().unwrap();
            server.close().unwrap();
            client.pop();
            server.pop();
        }
        client.feed(&to_client).unwrap();
        server.feed(&to_server).unwrap();
        assert_eq!(client.pop().is_empty(), closed);
        assert_eq!(server.pop().is_empty(), closed);

        assert!(client.feed(junk).is_err());
        assert!(server.feed(junk).is_err());
        assert_eq!(client.pop().is_empty(), closed);
        assert_eq!(server.pop().is_empty(), closed);
    }
}

#[test]
fn input_after_close_notify_is_ignored() {
    // An application_data record no key could open.
    let junk: &[u8] = &[23, 3, 3, 0, 5, 1, 2, 3, 4, 5];

    let (mut client, mut server) = connected(V12);
    client.close().unwrap();
    let mut wire = client.pop();
    wire.extend_from_slice(junk);
    server.feed(&wire).unwrap();
    assert!(server.received_close_notify());
    server.feed(&[]).unwrap();
    server.feed(junk).unwrap();
    assert!(
        server.pop().is_empty(),
        "no fatal alert after a clean close"
    );
    // Our own close_notify still goes out.
    server.close().unwrap();
    assert!(!server.pop().is_empty());

    let (mut client, mut server) = connected(V12);
    server.close().unwrap();
    let mut wire = server.pop();
    wire.extend_from_slice(junk);
    client.feed(&wire).unwrap();
    assert!(client.received_close_notify());
    client.feed(junk).unwrap();
    assert!(
        client.pop().is_empty(),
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
    let (mut client, mut server) = connected(V13);

    // Server: close_notify, then (illegally) more application data and
    // a KeyUpdate, all in one flight. `send_application_data` itself
    // refuses after close_notify (RFC 8446 §6.1), so the illegal record
    // is forced out through the raw test hook.
    server.close().unwrap();
    server.forge(ContentType::ApplicationData, b"after close");
    assert_eq!(server.request_key_update(), Err(Error::InappropriateState));
    server.forge(ContentType::Handshake, &[24, 0, 0, 1, 1]);
    let flight = server.pop();
    client.feed(&flight).unwrap();
    assert!(client.received_close_notify());
    assert!(
        client.recv().is_empty(),
        "data behind close_notify must not reach the application"
    );
    assert!(
        client.pop().is_empty(),
        "nothing behind close_notify may be answered (no KeyUpdate reply, no alert)"
    );

    // Later bytes are ignored just the same.
    server.forge(ContentType::ApplicationData, b"still after close");
    client.feed(&server.pop()).unwrap();
    assert!(client.recv().is_empty());
    assert!(client.pop().is_empty());

    // And symmetrically on the server.
    let (mut client, mut server) = connected(V13);
    client.close().unwrap();
    client.forge(ContentType::ApplicationData, b"after close");
    client.feed(&[]).unwrap();
    server.feed(&client.pop()).unwrap();
    assert!(server.received_close_notify());
    assert!(server.recv().is_empty());
    assert!(server.pop().is_empty());
}

/// RFC 8446 §6.1 / RFC 5246 §7.2.1: after sending `close_notify` the
/// sender MUST NOT send any more data. `send_application_data` refuses
/// with `InappropriateState` on every engine once our own `close_notify`
/// is queued, while the read side stays open (half-close): data the peer
/// sends before its own `close_notify` is still delivered.
#[test]
fn send_after_own_close_notify_is_refused() {
    // ---- TLS 1.3, both roles ----
    let (mut client, mut server) = connected(V13);
    client.close().unwrap();
    assert!(matches!(
        client.send(b"too late"),
        Err(Error::InappropriateState)
    ));
    assert_eq!(client.request_key_update(), Err(Error::InappropriateState));
    // Only the close_notify went out.
    let flight = client.pop();
    let rec = crate::tls::codec::read_record(&flight).unwrap().unwrap();
    assert_eq!(
        rec.len,
        flight.len(),
        "exactly one record: the close_notify"
    );
    // Half-close: the client still reads what the server sends.
    server.request_key_update().unwrap();
    server.send(b"last words").unwrap();
    client.feed(&server.pop()).unwrap();
    assert_eq!(client.recv(), b"last words");
    assert!(client.pop().is_empty());
    server.feed(&flight).unwrap();
    assert!(server.received_close_notify());
    server.close().unwrap();
    assert!(matches!(
        server.send(b"too late"),
        Err(Error::InappropriateState)
    ));
    assert_eq!(server.request_key_update(), Err(Error::InappropriateState));
    // Idempotent: a second close_notify queues nothing further.
    let _ = server.pop();
    server.close().unwrap();
    assert!(server.pop().is_empty());
}

/// A received fatal alert returned `AlertReceived` from the
/// TLS 1.2 engines without parking them in `Closed`, so they kept
/// processing records and reporting `is_handshaking()`. The 1.3 core
/// closes; the 1.2 client must too, and so must one that has no hello yet.
#[test]
fn tls12_client_closes_on_fatal_alert() {
    let mut waiting = ends(V12).0;
    waiting.pop();
    client_closes_on_fatal_alert(waiting);
    client_closes_on_fatal_alert(greeted(V12).0);
}

fn client_closes_on_fatal_alert(mut client: Peer) {
    let rec = record(
        ContentType::Alert,
        &[2, AlertDescription::HandshakeFailure.as_u8()],
    );
    let error = client.feed(&rec).unwrap_err();
    let refused = Some(AlertDescription::HandshakeFailure);
    assert_eq!(error.peer_alert(), refused);
    assert!(client.ended(), "a fatal alert ends the handshake");
    assert!(matches!(client.send(b"x"), Err(Error::InappropriateState)));

    // Nothing further is processed: even a well-formed handshake record
    // is refused now that the engine is closed.
    let hs = record(ContentType::Handshake, &[0u8, 0, 0, 0]);
    assert!(client.feed(&hs).is_err());
}

/// Server-side twin of `tls12_client_closes_on_fatal_alert`.
#[test]
fn tls12_server_closes_on_fatal_alert() {
    server_closes_on_fatal_alert(ends(V12).1);
    server_closes_on_fatal_alert(greeted(V12).1);
}

fn server_closes_on_fatal_alert(mut server: Peer) {
    let rec = record(
        ContentType::Alert,
        &[2, AlertDescription::InternalError.as_u8()],
    );
    assert!(matches!(
        server.feed(&rec),
        Err(Error::AlertReceived(AlertDescription::InternalError))
    ));
    assert!(server.ended());
    assert!(matches!(server.send(b"x"), Err(Error::InappropriateState)));

    // A ClientHello arriving afterwards must not start a handshake.
    let mut client = Peer::client(client_of(V12, RootCertStore::new()));
    assert_eq!(server.feed(&client.pop()), Err(Error::InappropriateState));
    assert!(server.pop().is_empty());
}

/// RFC 5246 §7.2.1: whoever has said goodbye during the handshake answers no message of it
/// any more, neither with a flight nor with an alert. TLS 1.3 has this from its own loop.
#[test]
fn tls12_no_flight_follows_an_early_close_notify() {
    let pair = || {
        let (config, der) = rsa_server(V12);
        let config = config.client_auth(
            crate::tls::ClientAuth::new(
                crate::tls::trust::a_strangers_root(),
                crate::tls::ClientAuthMode::Optional,
            )
            .unwrap(),
        );
        let roots = roots_of(&der);
        (Peer::client(client_of(V12, roots)), Peer::server(config))
    };
    let goodbye = [21, 3, 3, 0, 2, 1, 0];

    let (mut client, mut server) = pair();
    server.feed(&client.pop()).unwrap();
    let flight = server.pop();
    let hello = super::peer::records(&flight)[0].len();
    client.feed(&flight[..hello]).unwrap();
    client.close().unwrap();
    let cancelled = Err(Error::HandshakeCancelled);
    assert_eq!(client.feed(&flight[hello..]), cancelled);
    assert_eq!(client.pop(), goodbye);
    assert!(client.ended() && !client.is_handshake_complete());

    // Before it has heard the server's hello there is nothing to cancel.
    let (mut client, _) = pair();
    client.pop();
    client.close().unwrap();
    assert_eq!(client.feed(&flight), Err(Error::InappropriateState));
    assert_eq!(client.pop(), goodbye);

    let (mut client, mut server) = pair();
    server.feed(&client.pop()).unwrap();
    client.feed(&server.pop()).unwrap();
    server.close().unwrap();
    assert_eq!(server.feed(&client.pop()), Err(Error::HandshakeCancelled));
    assert_eq!(server.pop(), goodbye);
    assert!(server.ended() && !server.is_handshake_complete());
}

/// RFC 5246 section 6.2.1 permits both coalescing and fragmentation.
#[test]
fn tls12_alerts_follow_message_boundaries() {
    use crate::tls::Alert;

    let canceled = Alert::warning(AlertDescription::UserCanceled).encode();
    let close = Alert::warning(AlertDescription::CloseNotify).encode();
    let fatal = Alert::fatal(AlertDescription::InternalError).encode();
    let (mut client, mut server) = connected(V12);
    server.forge(ContentType::Alert, &[canceled, close].concat());
    client.feed(&server.pop()).unwrap();
    assert!(client.received_close_notify());

    let (mut client, mut server) = connected(V12);
    for fragment in [&canceled[..1], &[canceled[1], fatal[0]]] {
        client.forge(ContentType::Alert, fragment);
        server.feed(&client.pop()).unwrap();
        assert!(!server.received_close_notify());
    }
    client.forge(ContentType::Alert, &fatal[1..]);
    assert_eq!(
        server.feed(&client.pop()),
        Err(Error::AlertReceived(AlertDescription::InternalError))
    );
    assert!(server.pop().is_empty());
}

#[test]
fn tls12_alerts_count_each_warning_in_a_record() {
    let (mut client, mut server) = connected(V12);
    server.send(b"ready").unwrap();
    let warnings = [1, 90].repeat(usize::from(crate::tls::limits::MAX_QUIET_MESSAGES.max()));
    server.forge(ContentType::Alert, &warnings);
    client.feed(&server.pop()).unwrap();
    server.forge(ContentType::Alert, &[1, 90]);
    assert_eq!(
        client.feed(&server.pop()),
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
        let (mut client, mut server) = connected(V12);
        server.forge(first, &[1]);
        server.forge(next, &[1, 90]);
        assert_eq!(client.feed(&server.pop()), Err(fault.into()));
        assert!(client.recv().is_empty());
    }
}
