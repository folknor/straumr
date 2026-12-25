use super::*;

#[test]
fn malformed_alert_level_sends_decode_error_on_every_engine() {
    let malformed = [21, 3, 3, 0, 2, 7, 90];
    for mut peer in [
        Connection::client(&tls12_client_cfg()).unwrap(),
        Connection::client(&tls13_client_cfg()).unwrap(),
        Connection::server(&tls12_server_cfg()),
        Connection::server(&tls13_server_cfg()),
    ] {
        // Drain the ClientHello, if any.
        drop(peer.pop());
        assert_eq!(peer.feed(&malformed), Err(Error::Decode));
        let reply = peer.pop().unwrap();
        assert_eq!(reply[0], 21);
        assert_eq!(&reply[3..], &[0, 2, 2, 50]);
        assert!(!peer.received_close_notify());
        assert!(peer.drive().is_err());
    }
}

/// A plaintext `close_notify` record injected before the handshake
/// completes must be a hard error on every engine, and must never make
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
        let _ = c.pop().unwrap();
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
    drop(auto.feed(CLOSE_NOTIFY));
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
    drop(client.drive());
    let ch = client.pop().unwrap();
    server.feed(&ch).unwrap();
    let flight = server.pop().unwrap();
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
        drop(client.pop().unwrap());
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
    let bye = server.pop().unwrap();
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
    let check = |config: &ServerConfig, signs, client: &ClientConfig, alert, way| {
        let (together, sent, bytewise) = way;
        let mut client = Connection::client(client).unwrap();
        let mut server = Connection::server(config);
        let hello = client.pop().unwrap();
        if alert == AlertDescription::CloseNotify {
            client.close().unwrap();
        } else {
            client.abort_with_alert(alert).unwrap();
        }
        let mut wire = client.pop().unwrap();
        assert_eq!((wire[0], wire.len()), (21, 7));
        if together {
            wire.splice(..0, hello);
        } else {
            server.feed(&hello).unwrap();
            assert_eq!(server.signature_request().is_some(), signs);
            if sent {
                server.pop().unwrap();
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
        assert!(server.drive().is_err() && server.pop().unwrap().is_empty());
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
        conn.abort_with_alert(AlertDescription::InternalError)
            .unwrap();
        assert!(conn.request_key_update().is_err() && conn.feed(&[]).is_err());
        assert!(conn.drive().is_err() && conn.pop().unwrap().is_empty());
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
            peer.abort_with_alert(AlertDescription::InternalError)
                .unwrap();
            assert_eq!(
                own.feed(&peer.pop().unwrap()),
                Err(Error::AlertReceived(AlertDescription::InternalError))
            );
            assert_eq!(own.recv().unwrap(), b"last words");
            over(own);
        }
    }

    // A client whose second hello is queued as it is turned away.
    let client = ClientConfig::builder(ClientPolicy::public().tls13_only().first_shares(&[]))
        .server_name("tls.example")
        .verify_certificates(false)
        .build()
        .unwrap();
    let mut client = Connection::client(&client).unwrap();
    let mut server = Connection::server(&tls13_server_cfg());
    server.feed(&client.pop().unwrap()).unwrap();
    server
        .abort_with_alert(AlertDescription::HandshakeFailure)
        .unwrap();
    let error = client.feed(&server.pop().unwrap()).unwrap_err();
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
        server.feed(&client.pop().unwrap()).unwrap();
        (client, server)
    };
    // The hello counts as well.
    let most = usize::from(crate::tls::limits::MAX_QUIET_MESSAGES) - 1;

    let (mut client, mut server) = greeted();
    server.feed(&CANCELED).unwrap();
    drive_pair(&mut client, &mut server);
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
    assert_eq!(server.feed(&CANCELED), Err(Error::UnexpectedMessage));

    let (_, mut server) = greeted();
    server.pop().unwrap();
    server.feed(&CANCELED.repeat(most)).unwrap();
    assert_eq!(server.pending_output(), 0);
    assert_eq!(server.feed(&CANCELED), Err(Error::PeerFlood));
    assert!(server.pending_output() > 0, "the client is told");
}
