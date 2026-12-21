use super::*;

#[test]
fn malformed_alert_level_sends_decode_error_on_every_engine() {
    let malformed = [21, 3, 3, 0, 2, 7, 90];
    for mut peer in [
        Connection::client(&tls12_client_cfg()).unwrap(),
        Connection::client(&tls13_client_cfg(None)).unwrap(),
        Connection::server(&tls12_server_cfg()).unwrap(),
        Connection::server(&tls13_server_cfg(false)).unwrap(),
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
        ("client-1.3", tls13_client_cfg(None)),
        ("client-auto", auto_client_cfg()),
    ];
    for (name, cfg) in clients {
        let mut c = Connection::client(&cfg).unwrap();
        // Drain the ClientHello so `drive` cannot report `WantWrite`.
        let _ = c.pop().unwrap();
        assert!(
            matches!(
                c.feed(CLOSE_NOTIFY),
                Err(Error::AlertReceived(AlertDescription::CloseNotify))
            ),
            "{name}: pre-handshake close_notify must be fatal"
        );
        assert!(!c.is_handshake_complete(), "{name}");
        assert!(!c.received_close_notify(), "{name}");
        assert!(c.peer_certificates().is_empty(), "{name}");
        // A caller that ignores the error must not be told all is well.
        assert!(c.drive().is_err(), "{name}");
        assert!(c.send(b"secret").is_err(), "{name}");
    }

    let servers = [
        ("server-1.2", tls12_server_cfg()),
        ("server-1.3", tls13_server_cfg(false)),
    ];
    for (name, cfg) in servers {
        let mut s = Connection::server(&cfg).unwrap();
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
    let mut auto = Connection::server(&auto_server_cfg()).unwrap();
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
    let mut server = Connection::server(&tls12_server_cfg()).unwrap();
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
    let mut server = Connection::server(&tls12_server_cfg()).unwrap();
    drive_pair(&mut client, &mut server);
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
    server.close().unwrap();
    let bye = server.pop().unwrap();
    client.feed(&bye).unwrap();
    assert!(client.received_close_notify());
    // Completion reporting is sticky: the handshake really did complete.
    assert!(client.is_handshake_complete());
}
