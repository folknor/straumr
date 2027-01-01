//! A client of TLS 1.3 that waits for the signature of its `CertificateVerify`, while the server
//! is past its Finished and uses its application keys.
use super::*;

/// A client that waits for a signature, and its server, all of whose flight it has.
fn awaiting_signature() -> (Peer, Peer) {
    let (der, _) = p256_identity(b"awaited", "client");
    let schemes = alloc::vec![SignatureScheme::ECDSA_SECP256R1_SHA256];
    let trusted = asking(&der, ClientAuthMode::Required);
    let own = Identity::new(alloc::vec![der], SigningKey::External { schemes }).unwrap();
    let (mut client, mut server) = ends_with(V13, |c| c.identity(own), |s| s.client_auth(trusted));
    server.feed(&client.pop()).unwrap();
    client.feed(&server.pop()).unwrap();
    assert!(client.signature_request().is_some());
    // Its ChangeCipherSpec goes out at once.
    let early = client.sent();
    assert_eq!(early.len(), 1);
    assert_eq!(early[0].kind, ContentType::ChangeCipherSpec);
    client.forward(&early[0]);
    (client, server)
}

fn supply_signature(client: &mut Peer) {
    let request = client.signature_request().unwrap();
    assert_eq!(request.scheme, SignatureScheme::ECDSA_SECP256R1_SHA256);
    let signature = p256_key(b"awaited").sign::<Sha256>(&request.message);
    client
        .provide_signature(signature.unwrap().to_der())
        .unwrap();
}

/// What it has sent since the last time, all of it protected.
fn says(client: &mut Peer) -> Vec<(ContentType, Vec<u8>)> {
    let sent = client.sent();
    assert!(sent.iter().all(|sent| sent.protected));
    sent.into_iter().map(|s| (s.kind, s.content)).collect()
}

/// A client that waits for the signature of its `CertificateVerify` keeps the rest of its
/// flight. A fatal error
/// or alert used to close the connection but leave that flight in place, so
/// a later `provide_signature` emitted CertificateVerify + Finished,
/// installed application keys and reported the handshake complete on a
/// dead connection. It must refuse and emit nothing.
#[test]
fn provide_signature_after_failure_does_not_resurrect_connection() {
    let check_dead = |client: &mut Peer| {
        assert!(client.signature_request().is_none());
        let late = client.provide_signature(alloc::vec![0x33; 64]);
        assert_eq!(late, Err(Error::InappropriateState));
        assert!(!client.is_handshake_complete() && client.ended());
        assert!(client.send(b"x").is_err());
        assert!(client.sent().is_empty(), "nothing may be emitted");
    };

    // A fatal alert of the peer, and a close_notify before completion. Data
    // that came before them is lost.
    for alert in [
        AlertDescription::HandshakeFailure,
        AlertDescription::CloseNotify,
    ] {
        let (mut client, mut server) = awaiting_signature();
        server.forge(ContentType::ApplicationData, b"early");
        server.forge_key_update(0);
        server.forge(ContentType::Alert, &[2, alert.as_u8()]);
        let error = client.feed(&server.pop()).unwrap_err();
        assert_eq!(error, Error::AlertReceived(alert));
        check_dead(&mut client);
        assert!(client.recv().is_empty());
        assert_eq!(client.peer_key_updates(), 1);
    }

    // An error that is told here: the peer sends a message of the
    // handshake once more while our flight is suspended.
    let (mut client, mut server) = awaiting_signature();
    server.forge(ContentType::Handshake, &[hs_type::FINISHED, 0, 0, 0]);
    assert_eq!(
        client.feed(&server.pop()),
        Err(ProtocolFault::AfterFinished(Message::Finished).into())
    );
    assert_eq!(
        says(&mut client),
        [(ContentType::Alert, alloc::vec![2, 10])]
    );
    check_dead(&mut client);

    // Control: while genuinely suspended, the signature is accepted.
    let (mut client, mut server) = awaiting_signature();
    supply_signature(&mut client);
    assert!(client.is_handshake_complete());
    server.feed(&client.pop()).unwrap();
    exchange(&mut client, &mut server);
}

/// The server is past its Finished and uses its application keys, which it may update,
/// while the client still waits for a signature. The two directions do not disturb each
/// other, and nothing the server sent is seen before the handshake is complete.
#[test]
fn a_server_goes_on_while_the_client_waits_for_a_signature() {
    let waiting = || {
        let (mut client, mut server) = awaiting_signature();
        let before = client.signature_request();
        server.forge(ContentType::ApplicationData, b"one ");
        server.forge_key_update(1);
        server.forge(ContentType::ApplicationData, b"two ");
        // Half of another update.
        server.forge(ContentType::Handshake, &[24, 0]);
        client.feed(&server.pop()).unwrap();
        assert_eq!(client.signature_request(), before);
        assert!(client.recv().is_empty());
        for early in [client.send(b"x"), client.request_key_update()] {
            assert_eq!(early, Err(Error::InappropriateState));
        }
        assert_eq!(client.pending_output(), 0);
        (client, server)
    };

    let (mut client, mut server) = waiting();
    supply_signature(&mut client);
    // The answer that is owed is no part of the flight.
    let flight: Vec<_> = says(&mut client)
        .into_iter()
        .map(|(kind, content)| (kind, content[0]))
        .collect();
    let messages = [
        hs_type::CERTIFICATE,
        hs_type::CERTIFICATE_VERIFY,
        hs_type::FINISHED,
    ];
    assert_eq!(flight, messages.map(|m| (ContentType::Handshake, m)));
    assert_eq!(client.recv(), b"one two ");

    server.forge(ContentType::Handshake, &[0, 1, 0]);
    server.step_told_key();
    server.forge(ContentType::ApplicationData, b"three");
    client.feed(&server.pop()).unwrap();
    assert_eq!(client.recv(), b"three");
    assert_eq!(
        (client.peer_key_updates(), client.sent_key_updates()),
        (2, 0)
    );
    // Nor does what is received later call for it, but our own data does: one
    // answer, under the first application key.
    assert_eq!(client.pending_output(), 0);
    client.send(b"four").unwrap();
    assert_eq!(
        says(&mut client),
        [
            (ContentType::Handshake, alloc::vec![24, 0, 0, 1, 0]),
            (ContentType::ApplicationData, b"four".to_vec()),
        ]
    );

    // Also if the first request is complete only behind our Finished.
    let (mut client, mut server) = awaiting_signature();
    server.forge_key_update(1);
    let update = server.pop();
    let (most, last) = update.split_at(update.len() - 1);
    client.feed(most).unwrap();
    supply_signature(&mut client);
    assert_eq!(says(&mut client).len(), 3);
    client.feed(last).unwrap();
    assert_eq!(client.peer_key_updates(), 1);
    assert_eq!(client.pending_output(), 0);

    // Given up: one alert under the handshake key, and the data is not given out.
    let (mut client, _) = waiting();
    client.abort_with_alert(AlertDescription::InternalError);
    let alert = (ContentType::Alert, alloc::vec![2, 80]);
    assert_eq!(says(&mut client), [alert]);
    assert!(client.recv().is_empty());

    // Closed: the client still follows the server as far as its last alert, and keeps
    // and answers nothing.
    let (mut client, mut server) = waiting();
    client.close().unwrap();
    let goodbye = (ContentType::Alert, alloc::vec![1, 0]);
    assert_eq!(says(&mut client), [goodbye]);
    server.forge(ContentType::Handshake, &[0, 1, 1]);
    server.step_told_key();
    server.forge(ContentType::ApplicationData, b"three");
    client.feed(&server.pop()).unwrap();
    server.forge(ContentType::Alert, &[1, 0]);
    let error = client.feed(&server.pop()).unwrap_err();
    assert_eq!(error, Error::AlertReceived(AlertDescription::CloseNotify));
    assert!(client.recv().is_empty());
    assert_eq!(client.pending_output(), 0);
}

/// As much data as is kept for a reader is there when the client says goodbye. That does not
/// hold up what follows, as nobody reads it any more.
#[test]
fn a_goodbye_makes_room_for_what_follows() {
    let (mut client, mut server) = awaiting_signature();
    let most = crate::tls::limits::MAX_PENDING_PLAINTEXT.max();
    let record = alloc::vec![7; crate::tls::limits::MAX_PLAINTEXT_FRAGMENT];
    assert_eq!(most % record.len(), 0);
    for _ in 0..most / record.len() {
        server.forge(ContentType::ApplicationData, &record);
    }
    client.feed(&server.pop()).unwrap();
    client.close().unwrap();
    server.forge(ContentType::ApplicationData, b"more");
    client.feed(&server.pop()).unwrap();
    assert!(client.recv().is_empty());

    // Without a goodbye there is no more room.
    let (mut client, mut server) = awaiting_signature();
    for _ in 0..most / record.len() {
        server.forge(ContentType::ApplicationData, &record);
    }
    server.forge(ContentType::ApplicationData, b"more");
    let over = Error::Limit(crate::tls::TlsLimit::UnreadPlaintext);
    assert_eq!(client.feed(&server.pop()), Err(over));
}

/// Some servers send tickets to a client that asked for none (wolfSSL
/// does). They are checked and dropped, whatever their size and however
/// long they claim to last, and count as traffic without data.
#[test]
fn unasked_session_tickets_are_dropped() {
    let ticket = |len: usize, lifetime: u32| {
        codec::NewSessionTicket {
            ticket_lifetime: lifetime,
            ticket_age_add: 7,
            ticket_nonce: alloc::vec![0; 8],
            ticket: alloc::vec![0x5a; len],
            extensions: Vec::new(),
        }
        .encode()
    };
    let hears = |client: &mut Peer, server: &mut Peer, ticket: &[u8]| {
        for part in ticket.chunks(crate::tls::limits::MAX_PLAINTEXT_FRAGMENT) {
            server.forge(ContentType::Handshake, part);
        }
        client.feed(&server.pop())
    };
    let (mut client, mut server) = connected(V13);
    for (len, lifetime) in [(1, 0), (64, 3600), (60_000, u32::MAX)] {
        hears(&mut client, &mut server, &ticket(len, lifetime)).unwrap();
    }
    exchange(&mut client, &mut server);
    let empty = Message::NewSessionTicket.field(Field::Ticket);
    assert_eq!(
        hears(&mut client, &mut server, &ticket(0, 3600)),
        Err(empty.breaks(FormRule::Empty))
    );
    assert!(client.ended());

    let (mut client, mut server) = connected(V13);
    // Data of the peer clears what the handshake was charged.
    exchange(&mut client, &mut server);
    for _ in 0..crate::tls::limits::MAX_QUIET_MESSAGES.max() {
        hears(&mut client, &mut server, &ticket(64, 3600)).unwrap();
    }
    assert_eq!(
        hears(&mut client, &mut server, &ticket(64, 3600)),
        Err(Error::Limit(crate::tls::TlsLimit::QuietMessages))
    );
}
