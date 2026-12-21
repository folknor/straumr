use super::*;

/// `Connection::request_key_update` rolls both directions and the
/// counters see the request and the peer's reply.
#[test]
fn key_update_round_trips_and_is_counted() {
    let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
    let mut server = Connection::server(&tls13_server_cfg(false)).unwrap();
    drive_pair(&mut client, &mut server);
    client.request_key_update().unwrap();
    client.send(b"after rekey").unwrap();
    server.feed(&client.pop().unwrap()).unwrap();
    assert_eq!(server.recv().unwrap(), b"after rekey");
    assert_eq!(server.peer_key_updates(), 1);
    // The server owes a reply, sent with its next write.
    server.send(b"reply").unwrap();
    client.feed(&server.pop().unwrap()).unwrap();
    assert_eq!(client.recv().unwrap(), b"reply");
    assert_eq!(
        (client.sent_key_updates(), client.peer_key_updates()),
        (1, 1)
    );
    assert_eq!(
        (server.sent_key_updates(), server.peer_key_updates()),
        (1, 1)
    );
    // TLS 1.2 has no KeyUpdate.
    let mut c12 = Connection::client(&tls12_client_cfg()).unwrap();
    assert!(matches!(
        c12.request_key_update(),
        Err(Error::InappropriateState)
    ));
}
