use super::*;

/// `request_key_update` on the client side rolls the client's write keys
/// forward, the server replies with its own `KeyUpdate(not_requested)`,
/// and application data continues to flow under the new keys in both
/// directions.
#[test]
fn key_update_client_initiated_round_trip() {
    let (server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = HmacDrbg::<Sha256>::fixed(b"ku-client", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::fixed(b"ku-server", b"nonce", &[]);
    let mut client = ClientConnection::new(client_config(roots), loopback(), &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);

    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking());
    assert!(!server.is_handshaking());

    // App data under the original keys.
    client.send_application_data(b"before").unwrap();
    let c = client.write_tls();
    server.read_tls(&c);
    server.process_new_packets().unwrap();
    assert_eq!(server.take_received_plaintext(), b"before");

    // Client requests a key update; flush.
    client.request_key_update().unwrap();
    let c = client.write_tls();
    server.read_tls(&c);
    server.process_new_packets().unwrap();
    // Server now responds with its own KeyUpdate(not_requested).
    let s = server.write_tls();
    client.read_tls(&s);
    client.process_new_packets().unwrap();

    // App data under the *new* keys, both directions.
    client.send_application_data(b"after-client").unwrap();
    let c = client.write_tls();
    server.read_tls(&c);
    server.process_new_packets().unwrap();
    assert_eq!(server.take_received_plaintext(), b"after-client");

    server.send_application_data(b"after-server").unwrap();
    let s = server.write_tls();
    client.read_tls(&s);
    client.process_new_packets().unwrap();
    assert_eq!(client.take_received_plaintext(), b"after-server");
}

/// Finding: every `KeyUpdate(update_requested)` got its own reply.
/// RFC 8446 §4.6.3 only obliges one KeyUpdate before our next
/// application record, and a peer interleaving an empty
/// `application_data` record before each request (which resets the
/// back-to-back flood guard) could make us rotate our write key and
/// queue an outbound record per request, without bound. A drain of any
/// number of requests now yields exactly one reply.
#[test]
fn key_update_requests_in_one_drain_get_one_reply() {
    for interleave_empty_records in [false, true] {
        let (mut client, mut server) = connected_pair(b"ku-coalesce");
        // Past the 64-in-a-row flood guard when the empty records reset
        // it; five back-to-back requests otherwise.
        let requests = if interleave_empty_records { 200 } else { 5 };
        for _ in 0..requests {
            if interleave_empty_records {
                client.emit_unfragmented_application_data_for_test(b"");
            }
            client.emit_key_update_for_test().unwrap();
        }
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();

        let s = server.write_tls();
        assert_eq!(
            record_count(&s),
            1,
            "{requests} requests must be answered by a single KeyUpdate"
        );
        client.read_tls(&s);
        client.process_new_packets().unwrap();

        // Both directions stay in step on the new keys.
        client.send_application_data(b"after-client").unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"after-client");
        server.send_application_data(b"after-server").unwrap();
        let s = server.write_tls();
        assert_eq!(record_count(&s), 1, "no stray KeyUpdate after the reply");
        client.read_tls(&s);
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), b"after-server");
    }
}

/// The deferred reply still goes out before our next application
/// record even when no drain end intervenes (RFC 8446 §4.6.3: "prior to
/// sending its next Application Data record"), and only once.
#[test]
fn deferred_key_update_reply_precedes_next_application_record() {
    use crate::tls::codec::KeyUpdate;
    let (mut client, mut server) = connected_pair(b"ku-before-data");
    // Hand the client two requests straight to the state machine, so no
    // processing drain flushes the reply. (Its read key rotates twice;
    // this test only reads in the other direction.)
    for _ in 0..2 {
        client
            .handle_handshake_for_test(
                &KeyUpdate {
                    request_update: true,
                }
                .encode(),
            )
            .unwrap();
    }
    assert!(client.write_tls().is_empty(), "the reply is deferred");
    client.send_application_data(b"data").unwrap();
    let c = client.write_tls();
    assert_eq!(record_count(&c), 2, "one KeyUpdate, then the data record");
    // The server steps its read key on the KeyUpdate and decrypts the
    // data under the new one.
    server.read_tls(&c);
    server.process_new_packets().unwrap();
    assert_eq!(server.take_received_plaintext(), b"data");
    client.send_application_data(b"more").unwrap();
    assert_eq!(record_count(&client.write_tls()), 1);
}

/// A `KeyUpdate` body byte that is neither 0 nor 1 is rejected with
/// `illegal_parameter` (RFC 8446 §4.6.3).
#[test]
fn rejects_illegal_key_update_byte() {
    use crate::tls::codec::hs_type;

    let (server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = HmacDrbg::<Sha256>::fixed(b"ku-bad-client", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::fixed(b"ku-bad-server", b"nonce", &[]);
    let mut client = ClientConnection::new(client_config(roots), loopback(), &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);

    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking());

    // Hand-craft a KeyUpdate with body byte 0x02 (illegal).
    // Wire: type ‖ u24 length ‖ body.
    let msg = alloc::vec![hs_type::KEY_UPDATE, 0, 0, 1, 0x02];
    server.emit_post_handshake(&msg);
    let s = server.write_tls();
    client.read_tls(&s);
    let err = client.process_new_packets().unwrap_err();
    assert!(matches!(err, crate::tls::Error::IllegalParameter));
}

/// MEDIUM 2(a) - an unbounded `KeyUpdate` flood is amplification: each
/// inbound `update_requested` makes us derive two secrets, run an AEAD
/// key schedule and queue a reply the peer never has to read. Past a
/// small bound the connection must fail rather than keep answering.
#[test]
fn key_update_flood_is_rate_limited() {
    let (server_config, cert_der) = rsa_server();
    let (mut client, mut server) =
        connected_pair_with_identity(server_config, cert_der, b"ku-flood");

    let mut err = None;
    for _ in 0..200 {
        client.emit_key_update_for_test().unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        if let Err(e) = server.process_new_packets() {
            err = Some(e);
            break;
        }
        // Keep the client's read key in step with the server's replies.
        let s = server.write_tls();
        client.read_tls(&s);
        if client.process_new_packets().is_err() {
            break;
        }
    }
    assert!(
        matches!(err, Some(Error::PeerFlood)),
        "a KeyUpdate flood must be refused, got {err:?}"
    );
}

/// The mirror of `key_update_flood_is_rate_limited`: a server streaming
/// `KeyUpdate`s at the client, with nothing else under any of the keys,
/// is cut off by the client after `MAX_CONSECUTIVE_KEY_UPDATES` in a
/// row.
#[test]
fn key_update_flood_is_rate_limited_on_the_client_too() {
    use crate::tls::limits::MAX_CONSECUTIVE_KEY_UPDATES;
    let (server_config, cert_der) = rsa_server();
    let (mut client, mut server) =
        connected_pair_with_identity(server_config, cert_der, b"ku-flood-c");

    for i in 0..MAX_CONSECUTIVE_KEY_UPDATES {
        server.emit_key_update_for_test().unwrap();
        client.read_tls(&server.write_tls());
        client
            .process_new_packets()
            .unwrap_or_else(|e| panic!("update {i} within the run must be accepted: {e:?}"));
        // Keep the server's read key in step with the client's replies.
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
    }
    server.emit_key_update_for_test().unwrap();
    client.read_tls(&server.write_tls());
    assert!(
        matches!(client.process_new_packets(), Err(Error::PeerFlood)),
        "the {}th back-to-back KeyUpdate must be refused",
        MAX_CONSECUTIVE_KEY_UPDATES + 1
    );
}

/// The flood guard bounds a *run* of back-to-back updates, not the
/// lifetime count: a peer that rekeys on a timer over a live connection
/// - application data under every key - may do so indefinitely. Both
///   directions, three times the cap.
#[test]
fn timer_style_key_updates_with_traffic_are_unlimited() {
    use crate::tls::limits::MAX_CONSECUTIVE_KEY_UPDATES;
    let (server_config, cert_der) = rsa_server();
    let (mut client, mut server) =
        connected_pair_with_identity(server_config, cert_der, b"ku-timer");

    // Client-initiated rekeys, each preceded by a record under the key
    // it retires; the server answers with data of its own before its
    // next reply, so the client sees traffic under every key too.
    for _ in 0..MAX_CONSECUTIVE_KEY_UPDATES * 3 {
        client.send_application_data(b"tick").unwrap();
        client.request_key_update().unwrap();
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"tick");
        server.send_application_data(b"tock").unwrap();
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), b"tock");
    }
    // Server-initiated rekeys, same shape.
    for _ in 0..MAX_CONSECUTIVE_KEY_UPDATES * 3 {
        server.send_application_data(b"tick").unwrap();
        server.request_key_update().unwrap();
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
        assert_eq!(client.take_received_plaintext(), b"tick");
        client.send_application_data(b"tock").unwrap();
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"tock");
    }
    // And the connection is still fully usable afterwards.
    client.send_application_data(b"done").unwrap();
    server.read_tls(&client.write_tls());
    server.process_new_packets().unwrap();
    assert_eq!(server.take_received_plaintext(), b"done");
}

/// Traffic resets the run even after it has nearly reached the cap: a
/// single application-data record under a key lets a fresh run of
/// back-to-back updates begin.
#[test]
fn key_update_run_is_reset_by_traffic() {
    use crate::tls::limits::MAX_CONSECUTIVE_KEY_UPDATES;
    let (server_config, cert_der) = rsa_server();
    let (mut client, mut server) =
        connected_pair_with_identity(server_config, cert_der, b"ku-reset");

    // A run of exactly the cap: every update is the only record under the key
    // it retires.
    fn burst(client: &mut ClientConnection, server: &mut ServerConnection<HmacDrbg<Sha256>>) {
        for _ in 0..MAX_CONSECUTIVE_KEY_UPDATES {
            client.emit_key_update_for_test().unwrap();
            server.read_tls(&client.write_tls());
            server.process_new_packets().unwrap();
            client.read_tls(&server.write_tls());
            client.process_new_packets().unwrap();
        }
    }
    burst(&mut client, &mut server);
    // One record under the current key in each direction, then a full
    // run is allowed again.
    client.send_application_data(b"breather").unwrap();
    server.read_tls(&client.write_tls());
    server.process_new_packets().unwrap();
    assert_eq!(server.take_received_plaintext(), b"breather");
    server.send_application_data(b"breather").unwrap();
    client.read_tls(&server.write_tls());
    client.process_new_packets().unwrap();
    assert_eq!(client.take_received_plaintext(), b"breather");
    burst(&mut client, &mut server);
    // Without a breather the next one tips the run over the cap.
    client.emit_key_update_for_test().unwrap();
    server.read_tls(&client.write_tls());
    assert!(matches!(
        server.process_new_packets(),
        Err(Error::PeerFlood)
    ));
}

/// RFC 9846 section 4.7.3: whoever is silent answers once, however often it is
/// asked and however promptly its answers are collected, and then again before it
/// sends data.
#[test]
fn a_silent_endpoint_answers_once_and_again_before_its_data() {
    let (mut client, mut server) = connected_pair(b"ku-silent");
    for round in 0..200 {
        client.send_application_data(b"x").unwrap();
        client.emit_key_update_for_test().unwrap();
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        let answer = server.write_tls();
        let expected = usize::from(round == 0);
        assert_eq!(record_count(&answer), expected, "{round}");
        client.read_tls(&answer);
        client.process_new_packets().unwrap();
    }
    server.send_application_data(b"one").unwrap();
    server.send_application_data(b"two").unwrap();
    let data = server.write_tls();
    assert_eq!(record_count(&data), 3, "the answer and the data");
    client.read_tls(&data);
    client.process_new_packets().unwrap();
    assert_eq!(client.take_received_plaintext(), b"onetwo");
    // Data was sent, so the next request is answered at once.
    client.emit_key_update_for_test().unwrap();
    server.read_tls(&client.write_tls());
    server.process_new_packets().unwrap();
    assert_eq!(record_count(&server.write_tls()), 1);
}

/// RFC 9846 section 4.7.3: no second request before an update of the peer. Our own
/// key goes on all the same. So a stream in one direction can rekey for ever,
/// also with a peer that answers each request, whose answers have nothing
/// between them.
#[test]
fn a_request_waits_for_the_one_before_it() {
    use crate::tls::limits::MAX_CONSECUTIVE_KEY_UPDATES;
    let rounds = MAX_CONSECUTIVE_KEY_UPDATES * 3;
    let (mut client, mut server) = connected_pair(b"ku-asked");
    for _ in 0..rounds {
        client.send_application_data(b"tick").unwrap();
        client.request_key_update().unwrap();
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        assert_eq!(server.take_received_plaintext(), b"tick");
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
    }
    assert_eq!(client.sent_key_updates(), u64::from(rounds));
    assert_eq!(server.sent_key_updates(), 1);

    // That server would have answered once however often it was asked. One that
    // sends data in between answers every request, and here the client hears of
    // no answer, so it may not have made a second one.
    let (mut client, mut server) = connected_pair(b"ku-unheard");
    for _ in 0..rounds {
        client.send_application_data(b"tick").unwrap();
        client.request_key_update().unwrap();
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        server.send_application_data(b"tock").unwrap();
        server.write_tls();
    }
    assert_eq!(client.sent_key_updates(), u64::from(rounds));
    assert_eq!(server.sent_key_updates(), 1);

    // An answer to each.
    let (mut client, mut server) = connected_pair(b"ku-eager");
    for _ in 0..rounds {
        client.request_key_update().unwrap();
        server.emit_eager_key_update_for_test();
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
    }
    // Without a request in between they are a flood.
    let mut run = 0;
    let error = loop {
        server.emit_eager_key_update_for_test();
        client.read_tls(&server.write_tls());
        match client.process_new_packets() {
            Ok(()) => run += 1,
            Err(error) => break error,
        }
    };
    assert_eq!(
        (run, error),
        (MAX_CONSECUTIVE_KEY_UPDATES, Error::PeerFlood)
    );
}

/// MEDIUM 4 - the write side used to drop records silently once the
/// per-key sequence cap was hit. It must now rekey itself before that
/// point (RFC 8446 §5.5) so a long-lived connection keeps transmitting.
#[test]
fn write_side_rekeys_before_the_per_key_record_cap() {
    let (server_config, cert_der) = rsa_server();
    let (_client, mut server) =
        connected_pair_with_identity(server_config, cert_der, b"auto-rekey");

    let _ = server.write_tls();
    // The first fragment reaches the threshold. The second must rekey.
    server.set_write_seq_for_test(crate::tls::crypto::KEY_UPDATE_SOFT_LIMIT - 1);
    let data = vec![0; crate::tls::codec::MAX_PLAINTEXT_FRAGMENT + 1];
    server.send_application_data(&data).unwrap();
    assert_eq!(server.write_seq_for_test(), Some(1));

    // The first application fragment and KeyUpdate use the old key,
    // and the final fragment uses the new key. (The peer's read counter is not
    // fast-forwarded here, so the records are counted rather than fed
    // back to the client engine.)
    let out = server.write_tls();
    let mut off = 0usize;
    let mut records = 0usize;
    while let Some(rec) = crate::tls::codec::read_record(&out[off..]).unwrap() {
        off += rec.len;
        records += 1;
    }
    assert_eq!(off, out.len());
    assert_eq!(
        records, 3,
        "expected application data, KeyUpdate, application data"
    );
}

/// MEDIUM 4 - with rekeying impossible (the cap already reached), a send
/// must report the failure instead of returning `Ok(())` for bytes that
/// never left the process.
#[test]
fn write_past_the_cap_reports_instead_of_dropping() {
    let (server_config, cert_der) = rsa_server();
    let (_client, mut server) =
        connected_pair_with_identity(server_config, cert_der, b"cap-report");

    // Past the cap outright: `next_nonce` refuses, so even the automatic
    // KeyUpdate cannot be emitted. `u64::MAX` is at or past every suite's
    // per-key ceiling, whichever one this pair negotiated.
    let _ = server.write_tls();
    server.set_write_seq_for_test(u64::MAX);
    let r = server.send_application_data(b"never reaches the wire");
    assert!(
        matches!(r, Err(Error::TooManyRecords)),
        "a record we could not protect must not report success, got {r:?}"
    );
    assert_eq!(server.write_seq_for_test(), Some(u64::MAX));
    assert!(server.write_tls().is_empty());
    assert!(matches!(
        server.request_key_update(),
        Err(Error::TooManyRecords)
    ));
    assert!(server.write_tls().is_empty());
}

/// An RSA-server loopback pair driven to `Connected`.
fn connected_pair(label: &[u8]) -> (ClientConnection, ServerConnection<HmacDrbg<Sha256>>) {
    let (server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();
    let mut crng = HmacDrbg::<Sha256>::fixed(label, b"client", &[]);
    let srng = HmacDrbg::<Sha256>::fixed(label, b"server", &[]);
    let mut client = ClientConnection::new(client_config(roots), loopback(), &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);
    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking() && !server.is_handshaking());
    (client, server)
}

/// Number of records in `wire`.
fn record_count(wire: &[u8]) -> usize {
    let mut off = 0;
    let mut n = 0;
    while let Some(rec) = crate::tls::codec::read_record(&wire[off..]).unwrap() {
        off += rec.len;
        n += 1;
    }
    assert_eq!(off, wire.len(), "trailing partial record");
    n
}
