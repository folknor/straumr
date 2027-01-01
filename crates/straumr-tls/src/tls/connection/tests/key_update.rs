use super::*;
use crate::tls::TlsLimit;

/// `Connection::request_key_update` rolls both directions and the
/// counters see the request and the peer's reply.
#[test]
fn key_update_round_trips_and_is_counted() {
    let mut client = Connection::client(&tls13_client_cfg()).unwrap();
    let mut server = Connection::server(&tls13_server_cfg());
    drive_pair(&mut client, &mut server);
    client.request_key_update().unwrap();
    client.send(b"after rekey").unwrap();
    server.feed(&client.pop()).unwrap();
    assert_eq!(server.recv(), b"after rekey");
    assert_eq!(server.peer_key_updates(), 1);
    // The server owes a reply, sent with its next write.
    server.send(b"reply").unwrap();
    client.feed(&server.pop()).unwrap();
    assert_eq!(client.recv(), b"reply");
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

const IN_A_ROW: u32 = crate::tls::limits::MAX_CONSECUTIVE_KEY_UPDATES.max();

const RUN: Error = Error::Limit(TlsLimit::ConsecutiveKeyUpdates);

/// `request_key_update` on the client side rolls the client's write keys
/// forward, the server replies with its own `KeyUpdate(not_requested)`,
/// and application data continues to flow under the new keys in both
/// directions.
#[test]
fn key_update_client_initiated_round_trip() {
    let (mut client, mut server) = connected(V13);

    // App data under the original keys.
    client.send(b"before").unwrap();
    let c = client.pop();
    server.feed(&c).unwrap();
    assert_eq!(server.recv(), b"before");

    // Client requests a key update; flush.
    client.request_key_update().unwrap();
    let c = client.pop();
    server.feed(&c).unwrap();
    // Server now responds with its own KeyUpdate(not_requested).
    let s = server.pop();
    client.feed(&s).unwrap();

    // App data under the *new* keys, both directions.
    client.send(b"after-client").unwrap();
    let c = client.pop();
    server.feed(&c).unwrap();
    assert_eq!(server.recv(), b"after-client");

    server.send(b"after-server").unwrap();
    let s = server.pop();
    client.feed(&s).unwrap();
    assert_eq!(client.recv(), b"after-server");
}

/// Every `KeyUpdate(update_requested)` got its own reply.
/// RFC 8446 §4.6.3 only obliges one KeyUpdate before our next
/// application record, and a peer interleaving an empty
/// `application_data` record before each request (which resets the
/// back-to-back flood guard) could make us rotate our write key and
/// queue an outbound record per request, without bound. A drain of any
/// number of requests now yields exactly one reply.
#[test]
fn key_update_requests_in_one_drain_get_one_reply() {
    for interleave_empty_records in [false, true] {
        let (mut client, mut server) = connected(V13);
        // Past the 64-in-a-row flood guard when the empty records reset
        // it; five back-to-back requests otherwise.
        let requests = if interleave_empty_records { 200 } else { 5 };
        for _ in 0..requests {
            if interleave_empty_records {
                client.forge(ContentType::ApplicationData, b"");
            }
            client.forge_key_update(1);
        }
        let c = client.pop();
        server.feed(&c).unwrap();

        let s = server.pop();
        assert_eq!(
            record_count(&s),
            1,
            "{requests} requests must be answered by a single KeyUpdate"
        );
        client.feed(&s).unwrap();

        // Both directions stay in step on the new keys.
        client.send(b"after-client").unwrap();
        let c = client.pop();
        server.feed(&c).unwrap();
        assert_eq!(server.recv(), b"after-client");
        server.send(b"after-server").unwrap();
        let s = server.pop();
        assert_eq!(record_count(&s), 1, "no stray KeyUpdate after the reply");
        client.feed(&s).unwrap();
        assert_eq!(client.recv(), b"after-server");
    }
}

/// A `KeyUpdate` body byte that is neither 0 nor 1 is rejected with
/// `illegal_parameter` (RFC 8446 §4.6.3).
#[test]
fn rejects_illegal_key_update_byte() {
    let (mut client, mut server) = connected(V13);

    // Hand-craft a KeyUpdate with body byte 0x02 (illegal).
    // Wire: type ‖ u24 length ‖ body.
    let msg = alloc::vec![hs_type::KEY_UPDATE, 0, 0, 1, 0x02];
    server.forge(ContentType::Handshake, &msg);
    let s = server.pop();
    let err = client.feed(&s).unwrap_err();
    assert_eq!(err, ProtocolFault::UpdateRequest.into());
}

/// An unbounded `KeyUpdate` flood is amplification: each
/// inbound `update_requested` makes us derive two secrets, run an AEAD
/// key schedule and queue a reply the peer never has to read. Past a
/// small bound the connection must fail rather than keep answering.
#[test]
fn key_update_flood_is_rate_limited() {
    let (mut client, mut server) = connected(V13);

    let mut err = None;
    for _ in 0..200 {
        client.forge_key_update(1);
        let c = client.pop();
        if let Err(e) = server.feed(&c) {
            err = Some(e);
            break;
        }
        // Keep the client's read key in step with the server's replies.
        let s = server.pop();
        if client.feed(&s).is_err() {
            break;
        }
    }
    assert!(
        matches!(err, Some(RUN)),
        "a KeyUpdate flood must be refused, got {err:?}"
    );
}

/// The mirror of `key_update_flood_is_rate_limited`: a server streaming
/// `KeyUpdate`s at the client, with nothing else under any of the keys,
/// is cut off by the client after `MAX_CONSECUTIVE_KEY_UPDATES` in a
/// row.
#[test]
fn key_update_flood_is_rate_limited_on_the_client_too() {
    let (mut client, mut server) = connected(V13);

    for i in 0..IN_A_ROW {
        server.forge_key_update(1);
        client
            .feed(&server.pop())
            .unwrap_or_else(|e| panic!("update {i} within the run must be accepted: {e:?}"));
        // Keep the server's read key in step with the client's replies.
        server.feed(&client.pop()).unwrap();
    }
    server.forge_key_update(1);
    assert!(
        matches!(client.feed(&server.pop()), Err(RUN)),
        "the {}th back-to-back KeyUpdate must be refused",
        IN_A_ROW + 1
    );
}

/// The flood guard bounds a *run* of back-to-back updates, not the
/// lifetime count: a peer that rekeys on a timer over a live connection
/// - application data under every key - may do so indefinitely. Both
///   directions, three times the cap.
#[test]
fn timer_style_key_updates_with_traffic_are_unlimited() {
    let (mut client, mut server) = connected(V13);

    // Client-initiated rekeys, each preceded by a record under the key
    // it retires; the server answers with data of its own before its
    // next reply, so the client sees traffic under every key too.
    for _ in 0..IN_A_ROW * 3 {
        client.send(b"tick").unwrap();
        client.request_key_update().unwrap();
        server.feed(&client.pop()).unwrap();
        assert_eq!(server.recv(), b"tick");
        server.send(b"tock").unwrap();
        client.feed(&server.pop()).unwrap();
        assert_eq!(client.recv(), b"tock");
    }
    // Server-initiated rekeys, same shape.
    for _ in 0..IN_A_ROW * 3 {
        server.send(b"tick").unwrap();
        server.request_key_update().unwrap();
        client.feed(&server.pop()).unwrap();
        assert_eq!(client.recv(), b"tick");
        client.send(b"tock").unwrap();
        server.feed(&client.pop()).unwrap();
        assert_eq!(server.recv(), b"tock");
    }
    // And the connection is still fully usable afterwards.
    client.send(b"done").unwrap();
    server.feed(&client.pop()).unwrap();
    assert_eq!(server.recv(), b"done");
}

/// Traffic resets the run even after it has nearly reached the cap: a
/// single application-data record under a key lets a fresh run of
/// back-to-back updates begin.
#[test]
fn key_update_run_is_reset_by_traffic() {
    let (mut client, mut server) = connected(V13);

    // A run of exactly the cap: every update is the only record under the key
    // it retires.
    fn burst(client: &mut Peer, server: &mut Peer) {
        for _ in 0..IN_A_ROW {
            client.forge_key_update(1);
            server.feed(&client.pop()).unwrap();
            client.feed(&server.pop()).unwrap();
        }
    }
    burst(&mut client, &mut server);
    // One record under the current key in each direction, then a full
    // run is allowed again.
    client.send(b"breather").unwrap();
    server.feed(&client.pop()).unwrap();
    assert_eq!(server.recv(), b"breather");
    server.send(b"breather").unwrap();
    client.feed(&server.pop()).unwrap();
    assert_eq!(client.recv(), b"breather");
    burst(&mut client, &mut server);
    // Without a breather the next one tips the run over the cap.
    client.forge_key_update(1);
    assert!(matches!(server.feed(&client.pop()), Err(RUN)));
}

/// RFC 9846 section 4.7.3: whoever is silent answers once, however often it is
/// asked and however promptly its answers are collected, and then again before it
/// sends data.
#[test]
fn a_silent_endpoint_answers_once_and_again_before_its_data() {
    let (mut client, mut server) = connected(V13);
    for round in 0..200 {
        client.send(b"x").unwrap();
        client.forge_key_update(1);
        server.feed(&client.pop()).unwrap();
        let answer = server.pop();
        let expected = usize::from(round == 0);
        assert_eq!(record_count(&answer), expected, "{round}");
        client.feed(&answer).unwrap();
    }
    server.send(b"one").unwrap();
    server.send(b"two").unwrap();
    let data = server.pop();
    assert_eq!(record_count(&data), 3, "the answer and the data");
    client.feed(&data).unwrap();
    assert_eq!(client.recv(), b"onetwo");
    // Data was sent, so the next request is answered at once.
    client.forge_key_update(1);
    server.feed(&client.pop()).unwrap();
    assert_eq!(record_count(&server.pop()), 1);
}

/// RFC 9846 section 4.7.3: no second request before an update of the peer. Our own
/// key goes on all the same. So a stream in one direction can rekey for ever,
/// also with a peer that answers each request, whose answers have nothing
/// between them.
#[test]
fn a_request_waits_for_the_one_before_it() {
    let rounds = IN_A_ROW * 3;
    let (mut client, mut server) = connected(V13);
    for _ in 0..rounds {
        client.send(b"tick").unwrap();
        client.request_key_update().unwrap();
        server.feed(&client.pop()).unwrap();
        assert_eq!(server.recv(), b"tick");
        client.feed(&server.pop()).unwrap();
    }
    assert_eq!(client.sent_key_updates(), u64::from(rounds));
    assert_eq!(server.sent_key_updates(), 1);

    // That server would have answered once however often it was asked. One that
    // sends data in between answers every request, and here the client hears of
    // no answer, so it may not have made a second one.
    let (mut client, mut server) = connected(V13);
    for _ in 0..rounds {
        client.send(b"tick").unwrap();
        client.request_key_update().unwrap();
        server.feed(&client.pop()).unwrap();
        server.send(b"tock").unwrap();
        server.pop();
    }
    assert_eq!(client.sent_key_updates(), u64::from(rounds));
    assert_eq!(server.sent_key_updates(), 1);

    // An answer to each.
    let (mut client, mut server) = connected(V13);
    for _ in 0..rounds {
        client.request_key_update().unwrap();
        server.forge_key_update(0);
        client.feed(&server.pop()).unwrap();
    }
    // Without a request in between they are a flood.
    let mut run = 0;
    let error = loop {
        server.forge_key_update(0);
        match client.feed(&server.pop()) {
            Ok(()) => run += 1,
            Err(error) => break error,
        }
    };
    assert_eq!((run, error), (IN_A_ROW, RUN));
}
