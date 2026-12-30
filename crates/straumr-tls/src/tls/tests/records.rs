use super::*;

/// A caller that sends without ever popping is refused once the sealed
/// output reaches the cap, without queueing anything or poisoning the
/// connection; after a pop it sends again, and the peer reads every
/// accepted byte.
#[test]
fn send_without_pop_is_bounded() {
    let mut server = Connection::server(&tls13_server_cfg());
    let mut client = Connection::client(&tls13_client_cfg()).unwrap();
    drive_pair(&mut client, &mut server);
    let chunk = alloc::vec![0x61u8; 64 * 1024];
    let mut accepted = 0usize;
    loop {
        match client.send(&chunk) {
            Ok(()) => accepted += chunk.len(),
            Err(Error::OutputBufferFull) => break,
            Err(e) => panic!("{e:?}"),
        }
        assert!(accepted <= 2 * crate::tls::limits::MAX_PENDING_OUTPUT);
    }
    let queued = client.pending_output();
    assert!(queued <= crate::tls::limits::MAX_PENDING_OUTPUT);
    assert_eq!(client.send(&chunk), Err(Error::OutputBufferFull));
    assert_eq!(client.pending_output(), queued);
    let wire = client.pop();
    assert_eq!(client.pending_output(), 0);
    client.send(&chunk).unwrap();
    accepted += chunk.len();
    let mut wire = wire;
    wire.extend_from_slice(&client.pop());
    let mut read = 0;
    for piece in wire.chunks(64 * 1024) {
        server.feed(piece).unwrap();
        read += server.recv().len();
    }
    assert_eq!(read, accepted);

    let large = alloc::vec![0; crate::tls::limits::MAX_PENDING_OUTPUT];
    client.send(b"x").unwrap();
    let before = client.pending_output();
    assert_eq!(client.send(&large), Err(Error::OutputBufferFull));
    assert_eq!(client.pop().len(), before);
    client.send(&large).unwrap();
    assert!(client.pop().len() > large.len());
}

#[test]
fn sealed_output_counts_every_fragment_and_empty_record() {
    use crate::tls::limits::MAX_PENDING_OUTPUT;
    use SupportedCipherSuite::*;

    for (suite, overhead) in [
        (Aes128GcmSha256, 22),
        (EcdheEcdsaAes128GcmSha256, 29),
        (EcdheEcdsaChaCha20Poly1305Sha256, 21),
    ] {
        let config = ClientConfig::builder(
            ClientPolicy::public().cipher_suites(&[suite]),
            Trust::dangerously_accept_invalid_certificates(),
        )
        .server_name("tls.example")
        .build()
        .unwrap();
        let mut client = Connection::client(&config).unwrap();
        let mut server = Connection::server(&auto_server_cfg());
        drive_pair(&mut client, &mut server);
        // 256 full records less the space for their framing and the first
        // one-byte record. The final fragment is still nonempty.
        let len = MAX_PENDING_OUTPUT - 257 * overhead - 1;
        let data = alloc::vec![42; len + 1];
        client.send(b"x").unwrap();
        assert_eq!(
            client.send(&data),
            Err(Error::OutputBufferFull),
            "{suite:?}"
        );
        assert_eq!(client.pending_output(), overhead + 1);
        client.send(&data[..len]).unwrap();
        assert_eq!(client.pending_output(), MAX_PENDING_OUTPUT);
        assert_eq!(client.send(&[]), Err(Error::OutputBufferFull));
        server.feed(&client.pop()).unwrap();
        client.send(b"y").unwrap();
        server.feed(&client.pop()).unwrap();
        let received = server.recv();
        assert_eq!(received.len(), len + 2);
        assert_eq!((received[0], received[len + 1]), (b'x', b'y'));
        assert!(received[1..=len].iter().all(|&byte| byte == 42));
    }
}

#[test]
fn sealed_output_reports_a_close_that_could_not_be_queued() {
    use crate::tls::config::compile::ServerEngine;
    use crate::tls::conn::ServerConnection;
    use crate::tls::connection::{ConfigRng, SessionEngine};

    let config = tls13_server_cfg();
    let ServerEngine::Tls13(engine) = &config.engines.engine else {
        panic!("expected TLS 1.3");
    };
    let mut server = ServerConnection::new(
        Arc::clone(engine),
        ConfigRng::new(&config.engines.common.rng),
    );
    let mut client = Connection::client(&tls13_client_cfg()).unwrap();
    server.read_tls(&client.pop());
    server.process_new_packets().unwrap();
    client.feed(&server.write_tls()).unwrap();
    server.read_tls(&client.pop());
    server.process_new_packets().unwrap();
    assert!(server.is_handshake_complete());
    server.set_write_seq_for_test(u64::MAX);
    for _ in 0..2 {
        assert_eq!(
            server.close_notify(),
            Err(Error::Limit(crate::tls::TlsLimit::WriteKeyRecords(
                23_726_566
            )))
        );
        assert!(server.write_tls().is_empty());
    }
}

#[test]
fn sealed_output_answers_an_update_before_a_peer_half_close() {
    for coalesced in [true, false] {
        let mut client = Connection::client(&tls13_client_cfg()).unwrap();
        let mut server = Connection::server(&tls13_server_cfg());
        drive_pair(&mut client, &mut server);
        client.request_key_update().unwrap();
        if !coalesced {
            server.feed(&client.pop()).unwrap();
        }
        client.close().unwrap();
        server.feed(&client.pop()).unwrap();
        assert!(server.received_close_notify());
        assert_eq!(server.sent_key_updates(), 1);
        server.send(b"reply").unwrap();
        server.close().unwrap();
        client.feed(&server.pop()).unwrap();
        assert_eq!(client.peer_key_updates(), 1);
        assert_eq!(client.recv(), b"reply");
        assert!(client.received_close_notify());
    }
}

#[test]
fn tls12_initial_record_uses_compatibility_version_only_for_client_hello() {
    for minor in [0, 1, 3, 255] {
        let mut client = Connection::client(&tls12_client_cfg()).unwrap();
        let mut server = Connection::server(&tls12_server_cfg());
        let mut ch = client.pop();
        ch[2] = minor;
        server.feed(&ch).unwrap();
        drive_pair(&mut client, &mut server);
        client.send(b"x").unwrap();
        let mut record = client.pop();
        record[2] = 1;
        assert_eq!(
            server.feed(&record),
            Err(crate::tls::RecordRule::Version.into())
        );
    }
}

#[test]
fn large_feed_is_terminal_on_error_and_preserves_authenticated_prefix() {
    for (c, s) in [
        (tls12_client_cfg(), tls12_server_cfg()),
        (tls13_client_cfg(), tls13_server_cfg()),
    ] {
        let mut client = Connection::client(&c).unwrap();
        let mut server = Connection::server(&s);
        drive_pair(&mut client, &mut server);
        let payload = alloc::vec![0x41;65537];
        client.send(&payload).unwrap();
        let mut wire = client.pop();
        wire.extend_from_slice(&[23, 3, 3, 0xff, 0xff]);
        assert_eq!(
            server.feed(&wire),
            Err(crate::tls::RecordRule::FragmentLength.into())
        );
        assert_eq!(server.feed(&wire), Err(Error::InappropriateState));
        assert_eq!(server.recv(), payload);
        assert!(server.recv().is_empty());
        assert!(!server.pop().is_empty());
    }
}

/// The deferred server used to re-parse its whole peek
/// buffer from offset 0 on every `feed`, so a ClientHello chopped into
/// one-byte-payload records and delivered a byte at a time cost
/// O(records²) header parses before it resolved. The peeker keeps a
/// cursor now; this drives that worst case end to end (a real 1.3
/// ClientHello is ~1.5 KB → ~1,500 records → ~9,000 one-byte feeds) and
/// checks the handshake still completes.
#[test]
fn auto_server_resolves_a_client_hello_in_one_byte_records_fed_bytewise() {
    let mut client = Connection::client(&tls13_client_cfg()).unwrap();
    let mut server = Connection::server(&auto_server_cfg());
    let ch = client.pop();
    let wire = refragment_handshake_record(&ch, 1);
    assert!(wire.len() > 6 * 1000, "a fragmented CH of >1,000 records");

    for b in &wire {
        server.feed(core::slice::from_ref(b)).unwrap();
    }
    assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
    // peek::tests::incremental_peeker_parses_each_record_once counts the
    // work directly. This integration test checks resolution under fragmentation.
    drive_pair(&mut client, &mut server);
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
}
