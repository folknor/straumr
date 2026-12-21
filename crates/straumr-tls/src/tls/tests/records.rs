use super::*;

/// A caller that sends without ever popping is refused once the sealed
/// output reaches the cap, without queueing anything or poisoning the
/// connection; after a pop it sends again, and the peer reads every
/// accepted byte.
#[test]
fn send_without_pop_is_bounded() {
    let mut server = Connection::server(&tls13_server_cfg(false)).unwrap();
    let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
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
    assert!(queued <= crate::tls::limits::MAX_PENDING_OUTPUT + 4096);
    assert_eq!(client.send(&chunk), Err(Error::OutputBufferFull));
    assert_eq!(client.pending_output(), queued);
    let wire = client.pop().unwrap();
    assert_eq!(client.pending_output(), 0);
    client.send(&chunk).unwrap();
    accepted += chunk.len();
    let mut wire = wire;
    wire.extend_from_slice(&client.pop().unwrap());
    let mut read = 0;
    for piece in wire.chunks(64 * 1024) {
        server.feed(piece).unwrap();
        read += server.recv().unwrap().len();
    }
    assert_eq!(read, accepted);
}

#[test]
fn tls12_initial_record_uses_compatibility_version_only_for_client_hello() {
    for minor in [0, 1, 3, 255] {
        let mut client = Connection::client(&tls12_client_cfg()).unwrap();
        let mut server = Connection::server(&tls12_server_cfg()).unwrap();
        let mut ch = client.pop().unwrap();
        ch[2] = minor;
        server.feed(&ch).unwrap();
        drive_pair(&mut client, &mut server);
        client.send(b"x").unwrap();
        let mut record = client.pop().unwrap();
        record[2] = 1;
        assert_eq!(server.feed(&record), Err(Error::UnsupportedVersion));
    }
}

#[test]
fn large_feed_is_terminal_on_error_and_preserves_authenticated_prefix() {
    for (c, s) in [
        (tls12_client_cfg(), tls12_server_cfg()),
        (tls13_client_cfg(None), tls13_server_cfg(false)),
    ] {
        let mut client = Connection::client(&c).unwrap();
        let mut server = Connection::server(&s).unwrap();
        drive_pair(&mut client, &mut server);
        let payload = alloc::vec![0x41;65537];
        client.send(&payload).unwrap();
        let mut wire = client.pop().unwrap();
        wire.extend_from_slice(&[23, 3, 3, 0xff, 0xff]);
        assert_eq!(server.feed(&wire), Err(Error::RecordOverflow));
        assert_eq!(server.feed(&wire), Err(Error::InappropriateState));
        assert_eq!(server.recv().unwrap(), payload);
        assert!(server.recv().unwrap().is_empty());
        assert!(!server.pop().unwrap().is_empty());
    }
}

/// TLS-CORE-5 - the deferred server used to re-parse its whole peek
/// buffer from offset 0 on every `feed`, so a ClientHello chopped into
/// one-byte-payload records and delivered a byte at a time cost
/// O(records²) header parses before it resolved. The peeker keeps a
/// cursor now; this drives that worst case end to end (a real 1.3
/// ClientHello is ~1.5 KB → ~1,500 records → ~9,000 one-byte feeds) and
/// checks the handshake still completes.
#[test]
fn auto_server_resolves_a_client_hello_in_one_byte_records_fed_bytewise() {
    let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
    let mut server = Connection::server(&auto_server_cfg()).unwrap();
    drop(client.drive());
    let ch = client.pop().unwrap();
    let wire = refragment_handshake_record(&ch, 1);
    assert!(wire.len() > 6 * 1000, "a fragmented CH of >1,000 records");

    let started = std::time::Instant::now();
    for b in &wire {
        server.feed(core::slice::from_ref(b)).unwrap();
    }
    assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
    // Generous even for a debug build; the quadratic version took
    // multiple seconds here.
    assert!(
        started.elapsed() < core::time::Duration::from_secs(5),
        "ClientHello resolution must be linear in the record count"
    );
    drive_pair(&mut client, &mut server);
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
}
