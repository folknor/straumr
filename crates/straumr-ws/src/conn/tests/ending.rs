use super::*;

#[test]
fn test_transport_end_distinguishes_handoff_flush_and_abandonment() {
    let mut server = Connection::server();
    let wire = masked(8, true, b"");
    assert_eq!(server.feed(&wire), wire.len());
    assert!(matches!(server.poll(), Ok(Event::Close(None))));
    server.start_ending(Duration::ZERO);
    assert!(!server.should_close_transport());
    server.advance_output(server.output().len()).unwrap();
    assert!(server.should_close_transport());
    assert_eq!(server.next_deadline(), None);
    assert_eq!(server.close_deadline(), Some(Millis(5000)));
    assert!(!server.transport_end(Drain::Pending));
    assert!(server.transport_end(Drain::Drained));

    let mut client = Connection::try_client().unwrap();
    assert_eq!(client.feed(&[0x88, 0]), 2);
    assert!(matches!(client.poll(), Ok(Event::Close(None))));
    client.advance_output(client.output().len()).unwrap();
    assert!(!client.transport_end(Drain::Drained));
    assert!(client.transport_end(Drain::Abandoned));
    assert_eq!(client.on_time(Millis(7)), Ok(Tick::Nothing));
    assert_eq!(client.on_time(Millis(5007)), Ok(Tick::Nothing));
    assert!(client.transport_end(Drain::Drained));
    assert!(client.should_close_transport());
}

#[test]
fn send_after_eof_reports_failure_without_a_close_frame() {
    let mut conn = Connection::server();
    conn.feed_eof();
    assert_eq!(conn.poll().unwrap_err(), WsError::UnexpectedEof);
    assert!(conn.output().is_empty());
    assert_eq!(conn.send_text("x"), Err(SendRefusal::ConnectionFailed));
}

#[test]
fn protocol_contract_only_client_initiates_extension_close() {
    let mut server = Connection::server();
    assert_eq!(
        server.close(CloseCode::MANDATORY_EXTENSION, ""),
        Err(crate::SendRefusal::Invalid(
            crate::InvalidControl::CloseCodeNotSendable
        ))
    );
    assert!(server.output().is_empty());
    let mut client = Connection::try_client().unwrap();
    client.close(CloseCode::MANDATORY_EXTENSION, "foo").unwrap();
    server.feed_all(client.output());
    assert!(matches!(server.poll(), Ok(Event::Close(Some(_)))));
    client.feed_all(server.output());
    assert!(matches!(client.poll(), Ok(Event::Close(Some(_)))));
}

#[test]
fn protocol_contract_early_close_errors() {
    for (body, prefix, error) in [
        (&b"x"[..], 0, WsError::InvalidClosePayload),
        (b"\x03\xeeabc", 2, WsError::InvalidCloseCode),
        (b"\x03\xe8a\xffb", 4, WsError::InvalidUtf8),
    ] {
        let mut conn = Connection::server();
        let frame = masked(8, true, body);
        conn.feed_all(&frame[..6 + prefix]);
        assert_eq!(conn.poll().unwrap_err(), error);
        assert!(matches!(conn.poll(), Ok(Event::Closed)));
        let stats = conn.stats();
        assert_eq!(
            (stats.frames_in, stats.closes_in, stats.data_frames_in()),
            (1, 1, 0)
        );
    }
    let frame = masked(8, true, b"\x03\xe8\xc3\xa9");
    let mut conn = Connection::server();
    conn.feed_all(&frame[..9]);
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    conn.feed_all(&frame[9..]);
    assert!(matches!(
        conn.poll(),
        Ok(Event::Close(Some(CloseFrame { reason: "é", .. })))
    ));
}

#[test]
fn protocol_contract_release_abandoned_input() {
    let mut conn = Connection::server();
    conn.feed_all(&masked(2, false, &[7; 4096]));
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    conn.feed_all(&[masked(8, true, b""), masked(1, true, b"ignored")].concat());
    assert!(matches!(conn.poll(), Ok(Event::Close(None))));
    conn.advance_output(conn.output().len()).unwrap();
    conn.release_memory();
    assert_eq!(conn.memory_in_use(), 0);
    assert_eq!(conn.feed(b"ignored"), 0);
    assert!(conn.read_buf().is_empty());
}

#[test]
fn protocol_contract_eof_cannot_be_undone() {
    let mut conn = Connection::server();
    conn.feed_eof();
    conn.feed_all(&masked(8, true, b""));
    assert_eq!(conn.poll().unwrap_err(), WsError::UnexpectedEof);
}
