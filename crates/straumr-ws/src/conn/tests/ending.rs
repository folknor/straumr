use super::*;

#[test]
fn test_transport_end_distinguishes_handoff_flush_and_abandonment() {
    let mut server = Connection::server();
    let wire = masked(8, true, b"");
    assert_eq!(server.feed(&wire), wire.len());
    assert!(matches!(server.poll(), Ok(Event::Close(None))));

    assert!(!server.should_close_transport());
    server.advance_output(server.output().len()).unwrap();
    assert_eq!(server.transport_action(), TransportAction::Flush);
    assert!(!server.should_close_transport());
    assert_eq!(server.next_deadline(), Some(Millis(5000)));
    server.output_flushed();
    assert!(server.should_close_transport());
    assert_eq!(server.next_deadline(), None);
    assert_eq!(server.close_deadline(), Some(Millis(5000)));
    assert_eq!(server.transport_action(), TransportAction::Shutdown);

    let mut client = Connection::try_client().unwrap();
    assert_eq!(client.feed(&[0x88, 0]), 2);
    assert!(matches!(client.poll(), Ok(Event::Close(None))));
    client.advance_output(client.output().len()).unwrap();
    client.output_flushed();
    assert_eq!(client.transport_action(), TransportAction::Read);
    let mut lost = Connection::try_client().unwrap();
    lost.feed_all(&[0x88, 0]);
    assert!(matches!(lost.poll(), Ok(Event::Close(None))));
    lost.advance_output(1).unwrap();
    lost.abandon(OutputLoss::Transport);
    assert_eq!(lost.transport_action(), TransportAction::Drop);
    assert!(lost.should_close_transport());
    assert_eq!(client.on_time(Millis(7)), Ok(Tick::Nothing));
    assert_eq!(client.on_time(Millis(5007)), Ok(Tick::Nothing));
    assert_eq!(client.transport_action(), TransportAction::Shutdown);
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
        server.close(CloseCode::MANDATORY_EXTENSION),
        Err(SendRefusal::ServerCannotInitiateMandatoryExtension)
    );
    assert!(server.output().is_empty());
    // What the connection has come to is told before the role.
    let mut closing = Connection::server();
    closing.close(CloseCode::NORMAL).unwrap();
    assert_eq!(
        closing.close(CloseCode::MANDATORY_EXTENSION),
        Err(SendRefusal::CloseAlreadySent)
    );
    let mut client = Connection::try_client().unwrap();
    client
        .close(crate::CloseFrame::new(CloseCode::MANDATORY_EXTENSION, "foo").unwrap())
        .unwrap();
    server.feed_all(client.output());
    assert!(matches!(server.poll(), Ok(Event::Close(Some(_)))));
    // The echo has the code, and not the reason.
    assert_eq!(server.output(), [0x88, 2, 0x03, 0xf2]);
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
        Ok(Event::Close(Some(frame))) if frame.reason() == "é"
    ));
}

/// 1002 for the code and not 1007 for the reason, wherever the input is cut.
#[test]
fn a_bad_close_code_is_told_before_a_bad_reason() {
    let frame = masked(8, true, b"\x03\xeea\xff");
    for cut in 0..=frame.len() {
        for eof in [false, true] {
            let mut conn = Connection::server();
            conn.feed_all(&frame[..cut]);
            let early = conn.poll().map(drop);
            // The code is all here from the eighth byte on.
            assert_eq!(early.is_err(), cut >= 8);
            let error = early.err().unwrap_or_else(|| {
                if eof {
                    conn.feed_eof();
                } else {
                    conn.feed_all(&frame[cut..]);
                }
                conn.poll().unwrap_err()
            });
            if eof && cut < 8 {
                assert_eq!(error, WsError::UnexpectedEof);
                assert!(conn.output().is_empty());
            } else {
                assert_eq!(error, WsError::InvalidCloseCode);
                assert_eq!(conn.output(), [0x88, 2, 0x03, 0xea]);
            }
        }
    }
}

/// No status is an empty Close, sent or echoed. It is not the absence of one.
#[test]
fn a_close_without_a_status_is_sent_and_echoed() {
    let mut client = Connection::try_client().unwrap();
    let mut server = Connection::server();
    client.send(&crate::Message::Close(None)).unwrap();
    server.feed_all(client.output());
    assert!(matches!(server.poll(), Ok(Event::Close(None))));
    assert_eq!(server.output(), [0x88, 0]);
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

#[test]
fn unflushed_echo_expires_without_a_shutdown_that_might_flush_it() {
    let mut conn = Connection::server();
    conn.at(Duration::from_millis(17))
        .feed_all(&masked(8, true, b""));
    assert!(matches!(conn.poll(), Ok(Event::Close(None))));
    conn.advance_output(conn.buffered_output()).unwrap();
    assert_eq!(conn.next_deadline(), Some(Millis(5017)));
    assert_eq!(conn.transport_action(), TransportAction::Flush);
    assert_eq!(conn.on_time(Millis(5017)), Ok(Tick::Nothing));
    assert!(conn.unflushed());
    assert!(!conn.handshake_done());
    assert!(matches!(conn.output_loss(), Some(OutputLoss::Deadline)));
    assert_eq!(conn.transport_action(), TransportAction::Drop);
    assert_eq!(conn.next_deadline(), None);
}

#[test]
fn a_later_pong_does_not_hide_a_flushed_close() {
    let mut conn = Connection::server();
    conn.close(CloseCode::NORMAL).unwrap();
    conn.advance_output(conn.buffered_output()).unwrap();
    assert!(conn.close_pending());
    conn.feed_all(&masked(9, true, b"one"));
    assert!(matches!(conn.poll(), Ok(Event::Ping(_))));
    conn.output_flushed();
    assert!(!conn.close_pending());
    assert_eq!(conn.transport_action(), TransportAction::Write);
}
