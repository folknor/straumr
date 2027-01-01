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
        .close(crate::engine::CloseFrame::new(CloseCode::MANDATORY_EXTENSION, "foo").unwrap())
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

/// What a declared length makes impossible fails without the bytes that are still to come,
/// and with the byte that decides it, however the input was cut. The end of the input can be
/// known before that is read, or only after it.
#[test]
fn a_payload_that_cannot_become_valid_is_not_waited_for() {
    // The frames, each with its first byte, its declared length and what there is of its
    // payload. Then the error, or `None` if the rest can still make it valid.
    type Frames = &'static [(u8, u8, &'static [u8])];
    let cases: &[(Frames, Option<WsError>)] = &[
        (&[(0x88, 4, b"\x03\xe8\xf0")], Some(WsError::InvalidUtf8)),
        (&[(0x88, 6, b"\x03\xe8\xf0")], None),
        (&[(0x88, 5, b"\x03\xe8a\xf0")], Some(WsError::InvalidUtf8)),
        (&[(0x88, 7, b"\x03\xe8a\xf0")], None),
        (&[(0x88, 2, b"\x00")], Some(WsError::InvalidCloseCode)),
        (&[(0x88, 2, b"\x03")], None),
        (&[(0x81, 2, b"\xf0")], Some(WsError::InvalidUtf8)),
        (&[(0x81, 4, b"\xf0")], None),
        // More may come in another frame.
        (&[(0x01, 2, b"\xf0")], None),
        (
            &[(0x01, 1, b"\xe2"), (0x80, 1, b"")],
            Some(WsError::InvalidUtf8),
        ),
        (
            &[(0x01, 1, b"\xe2"), (0x80, 0, b"")],
            Some(WsError::InvalidUtf8),
        ),
        (&[(0x01, 1, b"\xe2"), (0x80, 2, b"")], None),
        (&[(0x01, 1, b"\xe2"), (0x80, 2, b"\x82")], None),
        (&[(0x01, 1, b"\xe2"), (0x00, 1, b"")], None),
        (
            &[(0x01, 1, b"\xe2"), (0x00, 0, b""), (0x80, 1, b"")],
            Some(WsError::InvalidUtf8),
        ),
    ];
    for &(frames, error) in cases {
        for key in [None, Some([0x37, 0xfa, 0x21, 0x3d])] {
            let mut wire = Vec::new();
            for &(first, declared, payload) in frames {
                wire.push(first);
                wire.push(declared | if key.is_some() { 0x80 } else { 0 });
                wire.extend(
                    key.unwrap_or_default()
                        .iter()
                        .take(key.map_or(0, |k| k.len())),
                );
                let start = wire.len();
                wire.extend_from_slice(payload);
                crate::engine::frame::apply_mask(&mut wire[start..], key.unwrap_or_default(), 0);
            }
            let last = frames[frames.len() - 1].0;
            for cut in 0..=wire.len() {
                for (eof, known) in [(false, false), (true, false), (true, true)] {
                    let mut conn = match key {
                        Some(_) => Connection::server(),
                        None => Connection::try_client().unwrap(),
                    };
                    if cut < wire.len() {
                        conn.feed_all(&wire[..cut]);
                        assert!(
                            matches!(conn.poll(), Ok(Event::NeedInput)),
                            "{frames:x?} {cut}"
                        );
                    }
                    conn.feed_all(&wire[if cut < wire.len() { cut } else { 0 }..]);
                    if known {
                        conn.feed_eof();
                    }
                    let mut expected = error.or(known.then_some(WsError::UnexpectedEof));
                    if eof && expected.is_none() {
                        assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
                        conn.feed_eof();
                        expected = Some(WsError::UnexpectedEof);
                    }
                    match expected {
                        Some(error) => assert_eq!(conn.poll().unwrap_err(), error),
                        None => assert!(matches!(conn.poll(), Ok(Event::NeedInput))),
                    }
                    let sent = crate::engine::frame::FrameHeader::decode(conn.output()).unwrap();
                    let sent = sent.map(|(header, len)| {
                        let mut payload = conn.output()[len..].to_vec();
                        crate::engine::frame::apply_mask(
                            &mut payload,
                            header.mask.unwrap_or_default(),
                            0,
                        );
                        assert_eq!(header.opcode, crate::engine::frame::Opcode::Close);
                        assert_eq!(header.mask.is_some(), key.is_none());
                        payload
                    });
                    let code = error.map(|e| e.close_code().unwrap().as_u16());
                    assert_eq!(sent, code.map(|code| code.to_be_bytes().to_vec()));
                    let stats = conn.stats();
                    let closes = u64::from(last == 0x88 && error.is_some());
                    assert_eq!(stats.closes_in, closes);
                    let partial = u64::from(last == 0x88 && error.is_none());
                    assert_eq!(stats.frames_in, frames.len() as u64 - partial);
                    assert_eq!(stats.messages_in, 0);
                }
            }
        }
    }
}

#[test]
fn a_character_goes_on_behind_an_empty_fragment_and_a_ping() {
    let mut conn = Connection::server();
    conn.feed_all(
        &[
            masked(1, false, b"\xe2"),
            masked(0, false, b""),
            masked(9, true, b""),
            masked(0, true, b"\x82\xac"),
        ]
        .concat(),
    );
    assert!(matches!(conn.poll(), Ok(Event::Ping(_))));
    assert!(matches!(conn.poll(), Ok(Event::Text("\u{20ac}"))));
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
    client.send(crate::engine::Message::Close(None)).unwrap();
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
