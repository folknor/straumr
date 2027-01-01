//! The closing handshake (RFC 6455 sections 5.5.1 and 7) from both ends,
//! in both orders, including Pings in flight, data still delivered while
//! closing, and EOF handling.

use crate::common;
use straumr_ws::{Moment, OutputLoss, SendRefusal, Tick, TransportAction};

use common::{Ev, client_frame, close_payload, decode_frames, drive, raw, server_frame};
use straumr_ws::{
    CloseCode, Connection, ConnectionOptions, Event, Limits, State, WsError, frame::Opcode,
};

#[test]
fn test_close_server_initiated_completes() {
    let mut server = Connection::server();
    server
        .close(straumr_ws::CloseFrame::new(CloseCode::GOING_AWAY, "restart").unwrap())
        .unwrap();
    assert_eq!(server.state(), State::Closing);
    assert_eq!(
        decode_frames(server.output()),
        [(Opcode::Close, true, close_payload(1001, "restart"))]
    );
    server.advance_output(server.output().len()).unwrap();
    // The application may not send anything after a Close frame.
    assert!(matches!(
        server.send_text("x"),
        Err(straumr_ws::SendRefusal::CloseAlreadySent)
    ));
    assert!(matches!(
        server.send_binary(b"x"),
        Err(straumr_ws::SendRefusal::CloseAlreadySent)
    ));
    assert!(matches!(
        server.send_text_fragment("x", straumr_ws::frame::Finality::Last),
        Err(straumr_ws::SendRefusal::CloseAlreadySent)
    ));
    assert!(matches!(
        server.send_pong(b""),
        Err(straumr_ws::SendRefusal::CloseAlreadySent)
    ));
    assert!(matches!(
        server.close(CloseCode::NORMAL),
        Err(straumr_ws::SendRefusal::CloseAlreadySent)
    ));
    // The peer may still send data and pings before its Close: data is
    // delivered, pings are answered, and its Close ends the handshake
    // without an echo.
    let wire = [
        client_frame(0x1, true, b"late"),
        client_frame(0x9, true, b"p"),
        client_frame(0x8, true, &close_payload(1001, "")),
    ]
    .concat();
    let (events, out) = drive(&mut server, &[&wire], false);
    assert_eq!(
        events,
        [
            Ev::Text("late".into()),
            Ev::Ping(b"p".to_vec()),
            Ev::Close(Some((1001, String::new())))
        ]
    );
    assert_eq!(out, server_frame(0xa, true, b"p"));
    assert_eq!(server.state(), State::Closed);
}

#[test]
fn test_client_close_from_server_echoed_masked() {
    let mut client = straumr_test_ws::client([4; 32]);
    let wire = server_frame(0x8, true, &close_payload(1000, "bye"));
    let (events, out) = drive(&mut client, &[&wire], false);
    assert_eq!(events, [Ev::Close(Some((1000, "bye".into())))]);
    // The echo is masked, like every client frame, and carries the code.
    assert_eq!(out[1] & 0x80, 0x80);
    assert_eq!(
        decode_frames(&out),
        [(Opcode::Close, true, 1000u16.to_be_bytes().to_vec())]
    );
    assert_eq!(client.state(), State::Closed);
    assert!(matches!(
        client.send_text("x"),
        Err(straumr_ws::SendRefusal::CloseAlreadySent)
    ));
}

#[test]
fn buffered_peer_close_survives_eof_until_echo_drains() {
    let mut client = straumr_test_ws::client([4; 32]);
    let wire = server_frame(0x8, true, &close_payload(1000, ""));
    assert_eq!(client.feed(&wire), wire.len());
    client.feed_eof();

    assert!(matches!(client.poll(), Ok(Event::Close(Some(_)))));
    assert_eq!(client.state(), State::Closed);
    assert!(!client.should_close_transport());
    client.advance_output(client.output().len()).unwrap();
    client.output_flushed();
    assert!(client.should_close_transport());
    assert_eq!(client.next_deadline(), None);
}

#[test]
fn test_close_client_initiated_completes() {
    let mut client = straumr_test_ws::client([5; 32]);
    let mut server = Connection::server();
    client
        .close(straumr_ws::CloseFrame::new(CloseCode::NORMAL, "done").unwrap())
        .unwrap();
    let wire = client.output().to_vec();
    client.advance_output(wire.len()).unwrap();
    let (events, reply) = drive(&mut server, &[&wire], false);
    assert_eq!(events, [Ev::Close(Some((1000, "done".into())))]);
    let (events, out) = drive(&mut client, &[&reply], false);
    assert_eq!(events, [Ev::Close(Some((1000, String::new())))]);
    assert!(out.is_empty());
    assert_eq!(
        (client.state(), server.state()),
        (State::Closed, State::Closed)
    );
}

#[test]
fn test_close_during_outgoing_fragments_allowed() {
    // A Close may interrupt our own fragmented message; nothing may follow.
    let mut server = Connection::server();
    server
        .send_text_fragment("par", straumr_ws::frame::Finality::More)
        .unwrap();
    server.close(CloseCode::NORMAL).unwrap();
    assert!(matches!(
        server.send_text_fragment("t", straumr_ws::frame::Finality::Last),
        Err(straumr_ws::SendRefusal::CloseAlreadySent)
    ));
    let frames = decode_frames(server.output());
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[1].0, Opcode::Close);
}

#[test]
fn test_pong_pending_written_before_close() {
    // A Ping answered before this end closes: the Pong precedes the Close.
    let mut server = Connection::server();
    let _feed_result = server.feed(&client_frame(0x9, true, b"hb"));
    assert!(matches!(server.poll().unwrap(), Event::Ping(bytes) if bytes.as_ref()==b"hb"));
    server.close(CloseCode::NORMAL).unwrap();
    let frames = decode_frames(server.output());
    assert_eq!(
        frames,
        [
            (Opcode::Pong, true, b"hb".to_vec()),
            (Opcode::Close, true, 1000u16.to_be_bytes().to_vec())
        ]
    );
}

#[test]
fn test_eof_while_closing_reports_1006() {
    let mut server = Connection::server();
    server.close(CloseCode::NORMAL).unwrap();
    server.advance_output(server.output().len()).unwrap();
    let (events, out) = drive(&mut server, &[], true);
    assert_eq!(events, [Ev::Err(WsError::UnexpectedEof)]);
    assert!(out.is_empty());
    assert_eq!(server.state(), State::Closed);
}

#[test]
fn test_eof_after_close_handshake_clean() {
    let mut server = Connection::server();
    let wire = client_frame(0x8, true, b"");
    let (events, _) = drive(&mut server, &[&wire], true);
    assert_eq!(events, [Ev::Close(None)]);
    assert!(matches!(server.poll().unwrap(), Event::Closed));
}

#[test]
fn test_failure_after_close_sent_queues_nothing() {
    // Once this end has sent its Close, a protocol error must not queue a
    // second Close frame.
    let mut server = Connection::server();
    server.close(CloseCode::NORMAL).unwrap();
    server.advance_output(server.output().len()).unwrap();
    let (events, out) = drive(&mut server, &[&server_frame(0x1, true, b"x")], false);
    assert_eq!(events, [Ev::Err(WsError::UnmaskedFrame)]);
    assert!(out.is_empty());
}

#[test]
fn test_failure_reported_once_then_closed() {
    let mut server = Connection::server();
    let _feed_result = server.feed(&[0x83, 0x80, 0, 0, 0, 0]);
    assert_eq!(server.poll().unwrap_err(), WsError::ReservedOpcode);
    assert!(matches!(server.poll().unwrap(), Event::Closed));
    assert!(matches!(server.poll().unwrap(), Event::Closed));
    assert_eq!(server.state(), State::Closed);
    assert_eq!(server.output(), [0x88, 0x02, 0x03, 0xEA]);
    assert!(matches!(
        server.send_text("x"),
        Err(straumr_ws::SendRefusal::ConnectionFailed)
    ));
}

#[test]
fn protocol_failures_emit_their_close_code() {
    let small = Limits::new()
        .try_with_max_frame(1000)
        .unwrap()
        .with_max_message(2500);
    let over = [
        client_frame(0x2, false, &[0; 1000]),
        client_frame(0x0, false, &[0; 1000]),
        client_frame(0x0, true, &[0; 501]),
    ]
    .concat();
    let cases: [(Vec<u8>, WsError, u16); 11] = [
        (server_frame(0x1, true, b"x"), WsError::UnmaskedFrame, 1002),
        (raw(0xC1, true, b"x"), WsError::ReservedBits, 1002),
        (raw(0x83, true, b"x"), WsError::ReservedOpcode, 1002),
        (
            client_frame(0x9, false, b"x"),
            WsError::FragmentedControl,
            1002,
        ),
        (
            client_frame(0x0, true, b"x"),
            WsError::UnexpectedContinuation,
            1002,
        ),
        (client_frame(0x1, true, b"\xff"), WsError::InvalidUtf8, 1007),
        (
            client_frame(0x2, true, &[0; 1001]),
            WsError::FrameTooLarge,
            1009,
        ),
        (
            [client_frame(0x2, false, b"x"), client_frame(0x2, true, b"")].concat(),
            WsError::ExpectedContinuation,
            1002,
        ),
        (
            client_frame(0x8, true, &[0x03, 0xed]),
            WsError::InvalidCloseCode,
            1002,
        ),
        (over, WsError::MessageTooLarge, 1009),
        (
            client_frame(0x8, true, &[3]),
            WsError::InvalidClosePayload,
            1002,
        ),
    ];
    for (wire, error, code) in cases {
        let mut conn = ConnectionOptions::new().with_limits(small).server();
        let (events, out) = drive(&mut conn, &[&wire], false);
        assert_eq!(events, [Ev::Err(error)]);
        assert_eq!(out, server_frame(0x8, true, &code.to_be_bytes()));
        assert_eq!(conn.state(), State::Closed);
    }
}

#[test]
fn test_usage_errors_no_close_code() {
    use straumr_ws::{InvalidControl, SendRefusal};
    let mut conn = Connection::server();
    let err = conn.send_ping(&[0; 126]).unwrap_err();
    assert_eq!(err, SendRefusal::Invalid(InvalidControl::ControlTooLong));
    let err = conn.send_pong(&[0; 126]).unwrap_err();
    assert_eq!(err, SendRefusal::Invalid(InvalidControl::ControlTooLong));
    let err = conn.close(CloseCode::MANDATORY_EXTENSION).unwrap_err();
    assert_eq!(err, SendRefusal::ServerCannotInitiateMandatoryExtension);
    assert_eq!(conn.state(), State::Open);
    assert!(conn.output().is_empty());
    conn.send_text("still open").unwrap();
}

#[test]
fn test_transport_end_distinguishes_handoff_flush_and_abandonment() {
    let mut server = Connection::server();
    let wire = client_frame(8, true, b"");
    assert_eq!(server.feed(&wire), wire.len());
    assert!(matches!(server.poll(), Ok(Event::Close(None))));

    assert!(!server.should_close_transport());
    server.advance_output(server.output().len()).unwrap();
    assert_eq!(server.transport_action(), TransportAction::Flush);
    assert!(!server.should_close_transport());
    assert_eq!(server.next_deadline(), Some(Moment::from_millis(5000)));
    server.output_flushed();
    assert!(server.should_close_transport());
    assert_eq!(server.next_deadline(), None);
    assert_eq!(server.close_deadline(), Some(Moment::from_millis(5000)));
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
    assert_eq!(client.on_time(Moment::from_millis(7)), Ok(Tick::Nothing));
    assert_eq!(client.on_time(Moment::from_millis(5007)), Ok(Tick::Nothing));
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
        .close(straumr_ws::CloseFrame::new(CloseCode::MANDATORY_EXTENSION, "foo").unwrap())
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
        let frame = client_frame(8, true, body);
        conn.feed_all(&frame[..6 + prefix]);
        assert_eq!(conn.poll().unwrap_err(), error);
        assert!(matches!(conn.poll(), Ok(Event::Closed)));
        let stats = conn.stats();
        assert_eq!(
            (stats.frames_in, stats.closes_in, stats.data_frames_in()),
            (1, 1, 0)
        );
    }
    let frame = client_frame(8, true, b"\x03\xe8\xc3\xa9");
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
                straumr_ws::frame::apply_mask(&mut wire[start..], key.unwrap_or_default(), 0);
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
                    let sent = straumr_ws::frame::FrameHeader::decode(conn.output()).unwrap();
                    let sent = sent.map(|(header, len)| {
                        let mut payload = conn.output()[len..].to_vec();
                        straumr_ws::frame::apply_mask(
                            &mut payload,
                            header.mask().unwrap_or_default(),
                            0,
                        );
                        assert_eq!(header.opcode(), straumr_ws::frame::Opcode::Close);
                        assert_eq!(header.mask().is_some(), key.is_none());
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
            client_frame(1, false, b"\xe2"),
            client_frame(0, false, b""),
            client_frame(9, true, b""),
            client_frame(0, true, b"\x82\xac"),
        ]
        .concat(),
    );
    assert!(matches!(conn.poll(), Ok(Event::Ping(_))));
    assert!(matches!(conn.poll(), Ok(Event::Text("\u{20ac}"))));
}

/// 1002 for the code and not 1007 for the reason, wherever the input is cut.
#[test]
fn a_bad_close_code_is_told_before_a_bad_reason() {
    let frame = client_frame(8, true, b"\x03\xeea\xff");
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
    client.send(straumr_ws::Message::Close(None)).unwrap();
    server.feed_all(client.output());
    assert!(matches!(server.poll(), Ok(Event::Close(None))));
    assert_eq!(server.output(), [0x88, 0]);
}

#[test]
fn protocol_contract_release_abandoned_input() {
    let mut conn = Connection::server();
    conn.feed_all(&client_frame(2, false, &[7; 4096]));
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    conn.feed_all(
        &[
            client_frame(8, true, b""),
            client_frame(1, true, b"ignored"),
        ]
        .concat(),
    );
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
    conn.feed_all(&client_frame(8, true, b""));
    assert_eq!(conn.poll().unwrap_err(), WsError::UnexpectedEof);
}

#[test]
fn unflushed_echo_expires_without_a_shutdown_that_might_flush_it() {
    let mut conn = Connection::server();
    conn.at(Moment::from_millis(17))
        .feed_all(&client_frame(8, true, b""));
    assert!(matches!(conn.poll(), Ok(Event::Close(None))));
    conn.advance_output(conn.buffered_output()).unwrap();
    assert_eq!(conn.next_deadline(), Some(Moment::from_millis(5017)));
    assert_eq!(conn.transport_action(), TransportAction::Flush);
    assert_eq!(conn.on_time(Moment::from_millis(5017)), Ok(Tick::Nothing));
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
    conn.feed_all(&client_frame(9, true, b"one"));
    assert!(matches!(conn.poll(), Ok(Event::Ping(_))));
    conn.output_flushed();
    assert!(!conn.close_pending());
    assert_eq!(conn.transport_action(), TransportAction::Write);
}
