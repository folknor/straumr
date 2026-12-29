//! The closing handshake (RFC 6455 sections 5.5.1 and 7) from both ends,
//! in both orders, including Pings in flight, data still delivered while
//! closing, and EOF handling.

use crate::common;

use common::{Ev, client_frame, close_payload, decode_frames, drive, raw, server_frame};
use straumr_ws::{CloseCode, Connection, Event, Limits, State, WsError, frame::Opcode};

#[test]
fn test_close_server_initiated_completes() {
    let mut server = Connection::server();
    server.close(CloseCode::GOING_AWAY, "restart").unwrap();
    assert_eq!(server.state(), State::Closing);
    assert_eq!(
        decode_frames(server.output()),
        [(Opcode::Close, true, close_payload(1001, "restart"))]
    );
    server.advance_output(server.output().len()).unwrap();
    // The application may not send anything after a Close frame.
    assert!(matches!(
        server.send_text("x"),
        Err(WsError::Refused(straumr_ws::CallRefusal::CloseAlreadySent))
    ));
    assert!(matches!(
        server.send_binary(b"x"),
        Err(WsError::Refused(straumr_ws::CallRefusal::CloseAlreadySent))
    ));
    assert!(matches!(
        server.send_text_fragment("x", true),
        Err(WsError::Refused(straumr_ws::CallRefusal::CloseAlreadySent))
    ));
    assert!(matches!(
        server.send_pong(b""),
        Err(WsError::Refused(straumr_ws::CallRefusal::CloseAlreadySent))
    ));
    assert!(matches!(
        server.close(CloseCode::NORMAL, ""),
        Err(WsError::Refused(straumr_ws::CallRefusal::CloseAlreadySent))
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
        Err(WsError::Refused(straumr_ws::CallRefusal::CloseAlreadySent))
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
    assert!(client.should_close_transport());
    assert_eq!(client.next_deadline(), None);
}

#[test]
fn test_close_client_initiated_completes() {
    let mut client = straumr_test_ws::client([5; 32]);
    let mut server = Connection::server();
    client.close(CloseCode::NORMAL, "done").unwrap();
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
    server.send_text_fragment("par", false).unwrap();
    server.close(CloseCode::NORMAL, "").unwrap();
    assert!(matches!(
        server.send_text_fragment("t", true),
        Err(WsError::Refused(straumr_ws::CallRefusal::CloseAlreadySent))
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
    server.close(CloseCode::NORMAL, "").unwrap();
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
    server.close(CloseCode::NORMAL, "").unwrap();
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
    server.close(CloseCode::NORMAL, "").unwrap();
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
        Err(WsError::Refused(straumr_ws::CallRefusal::ConnectionFailed))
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
        let mut conn = Connection::server().with_limits(small);
        let (events, out) = drive(&mut conn, &[&wire], false);
        assert_eq!(events, [Ev::Err(error)]);
        assert_eq!(out, server_frame(0x8, true, &code.to_be_bytes()));
        assert_eq!(conn.state(), State::Closed);
    }
}

#[test]
fn test_usage_errors_no_close_code() {
    // A refused call leaves the connection open, so it must not look like
    // a connection failure to a caller that checks `close_code()`.
    let mut conn = Connection::server();
    let err = conn.send_ping(&[0; 126]).unwrap_err();
    assert_eq!(err.close_code(), None, "{err:?}");
    let err = conn.send_pong(&[0; 126]).unwrap_err();
    assert_eq!(err.close_code(), None, "{err:?}");
    let err = conn.close(CloseCode::NO_STATUS, "").unwrap_err();
    assert_eq!(err.close_code(), None, "{err:?}");
    let err = conn.close(CloseCode::NORMAL, &"x".repeat(124)).unwrap_err();
    assert_eq!(err.close_code(), None, "{err:?}");
    assert_eq!(conn.state(), State::Open);
    assert!(conn.output().is_empty());
    conn.send_text("still open").unwrap();
}
