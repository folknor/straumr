use straumr_test_ws::frames::{client_frame, decode_frames};
use straumr_ws::frame::{ControlPayload, Opcode};
use straumr_ws::{
    CloseCode, Connection, ConnectionOptions, Event, Limits, Message, MessageKind, OwnedCloseFrame,
    Polled, Received, WsError,
};

#[test]
fn test_poll_split_reply_while_holding_message() {
    let mut conn = Connection::server();
    let _feed_result = conn.feed(&client_frame(0x1, true, b"ping me"));
    let (event, mut sender) = conn.poll_split().unwrap();
    match event {
        Event::Text(text) => sender.send_text(text).unwrap(),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        decode_frames(conn.output()),
        [(Opcode::Text, true, b"ping me".to_vec())]
    );
}

#[test]
fn test_detach_message_matches_event_both_paths() {
    // Single frame, lent from the input buffer: copied.
    let mut conn = Connection::server();
    let _feed_result = conn.feed(&client_frame(0x2, true, &[1, 2, 3]));
    assert!(matches!(conn.poll(), Ok(Event::Binary(_))));
    let mut owned = vec![9; 10];
    assert_eq!(
        conn.detach_message(&mut owned).unwrap(),
        Some(MessageKind::Binary)
    );
    assert_eq!(owned, [1, 2, 3]);
    // Reassembled: swapped, no copy.
    let mut conn = Connection::server();
    let mut wire = client_frame(0x1, false, b"Hel");
    wire.extend_from_slice(&client_frame(0x0, true, b"lo"));
    let _feed_result = conn.feed(&wire);
    assert!(matches!(conn.poll(), Ok(Event::Text("Hello"))));
    let mut owned = Vec::with_capacity(1000);
    let old = owned.as_ptr();
    assert_eq!(
        conn.detach_message(&mut owned).unwrap(),
        Some(MessageKind::Text)
    );
    assert_eq!(owned, b"Hello");
    assert_ne!(owned.as_ptr(), old);
    // Not after a control frame, and not twice.
    let _feed_result = conn.feed(&client_frame(0x9, true, b""));
    assert!(matches!(conn.poll(), Ok(Event::Ping(_))));
    assert_eq!(conn.detach_message(&mut owned).unwrap(), None);
    assert_eq!(owned, b"Hello", "nothing changes on None");
    // The next message still arrives whole after a swap.
    let _feed_result = conn.feed(&client_frame(0x1, false, b"a"));
    let _feed_result = conn.feed(&client_frame(0x0, true, b"b"));
    let mut got = None;
    for _ in 0..4 {
        if let Ok(Event::Text(t)) = conn.poll() {
            got = Some(t.to_string());
            break;
        }
    }
    assert_eq!(got.as_deref(), Some("ab"));
}

#[test]
fn test_detach_message_after_feed_refused() {
    let mut conn = ConnectionOptions::new()
        .with_limits(Limits::new().try_with_input_buffer(256).unwrap())
        .server();
    let frame = client_frame(0x2, true, &[5; 100]);
    let _feed_result = conn.feed(&frame);
    assert!(matches!(conn.poll(), Ok(Event::Binary(_))));
    // Feeding may compact the buffer under the lent bytes.
    let _feed_result = conn.feed(&[0; 200]);
    let mut owned = Vec::new();
    assert_eq!(conn.detach_message(&mut owned).unwrap(), None);
}

#[test]
fn test_send_owned_messages_and_to_message() {
    let mut conn = Connection::server();
    for m in [
        Message::from("t"),
        Message::from(&[1u8][..]),
        Message::Ping(ControlPayload::new(&[2]).unwrap()),
        Message::Pong(ControlPayload::new(&[3]).unwrap()),
        Message::Close(Some(
            OwnedCloseFrame::new(CloseCode::NORMAL, "bye").unwrap(),
        )),
    ] {
        conn.send(&m).unwrap();
    }
    let ops: Vec<_> = decode_frames(conn.output())
        .into_iter()
        .map(|f| f.0)
        .collect();
    assert_eq!(
        ops,
        [
            Opcode::Text,
            Opcode::Binary,
            Opcode::Ping,
            Opcode::Pong,
            Opcode::Close
        ]
    );
    assert!(matches!(
        conn.send(Message::Close(None)),
        Err(straumr_ws::SendRefusal::CloseAlreadySent)
    ));

    let mut server = Connection::server();
    let _feed_result = server.feed(&client_frame(0x8, true, &[0x03, 0xE8, b'o', b'k']));
    let event = server.poll().unwrap();
    assert_eq!(
        event.to_message().unwrap(),
        Some(Message::Close(Some(
            OwnedCloseFrame::new(CloseCode::NORMAL, "ok").unwrap()
        )))
    );
}

#[test]
fn replacing_limits_rechecks_the_entire_streaming_frame() {
    let frame = client_frame(2, true, &[7; 200]);
    for (limits, error) in [
        (
            Limits::new().try_with_max_frame(150).unwrap(),
            WsError::FrameTooLarge,
        ),
        (
            Limits::new()
                .try_with_max_frame(200)
                .unwrap()
                .with_max_message(150),
            WsError::MessageTooLarge,
        ),
    ] {
        let mut conn = Connection::server();
        conn.feed_all(&frame[..frame.len() - 100]);
        assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
        conn.set_limits(limits);
        assert_eq!(conn.poll().unwrap_err(), error);
        assert_eq!(conn.output(), [0x88, 2, 0x03, 0xf1]);
        assert!(matches!(conn.poll(), Ok(Event::Closed)));
    }
}

#[test]
fn replacing_limits_counts_fragments_and_pending_utf8() {
    let mut conn = Connection::server();
    conn.feed_all(&client_frame(1, false, b"a\xe2\x82"));
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    conn.set_limits(Limits::new().with_max_message(2));
    assert_eq!(conn.poll().unwrap_err(), WsError::MessageTooLarge);
}

#[test]
fn test_receive_streamed_and_fast_path_same_events() {
    let frame = client_frame(0x1, true, "κόσμε".as_bytes());
    let mut whole = Connection::server();
    assert_eq!(whole.feed(&frame), frame.len());
    assert!(matches!(whole.poll().unwrap(), Event::Text("κόσμε")));
    let mut bytewise = Connection::server();
    let mut got = None;
    for b in &frame {
        assert_eq!(bytewise.feed(core::slice::from_ref(b)), 1);
        if let Event::Text(t) = bytewise.poll().unwrap() {
            got = Some(std::string::String::from(t));
        }
    }
    assert_eq!(got.as_deref(), Some("κόσμε"));
}

#[test]
fn test_fragments_empty_pieces_delivered() {
    let mut conn = Connection::server();
    let mut wire = client_frame(0x1, false, b"");
    wire.extend(client_frame(0x0, false, b""));
    wire.extend(client_frame(0x0, true, b""));
    wire.extend(client_frame(0x2, true, b""));
    assert_eq!(conn.feed(&wire), wire.len());
    assert!(matches!(conn.poll().unwrap(), Event::Text("")));
    assert!(matches!(conn.poll().unwrap(), Event::Binary(b"")));
    assert!(matches!(conn.poll().unwrap(), Event::NeedInput));
}

#[test]
fn all_deliveries_preserve_a_scalar_interrupted_by_control() {
    let text = "a\u{1f642}z";
    for cut in 1..text.len() {
        let wire = [
            client_frame(1, false, &text.as_bytes()[..cut]),
            client_frame(9, true, b"?"),
            client_frame(0, true, &text.as_bytes()[cut..]),
        ]
        .concat();
        for how in 0..4 {
            let mut conn = Connection::server();
            conn.feed_all(&wire);
            let mut bytes = Vec::new();
            match how {
                0 | 1 => {
                    assert!(matches!(conn.poll(), Ok(Event::Ping(p)) if p.as_ref()==b"?"));
                    assert!(matches!(conn.poll(), Ok(Event::Text(s)) if s==text));
                    if how == 1 {
                        assert_eq!(
                            conn.detach_message(&mut bytes).unwrap(),
                            Some(MessageKind::Text)
                        );
                        assert_eq!(bytes, text.as_bytes());
                    }
                }
                2 => {
                    assert!(matches!(
                        conn.poll_message(),
                        Ok(Polled::Message(Message::Ping(_)))
                    ));
                    assert!(
                        matches!(conn.poll_message(),Ok(Polled::Message(Message::Text(s))) if s==text)
                    );
                }
                _ => {
                    assert!(matches!(
                        conn.poll_into(&mut bytes),
                        Ok(Polled::Message(Received::Ping(_)))
                    ));
                    assert!(matches!(
                        conn.poll_into(&mut bytes),
                        Ok(Polled::Message(Received::Data(MessageKind::Text)))
                    ));
                    assert_eq!(bytes, text.as_bytes());
                }
            }
            assert_eq!(conn.output(), [0x8a, 1, b'?']);
            assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
        }
    }
}
