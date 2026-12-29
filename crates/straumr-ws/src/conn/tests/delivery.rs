use super::*;

#[test]
fn replacing_limits_rechecks_the_entire_streaming_frame() {
    let frame = masked(2, true, &[7; 200]);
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
        let mut conn = conn.with_limits(limits);
        assert_eq!(conn.poll().unwrap_err(), error);
        assert_eq!(conn.output(), [0x88, 2, 0x03, 0xf1]);
        assert!(matches!(conn.poll(), Ok(Event::Closed)));
    }
}

#[test]
fn replacing_limits_counts_fragments_and_pending_utf8() {
    let mut conn = Connection::server();
    conn.feed_all(&masked(1, false, b"a\xe2\x82"));
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    let mut conn = conn.with_limits(Limits::new().with_max_message(2));
    assert_eq!(conn.poll().unwrap_err(), WsError::MessageTooLarge);
}

#[test]
fn test_receive_streamed_and_fast_path_same_events() {
    let frame = masked(0x1, true, "κόσμε".as_bytes());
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
    let mut wire = masked(0x1, false, b"");
    wire.extend(masked(0x0, false, b""));
    wire.extend(masked(0x0, true, b""));
    wire.extend(masked(0x2, true, b""));
    assert_eq!(conn.feed(&wire), wire.len());
    assert!(matches!(conn.poll().unwrap(), Event::Text("")));
    assert!(matches!(conn.poll().unwrap(), Event::Binary(b"")));
    assert!(matches!(conn.poll().unwrap(), Event::NeedInput));
}

#[test]
fn all_deliveries_preserve_a_scalar_interrupted_by_control() {
    use crate::Received;
    let text = "a\u{1f642}z";
    for cut in 1..text.len() {
        let wire = [
            masked(1, false, &text.as_bytes()[..cut]),
            masked(9, true, b"?"),
            masked(0, true, &text.as_bytes()[cut..]),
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
