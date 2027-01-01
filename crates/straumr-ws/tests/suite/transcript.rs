//! The same wire and expected messages at every cut, on both drivers.
use crate::common::close_payload;
use straumr_ws::{CloseCode, Message, OwnedCloseFrame, frame::ControlPayload};

pub(super) type Frame = fn(u8, bool, &[u8]) -> Vec<u8>;

pub(super) fn cases(frame: Frame) -> impl Iterator<Item = (Vec<u8>, Vec<Message>)> {
    [false, true].into_iter().map(move |extended| {
        let mut wire = Vec::new();
        let mut messages = Vec::new();
        wire.extend(frame(1, true, "κόσμε".as_bytes()));
        messages.push(Message::text("κόσμε"));
        wire.extend(frame(9, true, b"ping"));
        messages.push(Message::Ping(ControlPayload::new(b"ping").unwrap()));
        wire.extend(frame(2, false, &[1, 2, 3]));
        if extended {
            wire.extend(frame(10, true, b""));
            messages.push(Message::Pong(ControlPayload::default()));
        }
        wire.extend(frame(0, true, &[4]));
        messages.push(Message::Binary(vec![1, 2, 3, 4]));
        if extended {
            wire.extend(frame(1, true, &[b'a'; 200]));
            messages.push(Message::Text("a".repeat(200)));
        }
        wire.extend(frame(8, true, &close_payload(1000, "bye")));
        messages.push(Message::Close(Some(
            OwnedCloseFrame::new(CloseCode::NORMAL, "bye").unwrap(),
        )));
        (wire, messages)
    })
}

#[cfg(feature = "tokio")]
mod paired {
    //! The transport requests come from real adapters. The async run abandons
    //! the caller once at every I/O boundary, keeping the same transport.
    use crate::common::{client_frame, decode_frames, server_frame};
    use straumr_test_ws::line::{Blocking, Line};
    use straumr_ws::{Connection, Error, Message, blocking::Untimed, frame::Opcode};

    fn same_output(a: &Line, b: &Line) -> Vec<u8> {
        a.check_shutdown();
        b.check_shutdown();
        let wire = a.output();
        assert_eq!(wire, b.output());
        assert_eq!(a.flushed(), wire.len());
        assert_eq!(b.flushed(), wire.len());
        wire
    }

    #[tokio::test(start_paused = true)]
    async fn both_adapters_preserve_the_transcript_across_short_io() {
        use straumr_ws::frame::ControlPayload;
        for client in [false, true] {
            let frame = if client { server_frame } else { client_frame };
            let close = frame(8, true, &[]);
            let echo = (Opcode::Close, true, vec![]);
            let scenarios = [
                (
                    frame(1, true, b"ready"),
                    vec![Message::text("ready")],
                    vec![echo.clone()],
                ),
                (
                    [
                        frame(2, false, b"a"),
                        frame(9, true, b"p"),
                        frame(0, true, b"b"),
                    ]
                    .concat(),
                    vec![
                        Message::Ping(ControlPayload::new(b"p").unwrap()),
                        Message::Binary(b"ab".to_vec()),
                    ],
                    vec![(Opcode::Pong, true, b"p".to_vec()), echo.clone()],
                ),
                (frame(1, false, b"unfinished"), vec![], vec![echo]),
            ];
            for (mut input, messages, replies) in scenarios {
                input.extend_from_slice(&close);
                let setup = |yielding| {
                    let peer = Line::short(&input, yielding);
                    let conn = if client {
                        straumr_test_ws::client([9; 32])
                    } else {
                        Connection::server()
                    };
                    (peer, conn)
                };
                let (peer, conn) = setup(false);
                let mut sync = straumr_ws::blocking::WebSocket::from_upgraded(
                    Untimed(Blocking(peer)),
                    &[],
                    conn,
                );
                let (peer, conn) = setup(true);
                let mut polled =
                    straumr_ws::tokio::WebSocket::from_upgraded(peer, &[], conn).unwrap();
                for expected in messages.into_iter().chain([Message::Close(None)]) {
                    assert_eq!(sync.read().unwrap(), expected);
                    let mut turns = 0;
                    let got = std::future::poll_fn(|cx| {
                        turns += 1;
                        assert!(turns < 128);
                        std::pin::pin!(polled.recv()).poll(cx)
                    })
                    .await;
                    assert_eq!(got.unwrap().unwrap(), expected);
                }
                let calls = (sync.get_ref().0.0.count(), polled.get_ref().count());
                assert!(matches!(sync.read(), Err(Error::Closed)));
                assert!(polled.recv().await.is_none());
                assert_eq!(
                    calls,
                    (sync.get_ref().0.0.count(), polled.get_ref().count())
                );
                let (a, b) = (sync.into_inner(), polled.into_inner());
                let wire = same_output(&a.0.0, &b);
                assert_eq!(decode_frames(&wire), replies);
                assert_eq!(wire[1] & 128 != 0, client);
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn both_adapters_feed_fragments_and_send_prepared_frames() {
        use straumr_ws::{Outgoing, PreparedMessage};
        let mut sync = straumr_ws::blocking::WebSocket::from_upgraded(
            Untimed(Blocking(Line::short(&[], false))),
            &[],
            Connection::server(),
        );
        let mut polled = straumr_ws::tokio::WebSocket::from_upgraded(
            Line::short(&[], true),
            &[],
            Connection::server(),
        )
        .unwrap();
        for (part, last) in [("he", false), ("llo", true)] {
            sync.feed(Outgoing::TextFragment(part, last.into()))
                .unwrap();
            polled
                .feed(Outgoing::TextFragment(part, last.into()))
                .await
                .unwrap();
        }
        assert_eq!(
            (sync.get_ref().0.0.flushed(), polled.get_ref().flushed()),
            (0, 0)
        );
        let tick = PreparedMessage::new("tick", &Default::default()).unwrap();
        sync.send(&tick).unwrap();
        polled.send(&tick).await.unwrap();
        sync.release_memory();
        polled.release_memory();
        let (a, b) = (sync.get_mut(), polled.get_mut());
        let wire = same_output(&a.0.0, b);
        assert_eq!(
            decode_frames(&wire),
            [
                (Opcode::Text, false, b"he".to_vec()),
                (Opcode::Continuation, true, b"llo".to_vec()),
                (Opcode::Text, true, b"tick".to_vec())
            ]
        );
    }
}
