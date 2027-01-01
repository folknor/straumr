use super::*;

#[tokio::test(start_paused = true)]
async fn test_async_cancelled_send_is_sent_once() {
    let (stream, mut peer) = duplex(10);
    let mut ws = server(stream);
    {
        // Queued, and the first ten bytes are gone.
        let mut send = pin!(ws.send("y".repeat(100)));
        assert!(once(send.as_mut()).await.is_pending());
    }
    let mut got = vec![0; 102];
    let (flushed, read) = join_woken!(ws.flush(), peer.read_exact(&mut got));
    flushed.unwrap();
    let _ = read.unwrap();
    assert_eq!(got, server_frame(0x1, true, &[b'y'; 100]));
    // Nothing follows.
    assert!(once(pin!(peer.read(&mut [0]))).await.is_pending());
}

#[tokio::test]
async fn test_async_cancelled_feed_queues_nothing() {
    let stream = Eager::default();
    stream.set(|s| {
        s.write_at_most = 16;
        s.writes_left = Some(1);
    });
    let payload = vec![1; 70_000];
    let frame = server_frame(0x2, true, &payload);
    // One message is queued however large it is. Nothing fits behind it.
    let limits = Limits::new().with_send_ahead(0);
    let conn = straumr_ws::ConnectionOptions::new()
        .with_limits(limits)
        .server();
    let mut ws = WebSocket::from_upgraded(stream.clone(), &[], conn).unwrap();
    ws.feed(payload).await.unwrap();
    assert_eq!(ws.connection().buffered_output(), frame.len());
    for never in ["this", "nor this"] {
        assert!(once(pin!(ws.feed(never))).await.is_pending());
        // Part of the frame is out.
        assert_eq!(stream.output(), frame[..16]);
        assert_eq!(ws.connection().buffered_output(), frame.len() - 16);
    }
    stream.set(|s| {
        s.write_at_most = usize::MAX;
        s.writes_left = None;
    });
    ws.flush().await.unwrap();
    assert_eq!(stream.output(), frame);
    assert_eq!(ws.connection().buffered_output(), 0);
    assert_eq!(ws.connection().stats().messages_out, 1);
}

/// The allowance is for whole frames and holds to the byte, far below `max_output`.
#[tokio::test]
async fn test_async_queue_is_bounded() {
    let payload = |i| vec![u8::try_from(i).unwrap(); 1000];
    let frame = |i| server_frame(0x2, true, &payload(i));
    let len = frame(0).len();
    for (allowance, room) in [(4 * len - 1, 3), (4 * len, 4), (4 * len + 1, 4)] {
        let stream = Eager::default();
        stream.set(|s| s.stuck_write = true);
        let limits = Limits::new()
            .with_max_output(200_000)
            .with_send_ahead(allowance);
        let conn = straumr_ws::ConnectionOptions::new()
            .with_limits(limits)
            .server();
        let mut ws = WebSocket::from_upgraded(stream.clone(), &[], conn).unwrap();
        for i in 0..room {
            let fed = once(pin!(ws.feed(payload(i)))).await;
            assert!(matches!(fed, Poll::Ready(Ok(()))), "{allowance} {i}");
            assert_eq!(ws.connection().buffered_output(), (i + 1) * len);
        }
        assert!(once(pin!(ws.feed(payload(room)))).await.is_pending());
        assert_eq!(ws.connection().buffered_output(), room * len);
        assert_eq!(ws.connection().stats().messages_out, room as u64);
        assert!(stream.output().is_empty());

        let mut fed = room;
        if room == 3 {
            // One byte is missing, and one goes out.
            {
                let mut waiting = pin!(ws.feed(payload(3)));
                assert!(once(waiting.as_mut()).await.is_pending());
                stream.set(|s| {
                    s.stuck_write = false;
                    s.writes_left = Some(1);
                });
                assert!(matches!(once(waiting).await, Poll::Ready(Ok(()))));
            }
            fed = 4;
            assert_eq!(stream.output().len(), 1);
            assert_eq!(ws.connection().buffered_output(), 4 * len - 1);
        }
        stream.set(|s| {
            s.stuck_write = false;
            s.writes_left = None;
            s.write_at_most = usize::MAX;
        });
        ws.flush().await.unwrap();
        let all: Vec<u8> = (0..fed).flat_map(frame).collect();
        assert_eq!(stream.output(), all, "{allowance}");
        assert_eq!(ws.connection().stats().messages_out, fed as u64);
    }
}

#[tokio::test]
async fn test_async_oversized_is_refused_not_failed() {
    let stream = Eager::default();
    let conn = straumr_ws::ConnectionOptions::new()
        .with_limits(Limits::new().with_max_output(1000).with_send_ahead(0))
        .server();
    let mut ws = WebSocket::from_upgraded(stream.clone(), &[], conn).unwrap();
    assert!(matches!(
        ws.feed(vec![0; 1000]).await,
        Err(Error::Send(straumr_ws::SendRefusal::TooLarge { .. }))
    ));
    assert_eq!(ws.connection().buffered_output(), 0);
    assert_eq!(ws.connection().stats().messages_out, 0);
    ws.feed("small").await.unwrap();
    assert!(matches!(
        ws.feed(vec![0; 1000]).await,
        Err(Error::Send(straumr_ws::SendRefusal::TooLarge {
            size: 1004,
            limit: 1000
        }))
    ));
    assert!(stream.output().is_empty());
    ws.flush().await.unwrap();
    assert_eq!(stream.output(), server_frame(0x1, true, b"small"));
}

/// A Pong queued between the sink's two steps does not take its room.
#[tokio::test]
async fn test_async_sink_readiness_survives_a_pong() {
    let stream = Eager::default();
    stream.set(|s| s.stuck_write = true);
    let conn = straumr_ws::ConnectionOptions::new()
        .with_limits(Limits::new().with_max_output(4))
        .server();
    let (mut recv, mut send) = WebSocket::from_upgraded(stream.clone(), &[], conn)
        .unwrap()
        .split();
    SinkExt::<Message>::flush(&mut send).await.unwrap();
    poll_fn(|cx| SinkExt::poll_ready_unpin(&mut send, cx))
        .await
        .unwrap();
    stream.set(|s| s.input = client_frame(0x9, true, b"p"));
    assert_eq!(
        recv.recv().await.unwrap().unwrap(),
        Message::Ping(ControlPayload::new(b"p").unwrap())
    );
    SinkExt::start_send_unpin(&mut send, Message::text("ab")).unwrap();
}

/// Nor does one that is half written, with the next already behind it.
#[tokio::test]
async fn test_async_sink_readiness_survives_a_half_written_pong() {
    let stream = Eager::default();
    stream.set(|s| {
        s.quiet = true;
        s.write_at_most = 1;
        s.writes_left = Some(1);
        s.input = client_frame(0x9, true, &[b'p'; 125]);
    });
    let conn = straumr_ws::ConnectionOptions::new()
        .with_limits(Limits::new().with_max_output(4))
        .server();
    let (mut recv, mut send) = WebSocket::from_upgraded(stream.clone(), &[], conn)
        .unwrap()
        .split();
    poll_fn(|cx| SinkExt::poll_ready_unpin(&mut send, cx))
        .await
        .unwrap();
    for _ in 0..2 {
        let ping = recv.recv().await.unwrap().unwrap();
        assert!(matches!(ping, Message::Ping(_)));
        stream.set(|s| s.input = client_frame(0x9, true, &[b'q'; 125]));
    }
    assert_eq!(stream.output().len(), 1);
    SinkExt::start_send_unpin(&mut send, Message::text("ab")).unwrap();
    // The exemption is the Pongs', not the next message's.
    assert!(matches!(
        SinkExt::start_send_unpin(&mut send, Message::text("cd")),
        Err(Error::Send(straumr_ws::SendRefusal::Busy))
    ));
}

/// A keepalive Ping between the sink's two steps takes no room either, and a
/// Pong queued after it does not remove it.
#[tokio::test(start_paused = true)]
async fn test_async_sink_readiness_survives_a_keepalive_ping() {
    let stream = Eager::default();
    stream.set(|s| {
        s.stuck_write = true;
        s.write_at_most = 1 << 10;
        s.input = client_frame(0x9, true, b"a");
    });
    let conn =
        straumr_ws::ConnectionOptions::new()
            .with_limits(Limits::new().with_max_output(20))
            .with_keepalive(Keepalive::new().with_ping_interval(
                straumr_ws::NonZeroDuration::new(Duration::from_secs(1)).unwrap(),
            ))
            .server();
    let (mut recv, mut send) = WebSocket::from_upgraded(stream.clone(), &[], conn)
        .unwrap()
        .split();
    poll_fn(|cx| SinkExt::poll_ready_unpin(&mut send, cx))
        .await
        .unwrap();
    assert_eq!(
        recv.recv().await.unwrap().unwrap(),
        Message::Ping(ControlPayload::new(b"a").unwrap())
    );
    assert!(
        paused::within(Duration::from_secs(2), recv.recv())
            .await
            .is_err()
    );
    stream.set(|s| s.input = client_frame(0x9, true, b"b"));
    assert_eq!(
        recv.recv().await.unwrap().unwrap(),
        Message::Ping(ControlPayload::new(b"b").unwrap())
    );
    SinkExt::start_send_unpin(&mut send, Message::text("x".repeat(18))).unwrap();
    stream.set(|s| s.stuck_write = false);
    SinkExt::<Message>::flush(&mut send).await.unwrap();
    let frames = common::decode_frames(&stream.output());
    let codes: Vec<u8> = frames.iter().map(|f| f.0.as_u8()).collect();
    assert_eq!(codes, [0xA, 0x9, 0xA, 0x1]);
}

#[tokio::test]
async fn test_async_prepared_broadcast_reaches_every_half() {
    let mut receivers = Vec::new();
    let mut senders = Vec::new();
    for _ in 0..50 {
        let (a, b) = duplex(64);
        let (recv, send) = server(a).split();
        senders.push((recv, send));
        receivers.push(client(b));
    }
    let update = PreparedMessage::new(&"tick ".repeat(100), &Default::default()).unwrap();
    let sending = tokio::spawn(async move {
        for (_, send) in &mut senders {
            send.send(&update).await.unwrap();
        }
        senders
    });
    for c in &mut receivers {
        assert_eq!(next(c).await, Message::Text("tick ".repeat(100)));
    }
    drop(sending.await.unwrap());
    // Only a server can send one: a client masks each frame.
    let (a, _b) = duplex(64);
    assert!(matches!(
        client(a)
            .send(&PreparedMessage::new("x", &Default::default()).unwrap())
            .await,
        Err(Error::Send(
            straumr_ws::SendRefusal::ClientCannotSendPrepared
        ))
    ));
}

/// The traits the users' code is written against, with futures' own split.
#[tokio::test]
async fn test_async_stream_and_sink() {
    let (a, b) = duplex(32);
    let (mut sink, mut source) = client(a).split_futures();
    let echo = tokio::spawn(async move {
        let mut ws = server(b);
        while let Some(Ok(message)) = StreamExt::next(&mut ws).await {
            if message.is_data() {
                SinkExt::send(&mut ws, message).await.unwrap();
            }
        }
    });
    let mut items = stream::iter((0..20).map(|i| Ok(Message::Text("m".repeat(i * 10)))));
    let sending = tokio::spawn(async move {
        sink.send_all(&mut items).await.unwrap();
        sink
    });
    for i in 0..20 {
        assert_eq!(
            StreamExt::next(&mut source).await.unwrap().unwrap(),
            Message::Text("m".repeat(i * 10))
        );
    }
    let mut sink = sending.await.unwrap();
    SinkExt::close(&mut sink).await.unwrap();
    SinkExt::close(&mut sink).await.unwrap();
    assert!(matches!(
        SinkExt::send(&mut sink, Message::text("x")).await,
        Err(Error::Closed)
    ));
    assert_eq!(
        StreamExt::next(&mut source).await.unwrap().unwrap(),
        normal()
    );
    assert!(StreamExt::next(&mut source).await.is_none());
    echo.await.unwrap();
}

/// `futures_util`'s `split`, under a name that does not lose to the inherent
/// one.
trait SplitFutures: Sized {
    fn split_futures(self) -> (stream::SplitSink<Self, Message>, stream::SplitStream<Self>);
}

impl SplitFutures for WebSocket<DuplexStream> {
    fn split_futures(self) -> (stream::SplitSink<Self, Message>, stream::SplitStream<Self>) {
        StreamExt::split(self)
    }
}

#[tokio::test]
async fn feed_admits_exact_wire_size_without_writing() {
    for masked in [false, true] {
        let (stream, _peer) = duplex(1);
        let mut conn = if masked {
            straumr_test_ws::client([5; 32])
        } else {
            Connection::server()
        };
        // Empty data, two 125-byte pieces and an empty Pong, plus client masks.
        let limit = 2 + 2 * 127 + 2 + if masked { 4 * 4 } else { 0 };
        let limits = Limits::new()
            .try_with_send_frame(125)
            .unwrap()
            .with_send_ahead(limit);
        conn.set_limits(limits);
        let mut ws = WebSocket::from_upgraded(stream, &[], conn).unwrap();
        ws.feed("").await.unwrap();
        assert!(matches!(
            once(pin!(ws.feed(vec![7; 250]))).await,
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            once(pin!(ws.feed(Message::Pong(ControlPayload::default())))).await,
            Poll::Ready(Ok(()))
        ));
        assert!(once(pin!(ws.feed(""))).await.is_pending());
    }
}

#[tokio::test]
async fn explicit_flush_reaches_a_clean_stream_on_both_sender_interfaces() {
    let stream = Eager::default();
    stream.set(|s| s.stick_after_flush = true);
    let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server()).unwrap();
    ws.flush().await.unwrap();
    assert!(once(pin!(ws.flush())).await.is_pending());
    stream.set(|s| s.stuck_flush = false);
    let (_recv, mut send) = ws.split();
    send.flush().await.unwrap();
    assert!(
        once(pin!(SinkExt::<Message>::flush(&mut send)))
            .await
            .is_pending()
    );
    stream.set(|s| s.fail_flush = true);
    assert!(matches!(send.flush().await, Err(Error::Io(_))));
}

#[tokio::test]
async fn delivering_a_message_does_not_force_a_clean_flush() {
    let stream = Eager::default();
    stream.set(|s| {
        s.input = client_frame(1, true, b"ok");
        s.fail_flush = true;
    });
    let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server()).unwrap();
    assert_eq!(next(&mut ws).await, Message::text("ok"));
    ws.feed("reply").await.unwrap();
}

#[tokio::test]
async fn a_receive_resumes_a_cancelled_transport_flush() {
    let stream = Eager::default();
    stream.set(|s| s.stuck_flush = true);
    let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server()).unwrap();
    assert!(once(pin!(ws.flush())).await.is_pending());
    stream.set(|s| {
        s.stuck_flush = false;
        s.stick_after_flush = true;
    });
    assert!(once(pin!(ws.recv())).await.is_pending());
    stream.set(|s| assert!(s.stuck_flush));
}
