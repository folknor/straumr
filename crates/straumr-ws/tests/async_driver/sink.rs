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
    let (flushed, read) = tokio::join!(ws.flush(), peer.read_exact(&mut got));
    flushed.unwrap();
    let _ = read.unwrap();
    assert_eq!(got, server_frame(0x1, true, &[b'y'; 100]));
    // Nothing follows.
    let mut more = [0; 1];
    assert!(
        timeout(Duration::from_millis(20), peer.read(&mut more))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn test_async_cancelled_feed_queues_nothing() {
    let (stream, mut peer) = duplex(16);
    let mut ws = server(stream);
    ws.feed(vec![1u8; 70_000]).await.unwrap();
    assert_eq!(ws.connection().buffered_output(), 70_010);
    {
        let mut feed = pin!(ws.feed("never"));
        assert!(once(feed.as_mut()).await.is_pending());
    }
    drop(timeout(Duration::from_millis(1), ws.feed("nor this")).await);
    let mut all = vec![0; 70_010];
    let (flushed, _) = tokio::join!(ws.flush(), peer.read_exact(&mut all));
    flushed.unwrap();
    assert_eq!(ws.connection().buffered_output(), 0);
    assert_eq!(ws.connection().stats().messages_out, 1);
}

#[tokio::test]
async fn test_async_queue_is_bounded_and_oversized_refused() {
    let (stream, _peer) = duplex(1);
    let conn = Connection::server().with_limits(Limits::new().with_max_output(200_000));
    let mut ws = WebSocket::from_upgraded(stream, &[], conn);
    let mut fed = 0;
    while once(pin!(ws.feed(vec![0u8; 1000]))).await.is_ready() {
        fed += 1;
    }
    assert!((60..=66).contains(&fed), "{fed}");
    assert!(ws.connection().buffered_output() <= 64 * 1024);
    let (stream, _peer) = duplex(1);
    let conn = Connection::server().with_limits(Limits::new().with_max_output(200_000));
    let mut ws = WebSocket::from_upgraded(stream, &[], conn);
    assert!(matches!(
        ws.feed(vec![0u8; 200_000]).await,
        Err(Error::Protocol(WsError::OutputFull))
    ));
    // Refused, not failed.
    ws.feed("small").await.unwrap();
}

/// A Pong queued between the sink's two steps does not take its room.
#[tokio::test]
async fn test_async_sink_readiness_survives_a_pong() {
    let stream = Eager::default();
    stream.set(|s| s.stuck_write = true);
    let conn = Connection::server().with_limits(Limits::new().with_max_output(4));
    let (mut recv, mut send) = WebSocket::from_upgraded(stream.clone(), &[], conn).split();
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
    let conn = Connection::server().with_limits(Limits::new().with_max_output(4));
    let (mut recv, mut send) = WebSocket::from_upgraded(stream.clone(), &[], conn).split();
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
        Err(Error::Protocol(WsError::OutputFull))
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
        Connection::server()
            .with_limits(Limits::new().with_max_output(20))
            .with_keepalive(Keepalive::new().with_ping_interval(
                straumr_ws::NonZeroDuration::new(Duration::from_secs(1)).unwrap(),
            ));
    let (mut recv, mut send) = WebSocket::from_upgraded(stream.clone(), &[], conn).split();
    poll_fn(|cx| SinkExt::poll_ready_unpin(&mut send, cx))
        .await
        .unwrap();
    assert_eq!(
        recv.recv().await.unwrap().unwrap(),
        Message::Ping(ControlPayload::new(b"a").unwrap())
    );
    assert!(timeout(Duration::from_secs(2), recv.recv()).await.is_err());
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
    let update = PreparedMessage::text(&"tick ".repeat(100));
    let sending = tokio::spawn(async move {
        for (_, send) in &mut senders {
            send.send_prepared(&update).await.unwrap();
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
        client(a).send_prepared(&PreparedMessage::text("x")).await,
        Err(Error::Protocol(WsError::Refused(
            straumr_ws::CallRefusal::ClientCannotSendPrepared
        )))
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
        let conn = if masked {
            common::masks::client([5; 32])
        } else {
            Connection::server()
        };
        // Empty data, two 125-byte pieces and an empty Pong, plus client masks.
        let limit = 2 + 2 * 127 + 2 + if masked { 4 * 4 } else { 0 };
        let limits = Limits::new()
            .try_with_send_frame(125)
            .unwrap()
            .with_send_ahead(limit);
        let mut ws = WebSocket::from_upgraded(stream, &[], conn.with_limits(limits));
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
