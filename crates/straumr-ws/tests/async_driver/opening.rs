use super::*;

#[tokio::test]
async fn test_async_tcp_echo_and_close_both_roles() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let policy = AcceptPolicy::new().with_protocols(&["jmap"]).unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (mut ws, request) = ws::accept_with(stream, &policy).await.unwrap();
        let mut control = Vec::new();
        while let Some(message) = ws.recv().await {
            let message = message.unwrap();
            if message.is_data() {
                ws.send(message).await.unwrap();
            } else {
                control.push(message);
            }
        }
        ws.finish().await.unwrap();
        (request.target().to_owned(), control)
    });
    let offer = ClientHandshake::template()
        .with_protocols(&["jmap"])
        .unwrap()
        .with_header("authorization", b"Bearer t")
        .unwrap();
    let stream = TcpStream::connect(&addr).await.unwrap();
    let (mut ws, protocol) = ws::connect_with(
        stream,
        straumr_ws::Destination::new(&addr, "/ws?x=1").unwrap(),
        &offer,
    )
    .await
    .unwrap();
    assert_eq!(protocol.as_deref(), Some("jmap"));
    for len in [0, 1, 125, 126, 65_535, 65_536, 3_000_000] {
        let text = "x".repeat(len);
        ws.send(text.as_str()).await.unwrap();
        assert_eq!(next(&mut ws).await, Message::Text(text));
        ws.send(vec![7u8; len]).await.unwrap();
        assert_eq!(next(&mut ws).await, Message::Binary(vec![7; len]));
    }
    ws.send(Message::Ping(ControlPayload::new(b"p").unwrap()))
        .await
        .unwrap();
    assert_eq!(
        next(&mut ws).await,
        Message::Pong(ControlPayload::new(b"p").unwrap())
    );
    ws.close(straumr_ws::CloseFrame::new(CloseCode::NORMAL, "done").unwrap())
        .await
        .unwrap();
    assert!(matches!(ws.send("late").await, Err(Error::Closed)));
    assert_eq!(next(&mut ws).await, normal());
    assert!(ws.recv().await.is_none());
    ws.finish().await.unwrap();
    let (target, control) = server.await.unwrap();
    assert_eq!(target, "/ws?x=1");
    assert_eq!(
        control,
        [
            Message::Ping(ControlPayload::new(b"p").unwrap()),
            Message::Close(Some(
                OwnedCloseFrame::new(CloseCode::NORMAL, "done").unwrap()
            ))
        ]
    );
}

#[tokio::test]
async fn test_async_refusals_reach_both_ends() {
    let (a, b) = duplex(4096);
    let hs = ClientHandshake::template()
        .with_origin("https://evil.example")
        .unwrap();
    let (s, c) = join_woken!(
        ws::accept(a),
        ws::connect_with(
            b,
            straumr_ws::Destination::new("a.example", "/").unwrap(),
            &hs
        )
    );
    assert!(matches!(
        s.unwrap_err(),
        Error::Request(RequestRefusal::Policy(straumr_ws::PolicyRefusal::Origin))
    ));
    assert!(matches!(
        c.unwrap_err(),
        Error::Refused(ref reply) if reply.status() == 403
    ));
    // A client that refreshes its token needs the status.
    let (mut a, b) = duplex(4096);
    let refuse = async {
        let mut head = [0; 64];
        let _ = a.read(&mut head).await.unwrap();
        a.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    };
    let ((), c) = join_woken!(
        refuse,
        ws::connect(b, straumr_ws::Destination::new("a.example", "/").unwrap())
    );
    assert!(matches!(
        c.unwrap_err(),
        Error::Refused(ref reply) if reply.status() == 401
    ));
    let (a, b) = duplex(4096);
    drop(a);
    assert!(matches!(
        ws::connect(b, straumr_ws::Destination::new("a", "/").unwrap()).await,
        Err(Error::Io(_))
    ));
}

/// The opening request and the response one byte at a time.
#[tokio::test]
async fn test_async_handshake_bytewise() {
    let (mut outer, inner) = duplex(1);
    let (mut server_side, server) = duplex(1);
    let pump = tokio::spawn(async move {
        tokio::io::copy_bidirectional_with_sizes(&mut outer, &mut server_side, 1, 1)
            .await
            .unwrap();
    });
    let (s, c) = join_woken!(
        ws::accept(server),
        ws::connect(
            inner,
            straumr_ws::Destination::new("a.example", "/").unwrap()
        )
    );
    let (mut s, mut c) = (s.unwrap(), c.unwrap());
    let (sent, got) = join_woken!(c.send("hello"), next(&mut s));
    sent.unwrap();
    assert_eq!(got, Message::text("hello"));
    let (a, b) = join_woken!(c.finish(), s.finish());
    a.unwrap();
    b.unwrap();
    drop((s, c));
    pump.await.unwrap();
}

/// Limits given to the handshake hold for bytes that came with the 101.
#[tokio::test]
async fn test_async_client_limits_hold_from_the_first_byte() {
    let (mut peer, stream) = duplex(4096);
    let hs = ClientHandshake::template()
        .with_entropy(straumr_base::entropy::entropy_source(|bytes| {
            if bytes.len() == 16 {
                bytes.copy_from_slice(b"the sample nonce");
            } else {
                bytes.fill(7);
            }
            Ok(())
        }))
        .with_connection(
            straumr_ws::ConnectionOptions::new().with_limits(Limits::new().with_max_message(200)),
        );
    let answer = async {
        let mut head = [0; 1024];
        let _ = peer.read(&mut head).await.unwrap();
        let mut response = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
            Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
            .to_vec();
        response.extend(server_frame(0x1, true, b"first"));
        response.extend(server_frame(0x1, true, &[b'x'; 201]));
        peer.write_all(&response).await.unwrap();
    };
    let (connected, ()) = join_woken!(
        ws::connect_with(stream, straumr_ws::Destination::new("a", "/").unwrap(), &hs),
        answer
    );
    let (mut ws, _) = connected.unwrap();
    assert_eq!(next(&mut ws).await, Message::text("first"));
    // The unset frame limit follows the message limit and is checked first.
    assert!(matches!(
        ws.recv().await,
        Some(Err(Error::Protocol(WsError::FrameTooLarge)))
    ));
}

#[tokio::test]
async fn test_driver_opening_yields_during_interrupted_reads() {
    let stream = Eager::default();
    stream.set(|s| s.read_interrupts = 256);
    let policy = AcceptPolicy::new();
    let mut accept = pin!(ws::accept_with(stream.clone(), &policy));
    assert!(once(accept.as_mut()).await.is_pending());
    assert!(stream.0.lock().unwrap().read_interrupts > 0);
    let mut request = Vec::new();
    ClientHandshake::with_nonce([0; 16])
        .write_request(
            straumr_ws::Destination::new("example.com", "/").unwrap(),
            &mut request,
        )
        .unwrap();
    stream.set(|s| s.input = request);
    accept.await.unwrap();
}

#[tokio::test]
async fn test_driver_opening_no_switch_after_deadline() {
    use straumr_test_support::HandClock;
    struct LateRead(Eager, Arc<HandClock>);
    impl AsyncRead for LateRead {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.1.advance(Duration::from_secs(1));
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for LateRead {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, bytes)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            unreachable!()
        }
    }
    let stream = Eager::default();
    stream.set(|s| {
        ClientHandshake::with_nonce([0; 16])
            .write_request(
                straumr_ws::Destination::new("example.com", "/").unwrap(),
                &mut s.input,
            )
            .unwrap();
    });
    let clock = HandClock::new();
    let deadline = straumr_ws::Cutoff::after(clock.handle(), Duration::from_secs(1));
    let result = ws::accept_until(
        LateRead(stream.clone(), clock),
        straumr_ws::ServerOpening::new(),
        &AcceptPolicy::new(),
        &deadline,
    )
    .await;
    assert!(result.err().unwrap().is_timeout());
    assert!(stream.output().is_empty());
}

/// Nobody asked for a time limit, and a silent peer is let go all the same.
#[tokio::test(start_paused = true)]
async fn test_async_plain_openings_have_a_time_limit() {
    use straumr_ws::OPENING_TIMEOUT;
    let begun = tokio::time::Instant::now();
    let (near, _far) = tokio::io::duplex(4096);
    assert!(ws::accept(near).await.unwrap_err().is_timeout());
    assert!(begun.elapsed() >= OPENING_TIMEOUT);
    let (near, _far) = tokio::io::duplex(4096);
    let error = ws::connect(
        near,
        straumr_ws::Destination::new("a.example", "/").unwrap(),
    )
    .await
    .unwrap_err();
    assert!(error.is_timeout());
    let took = begun.elapsed();
    assert!(took >= OPENING_TIMEOUT * 2 && took < OPENING_TIMEOUT * 3);
}

#[test]
fn missing_runtime_is_a_typed_error_at_every_entry() {
    let mut cx = Context::from_waker(Waker::noop());
    let (a, b) = duplex(64);
    assert!(matches!(
        pin!(ws::accept(a)).poll(&mut cx),
        Poll::Ready(Err(Error::Runtime))
    ));
    assert!(matches!(
        pin!(ws::connect(
            b,
            straumr_ws::Destination::new("example.org", "/").unwrap()
        ))
        .poll(&mut cx),
        Poll::Ready(Err(Error::Runtime))
    ));
    assert!(matches!(
        WebSocket::from_upgraded(duplex(64).0, &[], Connection::server()),
        Err(Error::Runtime)
    ));
}
