use super::*;

/// The peer's Close is seen only once the echo is out: a task that returns on
/// it has nothing left to write.
#[tokio::test(start_paused = true)]
async fn test_async_close_is_held_until_the_echo_is_written() {
    let stream = Eager::default();
    stream.set(|s| {
        s.stuck_write = true;
        s.write_at_most = 64;
        s.input = client_frame(0x8, true, &close_payload(1000, ""));
    });
    let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server()).unwrap();
    let start = Instant::now();
    let free = async {
        paused::pass(Duration::from_secs(2)).await;
        stream.set(|s| s.stuck_write = false);
    };
    let receive = async { (ws.recv().await, start.elapsed()) };
    let ((message, at), ()) = join_woken!(receive, free);
    assert_eq!(message.unwrap().unwrap(), normal());
    assert_eq!(at, Duration::from_secs(2));
    assert_eq!(stream.output(), [0x88, 2, 0x03, 0xE8]);
    assert_eq!(stream.0.lock().unwrap().shutdowns, 1);
    assert!(ws.recv().await.is_none());
}

/// Whatever the stream sticks on, the peer's Close comes out by the close
/// timeout, and then why the end was not clean.
#[tokio::test(start_paused = true)]
async fn test_async_stuck_stream_cannot_hold_a_close() {
    let stuck: [fn(&mut EagerState); 3] = [
        |s| s.stuck_write = true,
        |s| s.stuck_flush = true,
        |s| s.stuck_shutdown = true,
    ];
    for stick in stuck {
        let stream = Eager::default();
        stream.set(|s| {
            s.input = client_frame(0x8, true, &close_payload(1001, ""));
            stick(s);
        });
        let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server()).unwrap();
        let start = Instant::now();
        assert!(next(&mut ws).await.is_close());
        assert_eq!(start.elapsed(), Duration::from_secs(5));
        assert!(matches!(
            ws.recv().await,
            Some(Err(Error::Protocol(WsError::CloseTimeout)))
        ));
        assert!(ws.recv().await.is_none());
    }
}

/// The stream sticks on exactly the last call a poll may make, and on each
/// one around it: the close timeout still ends the wait, for both sides.
#[tokio::test(start_paused = true)]
async fn test_async_deadline_survives_every_budget_boundary() {
    for calls in 56..=72 {
        let stream = Eager::default();
        stream.set(|s| {
            s.quiet = true;
            s.write_at_most = 1;
            s.writes_left = Some(calls);
        });
        let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server()).unwrap();
        // With the echo's four bytes, `calls` writes; then the flush sticks.
        ws.feed(vec![0u8; calls - 6]).await.unwrap();
        stream.set(|s| s.input = client_frame(0x8, true, &close_payload(1000, "")));
        let start = Instant::now();
        assert!(next(&mut ws).await.is_close());
        assert_eq!(start.elapsed(), Duration::from_secs(5), "{calls}");

        let stream = Eager::default();
        stream.set(|s| {
            s.quiet = true;
            s.write_at_most = 1;
            s.writes_left = Some(calls);
        });
        let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server()).unwrap();
        ws.feed(vec![0u8; calls - 6]).await.unwrap();
        let start = Instant::now();
        assert!(matches!(
            ws.close(CloseCode::NORMAL).await,
            Err(Error::Protocol(WsError::CloseTimeout))
        ));
        assert_eq!(start.elapsed(), Duration::from_secs(5), "{calls}");
    }
}

/// Once the connection is over, a blocked flush ends, timeout or not, and
/// nothing more is written.
#[tokio::test(start_paused = true)]
async fn test_async_flush_ends_with_the_connection() {
    let stream = Eager::default();
    stream.set(|s| s.stuck_write = true);
    let conn = straumr_ws::ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_close_timeout(straumr_base::time::Timeout::Off))
        .server();
    let (mut recv, mut send) = WebSocket::from_upgraded(stream.clone(), &[], conn)
        .unwrap()
        .split();
    let sender = tokio::spawn(async move { (send.send("stuck").await, send) });
    paused::settle().await;
    stream.set(|s| s.eof = true);
    // An end of input is a failure whose outcome is held for the output:
    // without a close timeout that is for ever, so fail the writes as well.
    assert!(once(pin!(recv.recv())).await.is_pending());
    stream.set(|s| s.fail_write = true);
    assert!(matches!(
        recv.recv().await,
        Some(Err(Error::Protocol(WsError::UnexpectedEof)))
    ));
    let (result, mut send) = paused::within(Duration::from_secs(5), sender)
        .await
        .expect("the sender is stranded")
        .unwrap();
    assert!(matches!(result, Err(Error::Io(_))));
    stream.set(|s| s.fail_write = false);
    assert!(send.flush().await.is_err());
    assert!(stream.output().is_empty());
}

#[tokio::test]
async fn test_async_finish_reports_a_failed_shutdown() {
    let stream = Eager::default();
    stream.set(|s| {
        s.input = server_frame(0x8, true, b"");
        s.write_at_most = 64;
        s.eof = true;
        s.fail_shutdown = Some(io::ErrorKind::ConnectionAborted);
    });
    let conn = straumr_test_ws::client([1; 32]);
    let mut ws = WebSocket::from_upgraded(stream.clone(), &[], conn).unwrap();
    assert!(next(&mut ws).await.is_close());
    assert!(matches!(ws.finish().await, Err(Error::Io(_))));
    // It is told once and not tried again.
    ws.finish().await.unwrap();
    assert_eq!(stream.0.lock().unwrap().shutdowns, 1);
}

/// A server that cannot end its output waits for nobody, though the peer is silent.
#[tokio::test(start_paused = true)]
async fn test_async_finish_does_not_wait_behind_a_failed_shutdown() {
    let stream = Eager::default();
    stream.set(|s| {
        s.input = client_frame(0x8, true, b"");
        s.write_at_most = 64;
        s.fail_shutdown = Some(io::ErrorKind::ConnectionAborted);
    });
    let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server()).unwrap();
    let start = Instant::now();
    assert!(matches!(ws.finish().await, Err(Error::Io(_))));
    ws.finish().await.unwrap();
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert_eq!(stream.0.lock().unwrap().shutdowns, 1);
}

/// This end has begun to close when the peer breaks the protocol and goes on sending.
/// `finish` takes that in and waits for the peer's end before it tells the violation, or
/// leaves it to `recv` if it is given up.
#[tokio::test(start_paused = true)]
async fn test_async_finish_waits_for_the_peer_behind_a_violation() {
    let violation = |e: Error| matches!(e, Error::Protocol(WsError::UnmaskedFrame));
    for given_up in [false, true] {
        let stream = Eager::default();
        stream.set(|s| s.write_at_most = 64);
        let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server()).unwrap();
        {
            let mut finish = pin!(ws.finish());
            assert!(once(finish.as_mut()).await.is_pending());
            assert_eq!(
                stream.output(),
                server_frame(0x8, true, &close_payload(1000, ""))
            );
            for _ in 0..2 {
                stream.set(|s| {
                    s.input = server_frame(0x1, true, b"no");
                    s.input.extend([7; 9000]);
                });
                assert!(once(finish.as_mut()).await.is_pending());
                let s = stream.0.lock().unwrap();
                assert!(s.input.is_empty(), "left unread");
                assert_eq!(s.shutdowns, 1);
            }
            if !given_up {
                stream.set(|s| s.eof = true);
                assert!(violation(finish.await.unwrap_err()));
            }
        }
        if given_up {
            assert!(violation(ws.recv().await.unwrap().unwrap_err()));
            assert!(ws.recv().await.is_none());
            stream.set(|s| s.eof = true);
        }
        ws.finish().await.unwrap();
        assert_eq!(stream.0.lock().unwrap().shutdowns, 1);
    }
}

/// The same with a peer that never ends the stream, which costs the close timeout.
#[tokio::test(start_paused = true)]
async fn test_async_finish_behind_a_violation_is_bounded() {
    let stream = Eager::default();
    stream.set(|s| {
        s.write_at_most = 64;
        s.input = server_frame(0x1, true, b"no");
    });
    let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server()).unwrap();
    let start = Instant::now();
    assert!(matches!(
        ws.finish().await,
        Err(Error::Protocol(WsError::UnmaskedFrame))
    ));
    assert_eq!(start.elapsed(), Duration::from_secs(5));
    ws.finish().await.unwrap();
    assert_eq!(start.elapsed(), Duration::from_secs(5));
}

/// A Close needs no room in the queue: one behind a large message that the
/// peer does not read is bounded like any other.
#[tokio::test(start_paused = true)]
async fn test_async_close_behind_a_full_queue_times_out() {
    let stream = Eager::default();
    stream.set(|s| s.stuck_write = true);
    let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server()).unwrap();
    ws.feed(vec![0u8; 1 << 20]).await.unwrap();
    let start = Instant::now();
    let closed = paused::within(Duration::from_secs(60), ws.close(CloseCode::NORMAL)).await;
    assert!(matches!(
        closed.expect("the close waits for ever"),
        Err(Error::Protocol(WsError::CloseTimeout))
    ));
    assert_eq!(start.elapsed(), Duration::from_secs(5));
}

/// A stream that can no longer be written may still hold what the peer said
/// last, and why it left.
#[tokio::test(start_paused = true)]
async fn test_async_failed_send_does_not_hide_the_peers_close() {
    let stream = Eager::default();
    stream.set(|s| {
        s.fail_write = true;
        s.input = [
            client_frame(0x1, true, b"last words"),
            client_frame(0x8, true, &close_payload(1008, "no")),
        ]
        .concat();
    });
    let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server()).unwrap();
    assert!(matches!(ws.send("x").await, Err(Error::Io(_))));
    assert_eq!(next(&mut ws).await, Message::text("last words"));
    assert_eq!(
        next(&mut ws).await,
        Message::Close(Some(
            OwnedCloseFrame::new(CloseCode::POLICY_VIOLATION, "no").unwrap()
        ))
    );
    assert!(matches!(ws.recv().await, Some(Err(Error::Io(_)))));
    assert!(ws.recv().await.is_none());
}

/// Whoever receives waits a second for the rest, from the first time that it needs input, and
/// nothing that comes starts that over.
#[tokio::test(start_paused = true)]
async fn a_receive_waits_a_second_for_the_peers_close() {
    let second = straumr_host::stream::LAST_ANSWER_TIME;
    let mut close = client_frame(0x8, true, &close_payload(1000, ""));
    let rest = close.split_off(3);
    // When the rest comes, and how long after the failure the receive begins.
    for (at, begins, found) in [
        (second * 9 / 10, Duration::ZERO, true),
        (second * 11 / 10, Duration::ZERO, false),
        (second * 9 / 10, second * 3, true),
        // The close timeout runs from the failure, and ends this too.
        (second * 9 / 10, second * 9 / 2, false),
    ] {
        let stream = Eager::default();
        stream.set(|s| s.fail_write = true);
        let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server()).unwrap();
        assert!(matches!(ws.send("x").await, Err(Error::Io(_))));
        paused::pass(begins).await;
        let start = Instant::now();
        let peer = async {
            paused::pass(at / 2).await;
            stream.set(|s| s.input = close.clone());
            paused::pass(at / 2).await;
            stream.set(|s| s.input = rest.clone());
        };
        let receive = async {
            // One that is given up has begun the time as well.
            assert!(once(pin!(ws.recv())).await.is_pending());
            (ws.recv().await, start.elapsed())
        };
        let ((received, took), ()) = join_woken!(receive, peer);
        if found {
            assert_eq!(received.unwrap().unwrap(), normal());
            assert_eq!(took, at);
            assert!(matches!(ws.recv().await, Some(Err(Error::Io(_)))));
        } else {
            assert!(matches!(received, Some(Err(Error::Io(_)))), "{received:?}");
            assert_eq!(took, second.min(second * 5 - begins));
        }
        assert!(ws.recv().await.is_none());
    }
}

/// Also if the close timeout is off, and one half finds out while the other one waits.
#[tokio::test(start_paused = true)]
async fn a_loss_beside_a_read_ends_both_halves() {
    let off = Keepalive::new().with_close_timeout(straumr_base::time::Timeout::Off);
    let stream = Eager::default();
    let conn = straumr_ws::ConnectionOptions::new()
        .with_keepalive(off)
        .server();
    let (mut recv, mut send) = WebSocket::from_upgraded(stream.clone(), &[], conn)
        .unwrap()
        .split();
    let start = Instant::now();
    stream.set(|s| {
        s.stuck_write = true;
    });
    let sender = tokio::spawn(async move { send.send("x").await });
    tokio::task::yield_now().await;
    stream.set(|s| {
        s.lost = true;
        s.input = client_frame(0x1, true, b"last words");
    });
    // It comes with the loss, and before it.
    let message = recv.recv().await.unwrap().unwrap();
    assert_eq!(message, Message::text("last words"));
    assert!(
        matches!(sender.await.unwrap(), Err(Error::Io(e)) if e.kind() == io::ErrorKind::WriteZero)
    );
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert!(matches!(recv.recv().await, Some(Err(Error::Io(_)))));
    assert_eq!(start.elapsed(), straumr_host::stream::LAST_ANSWER_TIME);
}

/// It has nobody to give an answer to.
#[tokio::test(start_paused = true)]
async fn a_finish_does_not_wait_for_an_answer() {
    let stream = Eager::default();
    stream.set(|s| {
        s.fail_write = true;
        // A Pong each time, for ever.
        s.endless = client_frame(0xA, true, b"");
    });
    let off = Keepalive::new().with_close_timeout(straumr_base::time::Timeout::Off);
    let conn = straumr_ws::ConnectionOptions::new()
        .with_keepalive(off)
        .server();
    let mut ws = WebSocket::from_upgraded(stream, &[], conn).unwrap();
    let start = Instant::now();
    assert!(ws.send("x").await.is_err());
    let finished = paused::within(Duration::from_secs(60), ws.finish()).await;
    assert!(matches!(finished.unwrap(), Err(Error::Io(_))));
    assert_eq!(start.elapsed(), Duration::ZERO);
}

#[tokio::test]
async fn failed_send_finds_a_close_before_the_reactor_does() {
    use std::io::Write;
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let socket = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let mut peer = listener.accept().unwrap().0;
    peer.write_all(&client_frame(0x8, true, &close_payload(1000, "")))
        .unwrap();
    assert_ne!(socket.peek(&mut [0]).unwrap(), 0);
    socket.set_nonblocking(true).unwrap();
    let (reader, _writer) = tokio::io::split(TcpStream::from_std(socket).unwrap());
    let (writer, other) = duplex(1);
    drop(other);
    let stream = tokio::io::join(reader, writer);
    let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server()).unwrap();
    assert!(matches!(ws.send("x").await, Err(Error::Io(_))));
    assert_eq!(next(&mut ws).await, normal());
    assert!(matches!(ws.recv().await, Some(Err(Error::Io(_)))));
}

/// Ending a connection that has already failed is bounded too.
#[tokio::test(start_paused = true)]
async fn test_async_finish_after_a_failure_is_bounded() {
    let stream = Eager::default();
    stream.set(|s| {
        s.fail_write = true;
        s.stuck_shutdown = true;
    });
    let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server()).unwrap();
    assert!(ws.send("x").await.is_err());
    let start = Instant::now();
    assert!(matches!(ws.recv().await, Some(Err(Error::Io(_)))));
    // The time runs from the failure, not from here.
    paused::pass(Duration::from_secs(3)).await;
    let finished = paused::within(Duration::from_secs(60), ws.finish()).await;
    assert!(matches!(
        finished.expect("finish waits for ever"),
        Err(Error::Protocol(WsError::CloseTimeout))
    ));
    assert_eq!(start.elapsed(), Duration::from_secs(5));
    // Asked again, and no better: that is not a success.
    assert!(matches!(
        ws.finish().await,
        Err(Error::Protocol(WsError::CloseTimeout))
    ));
}

/// A stream that puts its reads off uses up the search once in each poll, not
/// all of it in the first.
#[tokio::test(start_paused = true)]
async fn test_async_late_search_waits_for_a_stream_that_yields() {
    let stream = Eager::default();
    stream.set(|s| s.write_at_most = 64);
    let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server()).unwrap();
    ws.close(CloseCode::NORMAL).await.unwrap();
    stream.set(|s| {
        s.yielding_reads = true;
        s.input = client_frame(0x8, true, &close_payload(1000, ""));
    });
    paused::pass(Duration::from_secs(6)).await;
    for _ in 0..500 {
        assert!(once(pin!(ws.recv())).await.is_pending());
    }
    stream.set(|s| s.yielding_reads = false);
    assert_eq!(next(&mut ws).await, normal());
}

/// But not behind anything: a flood, or a stream that never says what it has,
/// ends with the search.
#[tokio::test(start_paused = true)]
async fn test_async_late_search_is_bounded() {
    let endless: [fn(&mut EagerState); 3] = [
        |s| s.endless = client_frame(0x1, true, b"more").repeat(1000),
        |s| s.interrupted_reads = true,
        |s| s.yielding_reads = true,
    ];
    for flood in endless {
        let stream = Eager::default();
        stream.set(|s| s.write_at_most = 64);
        let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server()).unwrap();
        ws.close(CloseCode::NORMAL).await.unwrap();
        stream.set(flood);
        paused::pass(Duration::from_secs(6)).await;
        assert!(matches!(
            ws.recv().await,
            Some(Err(Error::Protocol(WsError::CloseTimeout)))
        ));
        assert_eq!(ws.connection().state(), straumr_ws::State::Closed);
        assert!(ws.connection().should_close_transport());
        assert_eq!(ws.connection().next_deadline(), None);
        assert!(ws.recv().await.is_none());
    }
}

#[tokio::test]
async fn test_async_interrupted_flush_and_shutdown_go_on() {
    let stream = Eager::default();
    stream.set(|s| {
        s.write_at_most = 64;
        s.interrupts = 2;
    });
    let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server()).unwrap();
    ws.send("x").await.unwrap();
    stream.set(|s| {
        s.interrupts = 2;
        s.input = client_frame(0x8, true, b"");
    });
    assert!(next(&mut ws).await.is_close());
    assert!(ws.recv().await.is_none());
}

/// A stream that takes one byte per call and has the peer's Close ready: both
/// directions move, whatever the queue holds.
#[tokio::test]
async fn test_async_slow_writer_does_not_hide_a_close() {
    let stream = Eager::default();
    stream.set(|s| s.write_at_most = 1);
    let ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server()).unwrap();
    let (mut recv, mut send) = ws.split();
    send.feed(vec![0u8; 50_000]).await.unwrap();
    stream.set(|s| s.input = client_frame(0x8, true, b""));
    // The close starts its deadline, and stops admission, at once.
    drop(once(pin!(recv.recv())).await);
    assert!(matches!(send.feed("late").await, Err(Error::Closed)));
    let calls = stream.0.lock().unwrap().written_calls;
    assert!(calls <= 64, "{calls} writes in one poll");
    let mut polls = 1;
    let mut receive = pin!(recv.recv());
    let message = loop {
        polls += 1;
        if let Poll::Ready(m) = once(receive.as_mut()).await {
            break m;
        }
    };
    assert_eq!(message.unwrap().unwrap(), Message::Close(None));
    assert!(
        polls > 50_000 / 64,
        "{polls} polls: the budget did not hold"
    );
    assert_eq!(stream.output().len(), 50_004 + 2);
}

/// A client reads the 1009 and its reason, though it was still sending.
#[tokio::test]
async fn test_async_finish_lets_the_close_survive_unread_input() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let policy = AcceptPolicy::new().with_connection(
        straumr_ws::ConnectionOptions::new().with_limits(Limits::new().with_max_message(1000)),
    );
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (mut ws, _) = ws::accept_with(stream, &policy).await.unwrap();
        let error = ws.recv().await.unwrap().unwrap_err();
        ws.finish().await.unwrap();
        error
    });
    let stream = TcpStream::connect(&addr).await.unwrap();
    let (mut recv, mut send) =
        ws::connect(stream, straumr_ws::Destination::new(&addr, "/").unwrap())
            .await
            .unwrap()
            .split();
    let sending = tokio::spawn(async move {
        drop(send.send(vec![0u8; 8 << 20]).await);
    });
    assert_eq!(
        recv.recv().await.unwrap().unwrap(),
        Message::Close(Some(
            OwnedCloseFrame::new(CloseCode::MESSAGE_TOO_BIG, "").unwrap()
        ))
    );
    sending.abort();
    drop(sending.await);
    drop(recv);
    assert!(matches!(
        server.await.unwrap(),
        Error::Protocol(WsError::FrameTooLarge | WsError::MessageTooLarge)
    ));
}

#[tokio::test(start_paused = true)]
async fn test_async_unanswered_close_times_out() {
    let (stream, mut peer) = duplex(1024);
    let (mut recv, mut send) = client(stream).split();
    let start = Instant::now();
    send.close(CloseCode::GOING_AWAY).await.unwrap();
    assert!(matches!(
        send.close(CloseCode::NORMAL).await,
        Err(Error::Closed)
    ));
    // What was on its way still arrives, and does not extend the wait.
    peer.write_all(&server_frame(0x1, true, b"crossed"))
        .await
        .unwrap();
    assert_eq!(
        recv.recv().await.unwrap().unwrap(),
        Message::text("crossed")
    );
    paused::pass(Duration::from_secs(3)).await;
    assert!(matches!(
        recv.finish().await,
        Err(Error::Protocol(WsError::CloseTimeout))
    ));
    assert_eq!(start.elapsed(), Duration::from_secs(5));
    recv.finish().await.unwrap();
}

/// A Close that cannot even be written is bounded too, with nobody receiving.
#[tokio::test(start_paused = true)]
async fn test_async_close_into_a_full_pipe_times_out() {
    let (stream, _peer) = duplex(1);
    let (recv, mut send) = server(stream).split();
    drop(recv);
    let start = Instant::now();
    assert!(matches!(
        send.close(CloseCode::NORMAL).await,
        Err(Error::Protocol(WsError::CloseTimeout))
    ));
    assert_eq!(start.elapsed(), Duration::from_secs(5));
}

#[tokio::test(start_paused = true)]
async fn test_driver_clock_lingering_read_error_reaches_finish() {
    let stream = Eager::default();
    let mut ws = WebSocket::from_upgraded(
        stream.clone(),
        &[0x88, 0],
        Connection::try_client().unwrap(),
    )
    .unwrap();
    assert_eq!(next(&mut ws).await, Message::Close(None));
    stream.set(|s| s.fail_read = true);
    // Both Closes are through, so the peer has only left, and nobody is there to say more to.
    ws.finish().await.unwrap();
    ws.finish().await.unwrap();
    assert_eq!(stream.0.lock().unwrap().shutdowns, 0);

    // This one has broken the protocol, and may not have heard so.
    let stream = Eager::default();
    stream.set(|s| {
        s.write_at_most = 64;
        s.input = server_frame(0x1, true, b"no");
    });
    let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server()).unwrap();
    assert!(matches!(ws.recv().await, Some(Err(Error::Protocol(_)))));
    stream.set(|s| s.fail_read = true);
    assert!(matches!(
        ws.finish().await,
        Err(Error::Io(e)) if e.kind() == io::ErrorKind::ConnectionReset
    ));
    ws.finish().await.unwrap();
}

/// The client has left before the server could end its output. A stream that says so may do
/// nothing with a flush but wait.
#[tokio::test(start_paused = true)]
async fn a_client_that_has_left_behind_the_close_is_no_failure() {
    use io::ErrorKind::{BrokenPipe, ConnectionReset, NotConnected};
    for kind in [ConnectionReset, BrokenPipe, NotConnected] {
        let stream = Eager::default();
        stream.set(|s| {
            s.input = client_frame(0x8, true, b"");
            s.write_at_most = 64;
            s.stick_after_flush = true;
            s.fail_shutdown = Some(kind);
        });
        let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server()).unwrap();
        let start = Instant::now();
        assert!(ws.recv().await.unwrap().unwrap().is_close(), "{kind:?}");
        assert!(ws.recv().await.is_none(), "{kind:?}");
        ws.finish().await.unwrap();
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_eq!(stream.0.lock().unwrap().shutdowns, 1);
    }
}

#[tokio::test(start_paused = true)]
async fn test_driver_clock_interrupted_shutdown_at_expiry() {
    let stream = Eager::default();
    let mut ws = WebSocket::from_upgraded(
        stream.clone(),
        &[0x88, 0],
        Connection::try_client().unwrap(),
    )
    .unwrap();
    assert_eq!(next(&mut ws).await, Message::Close(None));
    paused::pass(Duration::from_secs(6)).await;
    stream.set(|s| s.interrupts = 1);
    assert!(matches!(
        ws.finish().await,
        Err(Error::Protocol(WsError::CloseTimeout))
    ));
    ws.finish().await.unwrap();
}
