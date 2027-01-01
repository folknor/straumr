use super::*;

/// Both ends write more than the pipe holds, and receive at the same time.
// Paused time goes on only when every task waits, so none is cut short.
#[tokio::test(start_paused = true)]
async fn test_async_split_both_ways_through_a_small_pipe() {
    async fn run(
        mut recv: RecvHalf<DuplexStream>,
        mut send: SendHalf<DuplexStream>,
    ) -> Vec<Message> {
        let sender = tokio::spawn(async move {
            for i in 0..100usize {
                send.send(Message::Ping(
                    ControlPayload::new(&[u8::try_from(i).unwrap()]).unwrap(),
                ))
                .await
                .unwrap();
                send.send("x".repeat(i * 37)).await.unwrap();
            }
            send
        });
        let mut got = Vec::new();
        while got.len() < 100 {
            let message = recv.recv().await.unwrap().unwrap();
            if message.is_data() {
                got.push(message);
            }
        }
        drop(sender.await.unwrap());
        // Keep answering until the other end has all of it too.
        drop(paused::within(Duration::from_millis(50), recv.recv()).await);
        got
    }
    let (a, b) = duplex(7);
    let (ar, aw) = client(a).split();
    let (br, bw) = server(b).split();
    let both = async { join_woken!(run(ar, aw), run(br, bw)) };
    let (a, b) = paused::within(Duration::from_secs(10), both)
        .await
        .expect("a wakeup was lost");
    for got in [a, b] {
        for (i, m) in got.iter().enumerate() {
            assert_eq!(m.as_text().unwrap().len(), i * 37);
        }
    }
}

/// The waker trap: the sending half waits for room, then the receiving half
/// polls the stream's write side for a Pong. A stream keeps the last waker
/// only, so the sender must be woken through it.
#[tokio::test(start_paused = true)]
async fn test_async_reader_writing_a_pong_does_not_strand_the_sender() {
    let (stream, mut peer) = duplex(64);
    let (mut recv, mut send) = server(stream).split();
    let sender = tokio::spawn(async move { send.send("x".repeat(100_000)).await });
    paused::settle().await;
    // The sender is parked on a full pipe. Now the reader takes over the
    // stream's write waker.
    peer.write_all(&client_frame(0x9, true, b"p"))
        .await
        .unwrap();
    let reader = tokio::spawn(async move {
        assert_eq!(
            recv.recv().await.unwrap().unwrap(),
            Message::Ping(ControlPayload::new(b"p").unwrap())
        );
        // Dropped while the sender still waits.
        drop(recv);
    });
    paused::settle().await;
    let mut all = vec![0; 100_000 + 10 + 3];
    paused::within(Duration::from_secs(5), peer.read_exact(&mut all))
        .await
        .expect("the sender sleeps on a writable stream")
        .unwrap();
    assert_eq!(&all[100_010..], [0x8A, 1, b'p']);
    reader.await.unwrap();
    sender.await.unwrap().unwrap();
}

/// A waker that polls the other half on the spot, as an executor that runs
/// woken tasks inline does.
struct Inline {
    half: Mutex<Option<RecvHalf<Eager>>>,
    polls: AtomicUsize,
}

impl Wake for Inline {
    fn wake(self: Arc<Self>) {
        let _ = self.polls.fetch_add(1, Ordering::SeqCst);
        // Taken out, so that a wake from within this poll does not come here
        // again.
        let half = self.half.lock().unwrap().take();
        if let Some(mut half) = half {
            let mut cx = Context::from_waker(Waker::noop());
            drop(pin!(half.recv()).poll(&mut cx));
            *self.half.lock().unwrap() = Some(half);
        }
    }
}

#[test]
fn test_async_waker_that_polls_inline_does_not_deadlock() {
    let stream = Eager::default();
    stream.set(|s| s.write_at_most = 3);
    let io = stream.clone();
    let polls = watched(patience(), move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let ws = WebSocket::from_upgraded(io, &[], Connection::server()).unwrap();
            let (recv, mut send) = ws.split();
            let inline = Arc::new(Inline {
                half: Mutex::new(Some(recv)),
                polls: AtomicUsize::new(0),
            });
            let waker = Waker::from(Arc::clone(&inline));
            // The receiving half registers the inline waker.
            let mut half = inline.half.lock().unwrap().take().unwrap();
            let mut cx = Context::from_waker(&waker);
            assert!(pin!(half.recv()).poll(&mut cx).is_pending());
            *inline.half.lock().unwrap() = Some(half);
            // Every write wakes it from inside the poll.
            send.send("hello").await.unwrap();
            inline.polls.load(Ordering::SeqCst)
        })
    });
    assert!(polls > 0);
    assert_eq!(stream.output(), server_frame(0x1, true, b"hello"));
}

/// A sender that drains a held echo must wake the receiver to shut
/// down and deliver the Close, even on a transport with no write wake.
#[tokio::test(start_paused = true)]
async fn test_async_sender_finishes_the_receivers_echo() {
    let stream = Eager::default();
    stream.set(|s| {
        s.quiet = true;
        s.stuck_flush = true;
        s.input = client_frame(0x8, true, b"");
    });
    let (mut recv, mut send) = WebSocket::from_upgraded(stream.clone(), &[], Connection::server())
        .unwrap()
        .split();
    let count = Arc::new(Count(AtomicUsize::new(0)));
    let wake = Waker::from(Arc::clone(&count));
    let mut cx = Context::from_waker(&wake);
    let mut receive = pin!(recv.recv());
    assert!(receive.as_mut().poll(&mut cx).is_pending());
    assert_eq!(count.0.load(Ordering::SeqCst), 0);
    stream.0.lock().unwrap().stuck_flush = false;
    send.flush().await.unwrap();
    assert_eq!(count.0.load(Ordering::SeqCst), 1);
    assert_eq!(stream.0.lock().unwrap().shutdowns, 0);
    assert!(matches!(
        receive.as_mut().poll(&mut cx),
        Poll::Ready(Some(Ok(Message::Close(None))))
    ));
    assert_eq!(stream.0.lock().unwrap().shutdowns, 1);
    assert_eq!(stream.output(), [0x88, 0]);
}

/// What one half does that the other waits for, when the stream has no wake
/// to give: the receiving half makes room, or ends the connection.
#[tokio::test]
async fn test_async_halves_tell_each_other() {
    for close in [false, true] {
        let stream = Eager::default();
        stream.set(|s| s.stuck_write = true);
        let ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server()).unwrap();
        let (mut recv, mut send) = ws.split();
        send.feed(vec![0u8; 70_000]).await.unwrap();
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&count));
        let mut feed = pin!(send.feed("next"));
        assert!(
            feed.as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        {
            // Changed behind the wakers' back.
            let mut s = stream.0.lock().unwrap();
            s.waker = None;
            if close {
                s.input = client_frame(0x8, true, b"");
            } else {
                s.stuck_write = false;
                s.write_at_most = 1 << 20;
            }
        }
        assert!(once(pin!(recv.recv())).await.is_pending());
        assert!(count.0.load(Ordering::SeqCst) > 0, "close: {close}");
        let fed = once(feed.as_mut()).await;
        if close {
            assert!(matches!(fed, Poll::Ready(Err(Error::Closed))));
        } else {
            assert!(matches!(fed, Poll::Ready(Ok(()))));
        }
    }
}

/// A wake given before the read of the same poll is not lost to it.
#[tokio::test]
async fn test_async_wake_before_the_read_survives_it() {
    let stream = Eager::default();
    stream.set(|s| s.yielding_writes = true);
    let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server()).unwrap();
    ws.feed("x").await.unwrap();
    let count = Arc::new(Count(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&count));
    let mut receive = pin!(ws.recv());
    assert!(
        receive
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    assert_eq!(count.0.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn test_async_split_observes_an_unfinished_flood_and_reunites() {
    let stream = Eager::default();
    let mut bytes = client_frame(0x9, true, b"");
    bytes.extend(client_frame(1, false, b""));
    for _ in 0..50 {
        bytes.extend(client_frame(0, false, b""));
    }
    stream.set(|s| s.input = bytes);
    let limits = Limits::new().with_max_output(200);
    let conn = straumr_ws::ConnectionOptions::new()
        .with_limits(limits)
        .with_keepalive(Keepalive::new().with_message_timeout(straumr_base::time::Timeout::Off))
        .server();
    let (mut recv, send) = WebSocket::from_upgraded(stream.clone(), &[], conn)
        .unwrap()
        .split();
    assert!(matches!(recv.recv().await, Some(Ok(Message::Ping(_)))));
    assert!(once(pin!(recv.recv())).await.is_pending());
    assert_eq!(send.stats().data_frames_in(), 51);
    assert_eq!(send.stats().pings_in, 1);
    assert_eq!(send.stats().messages_in, 0);
    assert_eq!(send.stats(), recv.stats());
    assert_eq!(send.state(), recv.state());
    assert_eq!(*recv.limits(), limits);
    assert_eq!(recv.limits(), send.limits());

    let (second, wrong_send) =
        WebSocket::from_upgraded(Eager::default(), &[], Connection::server())
            .unwrap()
            .split();
    let (recv, wrong_send) = recv.reunite(wrong_send).unwrap_err();
    second.reunite(wrong_send).unwrap();
    let mut ws = recv.reunite(send).unwrap();
    ws.get_ref()
        .set(|s| s.input = client_frame(0, true, b"end"));
    assert_eq!(next(&mut ws).await, Message::text("end"));
    assert_eq!(ws.connection().stats().data_frames_in(), 52);
}

#[tokio::test(start_paused = true)]
async fn test_async_a_contender_is_not_a_transport_wake() {
    for change in [false, true] {
        let stream = Eager::default();
        let conn = straumr_ws::ConnectionOptions::new()
            .with_keepalive(Keepalive::new().with_idle_timeout(Duration::from_secs(1)))
            .server();
        let (mut recv, mut send) = WebSocket::from_upgraded(stream.clone(), &[], conn)
            .unwrap()
            .split();
        assert!(once(pin!(recv.recv())).await.is_pending());
        paused::pass(Duration::from_secs(2)).await;
        let wakes = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wakes));
        let back = Arc::new(Mutex::new(None));
        let holder = Arc::clone(&back);
        stream.set(|s| {
            s.on_read = Some(Box::new(move || {
                if change {
                    send.set_keepalive(Keepalive::new());
                }
                assert!(
                    pin!(send.flush())
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending()
                );
                *holder.lock().unwrap() = Some(send);
            }));
        });
        let result = once(pin!(recv.recv())).await;
        assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
        if change {
            assert!(result.is_pending());
            assert_eq!(recv.state(), straumr_ws::State::Open);
        } else {
            assert!(matches!(
                result,
                Poll::Ready(Some(Err(Error::Protocol(WsError::IdleTimeout))))
            ));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn test_async_sink_contends_with_receive() {
    for peer_close in [false, true] {
        let stream = Eager::default();
        let conn = straumr_ws::ConnectionOptions::new()
            .with_limits(Limits::new().with_max_output(4))
            .server();
        let (mut recv, mut send) = WebSocket::from_upgraded(stream.clone(), &[], conn)
            .unwrap()
            .split();
        poll_fn(|cx| send.poll_ready_unpin(cx)).await.unwrap();
        let back = Arc::new(Mutex::new(None));
        let holder = Arc::clone(&back);
        let wakes = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wakes));
        stream.set(|s| {
            if peer_close {
                s.input = client_frame(8, true, &close_payload(1000, ""));
            }
            s.on_read = Some(Box::new(move || {
                assert!(matches!(
                    send.start_send_unpin(Message::text("abc")),
                    Err(Error::Send(straumr_ws::SendRefusal::TooLarge { .. }))
                ));
                send.start_send_unpin(Message::text("ab")).unwrap();
                assert!(matches!(
                    send.start_send_unpin(Message::text("cd")),
                    Err(Error::Send(straumr_ws::SendRefusal::Busy))
                ));
                assert!(
                    pin!(send.flush())
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending()
                );
                *holder.lock().unwrap() = Some(send);
            }));
        });
        let reader = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&reader));
        let result = pin!(recv.recv()).poll(&mut Context::from_waker(&waker));
        let mut send = back.lock().unwrap().take().unwrap();
        assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
        if peer_close {
            assert!(matches!(result, Poll::Ready(Some(Ok(Message::Close(_))))));
            let mut ws = recv.reunite(send).unwrap();
            assert!(matches!(ws.flush().await, Err(Error::Closed)));
            assert_eq!(ws.connection().stats().messages_out, 0);
        } else {
            assert!(result.is_pending());
            assert_eq!(reader.0.load(Ordering::SeqCst), 1);
            assert_eq!(send.stats().messages_out, 1);
            send.flush().await.unwrap();
            assert_eq!(stream.output(), b"\x81\x02ab");
        }
    }
}

/// The receiver waits for input alone, and no wake comes from the stream or a timer.
#[tokio::test]
async fn test_async_failed_sender_wakes_a_quiet_receiver() {
    type Fails = fn(&mut EagerState);
    let ways: [(&str, Fails); 3] = [
        ("write", |s| s.fail_write = true),
        ("zero", |s| s.zero_write = true),
        ("flush", |s| {
            (s.write_at_most, s.quiet, s.fail_flush) = (100, true, true);
        }),
    ];
    for (way, fails) in ways {
        let stream = Eager::default();
        stream.set(fails);
        let (mut recv, mut send) = WebSocket::from_upgraded(stream, &[], Connection::server())
            .unwrap()
            .split();
        let wakes = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wakes));
        let mut receive = pin!(recv.recv());
        let mut cx = Context::from_waker(&waker);
        assert!(receive.as_mut().poll(&mut cx).is_pending(), "{way}");
        assert!(matches!(send.send("x").await, Err(Error::Io(_))), "{way}");
        assert_eq!(wakes.0.load(Ordering::SeqCst), 1, "{way}");
        assert!(matches!(receive.await, Some(Err(Error::Io(_)))), "{way}");
    }
}
