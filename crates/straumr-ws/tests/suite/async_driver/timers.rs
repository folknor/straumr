use super::*;
use straumr_test_support::HandClock;

/// The end of the one sleep there is, as both halves share a timer.
#[track_caller]
fn alarm(clock: &HandClock) -> std::time::Instant {
    let ends = clock.pending();
    assert_eq!(ends.len(), 1, "{ends:?}");
    ends[0].on(straumr_base::time::Clock::base(clock)).unwrap()
}

/// No Tokio timer or runtime. The sender outlives the receiver's earlier
/// Ping timer, then both halves wait for one rounded close deadline.
#[test]
fn test_async_split_uses_one_injected_clock() {
    let origin = std::time::Instant::now() + Duration::from_secs(3600);
    let clock = HandClock::at(origin);
    let stream = Eager::default();
    stream.set(|s| s.stuck_write = true);
    let conn =
        straumr_ws::ConnectionOptions::new()
            .with_keepalive(Keepalive::new().with_ping_interval(
                straumr_ws::NonZeroDuration::new(Duration::from_secs(2)).unwrap(),
            ))
            .server();
    let (mut recv, mut send) =
        WebSocket::from_upgraded_with_clock(stream.clone(), &[], conn, clock.handle()).split();
    let reads = Arc::new(Count(AtomicUsize::new(0)));
    let writes = Arc::new(Count(AtomicUsize::new(0)));
    let reader = Waker::from(Arc::clone(&reads));
    let writer = Waker::from(Arc::clone(&writes));
    let mut rx = Context::from_waker(&reader);
    let mut tx = Context::from_waker(&writer);
    let mut receive = pin!(recv.recv());
    let mut close = pin!(send.close(CloseCode::NORMAL));
    assert!(receive.as_mut().poll(&mut rx).is_pending());
    clock.set(origin + Duration::from_micros(1500));
    assert!(close.as_mut().poll(&mut tx).is_pending());
    assert_eq!(reads.0.load(Ordering::SeqCst), 1);
    clock.set(origin + Duration::from_secs(2));
    assert_eq!(writes.0.load(Ordering::SeqCst), 1);
    assert!(close.as_mut().poll(&mut tx).is_pending());
    assert!(receive.as_mut().poll(&mut rx).is_pending());
    clock.set(origin + Duration::from_millis(5001));
    assert_eq!(writes.0.load(Ordering::SeqCst), 1);
    clock.set(origin + Duration::from_millis(5002));
    assert_eq!(writes.0.load(Ordering::SeqCst), 2);
    assert_eq!(reads.0.load(Ordering::SeqCst), 2);
    stream.0.lock().unwrap().stuck_write = false;
    assert!(matches!(
        close.as_mut().poll(&mut tx),
        Poll::Ready(Err(Error::Protocol(WsError::CloseTimeout)))
    ));
    assert!(matches!(
        receive.as_mut().poll(&mut rx),
        Poll::Ready(Some(Err(Error::Protocol(WsError::CloseTimeout))))
    ));
    assert!(stream.output().is_empty());
}

/// The clock is never asked for more than one wait ahead. The wakes in
/// between are nobody's deadline: the connection ends when the close timeout
/// does, and a cancelled close does not take the other half's timer with it.
#[test]
fn test_async_distant_deadline_is_waited_for_in_steps() {
    const DAY: Duration = straumr_base::time::MAX_WAIT;
    let origin = std::time::Instant::now();
    let clock = HandClock::at(origin);
    let stream = Eager::default();
    stream.set(|s| s.stuck_write = true);
    let conn = straumr_ws::ConnectionOptions::new()
        .with_keepalive(
            Keepalive::new()
                .with_ping_interval(
                    straumr_ws::NonZeroDuration::new(DAY * 2 + Duration::from_secs(60)).unwrap(),
                )
                .with_close_timeout(DAY * 3),
        )
        .server();
    let (mut recv, mut send) =
        WebSocket::from_upgraded_with_clock(stream.clone(), &[], conn, clock.handle()).split();
    let count = Arc::new(Count(AtomicUsize::new(0)));
    let wake = Waker::from(Arc::clone(&count));
    let mut cx = Context::from_waker(&wake);
    let sender = Waker::from(Arc::new(Count(AtomicUsize::new(0))));
    let mut receive = pin!(recv.recv());
    assert!(receive.as_mut().poll(&mut cx).is_pending());
    assert_eq!(alarm(&clock), origin + DAY);

    clock.set(origin + DAY);
    assert_eq!(count.0.load(Ordering::SeqCst), 1);
    assert!(receive.as_mut().poll(&mut cx).is_pending());
    assert_eq!(alarm(&clock), origin + DAY * 2);
    clock.set(origin + DAY * 2);
    assert!(receive.as_mut().poll(&mut cx).is_pending());
    let ping = origin + DAY * 2 + Duration::from_secs(60);
    assert_eq!(alarm(&clock), ping);
    {
        // The step of a half that then gives up is still the other's timer.
        let mut close = pin!(send.close(CloseCode::NORMAL));
        let mut tx = Context::from_waker(&sender);
        assert!(close.as_mut().poll(&mut tx).is_pending());
    }
    // The Close woke the receiver, which now waits for its end: begun at two
    // days, three days long. Only the receiver's own waker counts from here.
    assert!(receive.as_mut().poll(&mut cx).is_pending());
    let mut woken = count.0.load(Ordering::SeqCst);
    for at in [ping, ping + DAY, ping + DAY * 2] {
        assert_eq!(alarm(&clock), at);
        clock.set(at);
        woken += 1;
        assert_eq!(count.0.load(Ordering::SeqCst), woken);
        assert!(receive.as_mut().poll(&mut cx).is_pending());
    }
    let end = alarm(&clock);
    assert!(end >= origin + DAY * 5 && end <= origin + DAY * 5 + Duration::from_millis(1));
    clock.set(end);
    assert_eq!(count.0.load(Ordering::SeqCst), woken + 1);
    assert!(matches!(
        receive.as_mut().poll(&mut cx),
        Poll::Ready(Some(Err(Error::Protocol(WsError::CloseTimeout))))
    ));
}

/// A half that is gone, or whose call was cancelled, wants no more wakes: the
/// next poll of the other one lets its timer go.
#[test]
fn test_async_dropped_half_or_call_takes_its_timer_along() {
    for keep_half in [false, true] {
        let clock = HandClock::leaping();
        let stream = Eager::default();
        stream.set(|s| s.stuck_write = true);
        let huge = Duration::MAX - Duration::from_nanos(1);
        let conn = straumr_ws::ConnectionOptions::new()
            .with_keepalive(
                Keepalive::new()
                    .with_ping_interval(straumr_ws::NonZeroDuration::new(huge).unwrap()),
            )
            .server();
        let (mut recv, mut send) =
            WebSocket::from_upgraded_with_clock(stream.clone(), &[], conn, clock.handle()).split();
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let wake = Waker::from(Arc::clone(&count));
        let mut cx = Context::from_waker(&wake);
        // One poll takes only so many steps on such a clock, and asks for more.
        assert!(pin!(recv.recv()).poll(&mut cx).is_pending());
        let steps = clock.armed().len();
        assert!((2..1000).contains(&steps), "{steps}");
        assert_eq!(count.0.load(Ordering::SeqCst), 1);
        let kept = keep_half.then_some(recv);
        let mut flush = pin!(send.send("held"));
        assert!(flush.as_mut().poll(&mut cx).is_pending());
        assert_eq!(clock.armed().len(), steps);
        assert_eq!(count.0.load(Ordering::SeqCst), 1);
        drop(kept);
    }
}

/// The receiver takes over the shared timer for its earlier deadline and may
/// run out of budget at any point after. The sender still learns when its
/// close timeout ends: by a timer that is armed, or by a wake to arm one.
#[test]
fn test_async_a_used_up_timer_does_not_strand_the_other_half() {
    /// The idle timeout passes while its sleep is made. A later one pends.
    struct Passing {
        now: straumr_base::time::TimeSource<Mutex<std::time::Instant>>,
        idle: std::time::Instant,
        armed: Arc<()>,
    }
    // own clock: a sleep moves it up to one time and no further.
    impl Clock for Passing {
        fn base(&self) -> straumr_base::time::TimeBase {
            self.now.base()
        }
        fn now(&self) -> std::time::Instant {
            *self.now.lock().unwrap()
        }
        fn sleep_until(&self, at: std::time::Instant) -> Sleep {
            if at <= self.idle {
                *self.now.lock().unwrap() = at;
                return Box::pin(std::future::ready(()));
            }
            let armed = Arc::clone(&self.armed);
            Box::pin(poll_fn(move |_| {
                let _ = &armed;
                Poll::Pending
            }))
        }
    }
    for interrupts in 0..100 {
        let start = std::time::Instant::now();
        let idle = Duration::from_secs(2);
        let armed = Arc::new(());
        let clock = Passing {
            now: straumr_base::time::TimeSource::new(Mutex::new(start)),
            idle: start + idle,
            armed: Arc::clone(&armed),
        };
        let stream = Eager::default();
        stream.set(|s| {
            s.stuck_write = true;
            s.read_interrupts = interrupts;
        });
        let conn = straumr_ws::ConnectionOptions::new()
            .with_keepalive(Keepalive::new().with_idle_timeout(idle))
            .server();
        let (mut recv, mut send) = WebSocket::from_upgraded_with_clock(
            stream,
            &[],
            conn,
            straumr_base::Shared::new(Arc::new(clock)),
        )
        .split();
        let woken = Arc::new(Count(AtomicUsize::new(0)));
        let sender = Waker::from(Arc::clone(&woken));
        let mut close = pin!(send.close(CloseCode::NORMAL));
        let mut tx = Context::from_waker(&sender);
        assert!(close.as_mut().poll(&mut tx).is_pending());
        assert_eq!(Arc::strong_count(&armed), 3);
        drop(pin!(recv.recv()).poll(&mut Context::from_waker(Waker::noop())));
        assert!(
            Arc::strong_count(&armed) == 3 || woken.0.load(Ordering::SeqCst) > 0,
            "{interrupts}"
        );
    }
}

/// Each half on a runtime of its own, whose clocks are far apart: the shared
/// state knows only the one the connection was made with.
#[test]
fn test_async_halves_on_two_runtimes_have_one_time() {
    let runtime = |paused| {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(paused)
            .build()
            .unwrap()
    };
    let (one, two) = (runtime(false), runtime(true));
    two.block_on(tokio::time::advance(Duration::from_secs(3600)));
    let stream = Eager::default();
    stream.set(|s| s.stuck_write = true);
    let idle = Duration::from_secs(60);
    let conn = straumr_ws::ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_idle_timeout(idle))
        .server();
    let (mut recv, mut send) =
        one.block_on(async { WebSocket::from_upgraded(stream, &[], conn).unwrap().split() });
    let mut receive = pin!(recv.recv());
    let mut close = pin!(send.close(CloseCode::NORMAL));
    // Whose hour ahead would be past the close timeout of the first poll.
    for runtime in [&one, &two] {
        assert!(runtime.block_on(once(close.as_mut())).is_pending());
        assert!(runtime.block_on(once(receive.as_mut())).is_pending());
    }
}

#[test]
fn a_close_that_expires_while_arming_needs_no_timer_wake() {
    struct Slow(straumr_base::time::TimeSource<Mutex<std::time::Instant>>);
    // own clock: the time is over before the sleep says so.
    impl Clock for Slow {
        fn base(&self) -> straumr_base::time::TimeBase {
            self.0.base()
        }
        fn now(&self) -> std::time::Instant {
            *self.0.lock().unwrap()
        }
        fn sleep_until(&self, at: std::time::Instant) -> Sleep {
            *self.0.lock().unwrap() = at;
            Box::pin(std::future::pending())
        }
    }
    let stream = Eager::default();
    stream.set(|s| s.stuck_write = true);
    let clock = Arc::new(Slow(straumr_base::time::TimeSource::new(Mutex::new(
        std::time::Instant::now(),
    ))));
    let mut ws = WebSocket::from_upgraded_with_clock(
        stream,
        &[],
        Connection::server(),
        straumr_base::Shared::new(clock),
    );
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        pin!(ws.close(CloseCode::NORMAL)).poll(&mut cx),
        Poll::Ready(Err(Error::Protocol(WsError::CloseTimeout)))
    ));
}

#[test]
fn a_finite_close_timeout_stops_at_the_end_of_the_clock() {
    let last = straumr_base::time::Deadline::after(
        straumr_base::time::Reading::system(),
        Duration::MAX - Duration::from_nanos(1),
    )
    .expect("finite deadline")
    .on(straumr_base::time::TimeBase::System)
    .unwrap();
    let clock = HandClock::at(last - Duration::from_secs(1));
    let stream = Eager::default();
    stream.set(|s| s.stuck_write = true);
    let conn = straumr_ws::ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_close_timeout(Duration::from_secs(2)))
        .server();
    let mut ws = WebSocket::from_upgraded_with_clock(stream, &[], conn, clock.handle());
    let mut close = pin!(ws.close(CloseCode::NORMAL));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(close.as_mut().poll(&mut cx).is_pending());
    assert_eq!(alarm(&clock), last);
    clock.set(last);
    assert!(matches!(
        close.as_mut().poll(&mut cx),
        Poll::Ready(Err(Error::Protocol(WsError::CloseTimeout)))
    ));
}

/// The largest finite timers on Tokio's own clock.
#[tokio::test]
async fn test_async_huge_timers_neither_panic_nor_fire() {
    let huge = Duration::MAX - Duration::from_nanos(1);
    let conn = straumr_ws::ConnectionOptions::new()
        .with_keepalive(
            Keepalive::new()
                .with_ping_interval(straumr_ws::NonZeroDuration::new(huge).unwrap())
                .with_idle_timeout(huge)
                .with_close_timeout(huge)
                .with_message_timeout(huge),
        )
        .server();
    let stream = Eager::default();
    stream.set(|s| s.quiet = true);
    let mut ws = WebSocket::from_upgraded(stream, &[], conn).unwrap();
    assert!(once(pin!(ws.recv())).await.is_pending());
    assert!(ws.connection().next_deadline().is_some());
}

/// Frames that never complete a message keep the reader busy without an
/// event; the message still times out.
#[tokio::test(start_paused = true)]
async fn test_async_endless_empty_continuations_time_out() {
    let stream = Eager::default();
    stream.set(|s| {
        s.input = client_frame(0x1, false, b"part");
        s.write_at_most = 64;
        s.endless = client_frame(0x0, false, b"").repeat(10);
    });
    let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server()).unwrap();
    let start = Instant::now();
    let mut receive = pin!(ws.recv());
    let error = loop {
        if let Poll::Ready(m) = once(receive.as_mut()).await {
            break m.unwrap().unwrap_err();
        }
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(start.elapsed() < Duration::from_secs(90));
    };
    assert!(matches!(error, Error::Protocol(WsError::MessageTimeout)));
    assert_eq!(start.elapsed(), Duration::from_secs(60));
}

/// tokio makes a stream say "not now" when the task has used its share of the
/// turn. That is not a stream with nothing in it.
#[tokio::test(start_paused = true)]
async fn test_async_a_spent_task_is_not_an_idle_peer() {
    let (stream, mut peer) = duplex(4096);
    let conn = straumr_ws::ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_idle_timeout(Duration::from_secs(10)))
        .server();
    let mut ws = WebSocket::from_upgraded(stream, &[], conn).unwrap();
    paused::pass(Duration::from_secs(60)).await;
    peer.write_all(&client_frame(0x1, true, b"here"))
        .await
        .unwrap();
    let mut spent = false;
    let mut receive = pin!(ws.recv());
    let got = poll_fn(|cx| {
        if !spent {
            spent = true;
            // Uses up what the task may do in this poll.
            while pin!(tokio::task::consume_budget()).poll(cx).is_ready() {}
        }
        receive.as_mut().poll(cx)
    })
    .await;
    assert_eq!(got.unwrap().unwrap(), Message::text("here"));
}

/// A receive that was given up leaves its time behind: it passes once, and the
/// sender sleeps on to its own.
#[tokio::test(start_paused = true)]
async fn test_async_abandoned_receive_does_not_spin_the_sender() {
    let stream = Eager::default();
    stream.set(|s| s.stuck_write = true);
    let keepalive = Keepalive::new().with_idle_timeout(Duration::from_secs(2));
    let conn = straumr_ws::ConnectionOptions::new()
        .with_keepalive(keepalive)
        .server();
    let (mut recv, mut send) = WebSocket::from_upgraded(stream, &[], conn).unwrap().split();
    assert!(once(pin!(recv.recv())).await.is_pending());
    let start = Instant::now();
    assert!(matches!(
        send.close(CloseCode::NORMAL).await,
        Err(Error::Protocol(WsError::CloseTimeout))
    ));
    assert_eq!(start.elapsed(), Duration::from_secs(5));
}

/// Both halves wait on one timer: a sender with no deadline of its own leaves
/// the receiver's alone.
#[tokio::test(start_paused = true)]
async fn test_async_sender_keeps_the_receivers_timer() {
    let stream = Eager::default();
    stream.set(|s| s.stuck_write = true);
    let keepalive = Keepalive::new()
        .with_close_timeout(straumr_base::time::Timeout::Off)
        .with_idle_timeout(Duration::from_secs(10));
    let conn = straumr_ws::ConnectionOptions::new()
        .with_keepalive(keepalive)
        .server();
    let (mut recv, mut send) = WebSocket::from_upgraded(stream, &[], conn).unwrap().split();
    let mut close = pin!(send.close(CloseCode::NORMAL));
    assert!(once(close.as_mut()).await.is_pending());
    let count = Arc::new(Count(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&count));
    let mut receive = pin!(recv.recv());
    let mut cx = Context::from_waker(&waker);
    assert!(receive.as_mut().poll(&mut cx).is_pending());
    assert!(once(close.as_mut()).await.is_pending());
    paused::pass(Duration::from_secs(11)).await;
    assert_eq!(count.0.load(Ordering::SeqCst), 1, "the idle timer is gone");
}

#[tokio::test(start_paused = true)]
async fn test_async_keepalive_pings_then_gives_up() {
    let (stream, mut peer) = duplex(4096);
    let keepalive = Keepalive::new()
        .with_ping_interval(straumr_ws::NonZeroDuration::new(Duration::from_secs(30)).unwrap())
        .with_idle_timeout(Duration::from_secs(75));
    let conn = straumr_ws::ConnectionOptions::new()
        .with_keepalive(keepalive)
        .server();
    let mut ws = WebSocket::from_upgraded(stream, &[], conn).unwrap();
    let start = Instant::now();
    let watch = async {
        let mut ping = [0; 10];
        let _ = peer.read_exact(&mut ping).await.unwrap();
        assert_eq!((ping[0], ping[1]), (0x89, 8));
        assert_eq!(start.elapsed(), Duration::from_secs(30));
        // The answer starts the count again.
        peer.write_all(&client_frame(0xA, true, &ping[2..]))
            .await
            .unwrap();
        let _ = peer.read_exact(&mut ping).await.unwrap();
        assert_eq!(start.elapsed(), Duration::from_secs(60));
        let mut close = [0; 4];
        let _ = peer.read_exact(&mut close).await.unwrap();
        assert_eq!(close, [0x88, 2, 0x03, 0xE9]);
    };
    let gone = async {
        assert!(matches!(next(&mut ws).await, Message::Pong(_)));
        ws.recv().await
    };
    let (error, ()) = join_woken!(gone, watch);
    assert!(matches!(
        error,
        Some(Err(Error::Protocol(WsError::IdleTimeout)))
    ));
    assert_eq!(start.elapsed(), Duration::from_secs(30 + 75));
}

/// A peer that never finishes its message times out, whatever else it sends.
#[tokio::test(start_paused = true)]
async fn test_async_unfinished_message_times_out_under_a_ping_flood() {
    let (stream, mut peer) = duplex(4096);
    let (mut recv, mut send) = server(stream).split();
    peer.write_all(&client_frame(0x1, false, b"part"))
        .await
        .unwrap();
    let start = Instant::now();
    let flood = tokio::spawn(async move {
        loop {
            let both = [client_frame(0x9, true, b"p"), client_frame(0x0, false, b"")].concat();
            if peer.write_all(&both).await.is_err() {
                return;
            }
            let mut pongs = [0; 512];
            drop(paused::within(Duration::from_millis(1), peer.read(&mut pongs)).await);
            paused::pass(Duration::from_millis(250)).await;
        }
    });
    let error = loop {
        match recv.recv().await.unwrap() {
            Ok(Message::Ping(_)) => {}
            Ok(other) => panic!("{other:?}"),
            Err(e) => break e,
        }
        // Once the message is overdue nothing more is admitted, even while
        // the last Ping is still being delivered.
        if start.elapsed() >= Duration::from_secs(61) {
            assert!(matches!(send.feed("x").await, Err(Error::Closed)));
        }
    };
    assert!(matches!(error, Error::Protocol(WsError::MessageTimeout)));
    let took = start.elapsed().as_secs();
    assert!((60..=61).contains(&took), "{took} s");
    drop((recv, send));
    flood.await.unwrap();
}

/// Neither does a frame header, or a control frame, sent a byte at a time.
#[tokio::test(start_paused = true)]
async fn test_async_trickled_frames_time_out() {
    let ping = client_frame(0x9, true, &[0; 125]);
    let header = raw(0x82, true, &[0; 70_000]);
    for (wire, every) in [(&ping[..], 1), (&header[..14], 10)] {
        let (stream, mut peer) = duplex(4096);
        let conn = straumr_ws::ConnectionOptions::new()
            .with_keepalive(
                Keepalive::new()
                    .with_idle_timeout(Duration::from_secs(20))
                    .with_message_timeout(Duration::from_secs(60)),
            )
            .server();
        let mut ws = WebSocket::from_upgraded(stream, &[], conn).unwrap();
        let start = Instant::now();
        let trickle = async {
            for byte in wire {
                if peer.write_all(&[*byte]).await.is_err() {
                    return;
                }
                paused::pass(Duration::from_secs(every)).await;
            }
        };
        let (error, ()) = join_woken!(
            async {
                let e = ws.recv().await.unwrap().unwrap_err();
                let at = start.elapsed();
                drop(ws);
                (e, at)
            },
            trickle
        );
        assert!(
            matches!(error.0, Error::Protocol(WsError::MessageTimeout)),
            "{:?}",
            error.0
        );
        assert_eq!(error.1.as_secs(), 60);
    }
}

#[tokio::test(start_paused = true)]
async fn test_driver_clock_final_fragment_arrives_during_wait() {
    let (stream, mut peer) = duplex(4096);
    let (mut recv, mut send) = client(stream).split();
    peer.write_all(&server_frame(1, false, b"a")).await.unwrap();
    assert!(once(pin!(recv.recv())).await.is_pending());
    paused::pass(Duration::from_secs(61)).await;
    let rest = [
        server_frame(9, true, b"ping"),
        server_frame(0, true, b"b"),
        server_frame(1, false, b"later"),
    ]
    .concat();
    peer.write_all(&rest).await.unwrap();
    assert!(matches!(recv.recv().await, Some(Ok(Message::Ping(_)))));
    send.feed("still open").await.unwrap();
    assert_eq!(recv.recv().await.unwrap().unwrap(), Message::text("ab"));
    assert!(matches!(
        recv.recv().await,
        Some(Err(Error::Protocol(WsError::MessageTimeout)))
    ));
}

/// A pipe that is full from the start. What the peer reads makes room.
async fn full() -> (DuplexStream, DuplexStream) {
    use tokio::io::AsyncWriteExt;
    let (mut near, far) = tokio::io::duplex(8);
    near.write_all(&[0; 8]).await.unwrap();
    (near, far)
}

fn is_write_timeout<T>(result: &Result<T, Error>) -> bool {
    matches!(result, Err(Error::Protocol(WsError::WriteTimeout)))
}

const WRITE: Duration = Duration::from_secs(10);

/// The peer reads nothing. The time counts from the last byte it took.
#[tokio::test(start_paused = true)]
async fn test_async_write_timeout_ends_a_send() {
    use tokio::io::AsyncReadExt;
    let (near, mut far) = full().await;
    let conn = straumr_ws::ConnectionOptions::new()
        .with_write_timeout(WRITE)
        .server();
    let mut ws = WebSocket::from_upgraded(near, &[], conn).unwrap();
    let begun = tokio::time::Instant::now();
    let (sent, _far) = join_woken!(ws.send("0123456789"), async {
        paused::pass(WRITE / 2).await;
        far.read_exact(&mut [0; 4]).await.unwrap();
        far
    });
    assert!(is_write_timeout(&sent), "{sent:?}");
    let took = begun.elapsed();
    assert!(took >= WRITE * 3 / 2 && took < WRITE * 2, "{took:?}");
    assert!(is_write_timeout(&ws.send("x").await));
    assert!(is_write_timeout(&ws.recv().await.unwrap()));
    assert!(ws.recv().await.is_none());
}

/// A send that is given up and made again does not start the time over, and one that
/// nobody has made for long loses no peer that has room by then.
#[tokio::test(start_paused = true)]
async fn test_async_write_timeout_survives_cancellation() {
    use tokio::io::AsyncReadExt;
    let conn = || {
        straumr_ws::ConnectionOptions::new()
            .with_write_timeout(WRITE)
            .server()
    };
    let (near, _far) = full().await;
    let mut ws = WebSocket::from_upgraded(near, &[], conn()).unwrap();
    ws.feed("0123456789").await.unwrap();
    let begun = tokio::time::Instant::now();
    // None of them ends together with the time to write.
    let limit = WRITE * 3 / 10;
    let end = loop {
        if let Ok(end) = paused::within(limit, ws.flush()).await {
            break end;
        }
    };
    assert!(is_write_timeout(&end), "{end:?}");
    // In the one that was waiting then, and not found by the next.
    let took = begun.elapsed();
    assert!(took >= WRITE && took < WRITE * 11 / 10, "{took:?}");

    let (near, mut far) = full().await;
    let mut ws = WebSocket::from_upgraded(near, &[], conn()).unwrap();
    ws.feed("0123").await.unwrap();
    assert!(once(pin!(ws.flush())).await.is_pending());
    paused::pass(WRITE * 3).await;
    far.read_exact(&mut [0; 8]).await.unwrap();
    ws.flush().await.unwrap();
}

/// It covers the Pong that a receive writes, and both halves hear of it.
#[tokio::test(start_paused = true)]
async fn test_async_write_timeout_covers_what_a_receive_writes() {
    use tokio::io::AsyncWriteExt;
    let (near, mut far) = full().await;
    let conn = straumr_ws::ConnectionOptions::new()
        .with_write_timeout(WRITE)
        .server();
    let (mut recv, mut send) = WebSocket::from_upgraded(near, &[], conn).unwrap().split();
    far.write_all(&client_frame(9, true, b"")).await.unwrap();
    let begun = tokio::time::Instant::now();
    let receiver = async {
        assert!(matches!(recv.recv().await, Some(Ok(Message::Ping(_)))));
        recv.recv().await
    };
    let (end, sent) = join_woken!(receiver, send.send("behind it"));
    assert!(is_write_timeout(&end.unwrap()) && is_write_timeout(&sent));
    assert!(begun.elapsed() >= WRITE && begun.elapsed() < WRITE * 5 / 4);
}

/// A receiver that waits without any timer gets one, from either half, and it counts from
/// then on.
#[tokio::test(start_paused = true)]
async fn test_async_keepalive_can_be_changed_while_a_receive_waits() {
    let second = Duration::from_secs(1);
    let idle = |n: u32| Keepalive::new().with_idle_timeout(second * n);
    let ends_at = |begun: tokio::time::Instant, seconds: u32| {
        let took = begun.elapsed();
        assert!(
            took >= second * seconds && took < second * (seconds + 1),
            "{took:?}"
        );
    };
    let (near, _far) = tokio::io::duplex(64);
    let (mut recv, mut send) = WebSocket::from_upgraded(near, &[], Connection::server())
        .unwrap()
        .split();
    let begun = tokio::time::Instant::now();
    let setter = async {
        paused::pass(second * 100).await;
        send.set_keepalive(idle(50));
        // And with a later one armed, then an earlier one.
        paused::pass(second * 20).await;
        send.set_keepalive(idle(60));
        paused::pass(second * 10).await;
        send.set_keepalive(idle(5));
    };
    let (end, ()) = join_woken!(recv.recv(), setter);
    assert!(matches!(
        end,
        Some(Err(Error::Protocol(WsError::IdleTimeout)))
    ));
    ends_at(begun, 135);

    // Before the split, and by the receiving half, with a Ping.
    let (near, mut far) = tokio::io::duplex(64);
    let mut ws = WebSocket::from_upgraded(near, &[], Connection::server()).unwrap();
    ws.set_keepalive(idle(50));
    let (mut recv, _send) = ws.split();
    paused::pass(second * 100).await;
    let interval = straumr_ws::NonZeroDuration::new(second * 5).unwrap();
    recv.set_keepalive(idle(8).with_ping_interval(interval));
    let begun = tokio::time::Instant::now();
    assert!(matches!(
        recv.recv().await,
        Some(Err(Error::Protocol(WsError::IdleTimeout)))
    ));
    ends_at(begun, 8);
    let mut ping = [0; 2];
    tokio::io::AsyncReadExt::read_exact(&mut far, &mut ping)
        .await
        .unwrap();
    assert_eq!(ping, [0x89, 8]);
}

/// The time moves on without a word to the sleeps, so only the sender can tell the receiver.
#[test]
fn test_async_sender_that_runs_out_of_time_wakes_the_receiver() {
    use straumr_ws::State;
    let second = Duration::from_secs(1);
    let split = |stuck: fn(&mut EagerState), conn: Connection| {
        let clock = HandClock::new();
        let stream = Eager::default();
        stream.set(stuck);
        let halves = WebSocket::from_upgraded_with_clock(stream, &[], conn, clock.handle()).split();
        (halves, clock)
    };
    let wakes = Arc::new(Count(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&wakes));
    let mut cx = Context::from_waker(&waker);
    let mut idle = Context::from_waker(Waker::noop());

    let conn = straumr_ws::ConnectionOptions::new()
        .with_write_timeout(second)
        .server();
    let ((mut recv, mut send), clock) = split(|s| s.stuck_write = true, conn);
    assert!(pin!(recv.recv()).poll(&mut cx).is_pending());
    {
        let mut sending = pin!(send.send("x"));
        assert!(sending.as_mut().poll(&mut idle).is_pending());
        assert_eq!(wakes.0.load(Ordering::SeqCst), 0);
        clock.slip(second);
        assert!(matches!(
            sending.as_mut().poll(&mut idle),
            Poll::Ready(Err(Error::Protocol(WsError::WriteTimeout)))
        ));
    }
    assert_eq!(wakes.0.swap(0, Ordering::SeqCst), 1);
    assert_eq!(recv.state(), State::Open);

    // The echo of the peer's Close is out, and the flush behind it finds no room. Nothing
    // is tried any more once the time to close is over, and the state was the last before.
    let conn = straumr_ws::ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_close_timeout(second))
        .server();
    let stuck: fn(&mut EagerState) = |s| {
        (s.quiet, s.stuck_flush) = (true, true);
        s.write_at_most = 100;
        s.input = client_frame(0x8, true, b"");
    };
    let ((mut recv, mut send), clock) = split(stuck, conn);
    assert!(pin!(recv.recv()).poll(&mut cx).is_pending());
    assert_eq!(recv.state(), State::Closed);
    clock.slip(second);
    assert!(matches!(
        pin!(send.flush()).poll(&mut idle),
        Poll::Ready(Err(Error::Protocol(WsError::CloseTimeout)))
    ));
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
    assert_eq!(recv.state(), State::Closed);
    assert!(matches!(
        pin!(recv.recv()).poll(&mut cx),
        Poll::Ready(Some(Ok(Message::Close(None))))
    ));
    assert!(matches!(
        pin!(recv.recv()).poll(&mut cx),
        Poll::Ready(Some(Err(Error::Protocol(WsError::CloseTimeout))))
    ));
}

#[test]
fn test_async_reserved_close_starts_when_the_engine_accepts_it() {
    let origin = std::time::Instant::now();
    let clock = HandClock::at(origin);
    let stream = Eager::default();
    let conn = straumr_ws::ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_close_timeout(Duration::from_secs(1)))
        .server();
    let (mut recv, mut send) =
        WebSocket::from_upgraded_with_clock(stream.clone(), &[], conn, clock.handle()).split();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        send.poll_ready_unpin(&mut cx),
        Poll::Ready(Ok(()))
    ));
    let during = Arc::clone(&clock);
    stream.set(|s| {
        s.on_read = Some(Box::new(move || {
            send.start_send_unpin(normal()).unwrap();
            during.set(origin + Duration::from_secs(10));
            send.set_keepalive(Keepalive::new().with_close_timeout(Duration::from_secs(3)));
        }));
    });
    assert!(pin!(recv.recv()).poll(&mut cx).is_pending());
    assert_eq!(recv.state(), straumr_ws::State::Closing);
    assert!(pin!(recv.recv()).poll(&mut cx).is_pending());
    assert_eq!(alarm(&clock), origin + Duration::from_secs(13));
    clock.set(origin + Duration::from_secs(13));
    assert!(matches!(
        pin!(recv.recv()).poll(&mut cx),
        Poll::Ready(Some(Err(Error::Protocol(WsError::CloseTimeout))))
    ));
}

#[test]
fn changing_keepalive_between_milliseconds_preserves_the_whole_wait() {
    let origin = std::time::Instant::now();
    let clock = HandClock::at(origin);
    let mut ws = WebSocket::from_upgraded_with_clock(
        Eager::default(),
        &[],
        Connection::server(),
        clock.handle(),
    );
    let rules = Keepalive::new().with_idle_timeout(Duration::from_millis(10));
    clock.set(origin + Duration::from_micros(1900));
    ws.set_keepalive(rules);
    assert_eq!(
        ws.connection().next_deadline(),
        Some(straumr_ws::Moment::since_origin(Duration::from_micros(
            11900
        )))
    );
    let (mut recv, mut send) = ws.split();
    clock.set(origin + Duration::from_micros(2900));
    send.set_keepalive(rules);
    let mut cx = Context::from_waker(Waker::noop());
    let mut receive = pin!(recv.recv());
    assert!(receive.as_mut().poll(&mut cx).is_pending());
    assert_eq!(alarm(&clock), origin + Duration::from_micros(12900));
}
