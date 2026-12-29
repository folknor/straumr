use super::*;

/// A clock that stands still until it breaks, and then panics whenever it is asked.
/// Its sleeps never end, and may panic when they are dropped.
#[derive(Clone)]
struct Brittle {
    now: std::time::Instant,
    broken: Arc<AtomicBool>,
    sleeps_break: bool,
}

impl Brittle {
    fn new(sleeps_break: bool) -> Self {
        Self {
            now: std::time::Instant::now(),
            broken: Arc::default(),
            sleeps_break,
        }
    }

    fn split(&self, stream: &Eager, conn: Connection) -> (RecvHalf<Eager>, SendHalf<Eager>) {
        let clock = Arc::new(self.clone());
        WebSocket::from_upgraded_with_clock(stream.clone(), &[], conn, clock).split()
    }
}

// own clock: a sleep of it can panic when it is dropped.
impl Clock for Brittle {
    fn now(&self) -> std::time::Instant {
        if self.broken.load(Ordering::SeqCst) {
            panic_any("the clock");
        }
        self.now
    }

    fn sleep_until(&self, _: std::time::Instant) -> Sleep {
        struct Bomb(bool);
        impl Drop for Bomb {
            fn drop(&mut self) {
                if self.0 && !std::thread::panicking() {
                    panic_any("the sleep");
                }
            }
        }
        let bomb = Bomb(self.sleeps_break);
        Box::pin(poll_fn(move |_| {
            let _held = &bomb;
            Poll::Pending
        }))
    }
}

/// What a poll panics with.
fn panic_of<T>(poll: impl FnOnce() -> Poll<T>) -> &'static str {
    let panic = catch_unwind(AssertUnwindSafe(poll))
        .err()
        .expect("no panic");
    panic.downcast_ref().copied().expect("another panic")
}

#[track_caller]
fn assert_io<T: std::fmt::Debug>(polled: Poll<Result<T, Error>>) {
    match polled {
        Poll::Ready(Err(Error::Io(e))) => {
            assert_eq!(e.kind(), io::ErrorKind::Other);
            assert!(e.get_ref().unwrap().is::<straumr_ws::DriverAborted>());
        }
        other => panic!("{other:?}"),
    }
}

/// The half that waits in another task hears of it, and neither the stream nor the
/// clock is asked for anything again.
#[test]
fn test_async_a_panic_in_one_half_ends_the_wait_of_the_other() {
    for culprit in ["the stream", "the clock"] {
        let stream = Eager::default();
        let clock = Brittle::new(false);
        let (mut recv, mut send) = clock.split(&stream, Connection::server());
        let woken = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&woken));
        let mut cx = Context::from_waker(Waker::noop());
        stream.set(|s| s.panicking_writes = culprit == "the stream");
        assert!(
            pin!(recv.recv())
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        clock.broken.store(culprit == "the clock", Ordering::SeqCst);
        let sent = panic_of(|| pin!(send.send("x")).poll(&mut cx));
        assert_eq!(sent, culprit);
        assert_eq!(woken.0.load(Ordering::SeqCst), 1);

        // A crash is not taken for an end.
        let told = pin!(recv.recv()).poll(&mut cx);
        assert_io(told.map(|told| told.expect("the failure comes first")));
        assert!(matches!(pin!(recv.recv()).poll(&mut cx), Poll::Ready(None)));
        assert_io(pin!(send.send("y")).poll(&mut cx));
        assert_io(pin!(send.close(CloseCode::NORMAL, "")).poll(&mut cx));
        assert_io(Poll::Ready(send.start_send_unpin(Message::text("z"))));
        assert!(matches!(
            pin!(recv.finish()).poll(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(stream.0.lock().unwrap().shutdowns, 0);
    }
}

/// The closing handshake is done, and only the end of the stream is waited for. A
/// server has shut its side down by then.
#[test]
fn test_async_a_panic_fails_a_finish_that_waits() {
    let payload = close_payload(1000, "");
    let client = Connection::try_client().unwrap();
    cut_finish_short(client, server_frame(0x8, true, &payload), 0);
    cut_finish_short(Connection::server(), client_frame(0x8, true, &payload), 1);
}

fn cut_finish_short(conn: Connection, close: Vec<u8>, shutdowns: usize) {
    let stream = Eager::default();
    stream.set(|s| {
        s.write_at_most = usize::MAX;
        s.input = close;
    });
    let clock = Brittle::new(false);
    let (mut recv, mut send) = clock.split(&stream, conn);
    let woken = Arc::new(Count(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&woken));
    let mut cx = Context::from_waker(Waker::noop());
    let Poll::Ready(Some(Ok(close))) = pin!(recv.recv()).poll(&mut cx) else {
        panic!("no Close");
    };
    assert_eq!(close, normal());
    {
        let mut finish = pin!(recv.finish());
        let polled = finish.as_mut().poll(&mut Context::from_waker(&waker));
        assert!(polled.is_pending());
        clock.broken.store(true, Ordering::SeqCst);
        let flushed = panic_of(|| pin!(send.flush()).poll(&mut cx));
        assert_eq!(flushed, "the clock");
        assert_eq!(woken.0.load(Ordering::SeqCst), 1);
        assert_io(finish.poll(&mut cx));
    }
    // What was received stays so, and the failure is told once.
    assert!(matches!(pin!(recv.recv()).poll(&mut cx), Poll::Ready(None)));
    assert!(matches!(
        pin!(recv.finish()).poll(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(stream.0.lock().unwrap().shutdowns, shutdowns);
}

/// A shutdown is waited for, after a failure that was told: of a read, or of a write that
/// brought nothing out.
#[test]
fn test_async_a_panic_fails_a_finish_that_shuts_down_after_a_failure() {
    let mut cx = Context::from_waker(Waker::noop());
    let kind = |polled: Poll<Result<(), Error>>| match polled {
        Poll::Ready(Err(Error::Io(e))) => e.kind(),
        other => panic!("{other:?}"),
    };
    for before in ["read", "write"] {
        let stream = Eager::default();
        let clock = Brittle::new(false);
        let (mut recv, mut send) = clock.split(&stream, Connection::server());
        stream.set(|s| {
            if before == "read" {
                s.fail_read = true;
            } else {
                s.fail_write = true;
                s.eof = true;
            }
        });
        if before == "write" {
            let sent = pin!(send.send("x")).poll(&mut cx);
            assert_eq!(kind(sent), io::ErrorKind::BrokenPipe);
        }
        let told = pin!(recv.recv()).poll(&mut cx);
        let told = kind(told.map(|told| told.expect("the failure").map(drop)));
        assert_ne!(told, io::ErrorKind::Other, "{before}");
        stream.set(|s| s.stuck_shutdown = true);
        {
            let mut finish = pin!(recv.finish());
            assert!(finish.as_mut().poll(&mut cx).is_pending(), "{before}");
            clock.broken.store(true, Ordering::SeqCst);
            let flushed = panic_of(|| pin!(send.flush()).poll(&mut cx));
            assert_eq!(flushed, "the clock");
            assert_eq!(kind(finish.poll(&mut cx)), io::ErrorKind::Other);
        }
        assert!(matches!(
            pin!(recv.finish()).poll(&mut cx),
            Poll::Ready(Ok(()))
        ));
    }
}

/// Once `finish` has said that all is over, nothing is left that could fail. Nor is there
/// once it has told why the stream could not be ended, or what the peer did wrong.
#[test]
fn test_async_a_panic_after_the_end_fails_no_finish() {
    for before in ["nothing", "shutdown", "violation"] {
        let stream = Eager::default();
        stream.set(|s| {
            s.write_at_most = usize::MAX;
            s.input = if before == "violation" {
                server_frame(0x1, true, b"no")
            } else {
                client_frame(0x8, true, &close_payload(1000, ""))
            };
            s.eof = true;
            s.fail_shutdown = (before == "shutdown").then_some(io::ErrorKind::ConnectionAborted);
        });
        let clock = Brittle::new(false);
        let (mut recv, mut send) = clock.split(&stream, Connection::server());
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(told) = pin!(recv.finish()).poll(&mut cx) else {
            panic!("{before}: it waits");
        };
        assert_eq!(told.is_ok(), before == "nothing", "{told:?}");
        clock.broken.store(true, Ordering::SeqCst);
        let flushed = panic_of(|| pin!(send.flush()).poll(&mut cx));
        assert_eq!(flushed, "the clock");
        assert!(matches!(
            pin!(recv.finish()).poll(&mut cx),
            Poll::Ready(Ok(()))
        ));
    }
}

/// What the receiver holds back until its Close is written: the peer's Close, which
/// the failure follows, or an error, which stands for it.
#[test]
fn test_async_a_panic_leaves_what_is_held_for_the_receiver() {
    for violation in [false, true] {
        let stream = Eager::default();
        stream.set(|s| {
            s.stuck_write = true;
            s.input = if violation {
                // The peer has to mask what it sends.
                server_frame(0x1, true, b"x")
            } else {
                client_frame(0x8, true, &close_payload(1000, ""))
            };
        });
        let clock = Brittle::new(false);
        let (mut recv, mut send) = clock.split(&stream, Connection::server());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(pin!(recv.recv()).poll(&mut cx).is_pending());
        clock.broken.store(true, Ordering::SeqCst);
        let flushed = panic_of(|| pin!(send.flush()).poll(&mut cx));
        assert_eq!(flushed, "the clock");
        let mut next = || pin!(recv.recv()).poll(&mut cx);
        if violation {
            let held = next();
            assert!(matches!(held, Poll::Ready(Some(Err(Error::Protocol(_))))));
        } else {
            assert!(matches!(next(), Poll::Ready(Some(Ok(close))) if close == normal()));
            assert_io(next().map(|told| told.expect("the failure follows")));
        }
        assert!(matches!(next(), Poll::Ready(None)));
        assert_eq!(stream.0.lock().unwrap().shutdowns, 0);
    }
}

/// It panics when it is woken and when it is dropped, and counts both.
struct Worst(Arc<[AtomicUsize; 2]>);
impl Wake for Worst {
    fn wake(self: Arc<Self>) {
        self.0[0].fetch_add(1, Ordering::SeqCst);
        panic_any("the waker");
    }
}
impl Drop for Worst {
    fn drop(&mut self) {
        self.0[1].fetch_add(1, Ordering::SeqCst);
        panic_any("the end of the waker");
    }
}

struct Panics(AtomicUsize);

impl Wake for Panics {
    fn wake(self: Arc<Self>) {
        let _ = self.0.fetch_add(1, Ordering::SeqCst);
        panic_any("the waker");
    }
}

/// The stream wakes both halves at once and will not do so again. The receive was given
/// up, and its waker, the first to be called, is of no use to anybody. The stream has no part in
/// the panics of it, of which the second comes with its last handle.
#[test]
fn test_async_a_waker_that_panics_does_not_keep_the_other_half_asleep() {
    let stream = Eager::default();
    stream.set(|s| s.stuck_write = true);
    let (mut recv, mut send) = Brittle::new(false).split(&stream, Connection::server());
    let stale = Arc::new([0, 0].map(AtomicUsize::new));
    let waits = Arc::new(Count(AtomicUsize::new(0)));
    let (reader, writer) = (
        Waker::from(Arc::new(Worst(Arc::clone(&stale)))),
        Waker::from(Arc::clone(&waits)),
    );
    let mut rx = Context::from_waker(&reader);
    let mut tx = Context::from_waker(&writer);
    assert!(pin!(recv.recv()).poll(&mut rx).is_pending());
    assert!(pin!(send.send("x")).poll(&mut tx).is_pending());
    let woken = stream.0.lock().unwrap().waker.take().unwrap();
    drop(reader);
    woken.wake();
    let counts = stale.each_ref().map(|n| n.load(Ordering::SeqCst));
    assert_eq!(counts, [1, 1]);
    assert_eq!(waits.0.load(Ordering::SeqCst), 1);
}

/// The sleep goes when nobody needs it any more, which is after the poll had its
/// result. The waker of the sender panics as well, and is not the one heard of.
#[test]
fn test_async_a_sleep_that_panics_as_it_goes_wakes_the_other_half() {
    let stream = Eager::default();
    stream.set(|s| s.stuck_write = true);
    let conn = Connection::server().with_keepalive(
        Keepalive::new()
            .with_ping_interval(straumr_ws::NonZeroDuration::new(Duration::from_secs(2)).unwrap()),
    );
    let (mut recv, mut send) = Brittle::new(true).split(&stream, conn);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(pin!(recv.recv()).poll(&mut cx).is_pending());
    // Not through `set`, which would wake.
    stream.0.lock().unwrap().input = client_frame(0x1, true, b"hello");
    let woken = Arc::new(Panics(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&woken));
    assert!(
        pin!(send.send("x"))
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    let received = panic_of(|| pin!(recv.recv()).poll(&mut cx));
    assert_eq!(received, "the sleep");
    assert_eq!(woken.0.load(Ordering::SeqCst), 1);
    assert_io(pin!(send.flush()).poll(&mut cx));
}

#[test]
fn keepalive_clock_panic_retires_the_socket_and_wakes_the_receiver() {
    for split in [false, true] {
        let stream = Eager::default();
        let clock = Brittle::new(true);
        let conn = Connection::server()
            .with_keepalive(Keepalive::new().with_idle_timeout(Duration::from_secs(2)));
        let (mut recv, mut send) = clock.split(&stream, conn);
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&count));
        let mut cx = Context::from_waker(&waker);
        let mut ws = if split {
            assert!(pin!(recv.recv()).poll(&mut cx).is_pending());
            clock.broken.store(true, Ordering::SeqCst);
            let panic = catch_unwind(AssertUnwindSafe(|| send.set_keepalive(Keepalive::new())))
                .unwrap_err();
            assert_eq!(panic.downcast_ref(), Some(&"the clock"));
            assert_eq!(send.state(), straumr_ws::State::Closed);
            recv.reunite(send).unwrap()
        } else {
            let mut ws = recv.reunite(send).unwrap();
            assert!(pin!(ws.recv()).poll(&mut cx).is_pending());
            clock.broken.store(true, Ordering::SeqCst);
            let panic =
                catch_unwind(AssertUnwindSafe(|| ws.set_keepalive(Keepalive::new()))).unwrap_err();
            assert_eq!(panic.downcast_ref(), Some(&"the clock"));
            ws
        };
        assert_eq!(count.0.load(Ordering::SeqCst), 1);
        ws.set_keepalive(Keepalive::new());
        let Poll::Ready(Some(Err(error))) = pin!(ws.recv()).poll(&mut cx) else {
            panic!("missing abort")
        };
        assert_eq!(
            error.aborted(),
            Some(straumr_ws::DriverAborted::KeepaliveClock)
        );
        assert_io(pin!(ws.flush()).poll(&mut cx));
    }
}
