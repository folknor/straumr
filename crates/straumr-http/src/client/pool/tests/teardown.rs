use super::*;

/// A caller that waits behind the gate can go on as soon as that opens.
#[tokio::test]
async fn a_cancelled_dial_gives_up_its_slot_before_the_gate() {
    struct Behind {
        slots: Arc<Slots>,
        room: std::sync::OnceLock<bool>,
    }
    impl std::task::Wake for Behind {
        fn wake(self: Arc<Self>) {
            self.room.get_or_init(|| self.slots.claim().is_some());
        }
    }
    let mut cfg = Config::default();
    cfg.limits.connections = crate::ConnectionCount::new(1).unwrap();
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let (a, b) = (key("a.test"), key("b.test"));
    let home = home();
    let end = deadline();
    let Checkout::Dial(ticket) = pool
        .test_checkout(&a, HttpProtocol::Http2, Shared, &home, None, &end)
        .await
        .unwrap()
    else {
        panic!()
    };
    let transport = Transport::origin(
        futures_lite::io::Cursor::new(Vec::new()),
        HttpProtocol::Http2,
    );
    let connected = ticket.connected(transport, &settings(&cfg), end.clock());
    drop(connected.unwrap());
    let mut first = Box::pin(granted(pool.test_checkout(
        &b,
        HttpProtocol::Http2,
        Shared,
        &home,
        None,
        &end,
    )));
    assert!(poll_once(&mut first).await.is_none(), "waits for the slot");
    let behind = Arc::new(Behind {
        slots: Arc::clone(&pool.slots),
        room: std::sync::OnceLock::new(),
    });
    let mut second =
        Box::pin(pool.test_checkout(&b, HttpProtocol::Http2, Shared, &home, None, &end));
    let waker = Arc::clone(&behind).into();
    let polled = second.as_mut().poll(&mut Context::from_waker(&waker));
    assert!(polled.is_pending(), "waits for the gate");
    drop(first);
    assert_eq!(behind.room.get(), Some(&true));
    assert!(matches!(second.await, Ok(Checkout::Dial(..))));
}

/// The caller whose dial it was hears nothing of it, and the one behind has its turn.
#[tokio::test]
async fn a_waker_that_panics_at_the_gate_keeps_nobody_out() {
    #[derive(Default)]
    struct Woken(std::sync::atomic::AtomicBool);
    impl std::task::Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.store(true, SeqCst);
        }
    }
    let pool = Pool::new(&Config::default(), ClientPurpose::Application);
    let (a, home, end) = (key("a.test"), home(), deadline());
    let checkout =
        || Box::pin(pool.test_checkout(&a, HttpProtocol::Http2, Shared, &home, None, &end));
    let dial = checkout().await.unwrap();
    let (mut second, mut third) = (checkout(), checkout());
    let (waker, worst) = straumr_test_support::hostile::waker();
    let polled = second.as_mut().poll(&mut Context::from_waker(&waker));
    assert!(polled.is_pending());
    straumr_base::panics::discard(waker);
    let woken = Arc::new(Woken::default());
    let waker = Arc::clone(&woken).into();
    let mut cx = Context::from_waker(&waker);
    assert!(third.as_mut().poll(&mut cx).is_pending());
    drop(dial);
    assert_eq!(worst.counts().0, 1);
    assert!(!woken.0.load(SeqCst), "one at a time");
    drop(second);
    assert_eq!(worst.counts(), (1, 1));
    assert!(woken.0.load(SeqCst));
    let polled = third.as_mut().poll(&mut cx);
    assert!(matches!(polled, Poll::Ready(Ok(Checkout::Dial(_)))));
}

#[tokio::test]
async fn a_panic_with_the_pool_costs_nobody_else_a_connection() {
    let mut cfg = Config::default();
    cfg.limits.connections = crate::ConnectionCount::new(1).unwrap();
    let pool = Pool::new(&cfg, ClientPurpose::Application);
    let (a, home, end) = (key("a.test"), home(), deadline());
    let checkout = || pool.test_checkout(&a, HttpProtocol::Http1, Shared, &home, None, &end);
    let Checkout::Dial(ticket) = checkout().await.unwrap() else {
        panic!()
    };
    let panics = std::panic::AssertUnwindSafe(|| {
        let _origins = pool.lock();
        panic!("with the lock");
    });
    assert!(std::panic::catch_unwind(panics).is_err());
    // It cleans up after itself, and its place is there for the next.
    ticket.failed(Error::from(crate::ConnectError::new(
        crate::ConnectReason::Other,
    )));
    assert!(matches!(checkout().await, Ok(Checkout::Dial(_))));
}
