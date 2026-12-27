use super::*;

#[test]
fn wait_resource_pressure_and_listener_context() {
    assert!(retryable_wait(&io::ErrorKind::OutOfMemory.into()));
    assert!(retryable_wait(&io::ErrorKind::WouldBlock.into()));
    assert!(!retryable_wait(&io::ErrorKind::InvalidInput.into()));
    let system = || io::Error::from_raw_os_error(13);
    let error = ListenerError::wrap(3, "accept", system());
    assert_eq!(error.kind(), system().kind());
    assert_eq!(error.to_string(), "listener 3 could not accept");
    let payload = error.get_ref().unwrap();
    let payload = payload.downcast_ref::<ListenerError>().unwrap();
    assert_eq!(payload.listener(), 3);
    assert_eq!(payload.error().raw_os_error(), Some(13));
    assert!(std::error::Error::source(payload).is_some());
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn linux_retries_pending_errors_and_resource_pressure() {
    use rustix::io::Errno;
    for errno in [
        Errno::PERM,
        Errno::INTR,
        Errno::NFILE,
        Errno::MFILE,
        Errno::CONNABORTED,
        Errno::CONNRESET,
        Errno::PROTO,
        Errno::NETDOWN,
        Errno::NOPROTOOPT,
        Errno::HOSTDOWN,
        Errno::NONET,
        Errno::HOSTUNREACH,
        Errno::OPNOTSUPP,
        Errno::NETUNREACH,
        Errno::NOBUFS,
        Errno::NOMEM,
    ] {
        assert!(retryable_accept(&errno.into()), "{errno}");
    }
    for errno in [Errno::BADF, Errno::INVAL, Errno::NOTSOCK] {
        assert!(!retryable_accept(&errno.into()));
    }
}

#[cfg(test)]
use straumr_test_support::{AskedClock, HandClock};

#[cfg(test)]
#[test]
fn the_listener_never_calls_the_clock_under_the_registry_lock() {
    thread_local! {
        static HANDLE: std::cell::OnceCell<ShutdownHandle> = const { std::cell::OnceCell::new() };
    }
    let clock = AskedClock::new(|| {
        HANDLE.with(|handle| assert!(handle.get().unwrap().0.state.try_lock().is_some()));
    });
    let stop = Events::default().stop;
    stop.configure(clock, crate::Admission::default());
    HANDLE.with(|handle| assert!(handle.set(stop.clone()).is_ok()));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let entry = Entry {
        socket: Endpoint::Tcp(Arc::new(socket), Security::Plain),
        reading_head: false,
        #[cfg(feature = "web")]
        polite: false,
        shut: false,
    };
    stop.lock().places.admit(1, 0, Instant::now(), entry);
    stop.shutdown();
    assert_eq!(stop.wait(Duration::ZERO), 1);
}

#[cfg(test)]
fn draining() -> (ShutdownHandle, straumr_test_support::Peer) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = straumr_test_support::Peer::connect(address, Duration::from_secs(5));
    let socket = listener.accept().unwrap().0;
    let entry = Entry {
        socket: Endpoint::Tcp(Arc::new(socket), Security::Plain),
        reading_head: false,
        #[cfg(feature = "web")]
        polite: false,
        shut: false,
    };
    let stop = ShutdownHandle::detached();
    stop.lock().places.admit(1, 0, Instant::now(), entry);
    stop.shutdown();
    (stop, peer)
}

#[cfg(test)]
#[test]
fn everybody_hears_the_first_reason() {
    let now = Instant::now();
    let late = now + Duration::from_secs(3600);

    // An abort comes while a connection asks its clock, which is late.
    let (stop, _peer) = draining();
    let aborted = || {
        stop.abort();
        late
    };
    assert_eq!(stop.check(aborted), Err(Cancelled::Forced));

    // A connection finds the end of the drain time before the listener does,
    // and an abort has the sockets still to shut.
    let (stop, mut peer) = draining();
    assert_eq!(stop.check(|| late), Err(Cancelled::DrainExpired));
    stop.abort();
    assert_eq!(stop.check(|| now), Err(Cancelled::DrainExpired));
    assert_eq!(io::Read::read(&mut peer, &mut [0]).unwrap(), 0);

    // Nobody has found it before the abort itself.
    let (stop, _peer) = draining();
    stop.set_drain(Duration::ZERO);
    stop.abort();
    assert_eq!(stop.check(|| now), Err(Cancelled::DrainExpired));
}

/// By its own reckoning it has time, as after a clock that was asked too early.
#[cfg(test)]
#[test]
fn a_listener_that_sleeps_hears_that_the_drain_time_has_ended() {
    let (stop, _peer) = draining();
    let listener = stop.clone();
    let (tx, told) = mpsc::channel();
    let _listens = std::thread::spawn(move || {
        let mut sleeper = Sleeper::new(&listener, listener.clock());
        let first = std::cell::Cell::new(true);
        // The lock is free again only once it sleeps.
        sleeper.sleep(Deadline::NEVER, None, |_| {
            if first.take() {
                tx.send(None).unwrap();
                return true;
            }
            false
        });
        tx.send(Some(listener.drained())).unwrap();
    });
    let within = Duration::from_secs(5);
    assert_eq!(told.recv_timeout(within), Ok(None));
    let late = Instant::now() + Duration::from_secs(3600);
    assert!(stop.check(|| late).is_err());
    assert_eq!(told.recv_timeout(within), Ok(Some(1)));
}

#[cfg(test)]
#[test]
fn a_worker_that_left_after_expiry_is_not_counted() {
    let (stop, _peer) = draining();
    let registration = Registration {
        id: 1,
        stop: stop.clone(),
    };
    assert_eq!(stop.active(), 1);
    let late = Instant::now() + Duration::from_secs(3600);
    assert_eq!(stop.check(|| late), Err(Cancelled::DrainExpired));
    assert_eq!(stop.active(), 1);
    drop(registration);
    assert_eq!(stop.drained(), 0);
}

#[cfg(all(test, feature = "web"))]
#[test]
fn nobody_is_cut_off_after_a_clean_drain() {
    use std::sync::atomic::AtomicU64;
    let told = Arc::new(AtomicU64::new(0));
    let (stop, _peer) = draining();
    let count = Arc::clone(&told);
    stop.on_stop(move || {
        count.fetch_add(1, Ordering::Relaxed);
    });
    drop(stop.lock().places.remove(1));
    assert_eq!(stop.drained(), 0);
    stop.cut(stop.lock(), Reason::Expired);
    stop.abort();
    assert_eq!(told.load(Ordering::Relaxed), 0);
}

#[cfg(test)]
#[test]
fn configuration_and_stop_have_a_single_order() {
    let clock = HandClock::at(Instant::now() + Duration::from_secs(3600));
    let ahead = || clock.time();
    let admission = crate::Admission {
        drain_timeout: Duration::from_secs(7),
        head_grace: Duration::from_secs(3),
        ..Default::default()
    };
    for forced in [false, true] {
        let stop = Events::default().stop;
        let token = stop.token();
        assert_eq!(stop.wait(Duration::MAX), 0);
        assert!(!token.stopping());
        if forced {
            stop.abort();
        } else {
            stop.shutdown();
        }
        assert!(token.stopping());
        stop.configure(clock.handle(), admission);
        if forced {
            assert_eq!(stop.check(ahead), Err(Cancelled::Forced));
        } else {
            assert!(matches!(stop.lock().stop, Stop::BeforeStart));
        }
    }
    let stop = Events::default().stop;
    stop.configure(clock.handle(), admission);
    let before = ahead();
    stop.shutdown();
    let state = stop.lock();
    assert_eq!(state.places.grace, admission.head_grace);
    assert_eq!(state.drain, admission.drain_timeout);
    assert!(matches!(state.stop, Stop::Draining(start) if start >= before));
}

/// Whoever is told by the token finds the server stopped, and the server is done with its part.
#[cfg(all(test, feature = "web"))]
#[test]
fn the_application_hears_of_a_stop_after_the_server() {
    struct Asks(ShutdownHandle, AtomicBool);
    impl Wake for Asks {
        fn wake(self: Arc<Self>) {
            assert!(self.0.lock().stopped());
            assert!(self.0.token().stopping());
            self.1.store(true, Ordering::Relaxed);
        }
    }
    for forced in [false, true] {
        let stop = ShutdownHandle::detached();
        let asks = Arc::new(Asks(stop.clone(), AtomicBool::new(false)));
        let mut stopped = stop.token().stopped();
        let waker = Arc::clone(&asks).into();
        let mut cx = std::task::Context::from_waker(&waker);
        assert!(std::pin::Pin::new(&mut stopped).poll(&mut cx).is_pending());
        let (told, token) = (Arc::clone(&asks), stop.token());
        stop.on_stop(move || {
            assert!(token.stopping() && !told.1.load(Ordering::Relaxed));
        });
        if forced {
            stop.abort();
        } else {
            stop.shutdown();
        }
        assert!(asks.1.load(Ordering::Relaxed));
    }
}

#[cfg(test)]
#[test]
fn abort_during_clock_sampling_wins() {
    thread_local! {
        static HANDLE: std::cell::Cell<Option<ShutdownHandle>> = const { std::cell::Cell::new(None) };
    }
    let clock = AskedClock::new(|| {
        if let Some(stop) = HANDLE.with(std::cell::Cell::take) {
            stop.abort();
        }
    });
    let stop = Events::default().stop;
    stop.configure(clock.handle(), crate::Admission::default());
    HANDLE.with(|handle| handle.set(Some(stop.clone())));
    stop.shutdown();
    assert_eq!(stop.check(|| clock.now()), Err(Cancelled::Forced));
}
