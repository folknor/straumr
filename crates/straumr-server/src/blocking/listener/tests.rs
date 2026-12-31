use super::*;
#[cfg(feature = "web")]
use std::task::Wake;
use straumr_base::time::Reading;

#[cfg(unix)]
#[test]
fn a_listener_changes_mode_only_when_ready() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let clone = listener.try_clone().unwrap();
    let socket = socket2::SockRef::from(&clone);
    let server = Server::from_listener(listener, Config::default()).unwrap();
    assert!(!socket.nonblocking().unwrap());
    let _ready = server.into_listener().0.ready().unwrap();
    assert!(socket.nonblocking().unwrap());
}

#[test]
fn wait_resource_pressure_and_listener_context() {
    assert!(retryable_wait(&io::ErrorKind::OutOfMemory.into()));
    assert!(retryable_wait(&io::ErrorKind::WouldBlock.into()));
    assert!(!retryable_wait(&io::ErrorKind::InvalidInput.into()));
    let system = || io::Error::from_raw_os_error(13);
    let error = ListenerError::wrap(
        crate::ListenerId(3),
        crate::ListenerOperation::Accept,
        system().into(),
    );
    assert_eq!(error.kind(), system().kind());
    assert_eq!(error.to_string(), "listener 3 could not accept");
    let payload = error.get_ref().unwrap();
    let payload = payload.downcast_ref::<ListenerError>().unwrap();
    assert_eq!(payload.listener(), crate::ListenerId(3));
    assert_eq!(payload.error().raw_os_error(), Some(13));
    assert!(std::error::Error::source(payload).is_some());
}

#[cfg(test)]
use straumr_test_support::{AskedClock, patience};

#[cfg(test)]
#[test]
fn the_listener_never_calls_the_clock_under_the_registry_lock() {
    thread_local! {
        static HANDLE: std::cell::OnceCell<ShutdownHandle> = const { std::cell::OnceCell::new() };
    }
    let clock = AskedClock::new(|| {
        HANDLE.with(|handle| assert!(!handle.get().unwrap().0.is_locked()));
    });
    let stop = Events::default().stop;
    stop.configure(clock, crate::Admission::default());
    HANDLE.with(|handle| assert!(handle.set(stop.clone()).is_ok()));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let seat = stop
        .0
        .enter(crate::test_key(1, 0), Reading::system(), busy(socket))
        .unwrap();
    assert!(seat.claim());
    stop.shutdown();
    assert_eq!(
        stop.wait(straumr_base::time::Timeout::After(Duration::ZERO)),
        1
    );
}

#[cfg(test)]
fn busy(socket: TcpStream) -> Entry {
    Entry::new(
        &Endpoint::Tcp(Arc::new(socket), Security::Plain),
        Whose::default(),
    )
}
/// As a server that listens nowhere has it.
#[cfg(test)]
fn term(stop: &ShutdownHandle) -> Term<Blocking> {
    Term::begin(Arc::clone(&stop.0), EventSink::default(), Vec::new())
}
/// With one connection, which has a request.
#[cfg(test)]
fn draining() -> (ShutdownHandle, straumr_test_support::Peer, Seat<Blocking>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = straumr_test_support::Peer::connect(address, patience());
    let socket = listener.accept().unwrap().0;
    let stop = ShutdownHandle::detached();
    let seat = stop
        .0
        .enter(crate::test_key(1, 0), Reading::system(), busy(socket))
        .unwrap();
    assert!(seat.claim());
    stop.shutdown();
    (stop, peer, seat)
}

#[cfg(test)]
#[test]
fn everybody_hears_the_first_reason() {
    let now = Reading::system();
    let late = now + Duration::from_secs(3600);

    // An abort comes while a connection asks its clock, which is late.
    let (stop, _peer, _seat) = draining();
    let aborted = || {
        stop.abort();
        late
    };
    assert_eq!(stop.check(aborted), Err(Cancelled::Forced));
    assert_eq!(
        stop.drained(&term(&stop)).reason,
        crate::DrainReason::Forced
    );

    // A connection finds the end of the drain time before the listener does,
    // and an abort has the sockets still to shut.
    let (stop, mut peer, _seat) = draining();
    assert_eq!(stop.check(|| late), Err(Cancelled::DrainExpired));
    stop.abort();
    assert_eq!(stop.check(|| now), Err(Cancelled::DrainExpired));
    assert_eq!(io::Read::read(&mut peer, &mut [0]).unwrap(), 0);

    // Nobody has found it before the abort itself.
    let (stop, _peer, _seat) = draining();
    stop.set_drain(straumr_base::time::Timeout::After(Duration::ZERO));
    stop.abort();
    assert_eq!(stop.check(|| now), Err(Cancelled::DrainExpired));
}

/// By its own reckoning it has time, as after a clock that was asked too early.
#[cfg(test)]
#[test]
fn a_listener_that_sleeps_hears_that_the_drain_time_has_ended() {
    let (stop, _peer, _seat) = draining();
    let listener = stop.clone();
    let (tx, told) = mpsc::channel();
    let listens = std::thread::spawn(move || {
        let mut sleeper = listener.sleeper(listener.0.clock());
        let first = std::cell::Cell::new(true);
        // The lock is free again only once it sleeps.
        let _late = sleeper.sleep(Deadline::Never, None, |_| {
            if first.take() {
                tx.send(None).unwrap();
                return true;
            }
            false
        });
        let over = listener.drained(&term(&listener));
        tx.send(Some(over.survivors)).unwrap();
    });
    assert_eq!(told.recv_timeout(patience()), Ok(None));
    let late = Reading::system() + Duration::from_secs(3600);
    assert!(stop.check(|| late).is_err());
    assert_eq!(told.recv_timeout(patience()), Ok(Some(1)));
    listens.join().unwrap();
}

#[cfg(test)]
#[test]
fn a_worker_that_left_after_expiry_is_not_counted() {
    let (stop, _peer, seat) = draining();
    let stats = stop.stats();
    assert_eq!(stats.connections().open, 1);
    let late = Reading::system() + Duration::from_secs(3600);
    assert_eq!(stop.check(|| late), Err(Cancelled::DrainExpired));
    assert_eq!(stats.connections().open, 1);
    drop(seat);
    assert_eq!(stop.drained(&term(&stop)).survivors, 0);
}

#[cfg(all(test, feature = "web"))]
#[test]
fn nobody_is_cut_off_after_a_clean_drain() {
    use std::sync::atomic::AtomicU64;
    let told = Arc::new(AtomicU64::new(0));
    let (stop, _peer, seat) = draining();
    let count = Arc::clone(&told);
    stop.on_stop(move || {
        count.fetch_add(1, Ordering::Relaxed);
    });
    drop(seat);
    let term = term(&stop);
    let over = stop.drained(&term);
    assert_eq!(
        term.finish(Ok(()), over).unwrap(),
        crate::DrainReport {
            reason: crate::DrainReason::Clean,
            survivors: 0
        }
    );
    stop.abort();
    assert_eq!(told.load(Ordering::Relaxed), 0);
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

/// None before the server serves and none after it, however long somebody keeps a handle.
#[cfg(test)]
#[test]
fn a_server_keeps_some_bells_while_it_serves() {
    let stop = Events::default().stop;
    let bell = || Arc::new(Bell::new().unwrap());
    let kept = || std::iter::from_fn(|| stop.spare_bell()).count();
    stop.keep_bell(bell());
    assert_eq!(kept(), 0);
    let open = Bells::open(&stop.0.driver);
    for _ in 0..=crate::tuning::SPARE_BELLS {
        stop.keep_bell(bell());
    }
    assert_eq!(kept(), crate::tuning::SPARE_BELLS);
    stop.keep_bell(bell());
    drop(open);
    stop.keep_bell(bell());
    assert_eq!(kept(), 0);
}

#[test]
fn graceful_wake_follows_head_idle_resume_and_claim() {
    for step in 0..5 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let stop = ShutdownHandle::detached();
        let seat = stop
            .0
            .enter(
                crate::test_key(1, 0),
                Reading::system(),
                busy(listener.accept().unwrap().0),
            )
            .unwrap();
        if step >= 1 {
            assert!(seat.idle(Reading::system()));
        }
        if step >= 2 {
            seat.resume();
        }
        if step >= 3 {
            assert!(seat.claim());
        }
        if step == 4 {
            assert!(seat.begin_head());
        }
        stop.shutdown();
        assert_eq!(seat.reading(Entry::direct), (step != 3, step != 3));
        assert_eq!(seat.update(|entry| entry.shut), step != 3);
        stop.abort();
        assert!(seat.update(|entry| entry.shut));
        seat.close(|_| ());
        assert_eq!(seat.reading(Entry::direct), (false, false));
    }
}

#[test]
fn every_exit_before_listening_wakes_the_stop_waiter() {
    for exit in ["server", "validation", "listen", "bell", "ready"] {
        let mut config = Config {
            cancel_on_disconnect: true,
            ..Config::default()
        };
        config.exchange.keep_alive = false;
        let (tx, rx) = std::sync::mpsc::sync_channel(4);
        let server = Server::bind("127.0.0.1:0", config).unwrap().with_events(tx);
        let handle = server.shutdown_handle();
        let mut stopped = handle.token().stopped();
        let mut cx = std::task::Context::from_waker(Waker::noop());
        assert!(std::pin::Pin::new(&mut stopped).poll(&mut cx).is_pending());
        match exit {
            "server" => drop(server),
            "validation" => {
                struct Waiting(crate::StopToken);
                impl Drop for Waiting {
                    fn drop(&mut self) {
                        assert!(self.0.stopping());
                    }
                }
                let waiting = Waiting(handle.token());
                let result = server.serve(move |_| -> Decision {
                    let _held = &waiting;
                    panic!("invalid configuration")
                });
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
            }
            "listen" => drop(server.into_listener()),
            "bell" => {
                let listen = server.into_listener().0;
                assert!(
                    listen
                        .ready_with(|| Err(io::ErrorKind::Other.into()))
                        .is_err()
                );
            }
            "ready" => {
                let ready = server.into_listener().0.ready().unwrap();
                assert!(!handle.token().stopping());
                drop(ready);
            }
            _ => unreachable!(),
        }
        assert!(handle.token().stopping(), "{exit}");
        assert!(std::pin::Pin::new(&mut stopped).poll(&mut cx).is_ready());
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::TryRecvError::Disconnected)
        ));
    }
}
