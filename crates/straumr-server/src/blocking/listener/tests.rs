use super::*;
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
fn poll_refusals_grow_until_a_success() {
    for target in [WaitsFor::Listeners, WaitsFor::Connections] {
        let mut waits = PollRetry::default();
        let mut events = Vec::new();
        for _ in 0..2 {
            for ms in [300, 600, 1000, 1000] {
                let delay = waits.failed(
                    Duration::from_millis(300),
                    target,
                    io::ErrorKind::OutOfMemory.into(),
                    |event| events.push(event),
                );
                assert_eq!(delay, Duration::from_millis(ms));
            }
            assert!(
                matches!(events.as_slice(), [ListenerEvent::PollWaitFailed { waits_for, error }]
                if *waits_for == target && error.kind() == io::ErrorKind::OutOfMemory)
            );
            events.clear();
            assert!(
                matches!(waits.succeeded(target), Some(ListenerEvent::Recovered {
                from: crate::Streak::Wait(which), .. }) if which == target)
            );
        }
    }
}

#[test]
fn shutdown_interrupts_a_listener_pause_with_a_frozen_clock() {
    let clock = straumr_test_support::HandClock::new();
    let hall = Hall::detached_on(clock.handle());
    let sleeper = Arc::clone(&hall);
    let hour = Duration::from_secs(3600);
    let end = Deadline::At(clock.time() + hour);
    let (tx, rx) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        sleeper.pause(end, Instant::now() + hour);
        tx.send(()).unwrap();
    });
    straumr_test_wait::eventually("listener pause", || {
        clock.waiting(straumr_test_support::Wait::One(hour))
    });
    hall.shutdown();
    rx.recv_timeout(patience()).unwrap();
    worker.join().unwrap();
}

#[test]
fn wait_resource_pressure_and_listener_context() {
    assert!(straumr_host::failure::poll_shortage(
        &io::ErrorKind::OutOfMemory.into()
    ));
    assert!(straumr_host::failure::poll_shortage(
        &io::ErrorKind::WouldBlock.into()
    ));
    assert!(!straumr_host::failure::poll_shortage(
        &io::ErrorKind::InvalidInput.into()
    ));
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
use straumr_test_host::AskedClock;
#[cfg(test)]
use straumr_test_wait::patience;

#[cfg(test)]
#[test]
fn the_listener_never_calls_the_clock_under_the_registry_lock() {
    thread_local! {
        static HANDLE: std::cell::OnceCell<Arc<Hall<Blocking>>> = const { std::cell::OnceCell::new() };
    }
    let clock = AskedClock::new(|| {
        HANDLE.with(|handle| assert!(!handle.get().unwrap().is_locked()));
    });
    let stop = Hall::detached_on(straumr_base::Shared::new(clock));
    HANDLE.with(|handle| assert!(handle.set(Arc::clone(&stop)).is_ok()));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let seat = stop
        .enter(crate::test_key(1, 0), Reading::system(), busy(socket))
        .unwrap();
    assert!(seat.claim());
    stop.shutdown();
    assert_eq!(
        stop.wait_on(
            &stop.driver.clock,
            straumr_base::time::Timeout::After(Duration::ZERO)
        ),
        1
    );
}

#[cfg(test)]
fn busy(socket: TcpStream) -> Entry {
    Entry::new(
        &Inbound::Plain(Endpoint::Tcp(Arc::new(socket))),
        Whose::default(),
    )
}
/// As a server that listens nowhere has it.
#[cfg(test)]
fn term(stop: &Arc<Hall<Blocking>>) -> Term<Blocking> {
    Term::begin(Arc::clone(stop), EventSink::default(), Vec::new())
}
/// With one connection, which has a request.
#[cfg(test)]
fn draining() -> (Arc<Hall<Blocking>>, straumr_test_host::Peer, Seat<Blocking>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = straumr_test_host::Peer::connect(address, patience());
    let socket = listener.accept().unwrap().0;
    let stop = Hall::detached();
    let seat = stop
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
        stop.drained(&term(&stop)).reason(),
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
    let listener = Arc::clone(&stop);
    let (tx, told) = mpsc::channel();
    let listens = std::thread::spawn(move || {
        let mut sleeper = listener.sleeper(&listener.driver.clock);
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
        tx.send(Some(over.survivors())).unwrap();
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
    assert_eq!(stop.left(), 1);
    let late = Reading::system() + Duration::from_secs(3600);
    assert_eq!(stop.check(|| late), Err(Cancelled::DrainExpired));
    assert_eq!(stop.left(), 1);
    drop(seat);
    assert_eq!(stop.drained(&term(&stop)).survivors(), 0);
}

#[test]
fn nobody_is_cut_off_after_a_clean_drain() {
    let (stop, _peer, seat) = draining();
    drop(seat);
    let (tx, events) = mpsc::sync_channel(8);
    let term = Term::begin(Arc::clone(&stop), EventSink::new(tx), Vec::new());
    let over = stop.drained(&term);
    stop.abort();
    assert_eq!(
        term.finish(Ok(()), over).unwrap(),
        crate::DrainReport::Clean
    );
    let told: Vec<_> = events.try_iter().collect();
    assert!(
        matches!(
            told[..],
            [
                ListenerEvent::Listening { .. },
                ListenerEvent::Stopping {
                    kind: crate::StopKind::Graceful
                },
                ListenerEvent::Drained { .. }
            ]
        ),
        "{told:?}"
    );
}

/// Whoever is told by the token finds the server stopped, and the server is done with its part:
/// it has rung for its accept loop.
#[test]
fn the_application_hears_of_a_stop_after_the_server() {
    struct Asks(Arc<Hall<Blocking>>, Arc<Bell>, AtomicBool);
    impl Wake for Asks {
        fn wake(self: Arc<Self>) {
            assert!(self.0.lock().stopped());
            assert!(self.0.stopped());
            let mut rung = [self.1.poll_fd()];
            let now = super::super::endpoint::timespec(patience());
            assert_eq!(rustix::event::poll(&mut rung, Some(&now)).unwrap(), 1);
            self.2.store(true, Ordering::Relaxed);
        }
    }
    for forced in [false, true] {
        let bell = Arc::new(Bell::new().unwrap());
        let source = crate::StopSource::new();
        let token = source.token();
        let stop = Arc::new(Hall::new(
            Blocking::new(Arc::downgrade(&bell), BlockingClock::system()),
            straumr_base::Shared::new(Arc::new(straumr_host::SystemClock)),
            &Admission::default(),
            Before {
                stop: source,
                ..Before::default()
            },
        ));
        let asks = Arc::new(Asks(Arc::clone(&stop), bell, AtomicBool::new(false)));
        let mut stopped = token.stopped();
        let waker = Arc::clone(&asks).into();
        let mut cx = std::task::Context::from_waker(&waker);
        assert!(std::pin::Pin::new(&mut stopped).poll(&mut cx).is_pending());
        if forced {
            stop.abort();
        } else {
            stop.shutdown();
        }
        assert!(asks.2.load(Ordering::Relaxed));
    }
}

/// And none after it, however long somebody keeps the registry.
#[test]
fn a_server_keeps_some_bells_while_it_serves() {
    let stop = Hall::detached();
    let driver = &stop.driver;
    let bell = || Arc::new(Bell::new().unwrap());
    let kept = || std::iter::from_fn(|| driver.spare_bell()).count();
    let open = Bells(driver);
    for _ in 0..=crate::tuning::SPARE_BELLS {
        driver.keep_bell(bell());
    }
    assert_eq!(kept(), crate::tuning::SPARE_BELLS);
    driver.keep_bell(bell());
    drop(open);
    driver.keep_bell(bell());
    assert_eq!(kept(), 0);
}

fn served(server: Server) -> crate::DrainReport {
    server
        .serve(|_| -> Decision { panic!("nobody connects") })
        .unwrap()
}
/// What a server tells that nobody has connected to, and that was stopped once.
#[track_caller]
fn told(events: &mpsc::Receiver<ListenerEvent>, report: crate::DrainReport, forced: bool) {
    let reason = if forced {
        crate::DrainReason::Forced
    } else {
        crate::DrainReason::Clean
    };
    assert_eq!((report.reason(), report.survivors()), (reason, 0));
    let told: Vec<_> = events.try_iter().collect();
    assert!(
        matches!(
            told[..],
            [
                ListenerEvent::Listening { .. },
                ListenerEvent::Stopping { kind: f },
                ListenerEvent::Drained { report: r }
            ] if (f == crate::StopKind::Forced) == forced && r == report
        ),
        "{told:?}"
    );
}

/// The handle is all that anybody has of it then, and another of its clones says the same.
#[test]
fn a_stop_before_the_server_serves_is_told_once_it_does() {
    let histories: &[&[bool]] = &[
        &[false],
        &[true],
        &[false, true],
        &[true, false],
        &[false, false, true, true],
    ];
    for history in histories {
        let (tx, events) = mpsc::sync_channel(8);
        let server = Server::bind("127.0.0.1:0", Config::default()).unwrap();
        let server = server.with_events(tx);
        let (handle, other) = (server.shutdown_handle(), server.shutdown_handle());
        for (at, abort) in history.iter().enumerate() {
            let handle = if at % 2 == 0 { &handle } else { &other };
            if *abort {
                handle.abort();
            } else {
                handle.shutdown();
            }
            assert!(other.token().stopping());
        }
        assert!(events.try_recv().is_err(), "it does not serve yet");
        told(&events, served(server), history.contains(&true));
    }
}

/// Whoever hears of the stop aborts what has yet to serve, and that counts.
#[test]
fn a_waker_can_abort_a_server_that_has_yet_to_serve() {
    struct Aborts(ShutdownHandle);
    impl Wake for Aborts {
        fn wake(self: Arc<Self>) {
            self.0.abort();
        }
    }
    let (tx, events) = mpsc::sync_channel(8);
    let server = Server::bind("127.0.0.1:0", Config::default()).unwrap();
    let server = server.with_events(tx);
    let handle = server.shutdown_handle();
    let waker = Arc::new(Aborts(handle.clone())).into();
    let mut cx = std::task::Context::from_waker(&waker);
    let mut stopped = handle.token().stopped();
    assert!(std::pin::Pin::new(&mut stopped).poll(&mut cx).is_pending());
    handle.shutdown();
    told(&events, served(server), true);
}

/// Wherever the stop comes as the server begins, it is heard, and told once.
#[test]
fn a_stop_while_the_server_begins_is_not_lost() {
    for _ in 0..32 {
        let (tx, events) = mpsc::sync_channel(8);
        let server = Server::bind("127.0.0.1:0", Config::default()).unwrap();
        let server = server.with_events(tx);
        let handle = server.shutdown_handle();
        let gate = Arc::new(std::sync::Barrier::new(2));
        let other = Arc::clone(&gate);
        let stops = std::thread::spawn(move || {
            other.wait();
            handle.abort();
        });
        gate.wait();
        let report = served(server);
        stops.join().unwrap();
        told(&events, report, true);
    }
}

/// The clock is the application's, and can have a handle. The first look at it is the accept
/// loop's.
#[test]
fn the_clock_of_a_server_can_abort_it() {
    let handle = Arc::new(std::sync::OnceLock::<ShutdownHandle>::new());
    let asked = Arc::clone(&handle);
    let aborted = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let once = Arc::clone(&aborted);
    let clock = AskedClock::new(move || {
        // To abort asks the clock too.
        if let Some(handle) = asked.get()
            && !once.swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            handle.abort();
        }
    });
    let mut config = Config::default();
    config.transport.clocks.monotonic = Some(clock.handle());
    let (tx, events) = mpsc::sync_channel(8);
    let server = Server::bind("127.0.0.1:0", config).unwrap().with_events(tx);
    assert!(handle.set(server.shutdown_handle()).is_ok());
    told(&events, served(server), true);
    assert!(aborted.load(std::sync::atomic::Ordering::SeqCst));
}

/// Of a server that is over a handle keeps the numbers alone.
#[test]
fn a_handle_keeps_nothing_of_a_server_that_is_over() {
    let clock = AskedClock::new(|| {});
    let kept = Arc::downgrade(&clock);
    let mut config = Config::default();
    config.transport.clocks.monotonic = Some(straumr_base::Shared::new(clock));
    let (tx, events) = mpsc::sync_channel(8);
    let server = Server::bind("127.0.0.1:0", config).unwrap().with_events(tx);
    let address = server.local_addr().unwrap();
    let handle = server.shutdown_handle();
    handle.shutdown();
    told(&events, served(server), false);
    assert!(handle.hall().is_none());
    assert_eq!(kept.strong_count(), 0);
    assert!(matches!(
        events.try_recv(),
        Err(mpsc::TryRecvError::Disconnected)
    ));
    drop(TcpListener::bind(address).unwrap());
    // None of these has anything left to do.
    handle.shutdown();
    handle.abort();
    assert_eq!(handle.wait(straumr_base::time::Timeout::Off), 0);
    assert_eq!(handle.stats().connections().open, 0);
}

#[test]
fn graceful_wake_follows_head_idle_resume_and_claim() {
    for step in 0..5 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let stop = Hall::detached();
        let seat = stop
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
        assert_eq!(
            seat.reading(Entry::direct),
            if step != 3 {
                crate::admission::HeadRead::CalledBack
            } else {
                crate::admission::HeadRead::NotInterruptible
            }
        );
        assert_eq!(seat.update(|entry| entry.shut) == Shut::Both, step != 3);
        stop.abort();
        assert_eq!(seat.update(|entry| entry.shut), Shut::Both);
        seat.close(|_| ());
        assert_eq!(
            seat.reading(Entry::direct),
            crate::admission::HeadRead::NotInterruptible
        );
    }
}

#[test]
fn every_exit_before_listening_wakes_the_stop_waiter() {
    type Completion =
        fn(Result<Vec<u8>, ReceiveError>, &Context<'_>) -> Result<Response, Cancelled>;
    for exit in ["server", "validation", "listen", "bell", "ready"] {
        let mut config = Config::default();
        config.exchange.keep_alive = true;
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
                let result = server.serve_with_context(
                    Monitoring::Disconnect(Disconnect::default()),
                    move |_, _| -> Decision<Completion> {
                        let _held = &waiting;
                        panic!("invalid configuration")
                    },
                );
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
