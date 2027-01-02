use super::*;
#[cfg(feature = "tls")]
use crate::blocking::source::Inbound;
#[cfg(feature = "tls")]
use crate::{Cancelled, clock::system};
use crate::{InvalidSetting, blocking::outlet::Plain, streaming::body::ReadMode};
use std::net::TcpListener;
use straumr_test_support::HandClock;

#[cfg(feature = "tls")]
mod goodbye;

/// Whether somebody was woken.
#[derive(Default)]
struct Flag(AtomicBool);
impl Flag {
    /// Since the last time this was asked.
    fn take(&self) -> bool {
        self.0.swap(false, Ordering::AcqRel)
    }
}
impl std::task::Wake for Flag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

#[test]
fn listener_settings_and_effective_intervals() {
    let mut app = App::default();
    app.max_workers(0);
    let mut server = Server::new(app);
    assert_eq!(server.validate(), Err(InvalidSetting::NoListener));
    server = server.tcp(TcpListener::bind("127.0.0.1:0").unwrap());
    server.session_output = 0;
    assert_eq!(server.effective_session_output(), crate::BLOCK);
    server.session_output = crate::BLOCK + 1;
    assert_eq!(server.effective_session_output(), crate::BLOCK + 1);
    for (silence, heartbeat, expected) in [
        (0, 1, Some(0)),
        (1, 1, Some(0)),
        (10, 9, Some(5)),
        (10, 2, Some(2)),
    ] {
        server.config.silence = straumr_base::time::Timeout::After(Duration::from_nanos(silence));
        server.config.heartbeat = straumr_base::time::Timeout::After(
            crate::NonZeroDuration::new(Duration::from_nanos(heartbeat)).unwrap(),
        );
        server.validate().unwrap();
        assert_eq!(
            server.config.effective_heartbeat(),
            expected.map_or(straumr_base::time::Timeout::Off, |n| Duration::from_nanos(
                n
            )
            .into())
        );
    }
    server.config.heartbeat = straumr_base::time::Timeout::Off;
    assert_eq!(
        server.config.effective_heartbeat(),
        straumr_base::time::Timeout::Off
    );
    assert!(crate::NonZeroDuration::new(Duration::ZERO).is_none());
}

#[test]
fn stop_before_the_final_clock_accepts_nobody() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let _peer = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let mut server = Server::new(App::default()).tcp(listener);
    let stop = server.shutdown_handle();
    stop.shutdown();
    server.config.transport.clocks.monotonic = Some(straumr_base::Shared::new(HandClock::at(
        Instant::now() + Duration::from_secs(3600),
    )));
    server.admission.drain_timeout = straumr_base::time::Timeout::After(Duration::ZERO);
    assert_eq!(server.serve().unwrap().survivors(), 0);
    assert_eq!(stop.stats().connections().open, 0);
    assert_eq!(stop.stats().rejected(), 0);
}

#[cfg(feature = "tokio")]
#[test]
fn request_deadline_is_rejected_before_accepting() {
    let mut app = App::default();
    app.request_timeout(straumr_base::time::Timeout::After(Duration::from_secs(1)));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = Server::new(app).tcp(listener);
    server.shutdown_handle().shutdown();
    let refused = InvalidSetting::of(&server.serve().unwrap_err());
    assert_eq!(refused, Some(InvalidSetting::RequestTimeoutWithoutTokio));
}

#[cfg(feature = "tokio")]
#[test]
fn request_deadline_is_rejected_before_reading() {
    let mut app = App::default();
    app.request_timeout(straumr_base::time::Timeout::After(Duration::ZERO));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let _peer = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (socket, _) = listener.accept().unwrap();
    let socket = endpoint::Endpoint::Tcp(Arc::new(socket));
    let Err(error) = crate::streaming::caller::serve_connection(
        &socket,
        &app,
        Config::default(),
        ContextInfo::default(),
        Default::default(),
    ) else {
        panic!("accepted a Tokio deadline");
    };
    assert_eq!(error.phase, crate::Phase::Setup);
    assert_eq!(error.cause, crate::FailureCause::Application);
    let refused = InvalidSetting::of(&error.error);
    assert_eq!(refused, Some(InvalidSetting::RequestTimeoutWithoutTokio));
}

pub(super) fn link(socket: std::net::TcpStream, cfg: &Config) -> Link<Transport> {
    Link {
        stream: Transport::Plain(Plain::new(endpoint::Endpoint::Tcp(Arc::new(socket)))),
        io: crate::blocking::transport::Conn::standalone(
            cfg.transport.clocks.blocking().unwrap(),
            cfg.transport.clone(),
            cfg.transport.clocks.now(),
            super::super::Whose::default(),
            Default::default(),
        ),
        patience: crate::streaming::quiet::Patience::of(cfg),
        on_disconnect: cfg.on_disconnect,
        ahead: Ahead::default(),
    }
}

#[test]
fn takeover_waits_accumulate_until_all_is_taken_and_exclude_the_application() {
    waits_accumulate(|accepted, peer, _, cfg| {
        let link = link(accepted, cfg);
        let socket = link.stream.endpoint();
        (link, socket, peer)
    });
}
/// It is the socket below that tells what the client has taken.
#[cfg(feature = "tls")]
#[test]
fn takeover_waits_over_tls_accumulate_until_all_is_taken() {
    use crate::tls::{Acceptor, Identity};
    use straumr_pki::RootCertStore;
    use straumr_tls::tls::{ClientConfig, ClientPolicy, Connection, Trust};
    waits_accumulate(|accepted, peer, clock, cfg| {
        let identity = Identity::self_signed_loopback(&["localhost"]).unwrap();
        let mut roots = RootCertStore::new();
        roots.add_pem(&identity.certificate_pem()).unwrap();
        let client = ClientConfig::builder(ClientPolicy::public(), Trust::roots(roots).unwrap())
            .server_name("localhost")
            .build()
            .unwrap();
        let inbound = Inbound::Tls(Arc::new(accepted), Acceptor::new(identity).unwrap());
        let socket = inbound.endpoint();
        let connecting = std::thread::spawn(move || {
            let client = Connection::client(&client).unwrap();
            straumr_tls::TlsStream::new(peer, client).unwrap()
        });
        let unopened = Unopened::register(
            inbound,
            crate::blocking::listener::Registration::Claimed,
            clock.handle(),
        );
        let life = crate::life::Life::attached(&cfg.transport, clock.time(), unopened.slot());
        let link = Link::open(unopened, crate::Admission::default(), life, cfg);
        let (link, _) = link.map_err(Failed::into_error).unwrap();
        // What it reads from here on is not looked into.
        (link, socket, connecting.join().unwrap().into_inner())
    });
}
/// `open` makes the link of a session of an accepted socket, its client and a clock.
fn waits_accumulate(
    open: impl Fn(
        std::net::TcpStream,
        straumr_test_host::Peer,
        &Arc<HandClock>,
        &Config,
    ) -> (Link<Transport>, endpoint::Endpoint, straumr_test_host::Peer),
) {
    use straumr_base::time::Timeout;
    let clock = HandClock::new();
    let mut cfg = Config::default();
    cfg.transport.clocks.monotonic = Some(clock.handle());
    let second = Duration::from_secs(1);
    cfg.transport.write_timeout = Timeout::After(10 * second);
    let takeover = |(accepted, peer): (std::net::TcpStream, _)| {
        accepted.set_nonblocking(true).unwrap();
        let (link, socket, peer) = open(accepted, peer, &clock, &cfg);
        let stream = Stream::new(
            link,
            crate::tuning::StreamTimeouts::upgraded(&cfg.transport),
        );
        (stream, socket, peer)
    };
    // TCP can take everything without a read by the application. Once it
    // has, even a partial block gets its whole allowance again.
    {
        let (mut stream, socket, _peer) = takeover(straumr_test_host::Peer::tcp_backpressure());
        stream.write_all(b"x").unwrap();
        stream.flush().unwrap();
        stream
            .paced(|_, _| {
                clock.advance(5 * second);
                Ok(())
            })
            .unwrap();
        straumr_test_wait::eventually("the byte has left", || socket.has_left());
        stream
            .paced(|_, timeout| {
                assert_eq!(timeout, Timeout::After(10 * second));
                Ok(())
            })
            .unwrap();
    }
    let (mut stream, socket, mut peer) = takeover(straumr_test_host::Peer::backpressure());
    // It is behind by all that the system holds. The calls below find room all the same.
    let sent = straumr_test_base::fill(socket.test_tcp());
    assert!(!socket.has_left());
    for left in [10, 5] {
        stream
            .paced(|_, timeout| {
                assert_eq!(timeout, Timeout::After(left * second));
                clock.advance(5 * second);
                Ok(())
            })
            .unwrap();
        stream.pace.moved(1);
        clock.advance(100 * second);
    }
    let missed = stream.paced::<()>(|_, _| panic!("the block is late"));
    assert_eq!(missed.unwrap_err().kind(), ErrorKind::WouldBlock);
    // Once it has taken everything the next write has the whole time.
    for round in 0..2 {
        stream
            .paced(|_, timeout| {
                assert_eq!(timeout, Timeout::After(10 * second));
                clock.advance(4 * second);
                Ok(())
            })
            .unwrap();
        if round == 0 {
            peer.read_exact(&mut vec![0; sent]).unwrap();
            straumr_test_wait::eventually("all of it", || socket.has_left());
        }
    }
}

/// The engine refuses to ask for the body, by a fault of this server's own. That is
/// nothing the connection said, and everybody hears so, unless the exchange ends by
/// a panic.
#[test]
fn a_refused_interim_response_is_not_the_connections_failure() {
    use crate::{BodyFraming, BodyLimit, FailureCause, FinalStatus, Method, Response};
    for panics in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let limit = Duration::from_secs(5);
        let _peer = straumr_test_host::Peer::connect(listener.local_addr().unwrap(), limit);
        let (socket, _) = listener.accept().unwrap();
        socket.set_nonblocking(true).unwrap();
        let cfg = Config::default();
        let link = link(socket, &cfg);
        let mut app = App::default();
        let (tx, heard) = std::sync::mpsc::channel();
        app.routes.add(
            Method::POST,
            "/",
            BodyLimit(1),
            crate::web::Handler::future(move |req| {
                let read = req.body().blocking().read(&mut [0]).unwrap_err();
                tx.send(matches!(
                    BodyError::of(&read),
                    Some(BodyError::Receive(crate::ReceiveError::Invariant))
                ))
                .unwrap();
                assert!(!panics, "on purpose");
                async { Response::new(FinalStatus::OK) }
            }),
        );
        let req = crate::web::Request::build(Method::POST, "/")
            .header("host", "a")
            .header("expect", "100-continue")
            .body("x")
            .unwrap();
        let mut state = UploadState::wire(
            BodyFraming::Length(std::num::NonZeroU64::new(1).unwrap()),
            Deadline::Never,
            cfg.transport.clocks.clock(),
        );
        // The engine now decides whether to send Continue. Force a duplicate
        // between that decision and the write to exercise an actual refusal.
        state.duplicate_continue = true;
        let state = Arc::new(state);
        let req = crate::streaming::request::Connection {
            info: &ContextInfo::default(),
            threads: &Threads::shared(),
            cfg: &cfg,
        }
        .prepare(
            req.into_head(),
            &crate::streaming::Whose::default(),
            None,
            true,
        );
        // The application has it on another thread.
        let (reading, writing) = crate::reports::Reading::new(Some(Arc::clone(&state.reports)));
        let cell = ParkCell::default();
        let wire = Direct { link, cell: &cell };
        let mut conn = ServerConn::new();
        let head =
            b"POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 1\r\n\r\n";
        assert_eq!(conn.feed(head), head.len());
        assert!(matches!(conn.poll(), Ok(crate::ServerEvent::Request(_))));
        assert!(conn.continue_due());
        let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let exchange = wire.exchange(&mut conn, &app, &cfg, req, state);
            futures_lite::future::block_on(exchange).map(drop)
        }));
        assert_eq!(heard.try_iter().collect::<Vec<_>>(), [true]);
        drop(reading);
        let told = writing.error();
        assert!(BodyError::of(&told).is_none(), "{told:?}");
        match ended {
            Ok(ended) => {
                let failed = ended.unwrap_err();
                assert!(!panics);
                assert_eq!(failed.cause, FailureCause::Internal);
                assert_eq!(failed.phase, Some(Phase::Continue));
                assert_eq!(told.kind(), ErrorKind::Other);
            }
            Err(payload) => {
                assert!(panics);
                assert_eq!(payload.downcast_ref(), Some(&"on purpose"));
                assert_eq!(told.kind(), ErrorKind::BrokenPipe);
            }
        }
    }
}

fn lent() -> Arc<Lent> {
    lend(None, Arc::default())
}
fn lend(upload: Option<Upload>, state: Arc<UploadState>) -> Arc<Lent> {
    Arc::new(Lent {
        upload: TellingMutex::new(upload),
        state,
        begun: AtomicUsize::new(0),
        done: AtomicUsize::new(0),
    })
}
/// An upload of so many bytes, whose head has been read, with the one who sends it.
fn uploading(length: u64, cfg: &Config) -> (Borrowed, straumr_test_host::Peer) {
    upload_with(length, cfg, "")
}
fn upload_with(length: u64, cfg: &Config, field: &str) -> (Borrowed, straumr_test_host::Peer) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let limit = straumr_test_wait::patience();
    let peer = straumr_test_host::Peer::connect(listener.local_addr().unwrap(), limit);
    let (socket, _) = listener.accept().unwrap();
    socket.set_nonblocking(true).unwrap();
    let mut conn = ServerConn::new();
    let head = format!("POST / HTTP/1.1\r\nHost: a\r\n{field}Content-Length: {length}\r\n\r\n");
    assert_eq!(conn.feed(head.as_bytes()), head.len());
    assert!(matches!(conn.poll(), Ok(crate::ServerEvent::Request(_))));
    let clock = cfg.transport.clocks.clock();
    let framing = crate::BodyFraming::Length(std::num::NonZeroU64::new(length).unwrap());
    let state = Arc::new(UploadState::wire(framing, Deadline::Never, clock));
    let upload = Upload {
        link: link(socket, cfg),
        conn,
        pump: cfg.pump(&state).unwrap(),
        state: Arc::clone(&state),
        rest: Vec::new(),
        at: 0,
        ended: false,
        broken: None,
    };
    let borrowed = Borrowed {
        lent: lend(Some(upload), state),
        threads: crate::streaming::Threads::default(),
        waiting: None,
        yield_every: crate::tuning::streaming::UPLOAD_READS,
        reads: 0,
    };
    (borrowed, peer)
}
/// Until the socket has something to read.
fn arrives(body: &Borrowed) {
    let upload = body.lent.lock();
    let socket = upload.as_ref().unwrap().link.stream.endpoint();
    let mut wait = [socket.poll_fd(PollFlags::IN)];
    let limit = rustix::event::Timespec {
        tv_sec: 60,
        tv_nsec: 0,
    };
    // real-time: the system says when.
    assert_eq!(rustix::event::poll(&mut wait, Some(&limit)).unwrap(), 1);
}

/// What has arrived is read where the body is polled. Only a wait takes a thread.
#[test]
fn an_upload_that_has_arrived_takes_no_thread() {
    let (mut body, mut peer) = uploading(6, &Config::default());
    body.threads.set_barren(true);
    let mut cx = Context::from_waker(Waker::noop());
    let mut out = [0; 9];
    for part in [b"abc", b"def"] {
        peer.write_all(part).unwrap();
        arrives(&body);
        let read = body.poll_feed(&mut cx, &mut out, ReadMode::Async);
        assert!(matches!(read, Poll::Ready(Ok(3))));
        assert_eq!(&out[..3], part);
    }
    assert!(matches!(
        body.poll_feed(&mut cx, &mut out, ReadMode::Async),
        Poll::Ready(Ok(0))
    ));
    let (mut body, _peer) = uploading(6, &Config::default());
    body.threads.set_barren(true);
    let read = body.poll_feed(&mut cx, &mut out, ReadMode::Async);
    assert!(matches!(read, Poll::Ready(Err(BodyError::NoThread(_)))));
}

/// The reader makes room for others with something in hand. The client that has gone right
/// behind it is found only after the application had its turn.
#[test]
fn an_upload_that_makes_room_for_others_comes_before_a_look() {
    let cfg = Config::default();
    // Whole, or cut short.
    for (length, whole) in [(3, true), (4, false)] {
        let (mut body, mut peer) = uploading(length, &cfg);
        body.yield_every = 1;
        body.threads.set_barren(true);
        let signal = Arc::<Flag>::default();
        let waker = Waker::from(Arc::clone(&signal));
        let mut cx = Context::from_waker(&waker);
        peer.write_all(b"abc").unwrap();
        peer.shutdown(std::net::Shutdown::Write).unwrap();
        let mut out = [0; 9];
        let mut read = 0;
        let ended = loop {
            arrives(&body);
            let turn = body.lent.turn();
            match body.poll_feed(&mut cx, &mut out, ReadMode::Async) {
                Poll::Pending => {
                    assert!(signal.take());
                    let look = body.lent.look(&cx, turn);
                    assert_eq!(look.map_err(Failed::into_error).unwrap(), None);
                }
                Poll::Ready(Ok(n)) => {
                    read += n;
                    if n == 0 || read as u64 == length {
                        break true;
                    }
                }
                Poll::Ready(Err(_)) => break false,
            }
        };
        assert_eq!((read, ended), (3, whole));
    }
}

/// The connection notices the cutoff before the reader gets a thread.
#[test]
fn a_pending_upload_names_its_wait_before_the_worker_runs() {
    for (field, dropped, expected) in [
        ("", false, Phase::Body),
        ("Expect: 100-continue\r\n", false, Phase::Continue),
        ("", true, Phase::Handler),
    ] {
        let (body, _peer) = upload_with(6, &Config::default(), field);
        let state = &body.lent.state;
        let mut held = body.lent.lock();
        let upload = held.as_mut().unwrap();
        assert!(matches!(upload.arrived(), Arrived::Nothing(_)));
        if dropped {
            state.close();
        }
        let failed = state.lose_blocking(crate::Cancelled::DrainExpired.into());
        assert_eq!(failed.phase, Some(expected));
    }
}

/// The time of the peer runs from the read that found nothing, however late a
/// thread comes to wait for it.
#[test]
fn a_wait_for_an_upload_begins_with_the_read_that_found_nothing() {
    let clock = HandClock::new();
    let mut cfg = Config {
        upload_timeout: straumr_base::time::Timeout::After(Duration::from_secs(1)),
        ..Config::default()
    };
    cfg.transport.clocks.monotonic = Some(clock.handle());
    let (body, mut peer) = uploading(6, &cfg);
    let begun = match body.lent.lock().as_mut().unwrap().arrived() {
        Arrived::Nothing(Some(begun)) => begun,
        _ => panic!("nothing was sent"),
    };
    clock.advance(Duration::from_secs(2));
    peer.write_all(b"abc").unwrap();
    arrives(&body);
    Fetching::new(&body.lent).0.run(Some(begun));
    let failure = body.lent.state.failure();
    assert!(matches!(
        failure,
        Some(BodyError::Receive(crate::ReceiveError::Timeout(
            crate::UploadLimit::Progress
        )))
    ));
}

#[cfg(feature = "tls")]
struct Heard {
    events: std::sync::mpsc::Receiver<crate::ListenerEvent>,
    _sink: crate::EventSink,
}
#[cfg(feature = "tls")]
fn admitted() -> (Arc<Slot>, Heard, straumr_test_host::Peer) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    // A small window that stays so, or there may be room for all that somebody sends.
    let limit = straumr_test_wait::patience();
    let peer = straumr_test_host::Peer::connect_with_buffer(addr, 1 << 16, limit);
    let (socket, _) = listener.accept().unwrap();
    socket.set_nonblocking(true).unwrap();
    let inbound = Inbound::Plain(endpoint::Endpoint::Tcp(Arc::new(socket)));
    let (tx, events) = std::sync::mpsc::sync_channel(4);
    let sink = crate::EventSink::new(tx);
    let mut slot = Slot::register(
        &inbound,
        crate::blocking::listener::Registration::Claimed,
        crate::clock::system(),
    );
    slot.whose = crate::streaming::Whose {
        events: sink.weak(),
        ..slot.whose.clone()
    };
    let heard = Heard {
        events,
        _sink: sink,
    };
    (Arc::new(slot), heard, peer)
}
/// The link of one that is there without TLS.
#[cfg(feature = "tls")]
fn attached(slot: &Arc<Slot>, cfg: &Config) -> Link<Transport> {
    Link {
        stream: Transport::Plain(Plain::new(slot.socket().clone())),
        io: crate::blocking::transport::Conn::attached(
            cfg.transport.clone(),
            cfg.transport.clocks.now(),
            slot,
        ),
        patience: crate::streaming::quiet::Patience::of(cfg),
        on_disconnect: cfg.on_disconnect,
        ahead: Ahead::default(),
    }
}
#[cfg(feature = "tls")]
fn failures(heard: &Heard) -> Vec<(Phase, crate::FailureCause)> {
    let told = |event| match event {
        crate::ListenerEvent::Failure { phase, cause, .. } => (phase, cause),
        other => panic!("{other:?}"),
    };
    heard.events.try_iter().map(told).collect()
}

/// It comes to wait only after the poller has ended, with an error of its own
/// to tell or without, and the system may have no thread for anybody.
#[cfg(feature = "tls")]
#[test]
fn a_connection_that_waits_too_late_tells_what_it_knows() {
    use crate::{FailureCause, blocking::listener::Fate};
    let cut = FailureCause::Cancelled(Cancelled::Forced);
    for (queued, own, expected) in [
        (false, true, FailureCause::Application),
        (true, true, FailureCause::Application),
        // These never see their end.
        (true, false, cut),
        (false, false, cut),
    ] {
        let (slot, events, _peer) = admitted();
        slot.phase(Phase::Upgrade);
        let threads = crate::streaming::Threads::default();
        let (poller, watcher) = Poller::start(
            straumr_host::BlockingClock::system(),
            threads.clone(),
            crate::tuning::streaming::DEFAULT_POLL_RETRY,
        )
        .unwrap();
        let cell = Arc::new(ParkCell::default());
        let life = Life::attached(
            &Config::default().transport,
            straumr_base::time::TimeBase::System.reading(Instant::now()),
            &slot,
        );
        let outbox = Outbox::new(
            (slot.socket().clone(), crate::test_key(1, 0)),
            &poller,
            straumr_host::BlockingClock::system(),
            crate::life::Limits::listener(Arc::clone(slot.hall()), Deadline::Never, system()),
            (usize::MAX, straumr_base::time::Timeout::Off),
        );
        let inner = Arc::clone(&cell);
        let limits = life.limits().clone();
        let future = Box::pin(async move {
            let mut ending = crate::life::Guard::new(&life);
            let ask = if queued {
                // It is out by the time anybody could wait for it.
                Ask::Sent(Times::default(), outbox)
            } else {
                Ask::Session {
                    interest: Interest::Input,
                    times: Times::default(),
                    rung: Arc::default(),
                    outbox,
                    told: true,
                }
            };
            inner.park(ask).await;
            if !own {
                std::future::poll_fn(|_| inner.wait::<()>(Ask::called())).await;
            }
            ending.finish(Err(Failed::application(io::Error::other(
                "the session's own",
            ))));
        });
        let exec = Exec {
            future,
            cell,
            call: Arc::new(Call {
                key: crate::test_id(1),
                made: AtomicBool::new(false),
                poller: Arc::downgrade(&poller),
            }),
            poller,
            leave: crate::streaming::sync::Scope::new(),
            limits,
            crowd: Crowd::default(),
            slot: Arc::clone(&slot),
        };
        slot.meet(Fate::Forced);
        drop(watcher);
        threads.set_barren(true);
        exec.run(None);
        let expected = vec![(Phase::Upgrade, expected)];
        assert_eq!(failures(&events), expected, "queued={queued} own={own}");
    }
}

/// It has given up for a reason of its own, and only waits for its output. The
/// end of the server is no better reason.
#[cfg(feature = "tls")]
#[test]
fn a_session_that_has_failed_says_so_whatever_ends_its_output() {
    use crate::{FailureCause, blocking::listener::Fate};
    for off_thread in [None, Some(false), Some(true)] {
        let (slot, _events, _peer) = admitted();
        let (poller, watcher) = Poller::start(
            straumr_host::BlockingClock::system(),
            crate::streaming::Threads::default(),
            crate::tuning::streaming::DEFAULT_POLL_RETRY,
        )
        .unwrap();
        let outbox = Outbox::new(
            (slot.socket().clone(), crate::test_key(1, 0)),
            &poller,
            straumr_host::BlockingClock::system(),
            crate::life::Limits::listener(Arc::clone(slot.hall()), Deadline::Never, system()),
            (usize::MAX, straumr_base::time::Timeout::Off),
        );
        let output = Arc::clone(&outbox);
        let open = move || {
            // More than the system keeps for a peer.
            output
                .push(&vec![1; 16 << 20], Deadline::Never)
                .map_err(|e| output.reported(e))?;
            Err(io::Error::other("the session's own"))
        };
        let cell = ParkCell::default();
        let life = Life::attached(
            &Config::default().transport,
            straumr_base::time::Reading::system(),
            &slot,
        );
        let session = parked(
            open,
            Arc::default(),
            &cell,
            Owner(Arc::clone(&outbox)),
            &life,
        );
        let mut session = std::pin::pin!(session);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(session.as_mut().poll(&mut cx).is_pending());
        assert!(matches!(cell.take(), Some(Ask::Sent(..))));
        if let Some(off_thread) = off_thread {
            let fail = || drop(outbox.fail(io::ErrorKind::BrokenPipe.into()));
            if off_thread {
                thread::scope(|scope| scope.spawn(fail).join().unwrap());
            } else {
                fail();
            }
        } else {
            slot.meet(Fate::Forced);
        }
        drop(watcher);

        let start = Instant::now();
        let failed = loop {
            if let Poll::Ready(ended) = session.as_mut().poll(&mut cx) {
                break ended.unwrap_err();
            }
            // The pump can still be settling. Consume each poll's wait as the driver does.
            assert!(matches!(cell.take(), Some(Ask::Sent(..))));
            assert!(
                start.elapsed() < straumr_test_wait::patience(),
                "it waits on"
            );
            thread::yield_now();
        };
        assert_eq!(failed.cause, FailureCause::Application);
        let cut = outbox.check().unwrap_err();
        if off_thread.is_some() {
            assert_eq!(cut.kind(), io::ErrorKind::BrokenPipe);
        } else {
            assert!(matches!(cut, Halt::Over(Cancelled::Forced)));
        }
    }
}

#[cfg(all(feature = "tls", any(target_os = "linux", target_os = "android")))]
#[test]
fn a_taken_socket_tracks_the_write_allowance() {
    use straumr_base::time::Timeout;
    let (slot, _events, _peer) = admitted();
    let cfg = Config::default();
    let mut stream = Stream::new(
        attached(&slot, &cfg),
        crate::tuning::StreamTimeouts::upgraded(&cfg.transport),
    );
    let endpoint::Endpoint::Tcp(socket) = slot.socket() else {
        panic!("TCP listener")
    };
    let socket = socket2::SockRef::from(&**socket);
    for (timeout, expected) in [
        (
            Timeout::After(Duration::from_secs(135)),
            Some(Duration::from_secs(135)),
        ),
        (Timeout::Off, None),
        (cfg.transport.write_timeout, Some(Duration::from_secs(90))),
    ] {
        stream.try_set_write_timeout(timeout).unwrap();
        assert_eq!(socket.tcp_user_timeout().unwrap(), expected);
    }
}

/// The server shuts the socket between the look and the attempt, which then fails for that. The
/// session hears of the abort and not of a peer that has left.
#[cfg(feature = "tls")]
#[test]
fn an_upgraded_stream_is_told_of_the_abort_that_broke_its_output() {
    use crate::blocking::listener::Fate;
    let stream = || {
        let (slot, _events, peer) = admitted();
        let cfg = Config::default();
        let stream = Stream::new(
            attached(&slot, &cfg),
            crate::tuning::StreamTimeouts::upgraded(&cfg.transport),
        );
        (slot, stream, peer)
    };
    let abort = |slot: &Slot| slot.meet(Fate::Forced);
    let told = |error: io::Error| {
        assert_eq!(
            crate::time::cancelled(&error),
            Some(Cancelled::Forced),
            "{error:?}"
        );
    };

    let (slot, some, _peer) = stream();
    let wrote = some.call().write_some(
        some.pace.timeout(),
        || Ok(some.link.io.end()?),
        &mut &some.link,
        |link| {
            abort(&slot);
            link.write_at_once(b"x")
        },
        |link| link.offer(),
    );
    told(wrote.unwrap_err());

    let (slot, stream, _peer) = stream();
    let put = stream.put_out(stream.pace.timeout(), || {
        abort(&slot);
        stream.link.write_at_once(b"x")
    });
    told(put.unwrap_err());
    // What a look at the peer makes of it.
    let halt = stream.link.write_at_once(b"x").unwrap_err();
    let failed = departed(halt);
    assert_eq!(
        failed.cause,
        crate::FailureCause::Cancelled(Cancelled::Forced)
    );
}

/// The server is aborted, and ends before the connection could hear of it.
#[cfg(feature = "tls")]
#[test]
fn a_connection_that_is_dropped_with_a_request_is_told_whatever_it_was_at() {
    use crate::{FailureCause, blocking::listener::Fate};
    for (phase, told) in [
        (Phase::Head, false),
        (Phase::Handler, true),
        (Phase::Response, true),
        (Phase::Upgrade, true),
        (Phase::Linger, false),
    ] {
        let (slot, events, _peer) = admitted();
        slot.phase(phase);
        let life = Life::attached(
            &Config::default().transport,
            straumr_base::time::TimeBase::System.reading(Instant::now()),
            &slot,
        );
        let ending = crate::life::Guard::new(&life);
        slot.meet(Fate::Forced);
        drop(ending);
        let cut = (phase, FailureCause::Cancelled(Cancelled::Forced));
        let expected = if told { vec![cut] } else { vec![] };
        assert_eq!(failures(&events), expected);
    }
}

#[test]
fn only_socket_readiness_counts_against_the_room_wait() {
    let now = Instant::now();
    for reason in [
        WakeReason::Notified,
        WakeReason::Looked,
        WakeReason::Expired,
        WakeReason::Stopping,
    ] {
        let mut crowd = Crowd::default();
        assert!(crowd.waits(now, None));
        for _ in 0..=VAIN_WAITS {
            assert!(crowd.waits(now, Some(reason)));
        }
        for _ in 0..VAIN_WAITS {
            assert!(crowd.waits(now, Some(WakeReason::Ready)));
        }
        assert!(!crowd.waits(now, Some(WakeReason::Ready)));
    }
}

#[test]
fn a_socket_that_only_says_it_has_room_is_given_time() {
    let mut now = Instant::now();
    let mut crowd = Crowd::default();
    // The first wait, and as many as may have sent part of a record.
    for _ in 0..=crate::tuning::streaming::VAIN_WAITS {
        assert!(crowd.waits(now, Some(WakeReason::Ready)));
    }
    // Then every other time, for as long as nothing changes.
    for _ in 0..3 {
        assert!(!crowd.waits(now, Some(WakeReason::Ready)));
        now += endpoint::PACE;
        assert!(crowd.waits(now, Some(WakeReason::Ready)));
    }
    // It was full in earnest.
    now += endpoint::PACE;
    for _ in 0..=crate::tuning::streaming::VAIN_WAITS {
        assert!(crowd.waits(now, Some(WakeReason::Ready)));
    }
    assert!(!crowd.waits(now, Some(WakeReason::Ready)));
}

/// Only a look after a turn of the application's in which it could see what
/// came of a read counts, and whoever could not look is woken.
#[test]
fn the_application_comes_first_after_a_read_for_its_body() {
    let lent = lent();
    let signal = Arc::<Flag>::default();
    let waker = Waker::from(Arc::clone(&signal));
    let cx = Context::from_waker(&waker);
    let look = |turn| lent.look(&cx, turn).map_err(Failed::into_error).unwrap();
    // One that ends during the turn it began in.
    let turn = lent.turn();
    let (fetching, waiting) = Fetching::new(&lent);
    fetching.run(None);
    assert!(waiting.is_closed());
    assert_eq!(look(turn), None);
    // One that takes longer, and ends without having run at all.
    let turn = lent.turn();
    let (fetching, waiting) = Fetching::new(&lent);
    assert_eq!(look(turn), Some(Interest::Called));
    assert!(!signal.take() && !waiting.is_closed());
    drop(fetching);
    assert!(signal.take() && waiting.is_closed());
    assert_eq!(look(turn), None);
    let turn = lent.turn();
    assert_eq!(look(turn), Some(Interest::Called));
}

/// Whoever holds the connection is not waited for, and a panic of theirs
/// does not pass for that.
#[test]
fn a_look_waits_for_nobody() {
    let lent = lent();
    let signal = Arc::<Flag>::default();
    let waker = Waker::from(Arc::clone(&signal));
    let cx = Context::from_waker(&waker);
    let reading = lent.borrow();
    assert!(matches!(lent.look(&cx, 0), Ok(Some(Interest::Called))));
    assert!(!signal.take());
    drop(reading);
    assert!(signal.take());
    let panics = std::panic::AssertUnwindSafe(|| {
        let _reading = lent.borrow();
        panic!("test panic while reading");
    });
    assert!(std::panic::catch_unwind(panics).is_err());
    assert!(lent.upload.is_poisoned());
    assert!(lent.look(&cx, 0).is_ok());
    assert!(!lent.upload.is_poisoned());
}

#[test]
fn an_unserved_web_server_stops_even_with_a_handle_left() {
    for serve in [false, true] {
        let server = Server::new(App::default());
        let handle = server.shutdown_handle();
        let mut stopped = handle.token().stopped();
        let flag = Arc::new(Flag::default());
        let waker = Waker::from(Arc::clone(&flag));
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut stopped).poll(&mut cx).is_pending());
        if serve {
            assert_eq!(server.validate(), Err(InvalidSetting::NoListener));
            assert!(server.serve().is_err());
        } else {
            drop(server);
        }
        assert!(flag.take());
        assert!(Pin::new(&mut stopped).poll(&mut cx).is_ready());
        assert!(handle.token().stopping());
    }
}

/// A task may disappear between any two HTTP/2 polls. An excuse is
/// provisional, but a report or the release of the socket is final.
#[cfg(feature = "tls")]
#[test]
fn a_parked_connection_reports_only_unfinished_work() {
    use crate::blocking::listener::Fate;
    for (revoke, settled, expected) in [
        (false, None, vec![]),
        (
            true,
            None,
            vec![crate::FailureCause::Cancelled(Cancelled::Forced)],
        ),
        (true, Some(false), vec![]),
        (true, Some(true), vec![crate::FailureCause::Transport]),
    ] {
        let (slot, events, _peer) = admitted();
        let cfg = crate::TransportConfig::default();
        let life = Life::attached(&cfg, cfg.clocks.now(), &slot);
        life.phase(Phase::Response);
        let guard = crate::life::Guard::new(&life);
        life.excuse(true);
        if let Some(failed) = settled {
            life.settle(failed.then(|| Failed::wire(io::ErrorKind::BrokenPipe.into())));
        }
        if revoke {
            life.excuse(false);
        }
        slot.meet(Fate::Forced);
        drop(guard);
        assert_eq!(
            failures(&events),
            expected
                .into_iter()
                .map(|cause| (Phase::Response, cause))
                .collect::<Vec<_>>()
        );
    }
}

#[cfg(test)]
use crate::web::{App, blocking::Server};

#[test]
fn an_immediate_upload_probe_keeps_its_body_deadline() {
    let cfg = Config {
        upload_timeout: straumr_base::time::Timeout::After(Duration::ZERO),
        ..Config::default()
    };
    let (body, _peer) = uploading(6, &cfg);
    assert!(matches!(
        body.lent.lock().as_mut().unwrap().arrived(),
        Arrived::Something
    ));
    assert!(matches!(
        body.lent.state.failure(),
        Some(BodyError::Receive(crate::ReceiveError::Timeout(
            crate::UploadLimit::Progress
        )))
    ));
}

#[cfg(feature = "tls")]
#[test]
fn an_abandoned_request_reports_the_recorded_deadline_without_reading_time() {
    let (slot, events, _peer) = admitted();
    let mut cfg = crate::TransportConfig::default();
    cfg.clocks.monotonic = Some(straumr_base::Shared::new(
        straumr_test_host::AskedClock::new(|| panic!("clock during drop")),
    ));
    cfg.connection_timeout = straumr_base::time::Timeout::After(Duration::ZERO);
    let start = straumr_base::time::Reading::system();
    let life = Life::attached(&cfg, start, &slot);
    life.phase(Phase::Handler);
    let guard = crate::life::Guard::new(&life);
    assert_eq!(
        life.limits().sample(|| start).unwrap_err(),
        Cancelled::ConnectionDeadline
    );
    drop(guard);
    assert_eq!(
        failures(&events),
        vec![(
            Phase::Connection,
            crate::FailureCause::Cancelled(Cancelled::ConnectionDeadline)
        )]
    );
}

#[cfg(feature = "tls")]
#[test]
fn a_parked_session_can_read_again_after_finding_nothing() {
    let (slot, _events, mut peer) = admitted();
    let cfg = Config::default();
    let mut link = attached(&slot, &cfg);
    let (poller, _watcher) = Poller::start(
        straumr_host::BlockingClock::system(),
        crate::streaming::Threads::default(),
        crate::tuning::streaming::DEFAULT_POLL_RETRY,
    )
    .unwrap();
    let outbox = Outbox::new(
        (slot.socket().clone(), slot.seat.key),
        &poller,
        straumr_host::BlockingClock::system(),
        link.io.life().limits().clone(),
        (crate::BLOCK, straumr_base::time::Timeout::Off),
    );
    outbox.begin().unwrap();
    link.stream.queue(outbox);
    let mut stream = Stream::new(
        link,
        crate::tuning::StreamTimeouts::upgraded(&cfg.transport),
    );
    let mut b = [0];
    assert_eq!(
        stream.read(&mut b).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    peer.write_all(b"x").unwrap();
    straumr_test_wait::eventually("the next readable event", || match stream.read(&mut b) {
        Ok(1) => true,
        Err(error) if error.kind() == ErrorKind::WouldBlock => false,
        other => panic!("the session lost the connection: {other:?}"),
    });
    assert_eq!(&b, b"x");
}

#[cfg(feature = "tls")]
#[test]
fn an_interrupted_session_parks_between_looks_and_hears_notifications() {
    let (slot, _events, _peer) = admitted();
    let life = Life::attached(
        &Config::default().transport,
        straumr_base::time::Reading::system(),
        &slot,
    );
    let (poller, _watcher) = Poller::start(
        straumr_host::BlockingClock::system(),
        crate::streaming::Threads::default(),
        crate::tuning::streaming::DEFAULT_POLL_RETRY,
    )
    .unwrap();
    let outbox = Outbox::new(
        (slot.socket().clone(), slot.seat.key),
        &poller,
        straumr_host::BlockingClock::system(),
        life.limits().clone(),
        (crate::BLOCK, straumr_base::time::Timeout::Off),
    );
    let rung = Arc::<AtomicBool>::default();
    let cell = ParkCell::default();
    let output = Arc::clone(&outbox);
    let (sent, events) = std::sync::mpsc::channel();
    let on = move |event| {
        sent.send(event).unwrap();
        if event == Event::Readable {
            assert!(output.hear().unwrap());
            output.interrupted();
        }
        Ok(Next::Wait)
    };
    let mut session = std::pin::pin!(parked(
        || Ok(Box::new(on)),
        Arc::clone(&rung),
        &cell,
        Owner(outbox),
        &life
    ));
    let mut cx = Context::from_waker(Waker::noop());
    for event in [
        Event::Readable,
        Event::Notified,
        Event::Readable,
        Event::Stopping,
    ] {
        if event == Event::Notified {
            rung.store(true, Ordering::Release);
        } else if event == Event::Stopping {
            slot.meet(crate::blocking::listener::Fate::Stopped);
        }
        assert!(session.as_mut().poll(&mut cx).is_pending());
        assert!(matches!(
            cell.take(),
            Some(Ask::Session {
                times: Times { look: Some(_), .. },
                ..
            })
        ));
        assert_eq!(events.try_iter().collect::<Vec<_>>(), [event]);
    }
    slot.meet(crate::blocking::listener::Fate::Forced);
    assert!(matches!(
        session.as_mut().poll(&mut cx),
        Poll::Ready(Err(_))
    ));
    assert!(events.try_recv().is_err());
}
