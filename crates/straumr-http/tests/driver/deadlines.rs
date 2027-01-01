use super::*;
use straumr_base::time::Timeout;

/// Advance between peer actions, while arming the driver's own timers
/// for the requested durations. These timers are all off or days away.
struct Recorder {
    clock: straumr_base::Shared<dyn Clock>,
    offset: straumr_base::time::TimeSource<AtomicU32>,
    armed: std::sync::Mutex<Vec<Duration>>,
}
impl Recorder {
    fn new(driver: Driver) -> Arc<Self> {
        Arc::new(Self {
            clock: driver.try_clock().unwrap(),
            offset: straumr_base::time::TimeSource::new(AtomicU32::new(0)),
            armed: std::sync::Mutex::default(),
        })
    }
    fn step(&self) {
        self.offset.fetch_add(1, Ordering::SeqCst);
    }
    /// No timer for a timeout that is off. A finite one is armed, in steps.
    fn check(&self, timeout: Timeout) {
        let armed = self.armed.lock().unwrap();
        assert_eq!(armed.is_empty(), timeout == Timeout::Off, "{armed:?}");
        assert!(
            armed
                .iter()
                .all(|ahead| *ahead <= straumr_base::time::MAX_WAIT),
            "{armed:?}"
        );
    }
}
// own clock: the time of the driver, moved on, whose sleeps are the driver's.
impl Clock for Recorder {
    fn base(&self) -> straumr_base::time::TimeBase {
        self.offset.base()
    }
    fn now(&self) -> std::time::Instant {
        self.clock.now() + T * self.offset.load(Ordering::SeqCst)
    }
    fn sleep_until(&self, at: std::time::Instant) -> Sleep {
        let ahead = at.saturating_duration_since(self.now());
        self.armed.lock().unwrap().push(ahead);
        self.clock.sleep_until(self.clock.now() + ahead)
    }
}

/// Every timeout off, or as long as a finite one can be.
fn patient(protocol: HttpProtocol, timeout: Timeout, clock: &Arc<Recorder>) -> Config {
    let positive = match timeout {
        Timeout::Off => Timeout::Off,
        Timeout::After(t) => Timeout::After(NonZeroDuration::new(t).unwrap()),
    };
    let mut cfg = Config {
        clock: Some(straumr_base::Shared::new(Arc::<Recorder>::clone(clock))),
        protocol: spoken(protocol),
        connect_timeout: positive,
        head_timeout: timeout,
        idle_timeout: timeout,
        total_timeout: timeout,
        continue_timeout: timeout,
        dial: straumr_dial::DialOptions {
            keepalive: Timeout::Off,
            ..Default::default()
        },
        #[cfg(feature = "h2")]
        ping_interval: positive,
        #[cfg(feature = "h2")]
        ping_timeout: positive,
        idle_pool: Some(IdlePool {
            timeout: positive,
            ..Config::default().idle_pool.unwrap()
        }),
        ..Config::default()
    };
    cfg.dial.attempt_delay = timeout;
    cfg
}
const PATIENT: [Timeout; 2] = [Timeout::Off, Timeout::After(Duration::MAX)];
/// Move the clock between stages of the exchange and before reuse.
fn late_h1_peer(clock: Arc<Recorder>) -> (String, thread::JoinHandle<()>) {
    server(move |mut s| {
        assert!(head(&mut s).contains("expect: 100-continue"));
        // Nothing but the peer's word releases the upload.
        clock.step();
        s.set_read_timeout(Timeout::After(Duration::ZERO));
        let early = s.read(&mut [0]).map_err(|e| e.kind());
        assert_eq!(early, Err(io::ErrorKind::WouldBlock));
        s.set_read_timeout(Timeout::After(patience()));
        s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").unwrap();
        let mut body = [0; 4];
        s.read_exact(&mut body).unwrap();
        clock.step();
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\no")
            .unwrap();
        clock.step();
        s.write_all(b"k").unwrap();
        head(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nagain")
            .unwrap();
        assert_eq!(s.read(&mut [0]).unwrap(), 0);
    })
}
#[cfg(feature = "h2")]
fn late_h2_peer(clock: Arc<Recorder>) -> (String, thread::JoinHandle<()>) {
    h2_peer(move |s| {
        clock.step();
        s.write_all(&frame(1, 4, 1, b"\x88")).unwrap();
        clock.step();
        s.write_all(&frame(0, 1, 1, b"ok")).unwrap();
        while read_frame(s).0 != 1 {}
        s.write_all(&frame(1, 4, 3, b"\x88")).unwrap();
        s.write_all(&frame(0, 1, 3, b"again")).unwrap();
        drop(io::copy(s, &mut io::sink()));
    })
}
fn first_request(protocol: HttpProtocol, url: &str) -> Request {
    if protocol != HttpProtocol::Http1 {
        return Request::get(url).build().unwrap();
    }
    Request::builder(Method::POST, url)
        .body(Body::bytes("test"))
        .expect_continue()
        .build()
        .unwrap()
}
#[test]
fn driver_timeouts_can_be_off_or_huge() {
    for timeout in PATIENT {
        for &protocol in PROTOCOLS {
            let clock = Recorder::new(Driver::Blocking);
            let (url, peer) = match protocol {
                HttpProtocol::Http1 => late_h1_peer(Arc::clone(&clock)),
                #[cfg(feature = "h2")]
                HttpProtocol::Http2 => late_h2_peer(Arc::clone(&clock)),
                _ => unreachable!("{protocol:?}"),
            };
            let client = BlockingClient::try_new(patient(protocol, timeout, &clock)).unwrap();
            let request = first_request(protocol, &url)
                .into_builder()
                .timeout(timeout)
                .head_timeout(timeout)
                .build()
                .unwrap();
            let response = client.send(request).unwrap();
            assert_eq!(response.bytes().unwrap(), b"ok");
            clock.step();
            let response = client.send(Request::get(&url).build().unwrap()).unwrap();
            assert_eq!(response.bytes().unwrap(), b"again");
            drop(client);
            straumr_test_wait::joined("the peer", patience(), peer);
            clock.check(timeout);
        }
    }
}
#[cfg(feature = "tokio")]
#[test]
fn tokio_timeouts_can_be_off_or_huge() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for timeout in PATIENT {
        for &protocol in PROTOCOLS {
            let clock = runtime.block_on(async { Recorder::new(Driver::Tokio) });
            let (url, peer) = match protocol {
                HttpProtocol::Http1 => late_h1_peer(Arc::clone(&clock)),
                #[cfg(feature = "h2")]
                HttpProtocol::Http2 => late_h2_peer(Arc::clone(&clock)),
                _ => unreachable!("{protocol:?}"),
            };
            runtime.block_on(async {
                let client = Client::try_tokio(patient(protocol, timeout, &clock)).unwrap();
                let response = client.send(first_request(protocol, &url)).await.unwrap();
                assert_eq!(response.bytes().await.unwrap(), b"ok");
                clock.step();
                let again = Request::get(&url).build().unwrap();
                let response = client.send(again).await.unwrap();
                assert_eq!(response.bytes().await.unwrap(), b"again");
                drop(client);
                straumr_test_wait::woken_within(patience(), async {
                    while !peer.is_finished() {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("waiting for the peer to see shutdown");
            });
            straumr_test_wait::joined("the peer", patience(), peer);
            clock.check(timeout);
        }
    }
}

/// All four count from one instant, which does not pass before each of them
/// waits, for the dial or for whoever has it.
#[test]
#[cfg(feature = "h2")]
fn driver_callers_share_a_dial_and_its_timeout() {
    // Wherever the dial can bring HTTP/2.
    for (protocol, url) in [
        (ProtocolPolicy::Http2PriorKnowledgeOnHttp, "http://dummy/"),
        (ProtocolPolicy::NegotiateHttp2OverTls, "https://dummy/"),
    ] {
        callers_share_a_dial(protocol, url);
    }
}
#[cfg(feature = "h2")]
fn callers_share_a_dial(protocol: ProtocolPolicy, url: &str) {
    let never = Arc::new(Never(AtomicUsize::new(0)));
    let clock = HandClock::new();
    let c = BlockingClient::try_new(Config {
        protocol,
        connector: straumr_base::Shared::new(Arc::<Never>::clone(&never)),
        connect_timeout: Timeout::After(NonZeroDuration::new(T).unwrap()),
        clock: Some(clock.handle()),
        ..setup()
    })
    .unwrap();
    let end = clock.time() + T;
    thread::scope(|s| {
        let callers = [(); 4].map(|()| {
            s.spawn(|| {
                let sent = c.send(Request::get(url).build().unwrap());
                let error = sent.err().unwrap();
                assert_eq!(error.kind(), ErrorKind::ConnectTimeout);
                error.connect_stage().unwrap()
            })
        });
        // The dial begins only after its own wait is armed.
        until(
            "four timers and the shared dial",
            || waiting_for(&clock, end) >= 4 && never.0.load(Ordering::SeqCst) > 0,
            || clock.advance(PAST_ALL),
        );
        clock.advance(T);
        // One had the dial, and the others waited for it.
        let stages = callers.map(|caller| caller.join().unwrap());
        let of = |stage| stages.iter().filter(|s| **s == stage).count();
        assert_eq!(of(ConnectStage::Connector), 1);
        assert_eq!(of(ConnectStage::Pool), 3);
    });
    assert_eq!(never.0.load(Ordering::SeqCst), 1);
}

/// The timeout of one request says nothing to another that has time left. One of
/// a limit that the connector has itself does.
#[test]
#[cfg(feature = "h2")]
fn driver_a_timeout_is_shared_only_if_it_is_the_connectors_own() {
    struct Slow {
        dials: AtomicUsize,
        fail: async_channel::Receiver<()>,
        own: bool,
    }
    impl Connector for Slow {
        /// It does not say where it was.
        fn connect(&self, _: Target) -> Connect<'_> {
            self.dials.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                assert!(self.fail.recv().await.is_err());
                Err(ConnectError::timeout(
                    ConnectorStage::Connector,
                    if self.own {
                        ConnectLimit::Connector
                    } else {
                        ConnectLimit::Share
                    },
                ))
            })
        }
    }
    for (own, dials) in [(true, 1), (false, 2)] {
        let (go, fail) = async_channel::unbounded::<()>();
        let slow = Arc::new(Slow {
            dials: AtomicUsize::new(0),
            fail,
            own,
        });
        let clock = HandClock::new();
        let c = BlockingClient::try_new(Config {
            protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
            connector: straumr_base::Shared::new(Arc::<Slow>::clone(&slow)),
            connect_timeout: Timeout::After(NonZeroDuration::new(T).unwrap()),
            clock: Some(clock.handle()),
            ..setup()
        })
        .unwrap();
        let send = || {
            let error = c
                .send(Request::get("http://dummy/").build().unwrap())
                .err()
                .unwrap();
            assert_eq!(error.kind(), ErrorKind::ConnectTimeout);
            assert_eq!(error.connect_stage(), Some(ConnectStage::Connector));
        };
        thread::scope(|s| {
            s.spawn(send);
            until(
                "the slow dial to start",
                || slow.dials.load(Ordering::SeqCst) == 1,
                || {
                    let _closed = go.close();
                },
            );
            clock.advance(T / 2);
            let end = clock.time() + T;
            s.spawn(send);
            until(
                "the shared deadline to arm",
                || waiting_for(&clock, end) > 0,
                || {
                    let _closed = go.close();
                },
            );
            // Every dial fails from now on.
            drop(go);
        });
        assert_eq!(slow.dials.load(Ordering::SeqCst), dials);
    }
}
/// A dial that fails when its request is out of time has still failed for whoever
/// waits, and is the cause of that timeout.
#[test]
#[cfg(feature = "h2")]
fn driver_a_failure_behind_the_total_is_shared_as_it_was() {
    struct Refused {
        clock: Arc<HandClock>,
        dials: AtomicUsize,
        fail: async_channel::Receiver<()>,
    }
    impl Connector for Refused {
        fn connect(&self, _: Target) -> Connect<'_> {
            self.dials.fetch_add(1, Ordering::SeqCst);
            let (clock, fail) = (Arc::clone(&self.clock), self.fail.clone());
            Box::pin(async move {
                assert!(fail.recv().await.is_err());
                clock.advance(T);
                let refused = io::ErrorKind::ConnectionRefused.into();
                let error = socket::DialError::Unreachable(refused);
                Err(ConnectError::from_dial(
                    ConnectorStage::Dial,
                    error,
                    Deadline::Never,
                ))
            })
        }
    }
    let (go, fail) = async_channel::unbounded::<()>();
    let clock = HandClock::new();
    let route = Arc::new(Refused {
        clock: Arc::clone(&clock),
        dials: AtomicUsize::new(0),
        fail,
    });
    let c = BlockingClient::try_new(Config {
        protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
        connector: straumr_base::Shared::new(Arc::<Refused>::clone(&route)),
        connect_timeout: Timeout::Off,
        clock: Some(clock.handle()),
        ..setup()
    })
    .unwrap();
    let send = |total| {
        let request = Request::get("http://dummy/")
            .timeout(total)
            .build()
            .unwrap();
        let error = c.send(request).err().unwrap();
        assert_eq!(error.connect_stage(), Some(ConnectStage::Dial));
        error
    };
    let start = clock.time();
    let (first, second) = thread::scope(|s| {
        let first = s.spawn(|| send(Timeout::After(T)));
        until(
            "the route to start dialing",
            || route.dials.load(Ordering::SeqCst) == 1,
            || {
                let _closed = go.close();
            },
        );
        let second = s.spawn(|| send(Timeout::After(T * 9)));
        // The request itself, and behind the gate of the dial.
        until(
            "both timers at the connector deadline",
            || waiting_for(&clock, start + T * 9) == 2,
            || {
                let _closed = go.close();
            },
        );
        drop(go);
        (first.join().unwrap(), second.join().unwrap())
    });
    assert_eq!(first.kind(), ErrorKind::TotalTimeout);
    let cause = std::error::Error::source(&first).unwrap();
    let cause = cause.downcast_ref::<Error>().unwrap();
    for error in [cause, &second] {
        assert_eq!(error.kind(), ErrorKind::Connect);
        assert!(matches!(dialled(error), socket::DialError::Unreachable(_)));
    }
    assert_eq!(route.dials.load(Ordering::SeqCst), 1);
}
/// The total timeout ends the request from outside, and still says where.
#[test]
#[cfg(feature = "h2")]
fn driver_a_total_timeout_says_what_it_ended() {
    let never = Arc::new(Never(AtomicUsize::new(0)));
    let clock = HandClock::new();
    let c = BlockingClient::try_new(Config {
        protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
        connector: straumr_base::Shared::new(Arc::<Never>::clone(&never)),
        connect_timeout: Timeout::Off,
        clock: Some(clock.handle()),
        ..setup()
    })
    .unwrap();
    let send = |total, stage| {
        let request = Request::get("http://dummy/")
            .timeout(total)
            .build()
            .unwrap();
        let error = c.send(request).err().unwrap();
        assert_eq!(error.kind(), ErrorKind::TotalTimeout);
        assert_eq!(error.connect_stage(), Some(stage));
    };
    let start = clock.time();
    thread::scope(|s| {
        let first = s.spawn(|| send(Timeout::After(T * 2), ConnectStage::Connector));
        until(
            "the stalled dial to start",
            || never.0.load(Ordering::SeqCst) == 1,
            || clock.advance(PAST_ALL),
        );
        let second = s.spawn(|| send(Timeout::After(T), ConnectStage::Pool));
        // The second is armed behind the gate of the dial.
        until(
            "both timers at the request deadline",
            || waiting_for(&clock, start + T) == 2,
            || clock.advance(PAST_ALL),
        );
        // Expire the queued request while the connector still has time.
        clock.advance(T);
        until(
            "the queued timeout",
            || second.is_finished(),
            || clock.advance(PAST_ALL),
        );
        clock.advance(T);
        first.join().unwrap();
        second.join().unwrap();
    });
    assert_eq!(never.0.load(Ordering::SeqCst), 1);
}
/// Asking the connector about the route takes as long as `hold` says.
struct Asked {
    clock: Arc<HandClock>,
    hold: std::sync::Mutex<Duration>,
    dials: AtomicUsize,
}
impl Connector for Asked {
    fn routes(&self, _: RouteOrigin<'_>) -> Option<RouteSource<'_>> {
        self.clock.advance(*self.hold.lock().unwrap());
        None
    }
    fn connect(&self, target: Target) -> Connect<'_> {
        self.dials.fetch_add(1, Ordering::SeqCst);
        Tcp.connect(target)
    }
}
/// A connection that waits in the pool is no way around the timeouts, and
/// comes to no harm from a request that is out of time.
#[test]
fn driver_admission_to_the_pool_counts_against_the_deadlines() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let mut s = accept(&listener);
        for _ in 0..2 {
            head(&mut s);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        }
        assert_eq!(s.read(&mut [0]).unwrap(), 0);
    });
    let clock = HandClock::new();
    let route = Arc::new(Asked {
        clock: Arc::clone(&clock),
        hold: std::sync::Mutex::default(),
        dials: AtomicUsize::new(0),
    });
    let client = BlockingClient::try_new(Config {
        clock: Some(clock.handle()),
        connector: straumr_base::Shared::new(Arc::<Asked>::clone(&route)),
        addresses: [("a.test", address)].try_into().unwrap(),
        connect_timeout: Timeout::After(NonZeroDuration::new(T).unwrap()),
        ..setup()
    })
    .unwrap();
    let ask = |hold, total| {
        *route.hold.lock().unwrap() = hold;
        let request = Request::get("http://a.test/")
            .timeout(total)
            .build()
            .unwrap();
        client.send(request).map(|response| response.status)
    };
    let late = |total| {
        let error = ask(T, total).unwrap_err();
        assert_eq!(error.dispatch(), Some(Dispatch::NotSent));
        error.kind()
    };
    for dials in [0, 1] {
        assert_eq!(late(Timeout::After(T * 20)), ErrorKind::ConnectTimeout);
        // Both are over, and the connect timeout was never the limit.
        assert_eq!(late(Timeout::After(T / 2)), ErrorKind::TotalTimeout);
        assert_eq!(route.dials.load(Ordering::SeqCst), dials);
        assert_eq!(ask(Duration::ZERO, Timeout::After(T * 20)).unwrap(), 200);
    }
    assert_eq!(route.dials.load(Ordering::SeqCst), 1);
    drop(client);
    straumr_test_wait::joined("the peer", patience(), peer);
}
/// Each byte is within the idle timeout of the one before, all of them are
/// not within the total. Nothing here depends on how long anything takes.
#[test]
fn driver_total_deadline_holds_while_the_peer_goes_on() {
    let clock = HandClock::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let peer = thread::spawn(move || {
        let mut s = accept(&listener);
        head(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n")
            .unwrap();
        s
    });
    let mut response = BlockingClient::try_new(Config {
        clock: Some(clock.handle()),
        total_timeout: Timeout::After(T * 2),
        idle_timeout: Timeout::After(T),
        ..setup()
    })
    .unwrap()
    .send(Request::get(&url).build().unwrap())
    .unwrap();
    let mut peer = straumr_test_wait::joined("the peer", patience(), peer);
    for _ in 0..5 {
        clock.advance(T / 3);
        peer.write_all(b".").unwrap();
        let mut byte = [0];
        response.read_exact(&mut byte).unwrap();
        assert_eq!(&byte, b".");
    }
    clock.advance(T);
    let error = Error::from(response.read(&mut [0]).unwrap_err());
    assert_eq!(error.kind(), ErrorKind::TotalTimeout);
    // Half a body does not become a whole one for a caller that reads on.
    let again = response.chunk().unwrap_err();
    assert_eq!(again.kind(), ErrorKind::TotalTimeout);
}

#[test]
fn driver_deadlines() {
    let clock = HandClock::new();
    let (url, peer) = server(|mut s| {
        head(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na")
            .unwrap();
        hold(&mut s);
    });
    let client = BlockingClient::try_new(Config {
        clock: Some(clock.handle()),
        idle_timeout: Timeout::After(T),
        ..setup()
    })
    .unwrap();
    let mut response = client.send(Request::get(&url).build().unwrap()).unwrap();
    let mut first = [0];
    response.read_exact(&mut first).unwrap();
    assert_eq!(first, [b'a']);
    let expiry = clock.time() + T;
    until(
        "the body idle timer",
        || waiting_for(&clock, expiry) > 0,
        || {},
    );
    clock.advance(T);
    assert_eq!(response.bytes().unwrap_err().kind(), ErrorKind::IdleTimeout);
    drop(client);
    straumr_test_wait::joined("the peer", patience(), peer);

    let clock = HandClock::new();
    let timer = Arc::clone(&clock);
    assert_eq!(
        exchange(
            Config {
                clock: Some(straumr_base::Shared::new(clock)),
                head_timeout: Timeout::After(T),
                ..setup()
            },
            move |s| {
                let at = timer.time() + T;
                until("the head timer", || waiting_for(&timer, at) > 0, || {});
                timer.advance(T);
                hold(s);
            }
        )
        .unwrap_err()
        .kind(),
        ErrorKind::HeadTimeout
    );
}

#[test]
fn driver_head_and_idle_are_separate() {
    let clock = HandClock::new();
    let timer = Arc::clone(&clock);
    let result = exchange(
        Config {
            clock: Some(straumr_base::Shared::new(clock)),
            idle_timeout: Timeout::After(T),
            head_timeout: Timeout::After(T * 6),
            ..setup()
        },
        move |s| {
            timer.advance(T * 2);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .unwrap();
        },
    );
    assert_eq!(result.unwrap(), b"ok");
    let clock = HandClock::new();
    let timer = Arc::clone(&clock);
    let (url, t) = server(move |mut s| {
        head(&mut s);
        let at = timer.time() + T;
        until("the head timer", || waiting_for(&timer, at) > 0, || {});
        timer.advance(T);
        hold(&mut s);
    });
    let req = Request::get(&url)
        .head_timeout(Timeout::After(T))
        .build()
        .unwrap();
    let client = BlockingClient::try_new(Config {
        clock: Some(straumr_base::Shared::new(clock)),
        ..setup()
    })
    .unwrap();
    assert_eq!(
        client.send(req).err().map(|e| e.kind()),
        Some(ErrorKind::HeadTimeout)
    );
    straumr_test_wait::joined("the peer", patience(), t);
}

#[test]
fn driver_deadline_reaches_connector_and_late_success_is_dropped() {
    struct Slow(Arc<HandClock>);
    impl Connector for Slow {
        fn connect(&self, target: Target) -> Connect<'_> {
            assert!(target.deadline.left() <= straumr_base::time::Remaining::For(T));
            let clock = Arc::clone(&self.0);
            Box::pin(async move {
                clock.advance(T * 2);
                Ok(Transport::origin(
                    futures_lite::io::Cursor::new(Vec::new()),
                    HttpProtocol::Http1,
                ))
            })
        }
    }
    let clock = HandClock::new();
    let c = BlockingClient::try_new(Config {
        connector: straumr_base::Shared::new(Arc::new(Slow(Arc::clone(&clock)))),
        clock: Some(straumr_base::Shared::new(clock)),
        connect_timeout: Timeout::After(NonZeroDuration::new(T).unwrap()),
        ..setup()
    })
    .unwrap();
    assert_eq!(
        c.send(Request::get("http://a/").build().unwrap())
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::ConnectTimeout)
    );
}

#[test]
fn driver_trust_boundary_and_deadline_after_headers() {
    let (url, t) = server(|mut s| {
        head(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
            .unwrap();
    });
    let request = Request::get(&url)
        .timeout(straumr_base::time::Timeout::After(T * 2))
        .build()
        .unwrap();
    let clock = HandClock::new();
    let response = BlockingClient::try_new(Config {
        clock: Some(clock.handle()),
        ..setup()
    })
    .unwrap()
    .send(request)
    .unwrap();
    straumr_test_wait::joined("the peer", patience(), t);
    clock.advance(T * 3);
    assert_eq!(
        response.bytes().unwrap_err().kind(),
        ErrorKind::TotalTimeout
    );
    let secure = BlockingClient::try_new(Config {
        scheme_policy: straumr_http::SchemePolicy::HttpsOnly,
        ..setup()
    })
    .unwrap();
    assert!(matches!(
        secure.send(Request::get(&url).build().unwrap()),
        Err(e) if e.kind() == ErrorKind::Invalid
    ));
}
