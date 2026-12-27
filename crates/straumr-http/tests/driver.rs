#![cfg(all(feature = "high-level-client", feature = "blocking"))]
use std::{
    io::{self, Read, Write},
    net::TcpListener,
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, SystemTime},
};
use straumr_http::*;
use straumr_http_core::h2;
use straumr_test_support::Peer;

const T: Duration = Duration::from_millis(70);
/// Of one read and one write of a server here.
const LIMIT: Duration = Duration::from_secs(3);
fn setup() -> Config {
    Config {
        total_timeout: Duration::from_secs(3),
        ..Config::default()
    }
}
fn accept(listener: &TcpListener) -> Peer {
    Peer::accept(listener, LIMIT)
}
fn head(s: &mut Peer) -> String {
    let mut buf = Vec::new();
    while !buf.ends_with(b"\r\n\r\n") {
        let mut b = [0];
        s.read_exact(&mut b).unwrap();
        buf.push(b[0]);
    }
    String::from_utf8(buf).unwrap().to_ascii_lowercase()
}
/// Say no more, and read until the client hangs up. Closing with the client's
/// frames unread or still on their way makes the system reset the connection,
/// and a reset on Windows discards what the client had not read yet: the answer
/// under test.
fn until_closed(s: &mut Peer) {
    drop(s.shutdown(std::net::Shutdown::Write));
    drop(io::copy(s, &mut io::sink()));
}
/// Why the dial failed, which is the direct cause.
fn dialled(error: &Error) -> &socket::DialError {
    std::error::Error::source(error)
        .and_then(|e| e.downcast_ref())
        .unwrap()
}
fn server(f: impl FnOnce(Peer) + Send + 'static) -> (String, thread::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", l.local_addr().unwrap());
    (url, thread::spawn(move || f(accept(&l))))
}
#[expect(
    clippy::unwrap_in_result,
    reason = "A malformed fixture request or a panicked peer must fail the test independently of the HTTP result"
)]
fn exchange(cfg: Config, serve: impl FnOnce(&mut Peer) + Send + 'static) -> Result<Vec<u8>> {
    let (url, t) = server(move |mut s| {
        head(&mut s);
        serve(&mut s);
    });
    let result = BlockingClient::new(cfg)
        .send(Request::get(&url).unwrap())
        .and_then(BlockingResponse::bytes);
    t.join().unwrap();
    result
}

#[test]
fn driver_hostile_framing() {
    for prefix in ["", "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nhi"] {
        let error =
            exchange(setup(), move |s| s.write_all(prefix.as_bytes()).unwrap()).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Truncated);
        assert_eq!(error.stream(), None);
    }
    for response in [
        "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na".into(),
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            .into(),
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n".into(),
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nG\r\n".into(),
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
            .into(),
        format!("HTTP/1.1 200 OK\r\nx: {}\r\n\r\n", "A".repeat(66000)),
        "HTTP/1.1 103 Early Hints\r\n\r\n".repeat(20),
    ] {
        assert!(
            exchange(setup(), move |s| {
                drop(s.write_all(response.as_bytes()));
            })
            .is_err()
        );
    }
    assert_eq!(
        exchange(setup(), |s| s
            .write_all(b"HTTP/1.0 200 OK\r\n\r\nhello")
            .unwrap())
        .unwrap(),
        b"hello"
    );
}
#[test]
fn driver_expect() {
    for mode in 0..3 {
        let clock = Manual::new();
        let timer = Arc::clone(&clock);
        let (url, t) = server(move |mut s| {
            let h = head(&mut s);
            assert!(h.contains("expect: 100-continue"));
            assert!(h.contains("content-length: 4"));
            if mode == 0 {
                s.write_all(b"HTTP/1.1 103 Hints\r\n\r\nHTTP/1.1 100 Continue\r\n\r\n")
                    .unwrap();
            }
            if mode == 1 {
                s.write_all(b"HTTP/1.1 417 No\r\nContent-Length: 0\r\n\r\n")
                    .unwrap();
                assert_eq!(s.read(&mut [0]).unwrap(), 0);
                return;
            }
            if mode == 2 {
                let at = timer.now() + T;
                until("the continue timer", || timer.waiting_for(at) > 0, || {});
                timer.advance(T);
            }
            let mut body = [0; 4];
            s.read_exact(&mut body).unwrap();
            assert_eq!(&body, b"test");
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        });
        let mut req = Request::new(Method::POST, &url)
            .unwrap()
            .body(Body::bytes(b"test"));
        req.expect_continue = true;
        let c = BlockingClient::new(Config {
            clock: Some(clock),
            continue_timeout: T,
            ..setup()
        });
        let r = c.send(req).unwrap();
        assert_eq!(r.status, if mode == 1 { 417 } else { 200 });
        r.bytes().unwrap();
        t.join().unwrap();
    }
}
/// Advance between peer actions, while arming the driver's own timers
/// for the requested durations. These timers are all off or days away.
struct Recorder {
    clock: Arc<dyn Clock>,
    offset: AtomicU32,
    armed: std::sync::Mutex<Vec<Duration>>,
}
impl Recorder {
    fn new(driver: Driver) -> Arc<Self> {
        Arc::new(Self {
            clock: driver.clock(),
            offset: AtomicU32::new(0),
            armed: std::sync::Mutex::default(),
        })
    }
    fn step(&self) {
        self.offset.fetch_add(1, Ordering::SeqCst);
    }
    /// None for a timeout that is off. A finite one is armed, in steps.
    fn check(&self, timeout: Duration) {
        let armed = self.armed.lock().unwrap();
        assert_eq!(armed.is_empty(), timeout == Duration::MAX, "{armed:?}");
        assert!(
            armed.iter().all(|ahead| *ahead <= straumr_time::MAX_WAIT),
            "{armed:?}"
        );
    }
}
impl Clock for Recorder {
    fn now(&self) -> std::time::Instant {
        self.clock.now() + T * self.offset.load(Ordering::SeqCst)
    }
    fn sleep_until(&self, at: std::time::Instant) -> Sleep {
        let ahead = at.saturating_duration_since(self.now());
        self.armed.lock().unwrap().push(ahead);
        self.clock.sleep_until(self.clock.now() + ahead)
    }
}
/// What makes a client speak this to the `http` servers here.
fn spoken(protocol: Protocol) -> ProtocolPolicy {
    match protocol {
        Protocol::Http1 => ProtocolPolicy::Http1,
        Protocol::Http2 => ProtocolPolicy::Http2PriorKnowledgeOnHttp,
    }
}
/// Every timeout off, or as long as a finite one can be.
fn patient(protocol: Protocol, timeout: Duration, clock: &Arc<Recorder>) -> Config {
    let mut cfg = Config {
        clock: Some(Arc::<Recorder>::clone(clock)),
        protocol: spoken(protocol),
        connect_timeout: timeout,
        head_timeout: timeout,
        idle_timeout: timeout,
        total_timeout: timeout,
        continue_timeout: timeout,
        tcp_keepalive: Some(Duration::MAX),
        ping_interval: NonZeroDuration::new(timeout),
        ping_timeout: timeout,
        idle_pool: Some(IdlePool {
            timeout: NonZeroDuration::new(timeout).unwrap(),
            ..Config::default().idle_pool.unwrap()
        }),
        ..Config::default()
    };
    cfg.limits.attempt_delay = timeout;
    cfg
}
const PATIENT: [Duration; 2] = [
    Duration::MAX,
    Duration::MAX.saturating_sub(Duration::from_nanos(1)),
];
/// Move the clock between stages of the exchange and before reuse.
fn late_h1_peer(clock: Arc<Recorder>) -> (String, thread::JoinHandle<()>) {
    server(move |mut s| {
        assert!(head(&mut s).contains("expect: 100-continue"));
        // Nothing but the peer's word releases the upload.
        clock.step();
        s.set_read_timeout(Some(Duration::ZERO));
        let early = s.read(&mut [0]).map_err(|e| e.kind());
        assert_eq!(early, Err(io::ErrorKind::WouldBlock));
        s.set_read_timeout(Some(LIMIT));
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
fn first_request(protocol: Protocol, url: &str) -> Request {
    if protocol == Protocol::Http2 {
        return Request::get(url).unwrap();
    }
    let mut request = Request::new(Method::POST, url)
        .unwrap()
        .body(Body::bytes(b"test"));
    request.expect_continue = true;
    request
}
#[test]
fn driver_timeouts_can_be_off_or_huge() {
    for timeout in PATIENT {
        for protocol in [Protocol::Http1, Protocol::Http2] {
            let clock = Recorder::new(Driver::Blocking);
            let (url, peer) = if protocol == Protocol::Http1 {
                late_h1_peer(Arc::clone(&clock))
            } else {
                late_h2_peer(Arc::clone(&clock))
            };
            let client = BlockingClient::new(patient(protocol, timeout, &clock));
            let mut request = first_request(protocol, &url);
            request.timeout = Some(timeout);
            request.head_timeout = Some(timeout);
            let response = client.send(request).unwrap();
            assert_eq!(response.bytes().unwrap(), b"ok");
            clock.step();
            let response = client.send(Request::get(&url).unwrap()).unwrap();
            assert_eq!(response.bytes().unwrap(), b"again");
            drop(client);
            peer.join().unwrap();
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
        for protocol in [Protocol::Http1, Protocol::Http2] {
            let clock = runtime.block_on(async { Recorder::new(Driver::Tokio) });
            let (url, peer) = if protocol == Protocol::Http1 {
                late_h1_peer(Arc::clone(&clock))
            } else {
                late_h2_peer(Arc::clone(&clock))
            };
            runtime.block_on(async {
                let client = Client::tokio(patient(protocol, timeout, &clock));
                let response = client.send(first_request(protocol, &url)).await.unwrap();
                assert_eq!(response.bytes().await.unwrap(), b"ok");
                clock.step();
                let again = Request::get(&url).unwrap();
                let response = client.send(again).await.unwrap();
                assert_eq!(response.bytes().await.unwrap(), b"again");
                drop(client);
                tokio::time::timeout(LIMIT, async {
                    while !peer.is_finished() {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("waiting for the peer to see shutdown");
            });
            peer.join().unwrap();
            clock.check(timeout);
        }
    }
}
/// The first runtime still exists, but nobody runs it, nor the connection it
/// has open. The request goes out on a new one. A response read elsewhere
/// keeps the clock of the runtime it came from.
#[cfg(feature = "tokio")]
#[test]
fn tokio_client_does_not_wait_for_a_runtime_that_stands_still() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let peer = thread::spawn(move || {
        let open: Vec<_> = (0..2)
            .map(|_| {
                let mut s = accept(&listener);
                head(&mut s);
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .unwrap();
                s
            })
            .collect();
        drop(open);
    });
    let runtimes = [(); 2].map(|()| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    });
    // The second runtime's time is far behind the first's.
    let long = Duration::from_secs(3600);
    runtimes[0].block_on(async {
        tokio::time::pause();
        tokio::time::advance(long).await;
        tokio::time::resume();
    });
    let client = Client::tokio(setup());
    let get = || Request::get(&url).unwrap();
    let ask = |runtime: &tokio::runtime::Runtime| runtime.block_on(client.send(get())).unwrap();
    let text = |runtime: &tokio::runtime::Runtime, response: Response| {
        assert_eq!(runtime.block_on(response.text()).unwrap(), "ok");
    };
    let [first, second] = &runtimes;
    let response = ask(first);
    text(first, response);
    let response = ask(second);
    // The head can arrive before the body. Drive the socket on its own
    // runtime while reading the response on the one an hour ahead.
    thread::scope(|scope| {
        let (done, wait) = async_channel::bounded::<()>(1);
        scope.spawn(move || {
            second.block_on(async {
                tokio::time::timeout(LIMIT, wait.recv())
                    .await
                    .expect("waiting for the other runtime to read the response")
                    .expect_err("the reader closes the channel");
            });
        });
        text(first, response);
        drop(done);
    });
    peer.join().unwrap();
}
/// The request is polled elsewhere for a while, on a runtime that serves no
/// sockets. The connection is opened where the request began all the same.
#[cfg(feature = "tokio")]
#[test]
fn tokio_socket_belongs_to_the_runtime_of_its_connection() {
    use futures_lite::future::{poll_once, yield_now};
    struct Slow(std::net::SocketAddr);
    impl Resolver for Slow {
        fn resolve(&self, _: &str, _: u16) -> Resolve {
            let addr = self.0;
            Box::pin(async move {
                yield_now().await;
                Ok(vec![addr])
            })
        }
    }
    let (url, peer) = server(|mut s| {
        head(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
    });
    let port = Url::parse(&url).unwrap().port().unwrap();
    let home = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let other = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let client = Client::tokio(Config {
        resolver: Some(Arc::new(Slow(([127, 0, 0, 1], port).into()))),
        ..setup()
    });
    let mut send = Box::pin(client.send(Request::get("http://o.test/").unwrap()));
    assert!(home.block_on(poll_once(&mut send)).is_none());
    // It resolves and dials here.
    assert!(other.block_on(poll_once(&mut send)).is_none());
    let page = home.block_on(async { send.await.unwrap().text().await });
    assert_eq!(page.unwrap(), "ok");
    peer.join().unwrap();
}
struct Never(AtomicUsize);
impl Connector for Never {
    fn connect(&self, _: Target) -> Connect<'_> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::pending())
    }
}
/// Moved by hand, which wakes whoever waits for the time that has come.
struct Manual {
    now: std::sync::Mutex<std::time::Instant>,
    waiting: Waiting,
}
type Waiting = Arc<std::sync::Mutex<Vec<(std::time::Instant, async_channel::Sender<()>)>>>;
impl Manual {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            now: std::sync::Mutex::new(std::time::Instant::now()),
            waiting: Arc::default(),
        })
    }
    fn advance(&self, time: Duration) {
        let now = {
            let mut now = self.now.lock().unwrap();
            *now += time;
            *now
        };
        // Dropping the sender ends the sleep.
        self.waiting.lock().unwrap().retain(|(at, _)| *at > now);
    }
    /// How many sleeps there are for this very time.
    fn waiting_for(&self, end: std::time::Instant) -> usize {
        let waiting = self.waiting.lock().unwrap();
        waiting.iter().filter(|(at, _)| *at == end).count()
    }
}
impl Clock for Manual {
    fn now(&self) -> std::time::Instant {
        *self.now.lock().unwrap()
    }
    fn sleep_until(&self, at: std::time::Instant) -> Sleep {
        let (ends, ended) = async_channel::bounded::<()>(1);
        // Not behind the back of `advance`, which takes the time first.
        let now = self.now.lock().unwrap();
        if at > *now {
            self.waiting.lock().unwrap().push((at, ends));
        }
        drop(now);
        Box::pin(async move { assert!(ended.recv().await.is_err()) })
    }
}
/// All four count from one instant, which does not pass before each of them
/// waits, for the dial or for whoever has it.
#[test]
fn driver_callers_share_a_dial_and_its_timeout() {
    // Wherever the dial can bring HTTP/2.
    for (protocol, url) in [
        (ProtocolPolicy::Http2PriorKnowledgeOnHttp, "http://dummy/"),
        (ProtocolPolicy::NegotiateHttp2OverTls, "https://dummy/"),
    ] {
        callers_share_a_dial(protocol, url);
    }
}
fn callers_share_a_dial(protocol: ProtocolPolicy, url: &str) {
    let never = Arc::new(Never(AtomicUsize::new(0)));
    let clock = Manual::new();
    let c = BlockingClient::new(Config {
        protocol,
        connector: Arc::<Never>::clone(&never),
        connect_timeout: T,
        clock: Some(Arc::<Manual>::clone(&clock)),
        ..setup()
    });
    let end = clock.now() + T;
    thread::scope(|s| {
        let callers = [(); 4].map(|()| {
            s.spawn(|| {
                let sent = c.send(Request::get(url).unwrap());
                let error = sent.err().unwrap();
                assert_eq!(error.kind(), ErrorKind::ConnectTimeout);
                error.connect_stage().unwrap()
            })
        });
        // The dial begins only after its own wait is armed.
        until(
            "four timers and the shared dial",
            || clock.waiting_for(end) >= 4 && never.0.load(Ordering::SeqCst) > 0,
            || clock.advance(LIMIT),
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
/// Release blocked peers before failing so scoped joins can finish.
#[track_caller]
fn until(what: &str, done: impl Fn() -> bool, release: impl FnOnce()) {
    let begun = std::time::Instant::now();
    while !done() {
        if begun.elapsed() >= Duration::from_secs(5) {
            release();
            panic!("waiting for {what}");
        }
        thread::yield_now();
    }
}
/// The timeout of one request says nothing to another that has time left. One of
/// a limit that the connector has itself does.
#[test]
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
                let error = Error::new(ErrorKind::ConnectTimeout);
                Err(if self.own {
                    error.of_own_limit()
                } else {
                    error
                })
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
        let clock = Manual::new();
        let c = BlockingClient::new(Config {
            protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
            connector: Arc::<Slow>::clone(&slow),
            connect_timeout: T,
            clock: Some(Arc::<Manual>::clone(&clock)),
            ..setup()
        });
        let send = || {
            let error = c
                .send(Request::get("http://dummy/").unwrap())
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
            let end = clock.now() + T;
            s.spawn(send);
            until(
                "the shared deadline to arm",
                || clock.waiting_for(end) > 0,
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
fn driver_a_failure_behind_the_total_is_shared_as_it_was() {
    struct Refused {
        clock: Arc<Manual>,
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
                Err(Error::from_dial(ConnectStage::Dial, error))
            })
        }
    }
    let (go, fail) = async_channel::unbounded::<()>();
    let clock = Manual::new();
    let route = Arc::new(Refused {
        clock: Arc::clone(&clock),
        dials: AtomicUsize::new(0),
        fail,
    });
    let c = BlockingClient::new(Config {
        protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
        connector: Arc::<Refused>::clone(&route),
        connect_timeout: Duration::MAX,
        clock: Some(Arc::<Manual>::clone(&clock)),
        ..setup()
    });
    let send = |total| {
        let mut request = Request::get("http://dummy/").unwrap();
        request.timeout = Some(total);
        let error = c.send(request).err().unwrap();
        assert_eq!(error.connect_stage(), Some(ConnectStage::Dial));
        error
    };
    let start = clock.now();
    let (first, second) = thread::scope(|s| {
        let first = s.spawn(|| send(T));
        until(
            "the route to start dialing",
            || route.dials.load(Ordering::SeqCst) == 1,
            || {
                let _closed = go.close();
            },
        );
        let second = s.spawn(|| send(T * 9));
        // The request itself, and behind the gate of the dial.
        until(
            "both timers at the connector deadline",
            || clock.waiting_for(start + T * 9) == 2,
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
fn driver_a_total_timeout_says_what_it_ended() {
    let never = Arc::new(Never(AtomicUsize::new(0)));
    let clock = Manual::new();
    let c = BlockingClient::new(Config {
        protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
        connector: Arc::<Never>::clone(&never),
        connect_timeout: Duration::MAX,
        clock: Some(Arc::<Manual>::clone(&clock)),
        ..setup()
    });
    let send = |total, stage| {
        let mut request = Request::get("http://dummy/").unwrap();
        request.timeout = Some(total);
        let error = c.send(request).err().unwrap();
        assert_eq!(error.kind(), ErrorKind::TotalTimeout);
        assert_eq!(error.connect_stage(), Some(stage));
    };
    let start = clock.now();
    thread::scope(|s| {
        let first = s.spawn(|| send(T * 2, ConnectStage::Connector));
        until(
            "the stalled dial to start",
            || never.0.load(Ordering::SeqCst) == 1,
            || clock.advance(LIMIT),
        );
        let second = s.spawn(|| send(T, ConnectStage::Pool));
        // The second is armed behind the gate of the dial.
        until(
            "both timers at the request deadline",
            || clock.waiting_for(start + T) == 2,
            || clock.advance(LIMIT),
        );
        // Expire the queued request while the connector still has time.
        clock.advance(T);
        until(
            "the queued timeout",
            || second.is_finished(),
            || clock.advance(LIMIT),
        );
        clock.advance(T);
        first.join().unwrap();
        second.join().unwrap();
    });
    assert_eq!(never.0.load(Ordering::SeqCst), 1);
}
/// Asking the connector about the path takes as long as `hold` says.
struct Asked {
    clock: Arc<Manual>,
    hold: std::sync::Mutex<Duration>,
    dials: AtomicUsize,
}
impl Connector for Asked {
    fn path_dependent(&self, _: &Url) -> bool {
        self.clock.advance(*self.hold.lock().unwrap());
        false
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
    let clock = Manual::new();
    let route = Arc::new(Asked {
        clock: Arc::clone(&clock),
        hold: std::sync::Mutex::default(),
        dials: AtomicUsize::new(0),
    });
    let client = BlockingClient::new(Config {
        clock: Some(Arc::<Manual>::clone(&clock)),
        connector: Arc::<Asked>::clone(&route),
        addresses: [("a.test".into(), address)].into(),
        connect_timeout: T,
        ..setup()
    });
    let ask = |hold, total| {
        *route.hold.lock().unwrap() = hold;
        let mut request = Request::get("http://a.test/").unwrap();
        request.timeout = Some(total);
        client.send(request).map(|response| response.status)
    };
    let late = |total| {
        let error = ask(T, total).unwrap_err();
        assert_eq!(error.dispatch(), Some(Dispatch::NotSent));
        error.kind()
    };
    for dials in [0, 1] {
        assert_eq!(late(T * 20), ErrorKind::ConnectTimeout);
        // Both are over, and the connect timeout was never the limit.
        assert_eq!(late(T / 2), ErrorKind::TotalTimeout);
        assert_eq!(route.dials.load(Ordering::SeqCst), dials);
        assert_eq!(ask(Duration::ZERO, T * 20).unwrap(), 200);
    }
    assert_eq!(route.dials.load(Ordering::SeqCst), 1);
    drop(client);
    peer.join().unwrap();
}
/// Each byte is within the idle timeout of the one before, all of them are
/// not within the total. Nothing here depends on how long anything takes.
#[test]
fn driver_total_deadline_holds_while_the_peer_goes_on() {
    let clock = Manual::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let peer = thread::spawn(move || {
        let mut s = accept(&listener);
        head(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n")
            .unwrap();
        s
    });
    let mut response = BlockingClient::new(Config {
        clock: Some(Arc::<Manual>::clone(&clock)),
        total_timeout: T * 2,
        idle_timeout: T,
        ..setup()
    })
    .send(Request::get(&url).unwrap())
    .unwrap();
    let mut peer = peer.join().unwrap();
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

/// Whichever way the body is read on after a failure, the answer is that same
/// failure, and never a clean end.
#[test]
fn driver_a_failed_body_never_reads_as_complete() {
    type Ask = fn(&str) -> Request;
    let get: Ask = |url| Request::get(url).unwrap();
    let whole = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
    for (wire, ask, reply, kind) in [
        (
            u64::MAX,
            get,
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nab",
            ErrorKind::Truncated,
        ),
        (2, get, whole, ErrorKind::Limit(LimitKind::WireBody)),
        (
            u64::MAX,
            |url| {
                let mut request = Request::get(url).unwrap();
                request.decoded_limit = Some(DecodedBytes(2));
                request
            },
            whole,
            ErrorKind::Limit(LimitKind::DecodedBody),
        ),
        (
            u64::MAX,
            get,
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\nnope",
            ErrorKind::Decode,
        ),
        // Framed correctly to its end, and shorter than the range it states.
        (
            u64::MAX,
            |url| resume::download(url, 3, "\"one\"").unwrap(),
            "HTTP/1.1 206 Partial\r\nETag: \"one\"\r\nContent-Range: bytes 3-5/6\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n0\r\n\r\n",
            ErrorKind::Resume,
        ),
    ] {
        let clock = Manual::new();
        let (url, t) = server(move |mut s| {
            head(&mut s);
            s.write_all(reply.as_bytes()).unwrap();
        });
        let mut response = BlockingClient::new(Config {
            clock: Some(Arc::<Manual>::clone(&clock)),
            wire_limit: WireBytes(wire),
            ..setup()
        })
        .send(ask(&url))
        .unwrap();
        t.join().unwrap();
        let first = loop {
            match response.chunk() {
                Ok(chunk) => assert!(chunk.is_some(), "a clean end instead of {kind:?}"),
                Err(error) => break error,
            }
        };
        assert_eq!(first.kind(), kind);
        // The failure came first, so the total deadline has no say any more.
        clock.advance(Duration::from_secs(60));
        let mut data = vec![1; 5];
        let reads = [
            Error::from(response.read(&mut []).unwrap_err()),
            Error::from(response.read(&mut [0; 8]).unwrap_err()),
            response.chunk_into(&mut data).unwrap_err(),
            response.chunk().unwrap_err(),
            response.bytes().unwrap_err(),
        ];
        assert!(data.is_empty());
        let facts = |error: &Error| {
            let source = std::error::Error::source(error);
            (
                (error.kind(), error.dispatch(), error.redirected()),
                (error.stream(), error.origin().cloned()),
                source.map(|cause| std::ptr::from_ref(cause).cast::<()>()),
            )
        };
        for error in reads {
            assert_eq!(facts(&error), facts(&first));
        }
    }
}

/// A body that was read to its end stays at its end, however late it is.
#[test]
fn driver_a_complete_body_stays_complete() {
    let clock = Manual::new();
    let (url, t) = server(|mut s| {
        head(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
    });
    let mut response = BlockingClient::new(Config {
        clock: Some(Arc::<Manual>::clone(&clock)),
        ..setup()
    })
    .send(Request::get(&url).unwrap())
    .unwrap();
    t.join().unwrap();
    let mut body = Vec::new();
    response.read_to_end(&mut body).unwrap();
    assert_eq!(body, b"ok");
    clock.advance(Duration::from_secs(60));
    assert_eq!(response.read(&mut [0; 8]).unwrap(), 0);
    assert!(response.chunk().unwrap().is_none());
}

/// The stream ends after the failure, also after one that was there before.
#[cfg(feature = "tokio")]
#[test]
fn tokio_byte_stream_gives_a_failure_once() {
    use futures_lite::StreamExt;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for failed_before in [false, true] {
        let (url, t) = server(|mut s| {
            head(&mut s);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nhi")
                .unwrap();
        });
        runtime.block_on(async {
            let client = Client::tokio(setup());
            let mut response = client.send(Request::get(&url).unwrap()).await.unwrap();
            if failed_before {
                while let Ok(chunk) = response.chunk().await {
                    assert!(chunk.is_some());
                }
                let mut space = [0; 4];
                let mut space = tokio::io::ReadBuf::new(&mut space);
                let read = std::future::poll_fn(|cx| {
                    let response = std::pin::Pin::new(&mut response);
                    tokio::io::AsyncRead::poll_read(response, cx, &mut space)
                });
                let again = Error::from(read.await.unwrap_err());
                assert_eq!(again.kind(), ErrorKind::Truncated);
            }
            let mut stream = std::pin::pin!(response.bytes_stream());
            let failure = loop {
                match stream.next().await.expect("a failure before the end") {
                    Ok(chunk) => assert!(!chunk.is_empty()),
                    Err(error) => break error,
                }
            };
            assert_eq!(failure.kind(), ErrorKind::Truncated);
            assert!(stream.next().await.is_none());
        });
        t.join().unwrap();
    }
}

/// A field that no list of credentials knows can hold one all the same, and so
/// can the path or the query of a URL in it.
#[test]
fn debug_output_has_header_names_and_no_values() {
    let mut request = Request::get("http://a/path-token?key=query-token")
        .unwrap()
        .header("referer", "http://b/path-token?key=query-token")
        .unwrap()
        .bearer("bearer-token")
        .unwrap();
    for value in ["first-token", "second-token"] {
        request
            .headers
            .append("x-tenant", http::HeaderValue::from_static(value));
    }
    let (url, t) = server(|mut s| {
        head(&mut s);
        s.write_all(
            b"HTTP/1.1 302 Found\r\nLocation: /path-token?key=query-token\r\nX-Tenant: first-token\r\nContent-Length: 0\r\n\r\n",
        )
        .unwrap();
    });
    let response = BlockingClient::new(setup())
        .send(Request::get(&url).unwrap())
        .unwrap();
    t.join().unwrap();
    for shown in [
        format!("{request:?}"),
        format!("{request:#?}"),
        format!("{:?}", *response),
        format!("{:#?}", *response),
    ] {
        assert!(!shown.contains("token"), "{shown}");
        assert!(!shown.contains("127.0.0.1"), "{shown}");
    }
    // Nothing beside the names either, such as a length.
    assert_eq!(
        format!("{request:?}"),
        r#"Request { method: GET, headers: ["referer", "authorization", "x-tenant", "x-tenant"], .. }"#
    );
    let shown = format!("{:?}", *response);
    let names = r#"headers: ["location", "x-tenant", "content-length"], .. }"#;
    assert!(shown.ends_with(names), "{shown}");
}
/// Reads until the client has had enough. A peer that hung up after a while
/// could be found gone before the timeout under test is judged.
fn hold(s: &mut Peer) {
    drop(io::copy(s, &mut io::sink()));
}
#[test]
fn driver_deadlines() {
    let clock = Manual::new();
    let (url, peer) = server(|mut s| {
        head(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na")
            .unwrap();
        hold(&mut s);
    });
    let client = BlockingClient::new(Config {
        clock: Some(Arc::<Manual>::clone(&clock)),
        idle_timeout: T,
        ..setup()
    });
    let mut response = client.send(Request::get(&url).unwrap()).unwrap();
    let mut first = [0];
    response.read_exact(&mut first).unwrap();
    assert_eq!(first, [b'a']);
    let expiry = clock.now() + T;
    until(
        "the body idle timer",
        || clock.waiting_for(expiry) > 0,
        || {},
    );
    clock.advance(T);
    assert_eq!(response.bytes().unwrap_err().kind(), ErrorKind::IdleTimeout);
    drop(client);
    peer.join().unwrap();

    let clock = Manual::new();
    let timer = Arc::clone(&clock);
    assert_eq!(
        exchange(
            Config {
                clock: Some(clock),
                head_timeout: T,
                ..setup()
            },
            move |s| {
                let at = timer.now() + T;
                until("the head timer", || timer.waiting_for(at) > 0, || {});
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
fn driver_bad_upload() {
    for (length, mismatch) in [(3, BodyMismatch::Long), (5, BodyMismatch::Short)] {
        let (url, t) = server(|mut s| {
            drop(io::copy(&mut s, &mut io::sink()));
        });
        let r = Request::new(Method::PUT, &url)
            .unwrap()
            .body(Body::reader(io::Cursor::new(*b"abcd"), Some(length)));
        let error = BlockingClient::new(setup()).send(r).err().unwrap();
        assert_eq!(error.kind(), ErrorKind::RequestBody);
        let source = std::error::Error::source(&error).unwrap();
        assert_eq!(source.downcast_ref::<BodyMismatch>(), Some(&mismatch));
        t.join().unwrap();
    }
}
#[test]
fn driver_override_redirect() {
    let (url, peer) = server(|mut s| {
        let received = head(&mut s);
        assert!(!received.contains("secret"));
        assert!(!received.contains("cookie"));
        assert!(received.starts_with("get / "));
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
    });
    let (from, t) = server(move |mut s| {
        let received = head(&mut s);
        assert!(received.contains("host: site.invalid\r\n"));
        assert!(received.contains("user-agent: secret"));
        write!(
            s,
            "HTTP/1.1 302 Found\r\nLocation: {url}\r\nContent-Length: 0\r\n\r\n"
        )
        .unwrap();
    });
    let mut cfg = Config {
        redirects: Redirect::Follow(std::num::NonZeroUsize::new(1).unwrap()),
        user_agent: Some({
            let mut agent = http::HeaderValue::from_static("secret");
            agent.set_sensitive(true);
            agent
        }),
        ..setup()
    };
    cfg.addresses.insert(
        "site.invalid".into(),
        from[7..from.len() - 1].parse().unwrap(),
    );
    let r = Request::get("http://site.invalid/")
        .unwrap()
        .bearer("secret")
        .unwrap()
        .header("X-Tenant", "secret")
        .unwrap()
        .header("cookie", "session=x")
        .unwrap();
    assert_eq!(
        BlockingClient::new(cfg).send(r).unwrap().text().unwrap(),
        "ok"
    );
    t.join().unwrap();
    peer.join().unwrap();
}
#[test]
fn driver_policy() {
    let mut h = HeaderMap::new();
    h.insert("retry-after", "123".parse().unwrap());
    assert_eq!(
        retry_after(&h, SystemTime::UNIX_EPOCH),
        Some(Duration::from_secs(123))
    );
    h.insert(
        "retry-after",
        "Thu, 01 Jan 1970 00:02:03 GMT".parse().unwrap(),
    );
    assert_eq!(
        retry_after(&h, SystemTime::UNIX_EPOCH),
        Some(Duration::from_secs(123))
    );
    assert_eq!(
        resume::next_expected(&serde_json::json!({"nextExpectedRanges":["10-","2-5"]}), 15)
            .unwrap(),
        2
    );
    assert!(resume::download("http://localhost", 3, "W/\"x\"").is_err());
    assert!(resume::upload("http://localhost", u64::MAX, 10, Body::bytes(b"a")).is_err());
    let form = Multipart::new().part("file", Some("bad\r\nInjected"), "text/plain", Body::empty());
    let request = Request::get("http://localhost").unwrap();
    assert!(request.multipart(form).is_err());
    let closed = straumr_test_support::ClosedPort::new();
    let error = BlockingClient::new(Config {
        addresses: [("localhost".into(), closed.address())].into(),
        ..Config::default()
    })
    .send(Request::get("https://localhost").unwrap())
    .err()
    .unwrap();
    assert_eq!(error.kind(), ErrorKind::Connect, "{error:?}");
    assert_eq!(error.connect_stage(), Some(ConnectStage::Dial));
    assert!(matches!(
        dialled(&error),
        socket::DialError::Unreachable(e) if e.kind() == io::ErrorKind::ConnectionRefused
    ));
    for name in [
        "content-length",
        "transfer-encoding",
        "host",
        "proxy-authorization",
    ] {
        assert!(matches!(
            BlockingClient::default().send(
                Request::get("http://localhost")
                    .unwrap()
                    .header(name, "a")
                    .unwrap()
            ),
            Err(e) if e.kind() == ErrorKind::Invalid
        ));
    }
}

fn frame(kind: u8, flags: u8, id: u32, bytes: &[u8]) -> Vec<u8> {
    let mut data = u32::try_from(bytes.len()).unwrap().to_be_bytes()[1..].to_vec();
    data.extend_from_slice(&[kind, flags]);
    data.extend_from_slice(&id.to_be_bytes());
    data.extend_from_slice(bytes);
    data
}
fn read_frame(s: &mut Peer) -> (u8, Vec<u8>) {
    let mut h = [0; 9];
    s.read_exact(&mut h).unwrap();
    let mut b = vec![0; u32::from_be_bytes([0, h[0], h[1], h[2]]) as usize];
    s.read_exact(&mut b).unwrap();
    (h[3], b)
}
fn h2_peer(f: impl FnOnce(&mut Peer) + Send + 'static) -> (String, thread::JoinHandle<()>) {
    server(move |mut s| {
        let mut preface = [0; 24];
        s.read_exact(&mut preface).unwrap();
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        while read_frame(&mut s).0 != 1 {}
        s.write_all(&frame(4, 0, 0, &[])).unwrap();
        f(&mut s);
    })
}
#[expect(
    clippy::unwrap_in_result,
    reason = "A malformed fixture request or a panicked peer must fail the test independently of HTTP/2 handling"
)]
fn h2_result(data: Vec<u8>) -> Result<Vec<u8>> {
    let (url, t) = h2_peer(move |s| {
        drop(s.write_all(&data));
        until_closed(s);
    });
    let result = BlockingClient::new(Config {
        protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
        ..setup()
    })
    .send(Request::get(&url).unwrap())
    .and_then(BlockingResponse::bytes);
    t.join().unwrap();
    if let Err(e) = &result {
        assert_eq!(e.dispatch(), Some(Dispatch::Sent));
        assert!(!e.redirected());
        assert_eq!(e.origin(), Some(&Url::parse(&url).unwrap().origin()));
        assert_eq!(e.stream(), h2::frame::StreamId::new(1));
    }
    result
}
#[test]
fn empty_encoded_http1_needs_complete_framing() {
    for coding in ["gzip", "br", "zstd"] {
        let get = |framing: &'static str| {
            exchange(setup(), move |s| {
                write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Encoding: {coding}\r\n{framing}"
                )
                .unwrap();
            })
        };
        for complete in [
            "Content-Length: 0\r\n\r\n",
            "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "Connection: close\r\n\r\n",
        ] {
            assert!(get(complete).unwrap().is_empty(), "{coding} {complete:?}");
        }
        for truncated in [
            "Content-Length: 1\r\n\r\n",
            "Transfer-Encoding: chunked\r\n\r\n",
            "Transfer-Encoding: chunked\r\n\r\n0\r\n",
        ] {
            assert_eq!(get(truncated).unwrap_err().kind(), ErrorKind::Truncated);
        }
        // A single encoded byte can yield zero decoded bytes. It still
        // commits us to checking the coding through its end.
        assert_eq!(
            get("Connection: close\r\n\r\n\x1f").unwrap_err().kind(),
            ErrorKind::Decode
        );
    }
}

#[test]
fn empty_encoded_http2_needs_end_stream() {
    for coding in ["gzip", "br", "zstd"] {
        // HPACK :status 200 and a literal with indexed name content-encoding (26).
        let mut fields = vec![0x88, 0x0f, 11, u8::try_from(coding.len()).unwrap()];
        fields.extend_from_slice(coding.as_bytes());
        let head = frame(1, 4, 1, &fields);
        let data = |flags| [head.clone(), frame(0, flags, 1, &[])].concat();
        for complete in [frame(1, 5, 1, &fields), data(1)] {
            assert!(h2_result(complete).unwrap().is_empty(), "{coding}");
        }
        assert_eq!(h2_result(data(0)).unwrap_err().kind(), ErrorKind::Truncated);
        let reset = frame(3, 0, 1, &8u32.to_be_bytes());
        assert_eq!(
            h2_result([head, reset].concat()).unwrap_err().kind(),
            ErrorKind::Reset(h2::ErrorCode::CANCEL)
        );
        // END_STREAM cannot satisfy a promised byte.
        fields.extend_from_slice(b"\x0f\x0d\x011");
        assert!(h2_result(frame(1, 5, 1, &fields)).is_err());
    }
}

#[test]
fn driver_h2_framing_floods_and_refusal() {
    assert_eq!(
        h2_result(frame(3, 0, 1, &7u32.to_be_bytes()))
            .unwrap_err()
            .kind(),
        ErrorKind::Reset(h2::ErrorCode::REFUSED_STREAM)
    );
    assert_eq!(
        h2_result(frame(7, 0, 0, &[0; 8])).unwrap_err().kind(),
        ErrorKind::GoAway(h2::ErrorCode::NO_ERROR)
    );
    assert_eq!(
        h2_result(frame(3, 0, 1, &8u32.to_be_bytes()))
            .unwrap_err()
            .kind(),
        ErrorKind::Reset(h2::ErrorCode::CANCEL)
    );
    let hints = frame(1, 4, 1, b"\x48\x03\x31\x30\x33");
    assert_eq!(
        h2_result(hints.repeat(20)).unwrap_err().kind(),
        ErrorKind::Limit(LimitKind::InterimResponses)
    );
    // Without a head both say that nothing was done with the request.
    for (head, unprocessed) in [
        (Vec::new(), true),
        (hints, false),
        (frame(1, 4, 1, b"\x88"), false),
    ] {
        for (refusal, kind) in [
            (
                frame(3, 0, 1, &7u32.to_be_bytes()),
                ErrorKind::Reset(h2::ErrorCode::REFUSED_STREAM),
            ),
            (
                frame(7, 0, 0, &[0, 0, 0, 0, 0, 0, 0, 11]),
                ErrorKind::GoAway(h2::ErrorCode::ENHANCE_YOUR_CALM),
            ),
        ] {
            let error = h2_result([head.as_slice(), &refusal].concat()).unwrap_err();
            assert_eq!(error.kind(), kind);
            assert_eq!(error.unprocessed(), unprocessed);
            if matches!(kind, ErrorKind::GoAway(_)) {
                // Even after a response the frame can leave this stream out.
                // It says nothing about when the whole connection will close.
                assert_eq!(
                    error.to_string(),
                    "the server's GOAWAY excluded this stream (ENHANCE_YOUR_CALM)"
                );
            }
            assert_eq!(error.connection_reused(), Some(false));
            let source = std::error::Error::source(&error).unwrap();
            assert!(source.is::<h2::conn::ResetCause>());
        }
    }
    let mut oversized = vec![0x88];
    oversized.extend_from_slice(&[0x90; 3000]);
    for bytes in [
        frame(1, 5, 1, &oversized),
        frame(1, 5, 1, b"\x88\x0f\x0d\x01\x33"),
        frame(1, 4, 1, b"\x88"),
        frame(0, 1, 1, b"no head"),
        frame(6, 0, 0, &[0; 8]).repeat(1100),
        [frame(1, 1, 1, &[0x88]), frame(9, 0, 1, &[]).repeat(40)].concat(),
    ] {
        assert!(h2_result(bytes).is_err());
    }
}
/// The peer has a body on its way that nobody reads any more, and looks for the
/// reason only once that is written.
#[test]
fn driver_h2_a_server_is_told_why_the_connection_ends() {
    let (url, peer) = h2_peer(|s| {
        // DATA on a stream that was never opened, and a lot behind it.
        s.write_all(&frame(0, 0, 7, b"x")).unwrap();
        s.write_all(&vec![0; 512 * 1024]).unwrap();
        loop {
            let (ty, bytes) = read_frame(s);
            if ty == 7 {
                assert_eq!(bytes, [0, 0, 0, 0, 0, 0, 0, 1], "PROTOCOL_ERROR");
                break;
            }
        }
        until_closed(s);
    });
    let client = BlockingClient::new(Config {
        protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
        ..setup()
    });
    let error = client.send(Request::get(&url).unwrap()).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::Protocol);
    peer.join().unwrap();
}

#[test]
fn driver_h2_redirect_distinguishes_refusal_from_response_limit() {
    for refused in [true, false] {
        let (url, peer) = h2_peer(move |s| {
            // 303 with Location: / on stream 1.
            s.write_all(&frame(1, 5, 1, b"\x08\x03303\x6e\x01/"))
                .unwrap();
            while read_frame(s).0 != 1 {}
            let reply = if refused {
                frame(3, 0, 3, &7u32.to_be_bytes())
            } else {
                frame(1, 4, 3, b"\x48\x03103").repeat(20)
            };
            s.write_all(&reply).unwrap();
            until_closed(s);
        });
        let client = BlockingClient::new(Config {
            protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
            redirects: Redirect::SameOrigin(std::num::NonZeroUsize::new(1).unwrap()),
            ..setup()
        });
        let error = client.send(Request::get(&url).unwrap()).err().unwrap();
        assert_eq!(error.origin(), Some(&Url::parse(&url).unwrap().origin()));
        assert_eq!(error.stream(), h2::frame::StreamId::new(3));
        if refused {
            let refused = ErrorKind::Reset(h2::ErrorCode::REFUSED_STREAM);
            assert_eq!(error.kind(), refused);
            assert_eq!(error.connection_reused(), Some(true));
        } else {
            assert_eq!(error.kind(), ErrorKind::Limit(LimitKind::InterimResponses));
        }
        // Refused or not, the first request was answered.
        assert!(error.redirected() && !error.unprocessed());
        assert_eq!(error.dispatch(), Some(Dispatch::Sent));
        drop(client);
        peer.join().unwrap();
    }
}

#[test]
fn driver_h2_total_deadline_keeps_the_assigned_stream() {
    for answered in [false, true] {
        let clock = Manual::new();
        let timer = Arc::clone(&clock);
        let (url, peer) = h2_peer(move |s| {
            if answered {
                s.write_all(&frame(1, 4, 1, b"\x88")).unwrap();
            } else {
                timer.advance(T * 2);
            }
            hold(s);
        });
        let client = BlockingClient::new(Config {
            clock: Some(Arc::<Manual>::clone(&clock)),
            protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
            total_timeout: T * 2,
            ..setup()
        });
        let req = Request::get(&format!("{url}private?secret")).unwrap();
        let result = client.send(req);
        assert_eq!(result.is_ok(), answered);
        if answered {
            clock.advance(T * 2);
        }
        let error = result.and_then(BlockingResponse::bytes).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::TotalTimeout);
        assert_eq!(error.dispatch(), Some(Dispatch::Sent));
        assert_eq!(error.origin(), Some(&Url::parse(&url).unwrap().origin()));
        assert_eq!(error.stream(), h2::frame::StreamId::new(1));
        assert!(!format!("{error:?}").contains("secret"));
        drop(client);
        peer.join().unwrap();
    }
}

#[test]
fn driver_h2_ping_timeout() {
    let clock = Manual::new();
    let timer = Arc::clone(&clock);
    let (url, t) = h2_peer(move |s| {
        // The peer's SETTINGS can restart the idle interval. Wait for
        // the acknowledgement before moving past it.
        while read_frame(s).0 != 4 {}
        let ping = timer.now() + T;
        until("the ping interval", || timer.waiting_for(ping) > 0, || {});
        timer.advance(T);
        loop {
            let (ty, mut bytes) = read_frame(s);
            if ty == 6 {
                bytes[0] ^= 1;
                s.write_all(&frame(6, 1, 0, &bytes)).unwrap();
                timer.advance(T);
                break;
            }
        }
        hold(s);
    });
    let c = BlockingClient::new(Config {
        protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
        clock: Some(clock),
        ping_timeout: T,
        ping_interval: straumr_http::NonZeroDuration::new(T),
        ..setup()
    });
    let error = c.send(Request::get(&url).unwrap()).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::PingTimeout);
    assert_eq!(error.origin(), Some(&Url::parse(&url).unwrap().origin()));
    assert_eq!(error.stream(), h2::frame::StreamId::new(1));
    t.join().unwrap();
}
#[test]
fn driver_h2_expect_rejected_and_cancel() {
    let (url, t) = h2_peer(|s| {
        s.write_all(&frame(1, 5, 1, b"\x08\x03\x34\x31\x37"))
            .unwrap();
        loop {
            let (ty, _) = read_frame(s);
            assert_ne!(ty, 0);
            if ty == 3 {
                break;
            }
        }
    });
    let c = BlockingClient::new(Config {
        protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
        ..setup()
    });
    let mut r = Request::new(Method::PUT, &url)
        .unwrap()
        .body(Body::bytes(b"secret"));
    r.expect_continue = true;
    let response = c.send(r).unwrap();
    assert_eq!(response.status, 417);
    response.bytes().unwrap();
    t.join().unwrap();
}

#[test]
fn driver_pool_expiry_and_unread_drop() {
    for unread in [false, true] {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", l.local_addr().unwrap());
        let t = thread::spawn(move || {
            let mut s = accept(&l);
            head(&mut s);
            let n = if unread { 10 } else { 1 };
            write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\na").unwrap();
            assert_eq!(s.read(&mut [0]).unwrap(), 0);
            let mut s = accept(&l);
            head(&mut s);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nb")
                .unwrap();
        });
        let clock = Manual::new();
        let c = BlockingClient::new(Config {
            clock: Some(Arc::<Manual>::clone(&clock)),
            idle_pool: Some(straumr_http::IdlePool {
                timeout: straumr_http::NonZeroDuration::new(T).unwrap(),
                ..Config::default().idle_pool.unwrap()
            }),
            ..setup()
        });
        let r = c.send(Request::get(&url).unwrap()).unwrap();
        if unread {
            drop(r);
        } else {
            assert_eq!(r.text().unwrap(), "a");
            let expiry = clock.now() + T;
            until(
                "the pool idle timer",
                || clock.waiting_for(expiry) > 0,
                || {},
            );
            clock.advance(T * 3);
        }
        assert_eq!(
            c.send(Request::get(&url).unwrap()).unwrap().text().unwrap(),
            "b"
        );
        t.join().unwrap();
    }
}

/// With one connection allowed, a place freed late is a request refused.
#[test]
fn driver_reuses_the_only_connection_as_soon_as_a_response_ends() {
    const ROUNDS: usize = 500;
    let (url, t) = server(|mut s| {
        for _ in 0..ROUNDS {
            head(&mut s);
            s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
            assert!(head(&mut s).starts_with("get / "));
            s.write_all(b"HTTP/1.1 302 Found\r\nLocation: /b\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
            assert!(head(&mut s).starts_with("get /b "));
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na")
                .unwrap();
        }
    });
    let c = BlockingClient::new(Config {
        max_connections_per_host: 1,
        redirects: Redirect::SameOrigin(std::num::NonZeroUsize::MIN),
        total_timeout: Duration::from_secs(60),
        ..setup()
    });
    for _ in 0..ROUNDS {
        drop(c.send(Request::get(&url).unwrap()).unwrap());
        let r = c.send(Request::get(&url).unwrap()).unwrap();
        assert_eq!(r.text().unwrap(), "a");
    }
    t.join().unwrap();
}

/// The client drops the body of a redirect it follows and sends again at once.
/// That must not be refused because its own connection is still in the way.
#[test]
fn driver_an_abandoned_response_makes_room_for_the_next_request() {
    const ROUNDS: usize = 200;
    for (per_host, total) in [(1, 256), (64, 1)] {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", l.local_addr().unwrap());
        let t = thread::spawn(move || {
            let mut s = accept(&l);
            for _ in 0..ROUNDS {
                assert!(head(&mut s).starts_with("get / "));
                s.write_all(b"HTTP/1.1 302 Found\r\nLocation: /b\r\nContent-Length: 9\r\n\r\na")
                    .unwrap();
                assert_eq!(s.read(&mut [0]).unwrap(), 0);
                s = accept(&l);
                assert!(head(&mut s).starts_with("get /b "));
                s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
            }
        });
        let mut cfg = Config {
            max_connections_per_host: per_host,
            redirects: Redirect::SameOrigin(std::num::NonZeroUsize::MIN),
            total_timeout: Duration::from_secs(60),
            ..setup()
        };
        cfg.limits.connections = total;
        let c = BlockingClient::new(cfg);
        for _ in 0..ROUNDS {
            let r = c.send(Request::get(&url).unwrap()).unwrap();
            assert_eq!(r.status, 204);
        }
        t.join().unwrap();
    }

    // HTTP/2 keeps the connection, and the stream's place is free.
    let (url, t) = h2_peer(|s| {
        for round in 0..200 {
            if round > 0 {
                while read_frame(s).0 != 1 {}
            }
            // 303 with Location: / and a body to come, then 204.
            s.write_all(&frame(1, 4, round * 4 + 1, b"\x08\x03303\x6e\x01/"))
                .unwrap();
            while read_frame(s).0 != 1 {}
            s.write_all(&frame(1, 5, round * 4 + 3, b"\x89")).unwrap();
        }
        drop(io::copy(s, &mut io::sink()));
    });
    let mut cfg = Config {
        protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
        max_connections_per_host: 1,
        redirects: Redirect::SameOrigin(std::num::NonZeroUsize::MIN),
        total_timeout: Duration::from_secs(60),
        ..setup()
    };
    cfg.limits.h2_streams = 1;
    let c = BlockingClient::new(cfg);
    for _ in 0..200 {
        let r = c.send(Request::get(&url).unwrap()).unwrap();
        assert_eq!(r.status, 204);
    }
    drop(c);
    t.join().unwrap();
}

/// A connection that has ended holds its slot until its socket is gone. A
/// request in that moment waits for the slot.
#[test]
fn driver_waits_for_the_slot_of_a_connection_that_is_closing() {
    use std::{
        pin::Pin,
        sync::{Mutex, mpsc},
        task::{Context, Poll},
    };
    /// Answers one request and ends. Its drop takes until it is let go.
    struct Closing {
        reply: &'static [u8],
        asked: bool,
        dropping: mpsc::Sender<()>,
        go: Arc<Mutex<mpsc::Receiver<()>>>,
        open: Arc<AtomicUsize>,
    }
    impl futures_lite::AsyncRead for Closing {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            out: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            if !self.asked {
                return Poll::Pending;
            }
            Poll::Ready(self.reply.read(out))
        }
    }
    impl futures_lite::AsyncWrite for Closing {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.asked = true;
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl Drop for Closing {
        fn drop(&mut self) {
            if self.dropping.send(()).is_ok() {
                self.go.lock().unwrap().recv().unwrap_or_default();
            }
            self.open.fetch_sub(1, Ordering::SeqCst);
        }
    }
    struct Dial(
        mpsc::Sender<()>,
        Arc<Mutex<mpsc::Receiver<()>>>,
        Arc<AtomicUsize>,
    );
    impl Connector for Dial {
        fn connect(&self, _: Target) -> Connect<'_> {
            let before = self.2.fetch_add(1, Ordering::SeqCst);
            assert_eq!(before, 0, "two sockets with one connection allowed");
            let io = Closing {
                reply: b"HTTP/1.1 204 No Content\r\n\r\n",
                asked: false,
                dropping: self.0.clone(),
                go: Arc::clone(&self.1),
                open: Arc::clone(&self.2),
            };
            Box::pin(async { Ok(Transport::origin(io, Protocol::Http1)) })
        }
    }
    let (dropping, closing) = mpsc::channel();
    let (go, wait) = mpsc::channel();
    let clock = Manual::new();
    let mut cfg = Config {
        clock: Some(Arc::<Manual>::clone(&clock)),
        connector: Arc::new(Dial(dropping, Arc::new(Mutex::new(wait)), Arc::default())),
        ..setup()
    };
    cfg.limits.connections = 1;
    let c = BlockingClient::new(cfg);
    let get = || Request::get("http://a.test/").unwrap();
    c.send(get()).unwrap();
    closing.recv().unwrap();
    thread::scope(|scope| {
        // Only the second checkout has this deadline. It must have
        // reached the gate before the first socket is allowed to close.
        let expiry = clock.now() + T;
        let next = scope.spawn(|| {
            let mut request = get();
            request.timeout = Some(T);
            c.send(request).unwrap().status
        });
        until(
            "the next request to wait for a slot",
            || clock.waiting_for(expiry) >= 2,
            || go.send(()).unwrap_or_default(),
        );
        go.send(()).unwrap();
        assert_eq!(next.join().unwrap(), 204);
    });
}

/// The body is far larger than what the pump reads ahead, so it goes on only
/// as the caller reads.
#[test]
fn driver_a_response_outlives_its_client() {
    const LEN: usize = 4 << 20;
    let (url, t) = server(|mut s| {
        head(&mut s);
        write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {LEN}\r\n\r\n").unwrap();
        s.write_all(&vec![b'x'; LEN]).unwrap();
        assert_eq!(s.read(&mut [0]).unwrap(), 0);
    });
    let c = BlockingClient::new(setup());
    let r = c.send(Request::get(&url).unwrap()).unwrap();
    drop(c);
    assert_eq!(r.bytes().unwrap().len(), LEN);
    t.join().unwrap();
}

#[test]
fn manual_if_range_allows_a_full_response() {
    let (url, t) = server(|mut s| {
        let h = head(&mut s);
        assert!(h.contains("range: bytes=3-\r\n"));
        assert!(h.contains("if-range: \"one\"\r\n"));
        s.write_all(b"HTTP/1.1 200 OK\r\nETag: \"two\"\r\nContent-Length: 6\r\n\r\nabcdef")
            .unwrap();
    });
    let request = Request::get(&url)
        .unwrap()
        .range(3, None)
        .unwrap()
        .header("if-range", "\"one\"")
        .unwrap();
    let response = BlockingClient::new(setup()).send(request).unwrap();
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(&response.bytes().unwrap()[..], b"abcdef");
    t.join().unwrap();
}

#[test]
fn driver_resume_rejects_unverified_responses() {
    for (status, tag, range, body) in [
        (200, "\"one\"", "3-5/6", "abc"),
        (206, "\"two\"", "3-5/6", "abc"),
        (206, "\"one\"", "2-4/5", "abc"),
        (206, "\"one\"", "3-4/6", "ab"),
        (206, "\"one\"", "3-5/6", "ab"),
        (206, "\"one\"", "3-5/6", "abcd"),
    ] {
        let (url, t) = server(move |mut s| {
            let h = head(&mut s);
            assert!(h.contains("range: bytes=3-\r\n") && h.contains("accept-encoding: identity"));
            assert!(h.contains("if-range: \"one\""));
            write!(s,"HTTP/1.1 {status} Status\r\nETag: {tag}\r\nContent-Range: bytes {range}\r\nConnection: close\r\n\r\n{body}").unwrap();
        });
        let result = BlockingClient::new(setup())
            .send(resume::download(&url, 3, "\"one\"").unwrap())
            .and_then(BlockingResponse::bytes);
        assert_eq!(result.unwrap_err().kind(), ErrorKind::Resume);
        t.join().unwrap();
    }
}

#[test]
fn driver_manual_redirect_and_cross_origin_secrets() {
    let cap = std::num::NonZeroUsize::new(5).unwrap();
    for (policy, location, refusal) in [
        (Redirect::Manual, "http://other.invalid/", None),
        (
            Redirect::Follow(cap),
            "http://other.invalid/",
            Some(RedirectRefusal::CrossOriginBody),
        ),
        (
            Redirect::SameOrigin(cap),
            "http://other.invalid/",
            Some(RedirectRefusal::CrossOrigin),
        ),
        (
            Redirect::Follow(cap),
            "/next",
            Some(RedirectRefusal::UnreplayableBody),
        ),
        (Redirect::Follow(cap), "", None),
    ] {
        let (url, t) = server(move |mut s| {
            head(&mut s);
            let mut buf = [0; 6];
            s.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"secret");
            let location = if location.is_empty() {
                String::new()
            } else {
                format!("Location: {location}\r\n")
            };
            write!(
                s,
                "HTTP/1.1 307 Redirect\r\n{location}Content-Length: 4\r\n\r\nstay"
            )
            .unwrap();
        });
        let c = BlockingClient::new(Config {
            redirects: policy,
            ..setup()
        });
        let body = if refusal == Some(RedirectRefusal::UnreplayableBody) {
            Body::stream(futures_lite::io::Cursor::new(b"secret"), Some(6))
        } else {
            Body::bytes(b"secret")
        };
        let r = c
            .send(Request::new(Method::POST, &url).unwrap().body(body))
            .unwrap();
        assert_eq!(r.status, 307);
        assert_eq!(r.redirect_refused, refusal);
        assert_eq!(r.text().unwrap(), "stay");
        t.join().unwrap();
    }
}

#[test]
fn driver_continue_exact_length_and_late_excess() {
    // The extra byte arrives in a separate poll after the promised prefix.
    let reader = futures_lite::io::AsyncReadExt::chain(
        futures_lite::io::Cursor::new(b"abcd"),
        futures_lite::io::Cursor::new(b"e"),
    );
    let (url, t) = server(|mut s| {
        let mut request = Vec::new();
        s.read_to_end(&mut request).unwrap();
        assert!(!request.ends_with(b"abcd"));
    });
    let result = BlockingClient::new(setup()).send(
        Request::new(Method::PUT, &url)
            .unwrap()
            .body(Body::stream(reader, Some(4))),
    );
    assert!(matches!(result, Err(e) if e.kind() == ErrorKind::RequestBody));
    t.join().unwrap();
}

#[test]
fn driver_trust_boundary_and_deadline_after_headers() {
    let (url, t) = server(|mut s| {
        head(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
            .unwrap();
    });
    let mut request = Request::get(&url).unwrap();
    request.timeout = Some(T * 2);
    let clock = Manual::new();
    let response = BlockingClient::new(Config {
        clock: Some(Arc::<Manual>::clone(&clock)),
        ..setup()
    })
    .send(request)
    .unwrap();
    t.join().unwrap();
    clock.advance(T * 3);
    assert_eq!(
        response.bytes().unwrap_err().kind(),
        ErrorKind::TotalTimeout
    );
    let secure = BlockingClient::new(Config {
        scheme_policy: straumr_http::SchemePolicy::HttpsOnly,
        ..setup()
    });
    assert!(matches!(
        secure.send(Request::get(&url).unwrap()),
        Err(e) if e.kind() == ErrorKind::Invalid
    ));
}

#[test]
fn driver_auth_and_form() {
    let (url, t) = server(|mut s| {
        let h = head(&mut s);
        assert!(h.contains("authorization: basic dtpw"));
        assert!(h.contains("content-type: application/x-www-form-urlencoded"));
        let mut form = [0; 9];
        s.read_exact(&mut form).unwrap();
        assert_eq!(&form, b"field=a+b");
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntrue")
            .unwrap();
    });
    let request = Request::new(Method::POST, &url)
        .unwrap()
        .basic("u", "p")
        .unwrap()
        .form(&[("field", "a b")])
        .unwrap();
    assert!(
        BlockingClient::new(setup())
            .send(request)
            .unwrap()
            .json::<bool>()
            .unwrap()
    );
    t.join().unwrap();
}

#[test]
fn driver_duplicate_locations_are_refused_only_for_followed_statuses() {
    for (status, policy, refused) in [
        (
            300,
            Redirect::Follow(std::num::NonZeroUsize::new(1).unwrap()),
            false,
        ),
        (
            304,
            Redirect::SameOrigin(std::num::NonZeroUsize::new(1).unwrap()),
            false,
        ),
        (
            302,
            Redirect::Follow(std::num::NonZeroUsize::new(1).unwrap()),
            true,
        ),
        (302, Redirect::Manual, false),
    ] {
        let (url, peer) = server(move |mut stream| {
            head(&mut stream);
            write!(
                stream,
                "HTTP/1.1 {status} Status\r\nLocation: /first\r\nLocation: /second\r\n\r\n"
            )
            .unwrap();
        });
        let client = BlockingClient::new(Config {
            redirects: policy,
            total_timeout: Duration::from_secs(1),
            ..setup()
        });
        let result = client.send(Request::get(&url).unwrap());
        peer.join().unwrap();
        let response = result.unwrap();
        assert_eq!(response.status, status);
        assert_eq!(
            response.redirect_refused,
            refused.then_some(RedirectRefusal::InvalidLocation)
        );
    }
}

/// The caller gets the response, with its body, and nothing is sent on.
#[test]
fn driver_a_redirect_that_cannot_be_followed_is_the_response() {
    let one = Redirect::Follow(std::num::NonZeroUsize::MIN);
    for location in [
        "http://other.invalid/",
        "http://u:p@localhost/",
        "ftp://localhost/",
        "/%zz",
    ] {
        let (url, t) = server(move |mut s| {
            assert!(head(&mut s).starts_with("post "));
            write!(
                s,
                "HTTP/1.1 303 See Other\r\nLocation: {location}\r\nContent-Length: 4\r\n\r\nstay"
            )
            .unwrap();
        });
        let c = BlockingClient::new(Config {
            redirects: one,
            scheme_policy: straumr_http::SchemePolicy::HttpsOrLoopback,
            ..setup()
        });
        let response = c.send(Request::new(Method::POST, &url).unwrap()).unwrap();
        assert_eq!(response.status, 303);
        let reason = if location == "/%zz" {
            RedirectRefusal::InvalidLocation
        } else {
            let invalid = match location {
                "http://other.invalid/" => InvalidRequest::SchemePolicy,
                "http://u:p@localhost/" => InvalidRequest::UrlCredentials,
                _ => InvalidRequest::Scheme,
            };
            RedirectRefusal::Inadmissible {
                kind: ErrorKind::Invalid,
                invalid: Some(invalid),
            }
        };
        assert_eq!(response.redirect_refused, Some(reason), "{location}");
        assert_eq!(response.text().unwrap(), "stay");
        t.join().unwrap();
    }
    // Somebody appends what a download gives. No redirect gets that far.
    let (url, t) = server(|mut s| {
        head(&mut s);
        s.write_all(b"HTTP/1.1 302 Found\r\nLocation: /b\r\nContent-Length: 4\r\n\r\npage")
            .unwrap();
    });
    let pinned = resume::download(&url, 3, "\"one\"").unwrap();
    let error = BlockingClient::new(setup()).send(pinned).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::Resume);
    assert_eq!(error.dispatch(), Some(Dispatch::Sent));
    assert!(!error.unprocessed());
    t.join().unwrap();
}

/// The POST was acted on. That the lookup after it sent nothing must not make
/// anybody send it again.
#[test]
fn driver_a_failure_behind_a_redirect_is_about_the_whole_call() {
    let (url, t) = server(|mut s| {
        head(&mut s);
        s.write_all(b"HTTP/1.1 303 See Other\r\nLocation: http://other.invalid/\r\nContent-Length: 0\r\n\r\n").unwrap();
    });
    struct Missing;
    impl Resolver for Missing {
        fn resolve(&self, host: &str, port: u16) -> Resolve {
            let address = host.parse::<std::net::IpAddr>();
            Box::pin(async move {
                let ip = address
                    .map_err(|_| socket::DialError::lookup(io::ErrorKind::NotFound.into()))?;
                Ok(vec![(ip, port).into()])
            })
        }
    }
    let c = BlockingClient::new(Config {
        redirects: Redirect::Follow(std::num::NonZeroUsize::MIN),
        resolver: Some(Arc::new(Missing)),
        ..setup()
    });
    let error = c
        .send(Request::new(Method::POST, &url).unwrap())
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::Connect);
    assert_eq!(error.connect_stage(), Some(ConnectStage::Resolve));
    assert_eq!(error.dispatch(), Some(Dispatch::Sent));
    assert!(error.redirected() && !error.unprocessed());
    assert_eq!(error.connection_reused(), None);
    t.join().unwrap();

    // The same failure of a first request.
    let error = c
        .send(Request::get("http://other.invalid/").unwrap())
        .err()
        .unwrap();
    assert_eq!(error.dispatch(), Some(Dispatch::NotSent));
    assert!(error.unprocessed() && !error.redirected());
}

/// The error of a request that was refused is no evidence about another one
/// that it ends up in.
#[test]
fn driver_an_error_of_another_request_brings_no_evidence() {
    #[derive(Clone, Copy, PartialEq)]
    enum At {
        Connector,
        Write,
        Response,
    }
    struct Foreign(Error, At);
    impl ForwardProxy for Foreign {
        fn authorize(self: Box<Self>, _: &http::Method, _: &str) -> Result<PreparedForward> {
            Ok(PreparedForward {
                header: None,
                exchange: self,
            })
        }
    }
    impl ForwardExchange for Foreign {
        fn before_write(&mut self) -> Result<()> {
            if self.1 == At::Write {
                Err(self.0.clone())
            } else {
                Ok(())
            }
        }
        fn response(
            self: Box<Self>,
            _: straumr_http_core::Status,
            _: &[&[u8]],
            _: Dispatch,
        ) -> Result<()> {
            Err(self.0.clone())
        }
    }
    impl Connector for Foreign {
        fn connect(&self, target: Target) -> Connect<'_> {
            let (error, at) = (self.0.clone(), self.1);
            Box::pin(async move {
                if at == At::Connector {
                    return Err(error);
                }
                let mut transport = Tcp.connect(target).await?;
                transport.route = TransportRoute::Forward(Box::new(Foreign(error, at)));
                Ok(transport)
            })
        }
    }
    let refused = h2_result(frame(3, 0, 1, &7u32.to_be_bytes())).unwrap_err();
    let unbuilt = Request::get("https://[").err().unwrap();
    assert!(refused.unprocessed() && unbuilt.unprocessed());
    for (refused, (at, dispatch, unprocessed)) in [&refused, &unbuilt].into_iter().flat_map(|e| {
        [
            (At::Connector, Dispatch::NotSent, true),
            (At::Write, Dispatch::NotSent, true),
            (At::Response, Dispatch::Sent, false),
        ]
        .map(|case| (e, case))
    }) {
        let (url, t) = if at == At::Connector {
            ("http://a.invalid/".into(), None)
        } else {
            let (url, t) = server(move |mut s| {
                if at == At::Response {
                    head(&mut s);
                    s.write_all(b"HTTP/1.1 204 Empty\r\n\r\n").unwrap();
                }
                drop(io::copy(&mut s, &mut io::sink()));
            });
            (url, Some(t))
        };
        let c = BlockingClient::new(Config {
            connector: Arc::new(Foreign(refused.clone(), at)),
            ..setup()
        });
        let error = c
            .send(Request::new(Method::POST, &url).unwrap())
            .err()
            .unwrap();
        assert_eq!(error.kind(), refused.kind());
        assert_eq!(error.stream(), None);
        assert_eq!(error.origin(), Some(&Url::parse(&url).unwrap().origin()));
        assert_eq!(error.dispatch(), Some(dispatch));
        assert_eq!(error.unprocessed(), unprocessed);
        if let Some(t) = t {
            t.join().unwrap();
        }
    }
    // From where the answer is copied to.
    struct Sink(Error);
    impl Write for Sink {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(self.0.clone().into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    // One that was answered is no better: it is still about another request.
    let answered = h2_result(frame(1, 4, 1, b"\x88")).unwrap_err();
    assert_eq!(answered.kind(), ErrorKind::Truncated);
    assert!(!answered.unprocessed());
    for foreign in [&refused, &unbuilt, &answered] {
        let (url, t) = server(|mut s| {
            head(&mut s);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na")
                .unwrap();
        });
        let post = Request::new(Method::POST, &url).unwrap();
        let mut response = BlockingClient::new(setup()).send(post).unwrap();
        let error: Error = io::copy(&mut response, &mut Sink(foreign.clone()))
            .unwrap_err()
            .into();
        assert_eq!((error.kind(), error.dispatch()), (ErrorKind::Io, None));
        assert!(error.origin().is_none() && error.stream().is_none());
        assert!(!error.unprocessed());
        t.join().unwrap();
    }
    // As the reader of a body, once some of the request is out.
    let (url, t) = server(|mut s| drop(io::copy(&mut s, &mut io::sink())));
    let failing = futures_lite::stream::iter([
        Ok(Bytes::from_static(b"some")),
        Err(io::Error::other(refused)),
    ]);
    let request = Request::new(Method::POST, &url)
        .unwrap()
        .body(Body::chunks(failing, None));
    let error = BlockingClient::new(setup()).send(request).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::RequestBody);
    assert_eq!(error.dispatch(), Some(Dispatch::MaybeSent));
    assert!(!error.unprocessed());
    t.join().unwrap();
}

/// The dial that a redirect led to is shared, and what came before it is not.
#[cfg(feature = "tokio")]
#[test]
fn tokio_a_shared_dial_failure_says_of_each_request_what_is_its_own() {
    #[derive(Default)]
    struct Gate {
        dials: AtomicUsize,
        dialing: tokio::sync::Notify,
        open: tokio::sync::Notify,
    }
    struct Shared(Arc<Gate>);
    impl Connector for Shared {
        fn connect(&self, target: Target) -> Connect<'_> {
            let gate = Arc::clone(&self.0);
            Box::pin(async move {
                if target.origin.url().host_str() != Some("other.invalid") {
                    return Tcp.connect(target).await;
                }
                gate.dials.fetch_add(1, Ordering::SeqCst);
                gate.dialing.notify_one();
                gate.open.notified().await;
                Err(Error::new(ErrorKind::Connect))
            })
        }
    }
    let (url, peer) = h2_peer(|s| {
        // 303 with a Location.
        let mut block = b"\x08\x03303\x6e\x15".to_vec();
        block.extend_from_slice(b"http://other.invalid/");
        s.write_all(&frame(1, 5, 1, &block)).unwrap();
        until_closed(s);
    });
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let gate = Arc::new(Gate::default());
            let c = Client::tokio(Config {
                protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
                connector: Arc::new(Shared(Arc::clone(&gate))),
                redirects: Redirect::Follow(std::num::NonZeroUsize::MIN),
                ..setup()
            });
            let post = c.send(Request::new(Method::POST, &url).unwrap());
            let mut post = std::pin::pin!(post);
            tokio::select! {
                _ = &mut post => panic!("no dial for the redirect"),
                () = gate.dialing.notified() => {}
            }
            let waiter = c.send(Request::get("http://other.invalid/").unwrap());
            let mut waiter = std::pin::pin!(waiter);
            assert!(futures_lite::future::poll_once(&mut waiter).await.is_none());
            gate.open.notify_one();
            let (post, waiter) = tokio::join!(post, waiter);
            let (post, waiter) = (post.err().unwrap(), waiter.err().unwrap());
            assert_eq!(gate.dials.load(Ordering::SeqCst), 1);
            assert_eq!(
                (post.kind(), waiter.kind()),
                (ErrorKind::Connect, ErrorKind::Connect)
            );
            assert_eq!(post.dispatch(), Some(Dispatch::Sent));
            assert!(post.redirected() && !post.unprocessed());
            assert_eq!(waiter.dispatch(), Some(Dispatch::NotSent));
            assert!(waiter.unprocessed() && !waiter.redirected());
        });
    peer.join().unwrap();
}

#[test]
fn driver_redirect_proxy_setup_failure_reports_prior_dispatch() {
    struct Route(Error);
    impl Connector for Route {
        fn connect(&self, target: Target) -> Connect<'_> {
            let error = self.0.clone();
            Box::pin(async move {
                if target.origin.url().host_str() == Some("other.invalid") {
                    return Err(error);
                }
                Tcp.connect(target).await
            })
        }
    }

    for kind in [
        ErrorKind::Proxy,
        ErrorKind::ProxyTls,
        ErrorKind::ProxyRefused(StatusCode::BAD_GATEWAY),
        ErrorKind::Socks(SocksReply::V5(1.into())),
        ErrorKind::ProxyAuthenticationRequired,
        ErrorKind::ProxyAuthenticationRejected,
        ErrorKind::Local(LocalKind::Random),
    ] {
        let staged = matches!(
            kind,
            ErrorKind::ProxyAuthenticationRequired
                | ErrorKind::ProxyAuthenticationRejected
                | ErrorKind::Local(_)
        );
        let failure = if staged {
            Error::with_source(kind, io::Error::other("setup")).at_stage(ConnectStage::Connector)
        } else {
            Error::new(kind)
        };
        let (url, peer) = server(|mut stream| {
            head(&mut stream);
            stream.write_all(b"HTTP/1.1 303 See Other\r\nLocation: http://other.invalid/\r\nContent-Length: 0\r\n\r\n").unwrap();
        });
        let client = BlockingClient::new(Config {
            connector: Arc::new(Route(failure)),
            redirects: Redirect::Follow(std::num::NonZeroUsize::new(1).unwrap()),
            ..setup()
        });
        let error = client
            .send(Request::new(Method::GET, &url).unwrap())
            .err()
            .unwrap();
        assert_eq!(error.kind(), kind);
        assert!(error.redirected() && !error.unprocessed());
        assert_eq!(error.dispatch(), Some(Dispatch::Sent));
        assert_eq!(
            error.connect_stage(),
            staged.then_some(ConnectStage::Connector)
        );
        assert_eq!(
            error.origin(),
            Some(&Url::parse("http://other.invalid").unwrap().origin())
        );
        if staged {
            assert!(std::error::Error::source(&error).unwrap().is::<io::Error>());
        }
        peer.join().unwrap();
    }
}

#[test]
fn driver_redirect_forward_failure_depends_on_bytes_written() {
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };

    #[derive(Clone, Copy)]
    enum Fail {
        Authorization,
        FirstWrite,
        AfterOneByte,
        DuringWrite,
    }
    impl ForwardProxy for Fail {
        fn authorize(self: Box<Self>, _: &http::Method, _: &str) -> Result<PreparedForward> {
            if matches!(*self, Self::Authorization) {
                return Err(Error::new(ErrorKind::Local(LocalKind::Random)));
            }
            Ok(PreparedForward {
                header: None,
                exchange: self,
            })
        }
    }
    impl ForwardExchange for Fail {
        fn before_write(&mut self) -> Result<()> {
            if matches!(self, Self::DuringWrite) {
                return Ok(());
            }
            if matches!(self, Self::AfterOneByte) {
                *self = Self::FirstWrite;
                return Ok(());
            }
            Err(Error::new(ErrorKind::ProxyAuthenticationRejected))
        }
        fn response(
            self: Box<Self>,
            _: straumr_http_core::Status,
            _: &[&[u8]],
            _: Dispatch,
        ) -> Result<()> {
            unreachable!()
        }
    }
    struct OneByte(Fail);
    impl futures_lite::AsyncRead for OneByte {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
    }
    impl futures_lite::AsyncWrite for OneByte {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            if matches!(self.0, Fail::DuringWrite) {
                return Poll::Ready(Err(io::Error::other("flush failed")));
            }
            Poll::Ready(Ok(data.len().min(1)))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl Connector for Fail {
        fn connect(&self, target: Target) -> Connect<'_> {
            if target.origin.url().host_str() != Some("other.invalid") {
                return Tcp.connect(target);
            }
            let mut transport = Transport::origin(OneByte(*self), Protocol::Http1);
            transport.route = TransportRoute::Forward(Box::new(*self));
            Box::pin(async move { Ok(transport) })
        }
    }
    for fail in [
        Fail::Authorization,
        Fail::FirstWrite,
        Fail::AfterOneByte,
        Fail::DuringWrite,
    ] {
        let (url, peer) = server(|mut s| {
            head(&mut s);
            s.write_all(b"HTTP/1.1 303 See Other\r\nLocation: http://other.invalid/\r\nContent-Length: 0\r\n\r\n").unwrap();
        });
        let client = BlockingClient::new(Config {
            connector: Arc::new(fail),
            redirects: Redirect::Follow(std::num::NonZeroUsize::new(1).unwrap()),
            ..setup()
        });
        let error = client.send(Request::get(&url).unwrap()).err().unwrap();
        assert_eq!(
            error.kind(),
            match fail {
                Fail::Authorization => ErrorKind::Local(LocalKind::Random),
                Fail::FirstWrite => ErrorKind::ProxyAuthenticationRejected,
                Fail::AfterOneByte | Fail::DuringWrite => ErrorKind::Transport,
            }
        );
        if matches!(fail, Fail::AfterOneByte) {
            let cause = std::error::Error::source(&error)
                .and_then(|e| e.downcast_ref::<Error>())
                .unwrap();
            assert_eq!(cause.kind(), ErrorKind::ProxyAuthenticationRejected);
        }
        assert_eq!(error.connect_stage(), None);
        assert!(error.redirected() && !error.unprocessed());
        assert_eq!(error.dispatch(), Some(Dispatch::Sent));
        peer.join().unwrap();
    }
}

#[test]
fn driver_loopback_is_direct_and_cannot_be_overridden_off_host() {
    let never = Arc::new(Never(AtomicUsize::new(0)));
    let c = BlockingClient::new(Config {
        connector: std::sync::Arc::<Never>::clone(&never),
        scheme_policy: straumr_http::SchemePolicy::HttpsOrLoopback,
        addresses: [("localhost".into(), "192.0.2.1:80".parse().unwrap())].into(),
        ..setup()
    });
    for url in ["http://localhost/", "http://a.test/"] {
        assert_eq!(
            c.send(Request::get(url).unwrap()).err().map(|e| e.kind()),
            Some(ErrorKind::Invalid)
        );
    }
    let (url, t) = server(|mut s| {
        head(&mut s);
        s.write_all(b"HTTP/1.1 407 Origin\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
    });
    assert_eq!(c.send(Request::get(&url).unwrap()).unwrap().status, 407);
    t.join().unwrap();
    assert_eq!(never.0.load(Ordering::SeqCst), 0);
}

#[test]
fn driver_head_and_idle_are_separate() {
    let clock = Manual::new();
    let timer = Arc::clone(&clock);
    let result = exchange(
        Config {
            clock: Some(clock),
            idle_timeout: T,
            head_timeout: T * 6,
            ..setup()
        },
        move |s| {
            timer.advance(T * 2);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .unwrap();
        },
    );
    assert_eq!(result.unwrap(), b"ok");
    let clock = Manual::new();
    let timer = Arc::clone(&clock);
    let (url, t) = server(move |mut s| {
        head(&mut s);
        let at = timer.now() + T;
        until("the head timer", || timer.waiting_for(at) > 0, || {});
        timer.advance(T);
        hold(&mut s);
    });
    let mut req = Request::get(&url).unwrap();
    req.head_timeout = Some(T);
    let client = BlockingClient::new(Config {
        clock: Some(clock),
        ..setup()
    });
    assert_eq!(
        client.send(req).err().map(|e| e.kind()),
        Some(ErrorKind::HeadTimeout)
    );
    t.join().unwrap();
}

#[test]
fn driver_resume_pins_size_and_representation() {
    for (size, extra) in [
        (7, ""),
        (6, "Content-Type: multipart/byteranges; boundary=x\r\n"),
    ] {
        let (url, t) = server(move |mut s| {
            head(&mut s);
            write!(s,"HTTP/1.1 206 Partial\r\nETag: \"a\"\r\nContent-Range: bytes 3-5/6\r\nContent-Length: 3\r\n{extra}\r\ndef").unwrap();
        });
        let request = resume::download_sized(&url, 3, "\"a\"", size).unwrap();
        assert_eq!(
            BlockingClient::new(setup())
                .send(request)
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::Resume)
        );
        t.join().unwrap();
    }
}

#[test]
fn driver_wire_limit_and_no_content_framing() {
    assert_eq!(
        exchange(
            Config {
                wire_limit: WireBytes(2),
                ..setup()
            },
            |s| s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc")
                .unwrap()
        )
        .unwrap_err()
        .kind(),
        ErrorKind::Limit(LimitKind::WireBody)
    );
    for &length in b"09" {
        let body = exchange(setup(), move |s| {
            write!(
                s,
                "HTTP/1.1 204 Empty\r\nContent-Length: {}\r\n\r\n",
                char::from(length)
            )
            .unwrap();
        })
        .unwrap();
        assert!(body.is_empty());
        // HPACK static index 9 is :status 204, index 28 is content-length.
        let block = [0x89, 0x0f, 0x0d, 1, length];
        assert!(h2_result(frame(1, 5, 1, &block)).unwrap().is_empty());
    }
    for fields in [
        "Transfer-Encoding: chunked",
        "Content-Length: 0\r\nTransfer-Encoding: chunked",
        "Content-Length: 0\r\nContent-Length: 0",
        "Content-Length: +0",
    ] {
        let result = exchange(setup(), move |s| {
            write!(s, "HTTP/1.1 204 Empty\r\n{fields}\r\n\r\n").unwrap();
        });
        assert_eq!(result.unwrap_err().kind(), ErrorKind::Protocol, "{fields}");
    }
    assert!(
        Request::get("http://a/")
            .unwrap()
            .basic("x:y", "z")
            .is_err()
    );
    assert!(
        Request::get("http://a/")
            .unwrap()
            .bearer("x\r\nInjected: true")
            .is_err()
    );
    assert!(
        Request::get("http://a/")
            .unwrap()
            .bearer("secret")
            .unwrap()
            .headers["authorization"]
            .is_sensitive()
    );
}

#[test]
fn driver_deadline_reaches_connector_and_late_success_is_dropped() {
    struct Slow(Arc<Manual>);
    impl Connector for Slow {
        fn connect(&self, target: Target) -> Connect<'_> {
            assert!(target.deadline.left() <= T);
            let clock = Arc::clone(&self.0);
            Box::pin(async move {
                clock.advance(T * 2);
                Ok(Transport::origin(
                    futures_lite::io::Cursor::new(Vec::new()),
                    Protocol::Http1,
                ))
            })
        }
    }
    let clock = Manual::new();
    let c = BlockingClient::new(Config {
        connector: Arc::new(Slow(Arc::clone(&clock))),
        clock: Some(clock),
        connect_timeout: T,
        ..setup()
    });
    assert_eq!(
        c.send(Request::get("http://a/").unwrap())
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::ConnectTimeout)
    );
}

#[cfg(feature = "tokio")]
#[test]
fn driver_cancellation_releases_dial_and_task_loss_wakes_body() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let never = Arc::new(Never(AtomicUsize::new(0)));
    let c = Client::tokio(Config {
        connector: std::sync::Arc::<Never>::clone(&never),
        protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
        max_connections_per_host: 1,
        ..setup()
    });
    runtime.block_on(async {
        for _ in 0..3 {
            assert!(
                futures_lite::future::poll_once(c.send(Request::get("http://a/").unwrap()))
                    .await
                    .is_none()
            );
        }
    });
    assert_eq!(never.0.load(Ordering::SeqCst), 3);
    let (url, t) = server(|mut s| {
        head(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\na")
            .unwrap();
        assert_eq!(s.read(&mut [0]).unwrap(), 0);
    });
    let response = runtime
        .block_on(Client::tokio(setup()).send(Request::get(&url).unwrap()))
        .unwrap();
    drop(runtime);
    assert_eq!(
        futures_lite::future::block_on(response.bytes())
            .unwrap_err()
            .kind(),
        ErrorKind::Local(LocalKind::Task)
    );
    t.join().unwrap();
}

#[test]
fn early_success_preserves_status_and_reports_unsent_upload() {
    for protocol in [Protocol::Http1, Protocol::Http2] {
        let (url, t) = match protocol {
            Protocol::Http1 => server(|mut s| {
                head(&mut s);
                s.write_all(b"HTTP/1.1 204 Empty\r\n\r\n").unwrap();
                until_closed(&mut s);
            }),
            Protocol::Http2 => h2_peer(|s| {
                drop(s.write_all(&[frame(1, 5, 1, &[0x89]), frame(3, 0, 1, &[0; 4])].concat()));
                until_closed(s);
            }),
        };
        let mut request = Request::new(Method::PUT, &url)
            .unwrap()
            .body(Body::bytes(b"not sent"));
        request.expect_continue = true;
        let response = BlockingClient::new(Config {
            protocol: spoken(protocol),
            // However slow the peer is, the upload does not start without it.
            continue_timeout: Duration::MAX,
            ..setup()
        })
        .send(request)
        .unwrap();
        assert_eq!(response.status, 204);
        assert!(!response.upload_complete());
        assert_eq!(
            response.bytes().unwrap_err().kind(),
            ErrorKind::UploadCutShort
        );
        t.join().unwrap();
    }
}

#[test]
fn zero_length_and_mutated_resume_are_checked_before_dial() {
    let never = Arc::new(Never(AtomicUsize::new(0)));
    let c = BlockingClient::new(Config {
        connector: std::sync::Arc::<Never>::clone(&never),
        ..setup()
    });
    let request = Request::new(Method::POST, "http://a/")
        .unwrap()
        .body(Body::reader(io::Cursor::new(b"extra"), Some(0)));
    assert_eq!(
        c.send(request).err().map(|e| e.kind()),
        Some(ErrorKind::RequestBody)
    );
    for i in 0..5 {
        let mut request = resume::download("http://a/a#fragment", 123, "\"tag\"").unwrap();
        match i {
            0 => request.url.set_path("/b"),
            1 => request.method = Method::HEAD,
            2 => request.headers.clear(),
            3 => {
                request.redirects = Some(Redirect::Follow(std::num::NonZeroUsize::new(2).unwrap()));
            }
            _ => request = request.header("accept-encoding", "gzip").unwrap(),
        }
        assert_eq!(
            c.send(request).err().map(|e| e.kind()),
            Some(ErrorKind::Invalid)
        );
    }
    assert_eq!(never.0.load(Ordering::SeqCst), 0);
}

#[test]
fn forwarding_checks_credentials_only_while_writing_the_head() {
    struct Route(Arc<std::sync::atomic::AtomicBool>);
    impl ForwardProxy for Route {
        fn authorize(self: Box<Self>, _: &http::Method, _: &str) -> Result<PreparedForward> {
            Ok(PreparedForward {
                header: None,
                exchange: self,
            })
        }
    }
    impl ForwardExchange for Route {
        fn before_write(&mut self) -> Result<()> {
            if self.0.load(Ordering::SeqCst) {
                Err(Error::new(ErrorKind::ProxyAuthenticationRejected))
            } else {
                Ok(())
            }
        }
        fn response(
            self: Box<Self>,
            _: straumr_http_core::Status,
            _: &[&[u8]],
            _: Dispatch,
        ) -> Result<()> {
            Ok(())
        }
    }
    impl Connector for Route {
        fn connect(&self, target: Target) -> Connect<'_> {
            let login = Route(std::sync::Arc::<_>::clone(&self.0));
            Box::pin(async move {
                let mut stream = Tcp.connect(target).await?;
                stream.route = TransportRoute::Forward(Box::new(login));
                Ok(stream)
            })
        }
    }
    let revoked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let c = BlockingClient::new(Config {
        connector: Arc::new(Route(std::sync::Arc::<_>::clone(&revoked))),
        ..setup()
    });
    let (url, t) = server(move |mut s| {
        assert!(head(&mut s).starts_with("put http://"));
        revoked.store(true, Ordering::SeqCst);
        s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").unwrap();
        let mut data = [0; 3];
        s.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"abc");
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
    });
    let mut req = Request::new(Method::PUT, &url)
        .unwrap()
        .body(Body::bytes(b"abc"));
    req.expect_continue = true;
    let r = c.send(req).unwrap();
    assert!(r.upload_complete());
    assert_eq!(r.text().unwrap(), "ok");
    t.join().unwrap();
}

/// The request reaches the socket with the URL's host in `Host`, as kvakk's
/// calls to tailscaled's LocalAPI need, and a silent peer runs into the head
/// deadline exactly as over TCP.
#[cfg(unix)]
#[test]
fn unix_socket_carries_host_and_keeps_deadlines() {
    let scratch = straumr_test_support::Scratch::new("driver-unix");
    let path = scratch.path().join("s.sock");
    let l = std::os::unix::net::UnixListener::bind(&path).unwrap();
    // The client's time passes only once its request is here.
    let clock = Manual::new();
    let hand = Arc::<Manual>::clone(&clock);
    let serve = thread::spawn(move || {
        let mut heads = Vec::new();
        for answer in [true, false] {
            let mut s = Peer::new(l.accept().unwrap().0, LIMIT);
            let mut buf = Vec::new();
            while !buf.ends_with(b"\r\n\r\n") {
                let mut b = [0];
                s.read_exact(&mut b).unwrap();
                buf.push(b[0]);
            }
            heads.push(String::from_utf8(buf).unwrap().to_ascii_lowercase());
            if answer {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .unwrap();
            } else {
                // Hold the connection open and say nothing.
                hand.advance(T);
                drop(s.read(&mut [0]));
            }
        }
        heads
    });
    let c = BlockingClient::new(Config {
        connector: Arc::new(Unix::new(&path)),
        clock: Some(clock),
        ..setup()
    });
    let url = "http://local-tailscaled.sock/localapi/v0/status";
    let body = c
        .send(Request::get(url).unwrap())
        .and_then(BlockingResponse::bytes)
        .unwrap();
    assert_eq!(body, b"ok");
    let mut quiet = Request::get(url).unwrap();
    quiet.head_timeout = Some(T);
    assert_eq!(
        c.send(quiet).err().map(|e| e.kind()),
        Some(ErrorKind::HeadTimeout)
    );
    drop(c);
    let heads = serve.join().unwrap();
    assert!(
        heads[0].starts_with("get /localapi/v0/status http/1.1\r\n"),
        "{}",
        heads[0]
    );
    assert!(
        heads[0].contains("\r\nhost: local-tailscaled.sock\r\n"),
        "{}",
        heads[0]
    );
    // A path with nobody listening fails to connect.
    std::fs::remove_file(&path).unwrap();
    let c = BlockingClient::new(Config {
        connector: Arc::new(Unix::new(&path)),
        ..setup()
    });
    let error = c.send(Request::get(url).unwrap()).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::Connect);
    assert_eq!(error.connect_stage(), Some(ConnectStage::Dial));
    assert!(matches!(
        dialled(&error),
        socket::DialError::Unreachable(e) if e.kind() == io::ErrorKind::NotFound
    ));
}

/// A path that cannot be a socket's is a setting. It is said before anything is
/// asked, and not repeated.
#[cfg(unix)]
#[test]
fn an_unusable_unix_path_is_a_setting() {
    for path in ["", "hunter2\0", &"hunter2".repeat(50)] {
        let unix = Unix::new(path);
        assert!(!format!("{unix:?}").contains("hunter2"));
        let error = BlockingClient::new(Config {
            connector: Arc::new(unix),
            ..setup()
        })
        .send(Request::get("http://daemon/").unwrap())
        .err()
        .unwrap();
        assert_eq!(error.kind(), ErrorKind::Invalid);
        let reason = std::error::Error::source(&error).unwrap();
        assert_eq!(
            reason.downcast_ref::<InvalidRequest>(),
            Some(&InvalidRequest::SocketPath)
        );
    }
}

/// Linux refuses at once what does not fit in the queue of the listener. That is
/// no wait, and no failure of this side.
#[cfg(target_os = "linux")]
#[test]
fn a_full_unix_listener_is_not_waited_for() {
    use socket2::{Domain, SockAddr, Socket, Type};
    let scratch = straumr_test_support::Scratch::new("driver-unix-full");
    let path = scratch.path().join("s.sock");
    let address = SockAddr::unix(&path).unwrap();
    let listener = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
    listener.bind(&address).unwrap();
    listener.listen(0).unwrap();
    let mut held = Vec::new();
    loop {
        let socket = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        socket.set_nonblocking(true).unwrap();
        let connected = socket.connect(&address);
        held.push(socket);
        if let Err(e) = connected {
            assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
            break;
        }
    }
    let config = || Config {
        connector: Arc::new(Unix::new(&path)),
        ..setup()
    };
    let request = || Request::get("http://daemon/").unwrap();
    let full = |error: Error| {
        assert_eq!(error.kind(), ErrorKind::Connect);
        assert!(matches!(
            dialled(&error),
            socket::DialError::Unreachable(e) if e.kind() == io::ErrorKind::WouldBlock
        ));
    };
    full(BlockingClient::new(config()).send(request()).err().unwrap());
    #[cfg(feature = "tokio")]
    {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let sent = async { Client::tokio(config()).send(request()).await };
        full(runtime.block_on(sent).err().unwrap());
    }
}

#[cfg(all(unix, feature = "tokio"))]
#[test]
fn unix_socket_on_tokio() {
    let scratch = straumr_test_support::Scratch::new("driver-unix-tokio");
    let path = scratch.path().join("s.sock");
    let l = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let serve = thread::spawn(move || {
        let mut s = Peer::new(l.accept().unwrap().0, LIMIT);
        let mut buf = Vec::new();
        while !buf.ends_with(b"\r\n\r\n") {
            let mut b = [0];
            s.read_exact(&mut b).unwrap();
            buf.push(b[0]);
        }
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
            .unwrap();
        String::from_utf8(buf).unwrap().to_ascii_lowercase()
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let body = runtime.block_on(async {
        let c = Client::tokio(Config {
            connector: Arc::new(Unix::new(&path)),
            ..setup()
        });
        let r = c.send(Request::get("http://daemon/v1").unwrap()).await?;
        r.bytes().await
    });
    assert_eq!(body.unwrap(), b"hello");
    assert!(serve.join().unwrap().contains("\r\nhost: daemon\r\n"));
}

/// Linux tells nobody who waits for room in a Unix socket that the peer has shut down reading.
/// The client finds out without any timeout, on both drivers.
#[cfg(target_os = "linux")]
#[test]
fn an_upload_ends_if_a_unix_server_reads_no_more() {
    use std::task::{Context, Poll};
    /// Never at its end, and tells how often it was asked.
    struct Endless(Arc<AtomicUsize>);
    impl futures_lite::AsyncRead for Endless {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Poll::Ready(Ok(buf.len()))
        }
    }
    let drivers = if cfg!(feature = "tokio") { 2 } else { 1 };
    for on_tokio in [false, true].into_iter().take(drivers) {
        let scratch = straumr_test_support::Scratch::new("driver-unix-room");
        let path = scratch.path().join("s.sock");
        let l = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let reads = Arc::clone(&asked);
        let (done, end) = std::sync::mpsc::channel::<()>();
        let serve = thread::spawn(move || {
            let mut s = Peer::new(l.accept().unwrap().0, LIMIT);
            s.read_exact(&mut [0; 4]).unwrap();
            // Nothing is asked of the body any more once the output has no room. A client
            // that is held up for as long looks the same, and then fails at once. The tests of
            // the two transports do not depend on that.
            let mut last = 0;
            straumr_test_support::eventually("a full socket", || {
                // real-time: nothing tells that the client waits for room.
                thread::sleep(T);
                let now = reads.load(Ordering::Relaxed);
                now > 0 && std::mem::replace(&mut last, now) == now
            });
            s.shutdown(std::net::Shutdown::Read).unwrap();
            // The socket stays.
            assert!(end.recv().is_err());
        });
        let error = straumr_test_support::watched(straumr_test_support::patience(), move || {
            let config = Config {
                connector: Arc::new(Unix::new(&path)),
                connect_timeout: Duration::MAX,
                head_timeout: Duration::MAX,
                idle_timeout: Duration::MAX,
                total_timeout: Duration::MAX,
                ..Config::default()
            };
            let request = Request::new(Method::POST, "http://daemon/")
                .unwrap()
                .body(Body::stream(Endless(asked), None));
            #[cfg(feature = "tokio")]
            if on_tokio {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let sent = async { Client::tokio(config).send(request).await };
                return runtime.block_on(sent).err().unwrap();
            }
            assert!(!on_tokio);
            BlockingClient::new(config).send(request).err().unwrap()
        });
        assert_eq!(error.kind(), ErrorKind::Transport, "{error:?}");
        let cause = std::error::Error::source(&error).unwrap();
        let cause = cause.downcast_ref::<io::Error>().unwrap();
        assert_eq!(cause.kind(), io::ErrorKind::BrokenPipe);
        drop(done);
        serve.join().unwrap();
    }
}

#[test]
fn buffered_helpers_have_a_separate_limit() {
    let cfg = Config {
        limits: ClientLimits {
            buffered_body: BufferedBytes(2),
            ..ClientLimits::default()
        },
        ..setup()
    };
    let reply = |s: &mut Peer| {
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc")
            .unwrap();
    };
    assert_eq!(
        exchange(cfg.clone(), reply).unwrap_err().kind(),
        ErrorKind::Limit(LimitKind::BufferedBody)
    );

    let (url, peer) = server(move |mut s| {
        head(&mut s);
        reply(&mut s);
    });
    let mut response = BlockingClient::new(cfg)
        .send(Request::get(&url).unwrap())
        .unwrap();
    let mut data = Vec::new();
    let mut total = 0;
    loop {
        let n = response.chunk_into(&mut data).unwrap();
        if n == 0 {
            break;
        }
        total += n;
    }
    assert_eq!(total, 3);
    peer.join().unwrap();
}

#[test]
fn resolver_failure_keeps_its_cause_and_origin() {
    struct Missing;
    impl Resolver for Missing {
        fn resolve(&self, host: &str, port: u16) -> Resolve {
            assert_eq!((host, port), ("example.invalid", 80));
            let missing = io::Error::new(io::ErrorKind::NotFound, "test resolver");
            Box::pin(async { Err(socket::DialError::lookup(missing)) })
        }
    }

    let client = BlockingClient::new(Config {
        resolver: Some(Arc::new(Missing)),
        ..setup()
    });
    let error = client
        .send(Request::get("http://example.invalid/test?secret=value").unwrap())
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::Connect);
    assert_eq!(error.connect_stage(), Some(ConnectStage::Resolve));
    assert_eq!(error.dispatch(), Some(Dispatch::NotSent));
    assert_eq!(
        error.origin(),
        Some(&Url::parse("http://example.invalid").unwrap().origin())
    );
    let socket::DialError::Unreachable(cause) = dialled(&error) else {
        panic!("{error:?}")
    };
    assert_eq!(cause.to_string(), "test resolver");
    assert!(!format!("{error:?} {error}").contains("test resolver"));
}

/// Every failure of a resolver is one of the lookup, and says whose it was. The
/// time that it can run out of is its own.
#[test]
fn a_resolver_says_whose_failure_it_was() {
    use socket::DialError;
    type Answer = fn() -> std::result::Result<Vec<std::net::SocketAddr>, DialError>;
    struct Fixed(Answer);
    impl Resolver for Fixed {
        fn resolve(&self, _: &str, _: u16) -> Resolve {
            let answer = (self.0)();
            Box::pin(async move { answer })
        }
    }
    let socket = ErrorKind::Local(LocalKind::Socket);
    for (answer, kind, whose) in [
        ((|| Ok(vec![])) as Answer, ErrorKind::Connect, "Unreachable"),
        (|| Err(DialError::Expired), ErrorKind::Connect, "Silent"),
        (
            || Err(DialError::lookup(io::ErrorKind::PermissionDenied.into())),
            socket,
            "Local",
        ),
    ] {
        let client = BlockingClient::new(Config {
            resolver: Some(Arc::new(Fixed(answer))),
            ..setup()
        });
        let error = client
            .send(Request::get("http://a.test/").unwrap())
            .err()
            .unwrap();
        assert_eq!(error.kind(), kind);
        assert_eq!(error.connect_stage(), Some(ConnectStage::Resolve));
        assert!(
            format!("{:?}", dialled(&error)).starts_with(whose),
            "{error:?}"
        );
    }
}

/// Linux would refuse so many seconds, so the longest it takes is set.
#[test]
fn a_keepalive_of_any_length_works() {
    let cfg = Config {
        tcp_keepalive: Some(Duration::from_secs(40_000)),
        ..setup()
    };
    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let body = exchange(cfg, |s| s.write_all(answer).unwrap()).unwrap();
    assert_eq!(body, b"ok");
}

/// Each setting is refused by itself, for both protocols, by its name. The
/// value next to it is accepted.
#[test]
fn driver_refuses_a_setting_that_no_request_can_work_with() {
    type Set = fn(&mut Config, usize);
    fn narrow(n: usize) -> u32 {
        u32::try_from(n).unwrap()
    }
    const WINDOW: usize = (1 << 31) - 1;
    let cases: [(&str, Set, &[usize], &[usize]); 12] = [
        ("limits.origins", |c, n| c.limits.origins = n, &[0], &[1]),
        (
            "limits.connections",
            |c, n| c.limits.connections = n,
            &[0],
            &[1],
        ),
        (
            "limits.url_bytes",
            |c, n| c.limits.url_bytes = n,
            &[0, 8],
            &[9],
        ),
        (
            "limits.h1_read_ahead",
            |c, n| c.limits.h1_read_ahead = n,
            &[0],
            &[1],
        ),
        (
            "limits.h1_response_head_bytes",
            |c, n| c.limits.h1_response_head_bytes = n,
            &[0, 1, (16 << 20) + 1],
            &[2, 16 << 20],
        ),
        (
            "limits.h1_response_fields",
            |c, n| c.limits.h1_response_fields = n,
            &[65_537],
            &[0, 65_536],
        ),
        (
            "limits.h2_response_header_list_size",
            |c, n| c.limits.h2_response_header_list_size = narrow(n),
            &[0, 41, (16 << 20) + 1],
            &[42, 16 << 20],
        ),
        (
            "limits.h2_streams",
            |c, n| c.limits.h2_streams = narrow(n),
            &[0],
            &[1, u32::MAX as usize],
        ),
        (
            "limits.h2_stream_window",
            |c, n| c.limits.h2_stream_window = narrow(n),
            &[65_534, WINDOW + 1],
            &[65_535, WINDOW],
        ),
        (
            "limits.h2_connection_window",
            |c, n| c.limits.h2_connection_window = narrow(n),
            &[65_534, WINDOW + 1],
            &[65_535, WINDOW],
        ),
        (
            "max_connections_per_host",
            |c, n| c.max_connections_per_host = n,
            &[0],
            &[1],
        ),
        (
            "connect_timeout",
            |c, n| c.connect_timeout = Duration::from_nanos(n as u64),
            &[0],
            &[1],
        ),
    ];
    for protocol in [Protocol::Http1, Protocol::Http2] {
        for (name, set, refused, accepted) in &cases {
            let with = |n| {
                let mut cfg = Config {
                    protocol: spoken(protocol),
                    ..setup()
                };
                set(&mut cfg, n);
                cfg
            };
            for &n in *refused {
                assert!(with(n).validate().is_err(), "{name} = {n}");
                let error = BlockingClient::try_new(with(n)).err().unwrap();
                assert_eq!(error.kind(), ErrorKind::Invalid);
                let source = std::error::Error::source(&error).unwrap();
                let setting = source.downcast_ref::<InvalidSetting>().unwrap();
                assert_eq!(setting.setting(), *name);
            }
            for &n in *accepted {
                with(n).validate().unwrap();
                assert!(BlockingClient::try_new(with(n)).is_ok());
            }
        }
    }
    let name = |cfg: &Config| {
        let error = cfg.validate().unwrap_err();
        std::error::Error::source(&error)
            .and_then(|e| e.downcast_ref::<InvalidSetting>())
            .map(|setting| setting.setting())
    };
    let mut cfg = setup();
    cfg.ping_timeout = Duration::ZERO;
    assert_eq!(name(&cfg), Some("ping_timeout"));
    // A pin that no URL can ask for would not be noticed.
    for (host, valid) in [
        ("a.test", true),
        ("a.test.", true),
        ("[::1]", true),
        ("xn--bcher-kva.test", true),
        ("A.test", false),
        ("b\u{fc}cher.test", false),
        ("::1", false),
        ("a.test:80", false),
        ("", false),
    ] {
        let mut cfg = setup();
        let address = "127.0.0.1:1".parse().unwrap();
        cfg.addresses.insert(host.into(), address);
        if valid {
            cfg.validate().unwrap();
        } else {
            assert_eq!(name(&cfg), Some("addresses"), "{host}");
        }
    }
}

/// A zero wait takes effect at the corresponding phase. Only the connect
/// timeout has to leave time for a connection on every request.
#[test]
fn driver_accepts_immediate_request_timeouts() {
    let never = Arc::new(Never(AtomicUsize::new(0)));
    let client = BlockingClient::try_new(Config {
        connector: Arc::<Never>::clone(&never),
        head_timeout: Duration::ZERO,
        idle_timeout: Duration::ZERO,
        total_timeout: Duration::ZERO,
        continue_timeout: Duration::ZERO,
        ..setup()
    })
    .unwrap();
    let error = client
        .send(Request::get("http://a/").unwrap())
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::TotalTimeout);
    assert_eq!(never.0.load(Ordering::SeqCst), 0);
}

/// Each setting is usable on its own. Admission counts the default field
/// against the request's budget before spending a connection on it.
#[test]
fn driver_checks_combined_field_limits_before_dialing() {
    let never = Arc::new(Never(AtomicUsize::new(0)));
    let mut cfg = Config {
        connector: Arc::<Never>::clone(&never),
        decode: false,
        user_agent: Some(http::HeaderValue::from_static("agent")),
        ..setup()
    };
    cfg.limits.request_fields = 0;
    let client = BlockingClient::try_new(cfg).unwrap();
    let error = client
        .send(Request::get("http://a/").unwrap())
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::Limit(LimitKind::RequestFields));
    assert_eq!(error.dispatch(), Some(Dispatch::NotSent));
    assert_eq!(never.0.load(Ordering::SeqCst), 0);
}

/// The smallest limits on a response head leave room for the smallest head,
/// and for nothing more.
#[test]
fn driver_smallest_response_heads_fit() {
    use straumr_http_core::{LimitKind as Core, PeerError};
    let h1 = |bytes: Option<usize>, fields: Option<usize>, response: &'static [u8]| {
        let mut cfg = setup();
        if let Some(n) = bytes {
            cfg.limits.h1_response_head_bytes = n;
        }
        if let Some(n) = fields {
            cfg.limits.h1_response_fields = n;
        }
        exchange(cfg, |s| drop(s.write_all(response)))
    };
    let bare = b"HTTP/1.1 200 OK\r\n\r\nhi";
    let field = b"HTTP/1.1 200 OK\r\na: b\r\n\r\nhi";
    assert_eq!(h1(Some(2), Some(0), bare).unwrap(), b"hi");
    assert_eq!(h1(None, None, field).unwrap(), b"hi");
    for (bytes, fields, cause) in [
        (Some(2), None, (Core::HeaderBytes, 2)),
        (None, Some(0), (Core::Headers, 0)),
    ] {
        let error = h1(bytes, fields, field).unwrap_err();
        let source = std::error::Error::source(&error).unwrap();
        let Some(PeerError::OverLimit(over)) = source.downcast_ref() else {
            panic!("{error:?}");
        };
        assert_eq!((over.limit(), over.max()), cause);
    }

    // `:status: 204`, and then `a: b` beside it.
    for (block, fits) in [(&b"\x89"[..], true), (b"\x89\x00\x01a\x01b", false)] {
        let (url, peer) = h2_peer(move |s| {
            s.write_all(&frame(1, 5, 1, block)).unwrap();
            drop(io::copy(s, &mut io::sink()));
        });
        let mut cfg = Config {
            protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
            ..setup()
        };
        cfg.limits.h2_response_header_list_size = 42;
        let client = BlockingClient::new(cfg);
        let result = client.send(Request::get(&url).unwrap());
        if fits {
            assert_eq!(result.unwrap().status, 204);
        } else {
            let error = result.err().unwrap();
            let source = std::error::Error::source(&error).unwrap();
            let Some(h2::conn::Rejection::OverLimit(over)) = source.downcast_ref() else {
                panic!("{error:?}");
            };
            assert_eq!((over.limit(), over.max()), (Core::HeaderListSize, 42));
        }
        drop(client);
        peer.join().unwrap();
    }
}

/// The name is that of the setting that has to be larger.
#[test]
fn driver_each_limit_of_a_response_head_has_its_name() {
    let many = "a: b\r\n".repeat(101);
    let wide = "a: 0123456789\r\n".repeat(90);
    let line = format!("a: {}\r\n", "b".repeat(9000));
    let answer = |fields: &str| format!("HTTP/1.1 200 OK\r\n{fields}Content-Length: 0\r\n\r\n");
    let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    for (head_bytes, reply, limit) in [
        (1 << 16, answer(&many), LimitKind::ResponseFields),
        (512, answer(&wide), LimitKind::ResponseHeadBytes),
        (1 << 16, answer(&line), LimitKind::ResponseLine),
        // Trailers are held to the same two settings.
        (
            1 << 16,
            format!("{chunked}0\r\n{many}\r\n"),
            LimitKind::ResponseFields,
        ),
        (
            1 << 16,
            format!("{chunked}1;{}\r\nx\r\n", "a".repeat(9000)),
            LimitKind::ResponseLine,
        ),
        (
            512,
            format!("{chunked}{}", "1;aaaaaaaa\r\nx\r\n".repeat(99)),
            LimitKind::ResponseHeadBytes,
        ),
    ] {
        let mut cfg = setup();
        cfg.limits.h1_response_head_bytes = head_bytes;
        let error = exchange(cfg, move |s| {
            drop(s.write_all(reply.as_bytes()));
            until_closed(s);
        })
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Limit(limit), "{error:?}");
        assert!(std::error::Error::source(&error).is_some());
    }
    // `:status: 200` and a field that is indexed as often as it takes.
    let block = |n: usize| {
        let mut block = b"\x88\x40\x01a\x7f\x01".to_vec();
        block.extend_from_slice(&[b'b'; 128]);
        block.resize(block.len() + n, 0xbe);
        block
    };
    let error = h2_result(frame(1, 5, 1, &block(500))).unwrap_err();
    let list = ErrorKind::Limit(LimitKind::ResponseHeaderList);
    assert_eq!(error.kind(), list);
    let source = std::error::Error::source(&error).unwrap();
    assert!(source.is::<h2::conn::Rejection>());
    // Too large before it is decoded, which ends the connection.
    let mut blocks = frame(1, 1, 1, &block(16_000));
    for _ in 0..4 {
        blocks.extend(frame(9, 0, 1, &[0xbe; 16_000]));
    }
    let error = h2_result(blocks).unwrap_err();
    assert_eq!(error.kind(), list);
    let source = std::error::Error::source(&error).unwrap();
    assert!(source.is::<h2::conn::ConnError>());
}

/// A download that goes on after its range is the server's fault, and no larger
/// limit would help it.
#[test]
fn driver_a_range_that_goes_on_is_no_limit() {
    let reply = "HTTP/1.1 206 Partial\r\nETag: \"one\"\r\nContent-Range: bytes 3-5/6\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n0\r\n\r\n";
    for (wire, decoded, kind, reason) in [
        (3, 3, ErrorKind::Resume, Some(ResumeError::TooLong)),
        (9, 3, ErrorKind::Resume, Some(ResumeError::TooLong)),
        (2, 3, ErrorKind::Limit(LimitKind::WireBody), None),
        (3, 2, ErrorKind::Limit(LimitKind::DecodedBody), None),
    ] {
        let (url, t) = server(move |mut s| {
            head(&mut s);
            s.write_all(reply.as_bytes()).unwrap();
        });
        let client = BlockingClient::new(Config {
            wire_limit: WireBytes(wire),
            body_limit: decoded,
            ..setup()
        });
        let request = resume::download(&url, 3, "\"one\"").unwrap();
        let error = client.send(request).unwrap().bytes().unwrap_err();
        assert_eq!(error.kind(), kind);
        let source = std::error::Error::source(&error);
        let given = source
            .and_then(|e| e.downcast_ref::<ResumeError>())
            .copied();
        assert_eq!(given, reason);
        t.join().unwrap();
    }
}

/// Where the fault is, and nothing of what is there.
#[test]
fn driver_a_body_that_cannot_be_read_says_where() {
    let reply = |body: &'static [u8]| {
        server(move |mut s| {
            head(&mut s);
            write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .unwrap();
            s.write_all(body).unwrap();
        })
    };
    let get = |url: &str| {
        let client = BlockingClient::new(setup());
        client.send(Request::get(url).unwrap()).unwrap()
    };
    for (body, fault, line, column) in [
        (&b"[1,\n hunter2]"[..], JsonFault::Syntax, 2, 2),
        (b"[\"hunter2\"]", JsonFault::Shape, 1, 10),
        (b"[1", JsonFault::EndsEarly, 1, 2),
    ] {
        let (url, t) = reply(body);
        let error = get(&url).json::<Vec<u8>>().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Json);
        assert!(!format!("{error:?}").contains("hunter2"));
        let source = std::error::Error::source(&error).unwrap();
        let json = source.downcast_ref::<InvalidJson>().unwrap();
        assert_eq!(
            (json.fault(), json.line(), json.column()),
            (fault, line, column)
        );
        t.join().unwrap();
    }
    let (url, t) = reply(b"ab\xffcd");
    let error = get(&url).text().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Decode);
    let source = std::error::Error::source(&error).unwrap();
    assert_eq!(
        source.downcast_ref::<DecodeError>(),
        Some(&DecodeError::NotUtf8 { valid_up_to: 2 })
    );
    t.join().unwrap();
}

#[test]
fn driver_h2_stream_error_keeps_the_frame_error() {
    let error = h2_result(frame(8, 0, 1, &[0; 4])).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Protocol);
    assert!(!error.unprocessed());
    let reset = std::error::Error::source(&error).unwrap();
    assert!(reset.is::<h2::conn::ResetCause>());
    let mut cause = reset.source();
    while let Some(error) = cause {
        if let Some(frame) = error.downcast_ref::<h2::FrameError>() {
            assert_eq!(*frame, h2::FrameError::ZeroIncrement);
            return;
        }
        cause = error.source();
    }
    panic!("lost the reason for the reset");
}

/// It did not leave the stream out, so nothing but the end follows.
#[test]
fn driver_h2_truncation_keeps_the_code_of_the_goaway() {
    let goaway = |last, code| frame(7, 0, 0, &[0, 0, 0, last, 0, 0, 0, code]);
    let head = frame(1, 4, 1, b"\x88");
    for (data, code) in [
        (goaway(1, 11), Some(h2::ErrorCode::ENHANCE_YOUR_CALM)),
        (
            [head.clone(), goaway(1, 1)].concat(),
            Some(h2::ErrorCode::PROTOCOL_ERROR),
        ),
        // The later one counts, behind that of a graceful end.
        (
            [goaway(3, 0), goaway(1, 2)].concat(),
            Some(h2::ErrorCode::INTERNAL_ERROR),
        ),
        (head, None),
    ] {
        let error = h2_result(data).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Truncated);
        assert!(!error.unprocessed());
        assert!(std::error::Error::source(&error).is_none());
        assert_eq!(error.peer_goaway().map(|goaway| goaway.code), code);
        if let Some(code) = code {
            assert!(error.to_string().contains(&code.to_string()), "{error}");
        }
    }
}

/// The close reaches the client as a reset. The code is there beside what the system
/// said, whether or not the response had begun.
#[test]
fn driver_h2_a_reset_keeps_the_code_of_the_goaway() {
    let head = frame(1, 4, 1, b"\x88");
    for begun in [false, true] {
        let mut data = if begun { head.clone() } else { Vec::new() };
        data.extend(frame(7, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 11]));
        data.extend(frame(6, 0, 0, &[7; 8]));
        let (url, t) = h2_peer(move |s| {
            s.write_all(&data).unwrap();
            // The answer to the ping: the client has read what came before it, which
            // a reset would discard on some systems.
            while read_frame(s) != (6, vec![7; 8]) {}
            // The next one stays unread, so that the close is a reset.
            s.write_all(&frame(6, 0, 0, &[8; 8])).unwrap();
            assert_eq!(s.peek(&mut [0]).unwrap(), 1);
        });
        let error = BlockingClient::new(Config {
            protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
            ..setup()
        })
        .send(Request::get(&url).unwrap())
        .and_then(BlockingResponse::bytes)
        .unwrap_err();
        t.join().unwrap();
        assert_eq!(error.kind(), ErrorKind::Transport);
        let source = std::error::Error::source(&error).unwrap();
        let source = source.downcast_ref::<io::Error>().unwrap();
        assert_eq!(source.kind(), io::ErrorKind::ConnectionReset);
        let goaway = error.peer_goaway().unwrap();
        assert_eq!(goaway.code, h2::ErrorCode::ENHANCE_YOUR_CALM);
        assert!(!error.unprocessed());
    }
}
