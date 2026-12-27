//! How an `https` proxy sees the end of a connection, whether or not it got to its user.
#![cfg(feature = "http-connector")]
mod support;
use futures_lite::{AsyncRead, AsyncWrite, future::block_on};
use std::{
    io::{self, Read, Write},
    net::TcpListener,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
        mpsc,
    },
    task::{Context, Poll, Wake, Waker},
    thread,
    time::Duration,
};
use straumr_http::{ConnectStage, Connector, Cutoff, Driver, ErrorKind, OriginHost, Protocol};
use straumr_proxy::{
    ConnectError, Dial, Dialling, Error, Found, HttpConnector, Looking, Lookup, Network,
    NetworkStream, Proxy, ProxyConnector, Resolver, Route, Target, TlsPolicy,
    straumr_tls::{
        TlsStream,
        tls::{
            CertificateVerifier, Connection, Identity, PeerCertificates, ProtocolVersion,
            RootCertStore, ServerConfig, ServerPolicy, SigningKey, Step, Trust, VerifierError,
        },
        x509::{Certificate, Time, Validity},
    },
};
use straumr_test_support::{HandClock, Peer};
use support::{LIMIT, head};

const TEN: Duration = Duration::from_secs(10);
const OPEN: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n";
const REFUSED: &[u8] = b"HTTP/1.1 403 No\r\nContent-Length: 0\r\n\r\n";
const VERSIONS: [ProtocolVersion; 2] = [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3];

fn identity(version: ProtocolVersion) -> (ServerConfig, TlsPolicy) {
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2044, 1, 1, 0, 0, 0),
    );
    let (cert, key) = Certificate::loopback_server(&validity, &["localhost"]).unwrap();
    let chain = vec![cert.to_der().to_vec()];
    let mut roots = RootCertStore::new();
    roots.add_der(chain[0].clone()).unwrap();
    let identity = Identity::new(chain, SigningKey::Ecdsa(key)).unwrap();
    let config = ServerConfig::builder(ServerPolicy::public().versions(&[version]), identity);
    (
        config.build().unwrap(),
        TlsPolicy::with_trust(Trust::roots(roots).unwrap()),
    )
}

type Session = TlsStream<Peer>;
type Talk = Box<dyn FnOnce(&mut Session) + Send>;
/// An `https` proxy that deals with one connection after another as each of `talks` says.
/// Then it reads to the end, and hands over whether that was announced.
struct Watching {
    route: String,
    policy: TlsPolicy,
    ends: mpsc::Receiver<bool>,
}
impl Watching {
    fn new<const N: usize>(version: ProtocolVersion, talks: [Talk; N]) -> Self {
        let (server, policy) = identity(version);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, ends) = mpsc::channel();
        thread::spawn(move || {
            for talk in talks {
                let socket = Peer::accept_within(&listener, LIMIT);
                let mut session = TlsStream::new(socket, Connection::server(&server)).unwrap();
                talk(&mut session);
                let rest = session.read_to_end(&mut Vec::new());
                let announced = session.connection().received_close_notify();
                assert_eq!(rest.is_ok(), announced);
                let waited = [io::ErrorKind::WouldBlock, io::ErrorKind::TimedOut];
                assert!(!rest.is_err_and(|e| waited.contains(&e.kind())), "no end");
                tx.send(announced).unwrap();
            }
        });
        Self {
            route: format!("https://u:p@localhost:{port}"),
            policy,
            ends,
        }
    }
    fn through(&self, clock: &Arc<HandClock>) -> ProxyConnector {
        let route = Route::Proxy(Proxy::parse(&self.route).unwrap());
        ProxyConnector::new_with_clock(Resolver::routes(vec![route]), clock.handle())
            .with_timeout(TEN)
            .with_proxy_tls(self.policy.clone())
    }
    fn announced(&self) -> bool {
        self.ends.recv_timeout(LIMIT).unwrap()
    }
}
fn asked(session: &mut Session) {
    assert!(head(session).ends_with(b"\r\n\r\n"));
}
fn origin() -> Target {
    Target::new("x", "o.test", 25).unwrap()
}
fn why<T>(result: Result<T, ConnectError>) -> Error {
    match result {
        Ok(_) => panic!("it connected"),
        Err(e) => e.into_error(),
    }
}

#[test]
fn a_refusal_and_a_new_connection_for_a_login_are_meant_to_end() {
    for version in VERSIONS {
        let clock = HandClock::new();
        let refusing = Watching::new(
            version,
            [Box::new(|s| {
                asked(s);
                s.write_all(REFUSED).unwrap();
            })],
        );
        let error = why(block_on(refusing.through(&clock).connect(&origin())));
        assert!(matches!(error, Error::Refused { .. }), "{error:?}");
        assert!(refusing.announced());

        // The second one leads to a tunnel. What becomes of that is its user's business.
        let renewing = Watching::new(
            version,
            [
                Box::new(|s| {
                    asked(s);
                    s.write_all(
                        b"HTTP/1.1 407 Login\r\nConnection: close\r\nContent-Length: 0\r\n\
                        Proxy-Authenticate: Digest realm=r, nonce=n, qop=auth\r\n\r\n",
                    )
                    .unwrap();
                }),
                Box::new(|s| {
                    asked(s);
                    s.write_all(OPEN).unwrap();
                }),
            ],
        );
        let tunnel = block_on(renewing.through(&clock).connect(&origin())).unwrap();
        assert!(renewing.announced());
        drop(tunnel);
        assert!(!renewing.announced());
    }
}

#[test]
fn a_proxy_that_is_silent_until_the_time_is_up_is_told() {
    for version in VERSIONS {
        let clock = HandClock::new();
        let late = Arc::clone(&clock);
        let silent = Watching::new(
            version,
            [Box::new(move |s| {
                asked(s);
                late.advance(TEN);
            })],
        );
        let error = why(block_on(silent.through(&clock).connect(&origin())));
        assert!(matches!(error, Error::Timeout { .. }), "{error:?}");
        assert!(silent.announced());
    }
}

/// Once it is handed over its user decides, and can say that the end is meant.
#[test]
fn whoever_has_a_tunnel_announces_its_end() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum End {
        Dropped,
        Closed,
    }
    for version in VERSIONS {
        for end in [End::Dropped, End::Closed] {
            let clock = HandClock::new();
            let open = || {
                Box::new(|s: &mut Session| {
                    asked(s);
                    // The first bytes of the origin come with the reply.
                    s.write_all(&[OPEN, b"early"].concat()).unwrap();
                }) as Talk
            };
            let watching = Watching::new(version, [open(), open()]);
            let c = watching.through(&clock);

            let mut tunnel = c.connect_blocking(&origin()).unwrap();
            if end == End::Closed {
                tunnel.close().unwrap();
                assert!(tunnel.write(b"x").is_err());
                tunnel.close().unwrap();
                let mut early = [0; 5];
                tunnel.read_exact(&mut early).unwrap();
                assert_eq!(early, *b"early");
            }
            drop(tunnel);
            assert_eq!(watching.announced(), end == End::Closed, "{end:?}");

            let mut tunnel = block_on(c.connect(&origin())).unwrap();
            if end == End::Closed {
                block_on(futures_lite::AsyncWriteExt::close(&mut tunnel)).unwrap();
            }
            drop(tunnel);
            assert_eq!(watching.announced(), end == End::Closed, "{end:?}");
        }
    }
}

/// The goodbye goes behind all that was written, and is not cut off by the end of the socket.
#[test]
fn a_blocking_close_without_room_goes_on_later() {
    for version in VERSIONS {
        let clock = HandClock::new();
        let (go, reads) = mpsc::channel();
        let watching = Watching::new(
            version,
            [Box::new(move |s| {
                asked(s);
                s.write_all(OPEN).unwrap();
                reads.recv_timeout(LIMIT).unwrap();
            })],
        );
        let c = watching.through(&clock);
        let mut tunnel = c.connect_blocking(&origin()).unwrap();
        tunnel.set_write_timeout(Some(Duration::ZERO));
        let full = loop {
            if let Err(error) = tunnel.write(&[0; 1 << 14]) {
                break error;
            }
        };
        assert_eq!(full.kind(), io::ErrorKind::WouldBlock);
        for _ in 0..2 {
            let error = tunnel.close().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
            let late = tunnel.write(b"x").unwrap_err();
            assert_ne!(late.kind(), io::ErrorKind::WouldBlock);
        }
        go.send(()).unwrap();
        tunnel.set_write_timeout(Some(LIMIT));
        tunnel.close().unwrap();
        assert!(watching.announced());
    }
}

/// There is only the end of the connection to say it with, in one direction.
#[test]
fn a_tunnel_without_tls_is_closed_for_writing() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let route = format!("http://{}", listener.local_addr().unwrap());
    let proxy = thread::spawn(move || {
        let mut peer = Peer::accept_within(&listener, LIMIT);
        assert!(head(&mut peer).ends_with(b"\r\n\r\n"));
        peer.write_all(OPEN).unwrap();
        assert_eq!(peer.read_to_end(&mut Vec::new()).unwrap(), 0);
        peer.write_all(b"late").unwrap();
    });
    let route = Route::Proxy(Proxy::parse(&route).unwrap());
    let c = ProxyConnector::new(Resolver::routes(vec![route]));
    let mut tunnel = c.connect_blocking(&origin()).unwrap();
    tunnel.close().unwrap();
    let error = tunnel.write(b"x").unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    let mut late = Vec::new();
    tunnel.read_to_end(&mut late).unwrap();
    assert_eq!(late, b"late");
    proxy.join().unwrap();
    tunnel.close().unwrap();
}

/// What the origin's TLS in the tunnel comes to, and whether the proxy hears of the end.
#[test]
fn a_tunnel_without_tls_to_the_origin_is_given_up() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Case {
        NotTrusted,
        /// The time runs out before the origin says a word.
        Silent,
        /// The time runs out in the poll that ends the handshake.
        Late,
        Opened,
    }
    struct Slips(Option<Arc<HandClock>>);
    impl CertificateVerifier for Slips {
        fn verify(&self, _: &PeerCertificates<'_>) -> Result<(), VerifierError> {
            if let Some(clock) = &self.0 {
                clock.slip(TEN);
            }
            Ok(())
        }
    }
    for version in VERSIONS {
        for case in [Case::NotTrusted, Case::Silent, Case::Late, Case::Opened] {
            // Over TLS 1.2 the server ends the handshake, some polls after the certificate.
            if case == Case::Late && version == ProtocolVersion::TLSv1_2 {
                continue;
            }
            let clock = HandClock::new();
            let late = Arc::clone(&clock);
            let (server, _) = identity(version);
            let watching = Watching::new(
                version,
                [Box::new(move |s| {
                    asked(s);
                    s.write_all(OPEN).unwrap();
                    if case == Case::Silent {
                        s.read_exact(&mut [0]).unwrap();
                        late.advance(TEN);
                        return;
                    }
                    let inner = TlsStream::new(&mut *s, Connection::server(&server));
                    assert_eq!(inner.is_err(), case == Case::NotTrusted, "{case:?}");
                })],
            );
            let trust = match case {
                Case::NotTrusted => identity(version).1,
                _ => {
                    let slips = Slips((case == Case::Late).then(|| Arc::clone(&clock)));
                    TlsPolicy::with_trust(Trust::platform_verifier(Arc::new(slips)))
                }
            };
            let routes = watching.through(&clock).with_origin_tls(trust);
            let connector = HttpConnector::new(routes);
            let opened = block_on(connector.connect(straumr_http::Target {
                origin: OriginHost::from_url("https://localhost/".parse().unwrap()).unwrap(),
                address: None,
                preferred_protocol: Protocol::Http1,
                context: straumr_http::DialContext::new(Default::default()),
                driver: Driver::Blocking,
                deadline: Cutoff::after(clock.handle(), Duration::MAX),
                requirement: straumr_http::RouteRequirement::Any,
            }));
            let failure = opened.map(drop).err();
            let failure = failure.map(|e| (e.kind(), e.connect_stage().unwrap()));
            let expected = match case {
                Case::NotTrusted => Some(ErrorKind::OriginCertificate),
                Case::Silent | Case::Late => Some(ErrorKind::ConnectTimeout),
                Case::Opened => None,
            };
            let expected = expected.map(|kind| (kind, ConnectStage::Tls));
            assert_eq!(failure, expected, "{case:?}");
            assert_eq!(watching.announced(), case != Case::Opened, "{case:?}");
        }
    }
}

/// What a stream does with a CONNECT and what follows it.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Then {
    /// It takes what comes, and the proxy is silent.
    Silent,
    /// It takes a part of the CONNECT and then nothing.
    Stalls,
    /// It does not get the CONNECT out.
    Holds,
    /// The same with what comes after the CONNECT.
    HoldsTheRest,
    TakesNothing,
    /// It takes no more than a byte at a time.
    TakesOne,
    Panics,
    /// It takes what comes, and the proxy refuses.
    Refuses,
    /// It panics too, after a refusal.
    RefusesAndPanics,
}
#[derive(Clone, Copy, Debug, PartialEq)]
enum Call {
    Write,
    Flush,
    Close,
}
/// What the connector asked of the stream after that, and what the proxy made of it.
#[derive(Default)]
struct Seen {
    dials: AtomicUsize,
    calls: Mutex<Vec<Call>>,
    announced: AtomicBool,
    /// Run in the first write after the CONNECT.
    meanwhile: Mutex<Option<Meanwhile>>,
}
type Meanwhile = Box<dyn FnOnce() + Send>;
/// The stream and the proxy in one, without a socket.
struct Line {
    session: Connection,
    out: Vec<u8>,
    head: Vec<u8>,
    /// It has a part of the CONNECT and takes nothing more.
    stalled: bool,
    then: Then,
    seen: Arc<Seen>,
}
impl Line {
    fn asked(&self) -> bool {
        self.head.ends_with(b"\r\n\r\n")
    }
    fn note(&self, call: Call) {
        if self.asked() || self.stalled {
            self.seen.calls.lock().unwrap().push(call);
        }
    }
}
impl AsyncRead for Line {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let n = buf.len().min(self.out.len());
        if n == 0 {
            return Poll::Pending;
        }
        buf[..n].copy_from_slice(&self.out[..n]);
        self.out.drain(..n);
        Poll::Ready(Ok(n))
    }
}
impl AsyncWrite for Line {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.note(Call::Write);
        let mut n = buf.len();
        if self.stalled {
            return Poll::Pending;
        }
        if self.then == Then::Stalls && self.session.is_handshake_complete() {
            self.stalled = true;
            n /= 2;
        }
        if self.asked() {
            let meanwhile = self.seen.meanwhile.lock().unwrap().take();
            if let Some(run) = meanwhile {
                run();
            }
            match self.then {
                Then::Panics | Then::RefusesAndPanics => panic!("a stream that panics"),
                Then::TakesNothing => return Poll::Pending,
                Then::TakesOne => n = 1,
                _ => {}
            }
        }
        self.session.feed(&buf[..n]).unwrap();
        while !self.session.is_handshake_complete() {
            let step = self.session.drive().unwrap();
            if matches!(step, Step::WantRead) {
                break;
            }
            let flight = self.session.pop();
            self.out.extend(flight);
        }
        let heard = self.session.recv();
        self.head.extend(heard);
        let refuses = matches!(self.then, Then::Refuses | Then::RefusesAndPanics);
        if self.asked() && refuses && !self.session.received_close_notify() {
            self.session.send(REFUSED).unwrap();
        }
        let answer = self.session.pop();
        self.out.extend(answer);
        let announced = self.session.received_close_notify();
        self.seen.announced.store(announced, SeqCst);
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.note(Call::Flush);
        let holds = match self.then {
            Then::Holds => self.asked(),
            Then::HoldsTheRest => self.session.received_close_notify(),
            _ => false,
        };
        if holds {
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.note(Call::Close);
        Poll::Ready(Ok(()))
    }
}
struct Lines(ServerConfig, Then, Arc<Seen>);
impl Network for Lines {
    fn lookup(&self, _: Lookup) -> Looking {
        Box::pin(async { Ok(Found::ByName) })
    }
    fn connect(&self, _: Dial) -> Dialling {
        self.2.dials.fetch_add(1, SeqCst);
        let line = Line {
            session: Connection::server(&self.0),
            out: Vec::new(),
            head: Vec::new(),
            stalled: false,
            then: self.1,
            seen: Arc::clone(&self.2),
        };
        Box::pin(async { Ok(NetworkStream::new(line)) })
    }
}
struct Woken(AtomicBool);
impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, SeqCst);
    }
}

/// One attempt, and nothing of what the stream held back. The task that waited for the proxy
/// is not woken by the drop of what it waited with: its executor may be in the middle of that.
#[test]
fn whoever_gives_up_waits_for_nothing_and_wakes_nobody() {
    use Call::{Flush, Write};
    for version in VERSIONS {
        for (then, calls, announced) in [
            (Then::Silent, &[Write, Flush][..], true),
            (Then::Stalls, &[], false),
            (Then::Holds, &[], false),
            (Then::HoldsTheRest, &[Write, Flush], true),
            (Then::TakesNothing, &[Write], false),
            (Then::TakesOne, &[Write], false),
            (Then::Panics, &[Write], false),
        ] {
            for time_is_up in [false, true] {
                let case = format!("{version:?} {then:?} {time_is_up}");
                let clock = HandClock::new();
                let (server, policy) = identity(version);
                let seen = Arc::<Seen>::default();
                let route = Route::Proxy(Proxy::parse("https://u:p@localhost").unwrap());
                let routes = Resolver::routes(vec![route]);
                let c = ProxyConnector::new_with_clock(routes, clock.handle())
                    .with_timeout(TEN)
                    .with_proxy_tls(policy)
                    .with_network(Arc::new(Lines(server, then, Arc::clone(&seen))));
                let target = origin();
                let mut connect = Box::pin(c.connect(&target));
                let woken = Arc::new(Woken(AtomicBool::new(true)));
                let waker = Waker::from(Arc::clone(&woken));
                let mut cx = Context::from_waker(&waker);
                while woken.0.swap(false, SeqCst) {
                    assert!(connect.as_mut().poll(&mut cx).is_pending(), "{case}");
                }
                assert!(!seen.calls.lock().unwrap().is_empty(), "{case}: not asked");
                seen.calls.lock().unwrap().clear();
                if time_is_up {
                    clock.advance(TEN);
                    let Poll::Ready(done) = connect.as_mut().poll(&mut cx) else {
                        panic!("{case}: it waits");
                    };
                    assert!(matches!(why(done), Error::Timeout { .. }), "{case}");
                } else {
                    drop(connect);
                    assert!(!woken.0.load(SeqCst), "{case}: woken");
                }
                assert_eq!(*seen.calls.lock().unwrap(), calls, "{case}");
                assert_eq!(seen.announced.load(SeqCst), announced, "{case}");
            }
        }
    }
}

#[test]
fn a_stream_that_panics_at_its_end_does_not_hide_the_refusal() {
    let (server, policy) = identity(ProtocolVersion::TLSv1_3);
    let seen = Arc::<Seen>::default();
    let route = Route::Proxy(Proxy::parse("https://localhost").unwrap());
    let lines = Lines(server, Then::RefusesAndPanics, Arc::clone(&seen));
    let c = ProxyConnector::new(Resolver::routes(vec![route]))
        .with_proxy_tls(policy)
        .with_network(Arc::new(lines));
    let error = why(block_on(c.connect(&origin())));
    assert!(matches!(error, Error::Refused { .. }), "{error:?}");
    assert_eq!(seen.calls.lock().unwrap().last(), Some(&Call::Write));
}

/// Nothing can go out on the connection any more once another one may try the password.
#[test]
fn the_turn_with_a_password_goes_on_after_the_goodbye() {
    let (server, policy) = identity(ProtocolVersion::TLSv1_3);
    let seen = Arc::<Seen>::default();
    let route = Route::Proxy(Proxy::parse("https://u:p@localhost").unwrap());
    let lines = Lines(server, Then::Refuses, Arc::clone(&seen));
    let c = ProxyConnector::new(Resolver::routes(vec![route]))
        .with_proxy_tls(policy)
        .with_network(Arc::new(lines));
    let mut next = Box::pin({
        let c = c.clone();
        async move { c.connect(&origin()).await.map(drop) }
    });
    let (tx, waited) = mpsc::channel();
    let log = Arc::clone(&seen);
    *seen.meanwhile.lock().unwrap() = Some(Box::new(move || {
        let mut cx = Context::from_waker(Waker::noop());
        let waits = next.as_mut().poll(&mut cx).is_pending();
        tx.send((waits, log.dials.load(SeqCst), next)).unwrap();
    }));
    let error = why(block_on(c.connect(&origin())));
    assert!(matches!(error, Error::Refused { .. }), "{error:?}");
    let (waits, dials, next) = waited.try_recv().unwrap();
    assert!(waits && dials == 1, "{dials}");
    assert!(matches!(why(block_on(next)), Error::Refused { .. }));
    assert_eq!(seen.dials.load(SeqCst), 2);
}
