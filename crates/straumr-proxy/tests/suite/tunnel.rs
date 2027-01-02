//! Tunnels through real proxies, and proxies that misbehave.

pub(crate) use futures_lite::{AsyncReadExt, AsyncWriteExt, future::block_on};
pub(crate) use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
        mpsc,
    },
    task::{Context, Poll, Wake, Waker},
    thread::{self, Thread},
    time::Duration,
};
pub(crate) use straumr_dial::{TlsFault, TlsPolicy, socket::DialError};
pub(crate) use straumr_proxy::{
    ConnectError, DialStep, DialTarget, Proxy, ProxyConnector, Resolver, Route,
    RouteError as Error, RouteStep, RouteTaken, SocksReply, Target, TimeLimit,
    straumr_tls::tls::Trust,
};
pub(crate) use straumr_test_host::{ClosedPort, Peer};
pub(crate) use straumr_test_proxy::*;
pub(crate) use straumr_test_support::HandClock;
pub(crate) use straumr_test_tls::head_so_far;
pub(crate) use straumr_test_wait::eventually;

pub(crate) fn resolver(routes: &[&str]) -> Resolver {
    let routes = routes
        .iter()
        .map(|r| match *r {
            "direct" => Route::Direct,
            url => Route::Proxy(Proxy::parse(url).unwrap()),
        })
        .collect();
    Resolver::routes(routes)
}
/// A duration on the manual clock. System-clock guards follow test patience.
pub(crate) const CONNECT_TIME: Duration = Duration::from_secs(10);
pub(crate) fn through(routes: &[&str]) -> ProxyConnector {
    ProxyConnector::new(resolver(routes)).with_timeout(straumr_base::time::Timeout::After(
        straumr_test_wait::patience(),
    ))
}
pub(crate) fn through_on(clock: &Arc<HandClock>, routes: &[&str]) -> ProxyConnector {
    ProxyConnector::new_with_clock(resolver(routes), clock.handle())
        .with_timeout(straumr_base::time::Timeout::After(CONNECT_TIME))
}
/// Wakes the thread that polls, and says that it did.
pub(crate) struct Woken(Thread, AtomicBool);
impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.1.store(true, SeqCst);
        self.0.unpark();
    }
}
/// A connection that the test polls itself, so that it knows what the connector
/// waits for when it moves the clock. It is polled when it was woken, and once more
/// by `waits_after`. What ends it has to wake it.
pub(crate) struct Attempt<F> {
    connect: std::pin::Pin<Box<F>>,
    woken: Arc<Woken>,
}
impl<T, F: Future<Output = Result<T, ConnectError>>> Attempt<F> {
    pub(crate) fn new(connect: F) -> Self {
        Self {
            connect: Box::pin(connect),
            woken: Arc::new(Woken(thread::current(), AtomicBool::new(true))),
        }
    }
    pub(crate) fn poll(&mut self) -> Poll<F::Output> {
        self.woken.1.store(false, SeqCst);
        let waker = Waker::from(Arc::clone(&self.woken));
        self.connect.as_mut().poll(&mut Context::from_waker(&waker))
    }
    pub(crate) fn waits(&mut self) {
        if let Poll::Ready(result) = self.poll() {
            panic!("it ended: {:?}", result.err());
        }
    }
    pub(crate) fn is_woken(&self) -> bool {
        self.woken.1.load(SeqCst)
    }
    /// Until it waits for something in a poll that began after `ready` was true.
    pub(crate) fn waits_after(&mut self, ready: impl Fn() -> bool) {
        eventually("what it is to wait after", || {
            let last = ready();
            if last || self.is_woken() {
                self.waits();
            }
            last
        });
    }
    pub(crate) fn wake(&self) {
        while !self.is_woken() {
            thread::park();
        }
    }
    pub(crate) fn end(mut self) -> F::Output {
        loop {
            self.wake();
            if let Poll::Ready(result) = self.poll() {
                return result;
            }
        }
    }
}
/// Takes what `hear` reads from each connection, and then says nothing more until
/// the client goes. It counts those it has heard out.
pub(crate) fn silent_after(
    hear: impl Fn(&mut Peer) + Send + Sync + 'static,
) -> (straumr_test_host::Server, Asked) {
    let asked = Asked::default();
    let count = Arc::clone(&asked);
    let addr = serve(move |mut s| {
        // Real time has no say in when it ends.
        s.set_read_timeout(straumr_base::time::Timeout::Off);
        hear(&mut s);
        count.fetch_add(1, SeqCst);
        drop(std::io::copy(&mut s, &mut std::io::sink()));
    });
    (addr, asked)
}
pub(crate) type Asked = Arc<AtomicUsize>;
pub(crate) fn whole_head(s: &mut Peer) {
    assert!(head_so_far(s).ends_with(b"\r\n\r\n"));
}
/// The record with the ClientHello.
pub(crate) fn client_hello(s: &mut Peer) {
    let mut header = [0; 5];
    s.read_exact(&mut header).unwrap();
    let length = u16::from_be_bytes([header[3], header[4]]);
    s.read_exact(&mut vec![0; length.into()]).unwrap();
}
pub(crate) fn socks_greeting(s: &mut Peer) {
    let mut greeting = [0; 2];
    s.read_exact(&mut greeting).unwrap();
    s.read_exact(&mut vec![0; greeting[1].into()]).unwrap();
}
pub(crate) fn at(addr: SocketAddr) -> Target {
    Target::new("smtp", "localhost", addr.port()).unwrap()
}
/// What ended it, without the route.
pub(crate) fn why<T>(result: Result<T, ConnectError>) -> Error {
    match result {
        Ok(_) => panic!("it worked"),
        Err(e) => match e.into_error() {
            straumr_proxy::ConnectFailure::Route(f) => f.error,
            other => panic!("{other:?}"),
        },
    }
}
pub(crate) fn talk(s: &mut (impl Read + Write)) {
    let mut hello = [0; 6];
    s.read_exact(&mut hello).unwrap();
    assert_eq!(&hello, b"hello\n");
    let data: Vec<u8> = (0..100_000u32).map(|i| i.to_le_bytes()[0]).collect();
    for part in data.chunks(10_000) {
        s.write_all(part).unwrap();
        s.flush().unwrap();
        let mut back = vec![0; part.len()];
        s.read_exact(&mut back).unwrap();
        assert!(back == part);
    }
}
pub(crate) async fn talk_async(s: &mut straumr_proxy::Tunnel) {
    let mut hello = [0; 6];
    AsyncReadExt::read_exact(s, &mut hello).await.unwrap();
    assert_eq!(&hello, b"hello\n");
    AsyncWriteExt::write_all(s, b"ping").await.unwrap();
    AsyncWriteExt::flush(s).await.unwrap();
    let mut back = [0; 4];
    AsyncReadExt::read_exact(s, &mut back).await.unwrap();
    assert_eq!(&back, b"ping");
}

#[test]
fn every_scheme() {
    let origin = greeter();
    let origin = origin.address();
    let (server, policy) = identity(&[]);
    let (plain, log) = proxy(Rules::default());
    let (secure, _) = proxy(Rules {
        tls: Some(server),
        ..Rules::default()
    });
    for (route, sent) in [
        ("direct".to_string(), None),
        (format!("http://{plain}"), Some(&b"localhost"[..])),
        (format!("socks4a://{plain}"), Some(b"localhost")),
        (format!("socks5h://{plain}"), Some(b"localhost")),
        // Resolved here, so the proxy never hears the name.
        (format!("socks4://{plain}"), Some(&[127, 0, 0, 1])),
        (format!("socks5://{plain}"), Some(&[0, 0, 1])),
        (format!("https://localhost:{}", secure.port()), None),
    ] {
        log.lock().unwrap().clear();
        let c = through(&[&route]).with_proxy_tls(policy.clone());
        talk(&mut c.connect_blocking(&at(origin)).unwrap());
        block_on(async { talk_async(&mut c.connect(&at(origin)).await.unwrap()).await });
        let log = log.lock().unwrap();
        if let Some(sent) = sent {
            assert!(log.iter().all(|l| l.windows(sent.len()).any(|w| w == sent)));
            if sent != b"localhost" {
                let name = b"localhost";
                assert!(!log.iter().any(|l| l.windows(name.len()).any(|w| w == name)));
            }
        }
    }
    let tunnel = through(&[&format!("http://{plain}")])
        .connect_blocking(&at(origin))
        .unwrap();
    talk(&mut tunnel.into_tcp().expect("a plain socket"));
}
#[cfg(feature = "tokio")]
#[tokio::test(flavor = "multi_thread")]
async fn tokio_sockets() {
    let origin = greeter();
    let origin = origin.address();
    let (server, policy) = identity(&[]);
    let (secure, _) = proxy(Rules {
        tls: Some(server),
        ..Rules::default()
    });
    let route = format!("https://localhost:{}", secure.port());
    let c = through(&[&route]).with_proxy_tls(policy);
    let mut s = c.connect_tokio(&at(origin)).await.unwrap();
    talk_async(&mut s).await;
    tokio::io::AsyncWriteExt::shutdown(&mut s).await.unwrap();
}

#[test]
fn bytes_after_the_reply_belong_to_the_tunnel() {
    const REPLY: &[u8] = b"HTTP/1.1 200 OK\r\n\r\nhello\nHTTP/1.1 407 No\r\n\r\n";
    let plain = serve(|mut s| {
        head_so_far(&mut s);
        drop(s.write_all(REPLY));
    });
    let plain = plain.address();
    let (server, policy) = identity(&[]);
    let secure = serve(move |s| {
        use straumr_proxy::straumr_tls::{TlsStream, tls::Connection};
        let mut s = TlsStream::new(s, Connection::server(&server)).unwrap();
        head_so_far(&mut s);
        // One record, so the session decrypts all of it at once.
        s.write_all(REPLY).unwrap();
        s.close().unwrap();
    });
    let secure = secure.address();
    for route in [
        format!("http://{plain}"),
        format!("https://localhost:{}", secure.port()),
    ] {
        let c = through(&[&route]).with_proxy_tls(policy.clone());
        let expected = &REPLY[19..];
        let mut got = Vec::new();
        let target = Target::new("x", "o.x", 1).unwrap();
        c.connect_blocking(&target)
            .unwrap()
            .read_to_end(&mut got)
            .unwrap();
        assert_eq!(got, expected);
        let got = block_on(async {
            let mut got = Vec::new();
            let mut s = c.connect(&target).await.unwrap();
            AsyncReadExt::read_to_end(&mut s, &mut got).await.unwrap();
            got
        });
        assert_eq!(got, expected);
    }
}
#[test]
#[should_panic(expected = "negotiate tunnel")]
fn an_unexpected_peer_error_reaches_the_test_thread() {
    let (server, _) = proxy(Rules::default());
    let mut client = Peer::connect(server.address(), straumr_test_wait::patience());
    client.write_all(b"CONNECT \xff HTTP/1.1\r\n\r\n").unwrap();
    drop(client);
    drop(server);
}

#[test]
fn a_relay_keeps_the_operation_and_error_kind_in_both_directions() {
    use std::io::ErrorKind;
    assert_eq!(
        relay_failures(),
        [
            ("write origin", ErrorKind::WriteZero),
            ("write client", ErrorKind::PermissionDenied),
        ]
    );
}

fn handshake_for_updates(
    s: &mut Peer,
    conn: &mut straumr_proxy::straumr_tls::tls::Connection,
) -> bool {
    use straumr_proxy::straumr_tls::tls::Step;
    let mut buf = [0; 16384];
    loop {
        match conn.drive().unwrap() {
            Step::Complete => return true,
            Step::WantWrite => s.write_all(&conn.pop()).unwrap(),
            Step::WantRead => {
                let n = s.read(&mut buf).unwrap();
                if n == 0 {
                    return false;
                }
                conn.feed(&buf[..n]).unwrap();
            }
            _ => panic!("unexpected handshake step for an in-process key"),
        }
    }
}

#[test]
fn the_key_update_peer_stops_if_the_client_leaves_before_hello() {
    let (server, _) = identity(&[]);
    let mut conn = straumr_proxy::straumr_tls::tls::Connection::server(&server);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let limit = straumr_test_wait::patience();
    let client = Peer::connect(listener.local_addr().unwrap(), limit);
    let mut peer = Peer::accept(&listener, limit);
    drop(client);
    assert!(!handshake_for_updates(&mut peer, &mut conn));
}

#[test]
fn tls_traffic_without_data_comes_to_an_end() {
    let (server, policy) = identity(&[]);
    let addr = serve(move |mut s| {
        let mut conn = straumr_proxy::straumr_tls::tls::Connection::server(&server);
        if !handshake_for_updates(&mut s, &mut conn) {
            return;
        }
        // Valid key updates for ever, and never an answer to CONNECT.
        loop {
            let mut out = Vec::new();
            for _ in 0..500 {
                if conn.request_key_update().is_err() {
                    return;
                }
                out.extend(conn.pop());
            }
            if s.write_all(&out).is_err() {
                return;
            }
        }
    });
    let addr = addr.address();
    // Its time does not pass, so nothing but a limit on such traffic ends it.
    let route = format!("https://localhost:{}", addr.port());
    let c = through_on(&HandClock::new(), &[&route]).with_proxy_tls(policy);
    let e = why(c.connect_blocking(&Target::new("x", "o.x", 1).unwrap()));
    let flood = straumr_proxy::straumr_tls::tls::Error::Limit(
        straumr_proxy::straumr_tls::tls::TlsLimit::ConsecutiveKeyUpdates,
    );
    assert!(
        matches!(e.tls(), Some((straumr_dial::TlsPeer::Proxy, cause)) if *cause == flood),
        "{e:?}"
    );
}
#[test]
#[ignore = "reads the host desktop proxy settings"]
fn this_machine_can_be_read() {
    let clock = Arc::new(straumr_proxy::SystemClock);
    let end = straumr_proxy::Cutoff::after(clock, Duration::from_secs(5));
    straumr_proxy::SystemSettings::read(&end).unwrap();
}

#[test]
#[should_panic(expected = "failed proxy handler")]
fn a_peer_panic_reaches_the_test_even_when_the_client_expects_eof() {
    let server = serve(|_| panic!("failed proxy handler"));
    let mut client = Peer::loopback(server.address());
    assert_eq!(client.read(&mut [0]).unwrap(), 0);
    drop(server);
}
