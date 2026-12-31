//! Tunnels through real proxies, and proxies that misbehave.
#[path = "../tunnel/deadlines.rs"]
mod deadlines;
#[path = "../tunnel/login.rs"]
mod login;
#[path = "../tunnel/socks.rs"]
mod socks;
use crate::support;

use futures_lite::{AsyncReadExt, AsyncWriteExt, future::block_on};
use std::{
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
use straumr_dial::{TlsPolicy, socket::DialError};
use straumr_proxy::{
    ConnectError, DialStep, DialTarget, Proxy, ProxyConnector, ProxyTlsFault, Resolver, Route,
    RouteError as Error, RouteStep, RouteTaken, SocksReply, Target, TimeLimit,
    straumr_tls::tls::Trust,
};
use straumr_test_support::{ClosedPort, HandClock, Peer, eventually};
use support::*;

fn resolver(routes: &[&str]) -> Resolver {
    let routes = routes
        .iter()
        .map(|r| match *r {
            "direct" => Route::Direct,
            url => Route::Proxy(Proxy::parse(url).unwrap()),
        })
        .collect();
    Resolver::routes(routes)
}
const CONNECT_TIME: Duration = Duration::from_secs(10);
fn through(routes: &[&str]) -> ProxyConnector {
    ProxyConnector::new(resolver(routes))
        .with_timeout(straumr_base::time::Timeout::After(CONNECT_TIME))
}
fn through_on(clock: &Arc<HandClock>, routes: &[&str]) -> ProxyConnector {
    ProxyConnector::new_with_clock(resolver(routes), clock.handle())
        .with_timeout(straumr_base::time::Timeout::After(CONNECT_TIME))
}
/// Wakes the thread that polls, and says that it did.
struct Woken(Thread, AtomicBool);
impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.1.store(true, SeqCst);
        self.0.unpark();
    }
}
/// A connection that the test polls itself, so that it knows what the connector
/// waits for when it moves the clock. It is polled when it was woken, and once more
/// by `waits_after`. What ends it has to wake it.
struct Attempt<F> {
    connect: std::pin::Pin<Box<F>>,
    woken: Arc<Woken>,
}
impl<T, F: Future<Output = Result<T, ConnectError>>> Attempt<F> {
    fn new(connect: F) -> Self {
        Self {
            connect: Box::pin(connect),
            woken: Arc::new(Woken(thread::current(), AtomicBool::new(true))),
        }
    }
    fn poll(&mut self) -> Poll<F::Output> {
        self.woken.1.store(false, SeqCst);
        let waker = Waker::from(Arc::clone(&self.woken));
        self.connect.as_mut().poll(&mut Context::from_waker(&waker))
    }
    fn waits(&mut self) {
        if let Poll::Ready(result) = self.poll() {
            panic!("it ended: {:?}", result.err());
        }
    }
    fn is_woken(&self) -> bool {
        self.woken.1.load(SeqCst)
    }
    /// Until it waits for something in a poll that began after `ready` was true.
    fn waits_after(&mut self, ready: impl Fn() -> bool) {
        eventually("what it is to wait after", || {
            let last = ready();
            if last || self.is_woken() {
                self.waits();
            }
            last
        });
    }
    fn wake(&self) {
        while !self.is_woken() {
            thread::park();
        }
    }
    fn end(mut self) -> F::Output {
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
fn silent_after(
    hear: impl Fn(&mut Peer) + Send + Sync + 'static,
) -> (straumr_test_support::Server, Asked) {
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
type Asked = Arc<AtomicUsize>;
fn whole_head(s: &mut Peer) {
    assert!(head_so_far(s).ends_with(b"\r\n\r\n"));
}
/// The record with the ClientHello.
fn client_hello(s: &mut Peer) {
    let mut header = [0; 5];
    s.read_exact(&mut header).unwrap();
    let length = u16::from_be_bytes([header[3], header[4]]);
    s.read_exact(&mut vec![0; length.into()]).unwrap();
}
fn socks_greeting(s: &mut Peer) {
    let mut greeting = [0; 2];
    s.read_exact(&mut greeting).unwrap();
    s.read_exact(&mut vec![0; greeting[1].into()]).unwrap();
}
fn at(addr: SocketAddr) -> Target {
    Target::new("smtp", "localhost", addr.port()).unwrap()
}
/// What ended it, without the route.
fn why<T>(result: Result<T, ConnectError>) -> Error {
    match result {
        Ok(_) => panic!("it worked"),
        Err(e) => match e.into_error() {
            straumr_proxy::ConnectFailure::Route(f) => f.error,
            other => panic!("{other:?}"),
        },
    }
}
fn talk(s: &mut (impl Read + Write)) {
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
async fn talk_async(s: &mut straumr_proxy::Tunnel) {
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
fn proxy_certificates() {
    let origin = greeter();
    let origin = origin.address();
    let (server, policy) = identity(&[]);
    let (_, other) = identity(&[]);
    let (addr, log) = proxy(Rules {
        tls: Some(server),
        rejects_certificate: true,
        ..Rules::default()
    });
    let name = format!("https://u:p@localhost:{}", addr.port());
    let address = format!("https://u:p@{addr}");
    // Not trusted, and trusted under another name. Neither goes on to the
    // direct route, and neither sends a request.
    for (route, trust) in [(&name, &other), (&address, &policy)] {
        let c = through(&[route, "direct"]).with_proxy_tls(trust.clone());
        let e = why(c.connect_blocking(&at(origin)));
        assert!(
            matches!(
                e,
                Error::ProxyTls {
                    fault: ProxyTlsFault::Certificate,
                    ..
                }
            ),
            "{e:?}"
        );
    }
    assert!(log.lock().unwrap().is_empty());
    let any = TlsPolicy::with_trust(Trust::dangerously_accept_invalid_certificates());
    let c = through(&[&address]).with_proxy_tls(any);
    talk(&mut c.connect_blocking(&at(origin)).unwrap());
}
/// A TLS policy that cannot build a session (roots that fail to load, a
/// factory that fails) is a setting that cannot be used. It ends the lookup
/// without dialling the proxy, and never falls through to the direct route,
/// however often it is asked: it does not mark the proxy down either.
#[test]
fn an_unusable_proxy_tls_policy_never_falls_through() {
    let origin = greeter();
    let origin = origin.address();
    // Never accepted from while the connector runs: the kernel completes a
    // dial into the backlog anyway, so an empty queue after it means none.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let broken = TlsPolicy::custom(|_, _| Err(std::io::Error::other("no roots")));
    let c = through(&[&format!("https://{addr}"), "direct"]).with_proxy_tls(broken);
    for _ in 0..2 {
        let e = why(c.connect_blocking(&at(origin)));
        assert!(matches!(e, Error::ProxyTlsSetup(_)), "{e:?}");
        let e = why(block_on(c.connect(&at(origin))));
        assert!(matches!(e, Error::ProxyTlsSetup(_)), "{e:?}");
    }
    listener.set_nonblocking(true).unwrap();
    let dialled = listener.accept().map(|(_, from)| from);
    assert_eq!(
        dialled.as_ref().map_err(std::io::Error::kind).unwrap_err(),
        std::io::ErrorKind::WouldBlock,
        "{dialled:?}"
    );
}

/// A proxy that accepts and closes before a byte of TLS never answered, so
/// the direct route is still tried: the transport's failure, not ours.
#[test]
fn a_proxy_that_closes_before_answering_falls_through() {
    let origin = greeter();
    let origin = origin.address();
    let (_, policy) = identity(&[]);
    let addr = serve(drop);
    let addr = addr.address();
    let c = through(&[&format!("https://{addr}"), "direct"]).with_proxy_tls(policy);
    talk(&mut c.connect_blocking(&at(origin)).unwrap());
}
#[test]
fn failover() {
    let origin = greeter();
    let origin = origin.address();
    let (live, _) = proxy(Rules::default());
    let closed = ClosedPort::new();
    let (live, down) = (
        format!("http://{live}"),
        format!("http://{}", closed.address()),
    );
    let counted = |reply: &'static [u8]| {
        let count = Arc::new(AtomicUsize::new(0));
        let seen = std::sync::Arc::<_>::clone(&count);
        let addr = serve(move |mut s| {
            seen.fetch_add(1, SeqCst);
            head_so_far(&mut s);
            drop(s.write_all(reply));
        });
        let url = format!("http://{}", addr.address());
        (addr, url, count)
    };
    // Nobody there, and somebody who hangs up without a word.
    let (_mute, mute, count) = counted(b"");
    let c = through(&[&down, &mute, &live]);
    talk(&mut c.connect_blocking(&at(origin)).unwrap());
    assert_eq!(count.load(SeqCst), 1);
    assert!(matches!(
        why(through(&[&down]).connect_blocking(&at(origin))),
        Error::Dial {
            target: DialTarget::Proxy,
            step: DialStep::Connect,
            source,..} if matches!(source.error(),DialError::Unreachable(_))
    ));
    // Any answer ends the search, even where a direct route is next.
    for reply in [
        &b"HTTP/1.1 502 Bad\r\n\r\n"[..],
        b"HTTP/1.1 403 No\r\n\r\n",
        b"H",
        b"garbage\r\n\r\n",
    ] {
        let (_server, addr, count) = counted(reply);
        let c = through(&[&addr, "direct"]);
        assert!(c.connect_blocking(&at(origin)).is_err(), "{reply:?}");
        assert_eq!(count.load(SeqCst), 1, "{reply:?}");
    }
}
#[test]
fn a_proxy_that_is_down_goes_last_but_not_behind_direct() {
    let origin = greeter();
    let origin = origin.address();
    let (server, policy) = identity(&[]);
    // With TLS, so that one that hangs up at once is down.
    let [first, second] = [(); 2].map(|()| {
        let rules = Rules {
            tls: Some(server.clone()),
            ..Rules::default()
        };
        let door = Arc::clone(&rules.door);
        let (addr, log) = proxy(rules);
        (
            format!("https://localhost:{}", addr.port()),
            door,
            addr,
            log,
        )
    });
    let c = through(&[&first.0, &second.0, "direct"]).with_proxy_tls(policy);
    // How often each was asked, and how often each opened a tunnel.
    let connect = |asked: [usize; 2], opened: [usize; 2]| {
        talk(&mut c.connect_blocking(&at(origin)).unwrap());
        let both = [&first, &second];
        assert_eq!(both.map(|(_, door, ..)| door.knocks.load(SeqCst)), asked);
        assert_eq!(both.map(|(.., log)| log.lock().unwrap().len()), opened);
    };
    first.1.shut.store(true, SeqCst);
    connect([1, 1], [0, 1]);
    // Back up, and it has to wait behind the proxy that works.
    first.1.shut.store(false, SeqCst);
    connect([1, 2], [0, 2]);
    // And it still comes before no proxy at all.
    second.1.shut.store(true, SeqCst);
    connect([2, 3], [1, 2]);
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
fn a_proxy_that_fails_tls_after_answering_is_final() {
    let origin = greeter();
    let origin = origin.address();
    // As in `timeouts`: the handshake must be what fails, not the host's roots.
    let (_, policy) = identity(&[]);
    for reply in [
        &[21, 3, 3, 0, 2, 2, 40][..],
        &[22, 3],
        b"HTTP/1.1 400 Bad\r\n\r\n",
    ] {
        let addr = serve(move |mut s| {
            // The whole ClientHello record, which a post-quantum key share
            // makes larger than one small read. Closing with part of it
            // unread resets the connection on Windows, and the reset can
            // beat the reply to the client: the proxy then never answered,
            // and falling through would be right.
            let mut header = [0; 5];
            s.read_exact(&mut header).unwrap();
            let mut hello = vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
            s.read_exact(&mut hello).unwrap();
            drop(s.write_all(reply));
        });
        let addr = addr.address();
        let c = through(&[&format!("https://{addr}"), "direct"]).with_proxy_tls(policy.clone());
        let e = why(c.connect_blocking(&at(origin)));
        let expected = matches!(
            e,
            Error::ProxyTls { fault, .. } if fault != ProxyTlsFault::Certificate
        );
        assert!(expected, "{reply:?} {e:?}");
    }
}

#[test]
#[should_panic(expected = "negotiate tunnel")]
fn an_unexpected_peer_error_reaches_the_test_thread() {
    let (server, _) = proxy(Rules::default());
    let mut client = Peer::connect(server.address(), straumr_test_support::patience());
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
    let limit = straumr_test_support::patience();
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

/// Every route that was tried is told, the last one as what ended it.
#[test]
fn a_failure_names_its_route_and_those_before_it() {
    let closed = ClosedPort::new();
    let gone = ClosedPort::new();
    let refusing = serve(|mut s| {
        head_so_far(&mut s);
        drop(s.write_all(b"HTTP/1.1 403 No\r\n\r\n"));
    });
    let refusing = refusing.address();
    let first = format!("http://u:hunter2@{}", closed.address());
    let target = at(gone.address());
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let c = through(&[&first, "direct"]).on_failure(move |_, e| {
        let tried = (e.route().cloned(), e.others().len());
        log.lock().unwrap().push(tried);
    });
    let e = c.connect_blocking(&target).unwrap_err();
    assert_eq!(e.route(), Some(&RouteTaken::Direct));
    assert!(matches!(
        e.route_error().unwrap(),
        Error::Dial {
            target: DialTarget::Origin,
            step: DialStep::Connect,
            source,..} if matches!(source.error(),DialError::Unreachable(_))
    ));
    let [other] = e.others() else { panic!("{e:?}") };
    let address = Proxy::parse(&first).unwrap().address().clone();
    assert_eq!(other.route, RouteTaken::Proxy(address));
    assert!(matches!(
        other.error,
        Error::Dial {
            target: DialTarget::Proxy,
            ..
        }
    ));
    assert_eq!(*seen.lock().unwrap(), [(Some(RouteTaken::Direct), 1)]);
    // The sentence names nobody, and nothing has the login.
    assert_eq!(
        e.to_string(),
        "the direct connection failed, and so did another one"
    );
    assert!(!format!("{e:?}").contains("hunter2"));
    let own = std::error::Error::source(&e).unwrap();
    assert!(own.is::<Error>());
    assert!(own.source().unwrap().is::<DialError>());
    let io = std::io::Error::from(e);
    assert_eq!(io.kind(), std::io::ErrorKind::ConnectionRefused);
    assert!(io.get_ref().unwrap().is::<ConnectError>());

    // A refusal is final, and tells of the one before.
    let c = through(&[&first, &format!("http://{refusing}"), "direct"]);
    let e = c.connect_blocking(&target).unwrap_err();
    assert!(matches!(
        e.route_error().unwrap(),
        straumr_proxy::RouteError::Handshake(straumr_proxy::HandshakeError::Refused { .. })
    ));
    assert!(matches!(e.route(), Some(RouteTaken::Proxy(p)) if p.port() == refusing.port()));
    assert_eq!(e.others().len(), 1);

    // Nothing was chosen.
    let c = ProxyConnector::new(
        Resolver::builder()
            .environment([("HTTPS_PROXY", "http://p:0")])
            .build(),
    );
    let e = c
        .connect_blocking(&Target::parse("https://a.x/").unwrap())
        .unwrap_err();
    assert!(e.route().is_none() && e.others().is_empty(), "{e:?}");
}

#[test]
#[should_panic(expected = "failed proxy handler")]
fn a_peer_panic_reaches_the_test_even_when_the_client_expects_eof() {
    let server = serve(|_| panic!("failed proxy handler"));
    let mut client = Peer::loopback(server.address());
    assert_eq!(client.read(&mut [0]).unwrap(), 0);
    drop(server);
}
