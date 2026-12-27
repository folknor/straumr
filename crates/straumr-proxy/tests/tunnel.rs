//! Tunnels through real proxies, and proxies that misbehave.
mod support;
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
use straumr_proxy::{
    ConnectError, ConnectStep, DialError, DialStep, DialTarget, Error, Proxy, ProxyConnector,
    ProxyTlsFault, Resolver, Route, RouteTaken, SocksReply, Target, TimeLimit, TlsPolicy,
    straumr_tls::tls::Trust,
};
use straumr_test_support::{ClosedPort, HandClock, Peer};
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
const TEN: Duration = Duration::from_secs(10);
fn through(routes: &[&str]) -> ProxyConnector {
    ProxyConnector::new(resolver(routes)).with_timeout(TEN)
}
fn through_on(clock: &Arc<HandClock>, routes: &[&str]) -> ProxyConnector {
    ProxyConnector::new_with_clock(resolver(routes), clock.handle()).with_timeout(TEN)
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
        loop {
            let last = ready();
            if last || self.is_woken() {
                self.waits();
            }
            if last {
                return;
            }
            thread::park_timeout(Duration::from_millis(1));
        }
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
fn silent_after(hear: impl Fn(&mut Peer) + Send + Sync + 'static) -> (SocketAddr, Asked) {
    let asked = Asked::default();
    let count = Arc::clone(&asked);
    let addr = serve(move |mut s| {
        // Real time has no say in when it ends.
        s.set_read_timeout(None);
        hear(&mut s);
        count.fetch_add(1, SeqCst);
        drop(std::io::copy(&mut s, &mut std::io::sink()));
    });
    (addr, asked)
}
type Asked = Arc<AtomicUsize>;
fn whole_head(s: &mut Peer) {
    assert!(head(s).ends_with(b"\r\n\r\n"));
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
        Err(e) => e.into_error(),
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
fn logins() {
    let origin = greeter();
    for (scheme, login) in [("http", "Basic dTpw"), ("socks5h", "u\0p")] {
        let (addr, log) = proxy(Rules {
            login: Some(login.into()),
            ..Rules::default()
        });
        let with = |user: &str| through(&[&format!("{scheme}://{user}{addr}"), "direct"]);
        talk(&mut with("u:p@").connect_blocking(&at(origin)).unwrap());
        assert!(matches!(
            why(with("").connect_blocking(&at(origin))),
            Error::AuthenticationRequired
        ));
        let wrong = with("u:wrong@");
        block_on(wrong.check(&at(origin))).unwrap();
        log.lock().unwrap().clear();
        // Together or in turn, a wrong password is sent once.
        let fresh = AtomicUsize::new(0);
        thread::scope(|s| {
            for _ in 0..6 {
                s.spawn(|| match why(wrong.connect_blocking(&at(origin))) {
                    Error::AuthenticationRejected { remembered } => {
                        fresh.fetch_add(usize::from(!remembered), SeqCst);
                    }
                    e => panic!("{e:?}"),
                });
            }
        });
        assert_eq!(log.lock().unwrap().len(), 1);
        // And whoever counts refusals counts one.
        assert_eq!(fresh.load(SeqCst), 1);
        let e = block_on(wrong.check(&at(origin))).unwrap_err();
        assert!(matches!(
            e.error(),
            Error::AuthenticationRejected { remembered: true }
        ));
        assert!(matches!(e.route(), Some(RouteTaken::Proxy(p)) if p.port() == addr.port()));
        wrong.clone().clear_refusals();
        block_on(wrong.check(&at(origin))).unwrap();
        assert!(wrong.connect_blocking(&at(origin)).is_err());
        assert_eq!(log.lock().unwrap().len(), 2);
    }
}
#[test]
fn proxy_certificates() {
    let origin = greeter();
    let (server, policy) = identity(&[]);
    let (_, other) = identity(&[]);
    let (addr, log) = proxy(Rules {
        tls: Some(server),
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

/// The deadline is judged by what it interrupted. A verifier still checking
/// the proxy's certificate is work on this side, after the proxy answered:
/// final. A proxy that accepted and then said nothing never answered: the
/// direct route is still tried, in the time left.
#[test]
fn a_deadline_is_judged_by_what_it_interrupted() {
    use straumr_proxy::straumr_tls::tls::{
        CertificateVerifier, ClientConfig, ClientPolicy, PeerCertificates, VerifierError,
    };
    /// Not done until it is let go.
    struct Slow(Asked, std::sync::Mutex<mpsc::Receiver<()>>);
    impl CertificateVerifier for Slow {
        fn verify(&self, _: &PeerCertificates<'_>) -> Result<(), VerifierError> {
            self.0.fetch_add(1, SeqCst);
            let held = self.1.lock();
            let _let_go = held.map(|held| held.recv());
            Ok(())
        }
        fn blocks(&self) -> bool {
            true
        }
    }
    let origin = greeter();
    let (server, _) = identity(&[]);
    let (secure, _) = proxy(Rules {
        tls: Some(server),
        ..Rules::default()
    });
    let asked = Asked::default();
    let (let_go, held) = mpsc::channel();
    let slow = Arc::new(Slow(Arc::clone(&asked), std::sync::Mutex::new(held)));
    let slow = TlsPolicy::custom(move |name, offer| {
        ClientConfig::builder(
            ClientPolicy::public(),
            Trust::platform_verifier(Arc::<Slow>::clone(&slow)),
        )
        .server_name(name)
        .alpn(offer.iter().map(|p| p.to_vec()).collect())
        .build()
        .map_err(std::io::Error::other)
    });
    let route = format!("https://localhost:{}", secure.port());
    let clock = HandClock::new();
    let c = through_on(&clock, &[&route, "direct"]).with_proxy_tls(slow);
    let target = at(origin);
    let mut attempt = Attempt::new(c.connect(&target));
    attempt.waits_after(|| asked.load(SeqCst) == 1);
    // The proxy's part of the time. The direct route could begin now if it was the proxy
    // that is waited for.
    clock.advance(TEN / 2);
    attempt.waits();
    clock.advance(TEN / 2);
    let e = why(attempt.end());
    drop(let_go);
    let whole = matches!(
        e,
        Error::Timeout {
            shared_out: false,
            ..
        }
    );
    assert!(whole, "{e:?}");

    let (silent, asked) = silent_after(client_hello);
    let (_, policy) = identity(&[]);
    let c = through_on(&clock, &[&format!("https://{silent}"), "direct"]).with_proxy_tls(policy);
    let mut attempt = Attempt::new(c.connect(&target));
    attempt.waits_after(|| asked.load(SeqCst) == 1);
    clock.advance(TEN / 2);
    block_on(talk_async(&mut attempt.end().unwrap()));
}

/// A proxy that accepts and closes before a byte of TLS never answered, so
/// the direct route is still tried: the transport's failure, not ours.
#[test]
fn a_proxy_that_closes_before_answering_falls_through() {
    let origin = greeter();
    let (_, policy) = identity(&[]);
    let addr = serve(drop);
    let c = through(&[&format!("https://{addr}"), "direct"]).with_proxy_tls(policy);
    talk(&mut c.connect_blocking(&at(origin)).unwrap());
}
#[test]
fn connect_password_verdict_matches_the_blocking_handshake() {
    let reply = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=proxy\r\nContent-Length: 0\r\n\r\n";
    let addr = serve(move |mut stream| {
        head(&mut stream);
        stream.write_all(reply).unwrap();
    });
    let target = Target::parse("https://example.invalid/").unwrap();
    let address = format!("http://alice:secret@{addr}");
    let proxy = Proxy::parse(&address).unwrap();
    let connector = through(&[&address]);
    assert!(matches!(
        why(block_on(connector.connect(&target))),
        Error::AuthenticationRejected { remembered: false }
    ));

    struct Script<'a>(&'a [u8]);
    impl Read for Script<'_> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            Read::read(&mut self.0, out)
        }
    }
    impl Write for Script<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut handshake = straumr_proxy::Handshake::new(&proxy, &target).unwrap();
    assert!(matches!(
        straumr_proxy::drive(&mut Script(reply), &mut handshake),
        Err(Error::AuthenticationRejected { remembered: false })
    ));
}

#[test]
fn failover() {
    let origin = greeter();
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
            head(&mut s);
            drop(s.write_all(reply));
        });
        (format!("http://{addr}"), count)
    };
    // Nobody there, and somebody who hangs up without a word.
    let (mute, count) = counted(b"");
    let c = through(&[&down, &mute, &live]);
    talk(&mut c.connect_blocking(&at(origin)).unwrap());
    assert_eq!(count.load(SeqCst), 1);
    assert!(matches!(
        why(through(&[&down]).connect_blocking(&at(origin))),
        Error::Dial {
            target: DialTarget::Proxy,
            step: DialStep::Connect,
            source: DialError::Unreachable(_),
        }
    ));
    // Any answer ends the search, even where a direct route is next.
    for reply in [
        &b"HTTP/1.1 502 Bad\r\n\r\n"[..],
        b"HTTP/1.1 403 No\r\n\r\n",
        b"H",
        b"garbage\r\n\r\n",
    ] {
        let (addr, _) = counted(reply);
        let c = through(&[&addr, "direct"]);
        assert!(c.connect_blocking(&at(origin)).is_err(), "{reply:?}");
    }
}
#[test]
fn a_proxy_that_is_down_goes_last_but_not_behind_direct() {
    let origin = greeter();
    let (server, policy) = identity(&[]);
    // With TLS, so that one that hangs up at once is down.
    let [first, second] = [(); 2].map(|()| {
        let rules = Rules {
            tls: Some(server.clone()),
            ..Rules::default()
        };
        let door = Arc::clone(&rules.door);
        let (addr, log) = proxy(rules);
        (format!("https://localhost:{}", addr.port()), door, log)
    });
    let c = through(&[&first.0, &second.0, "direct"]).with_proxy_tls(policy);
    // How often each was asked, and how often each opened a tunnel.
    let connect = |asked: [usize; 2], opened: [usize; 2]| {
        talk(&mut c.connect_blocking(&at(origin)).unwrap());
        let both = [&first, &second];
        assert_eq!(both.map(|(_, door, _)| door.knocks.load(SeqCst)), asked);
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
fn socks_tries_the_other_addresses() {
    // The connector supplies both loopback addresses, IPv4 first.
    for code in [4, 8] {
        refusal_before_silence(code);
    }
}
fn refusal_before_silence(code: u8) {
    let origin = greeter();
    let clock = HandClock::new();
    let tried = Arc::new(std::sync::Mutex::new(Vec::new()));
    let tries = Arc::clone(&tried);
    let (addr, asked) = silent_after(move |s| {
        socks_greeting(s);
        s.write_all(&[5, 2]).unwrap();
        // The name and the password, of one byte each.
        s.read_exact(&mut [0; 5]).unwrap();
        s.write_all(&[1, 0]).unwrap();
        let mut request = [0; 4];
        s.read_exact(&mut request).unwrap();
        let address = if request[3] == 1 { 4 } else { 16 };
        let mut place = vec![0; address + 2];
        s.read_exact(&mut place).unwrap();
        let mut tries = tries.lock().unwrap();
        tries.push(place);
        // The second connection goes silent.
        if tries.len() == 1 {
            s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        }
    });
    let c = through_on(&clock, &[&format!("socks5://u:p@{addr}"), "direct"]);
    let target = at(origin);
    let mut attempt = Attempt::new(c.connect(&target));
    attempt.waits_after(|| asked.load(SeqCst) == 2);
    clock.advance(TEN / 2);
    // It has answered, so it has the time of the direct route too.
    attempt.waits();
    clock.advance(TEN / 2);
    let e = why(attempt.end());
    let tried = tried.lock().unwrap();
    assert!(tried.len() == 2 && tried[0] != tried[1], "{tried:?}");
    // The refusal survives the silence, and direct is never tried.
    assert!(
        matches!(e, Error::Socks(reply) if reply == SocksReply::V5(code.into())),
        "{e:?}"
    );
}

#[test]
fn socks_skips_an_unsupported_family_without_spending_the_address_limit() {
    use straumr_proxy::{Dial, Dialling, Found, Looking, Lookup, Network, SystemNetwork};
    struct DualStack;
    impl Network for DualStack {
        fn lookup(&self, ask: Lookup) -> Looking {
            assert_eq!(ask.host(), "dual.test");
            let list = [
                "[2001:db8::1]:0",
                "[2001:db8::2]:0",
                "192.0.2.3:0",
                "[2001:db8::4]:0",
                "192.0.2.5:0",
            ]
            .map(|a| a.parse().unwrap());
            Box::pin(async move { Ok(Found::Addresses(list.to_vec())) })
        }
        fn connect(&self, ask: Dial) -> Dialling {
            SystemNetwork.connect(ask)
        }
    }
    for (limit, second, expected, attempts) in
        [(1, 4, 8, 1), (2, 4, 4, 2), (3, 8, 8, 2), (3, 4, 0, 3)]
    {
        let tried = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&tried);
        let addr = serve(move |mut s| {
            socks_greeting(&mut s);
            s.write_all(&[5, 0]).unwrap();
            let mut request = [0; 4];
            s.read_exact(&mut request).unwrap();
            let mut address = vec![0; if request[3] == 4 { 16 } else { 4 }];
            s.read_exact(&mut address).unwrap();
            let mut port = [0; 2];
            s.read_exact(&mut port).unwrap();
            let mut seen = seen.lock().unwrap();
            seen.push((request, address, port));
            let code = [8, second, 0][seen.len() - 1];
            s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        });
        let c = through(&[&format!("socks5://{addr}")])
            .with_network(Arc::new(DualStack))
            .with_socks_addresses(std::num::NonZeroUsize::new(limit).unwrap());
        let result = c.connect_blocking(&Target::new("x", "dual.test", 25).unwrap());
        if expected == 0 {
            result.unwrap();
        } else {
            assert!(matches!(why(result), Error::Socks(r) if r == SocksReply::V5(expected.into())));
        }
        let v6 = "2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets();
        let wire = [
            ([5, 1, 0, 4], v6.to_vec(), [0, 25]),
            ([5, 1, 0, 1], vec![192, 0, 2, 3], [0, 25]),
            ([5, 1, 0, 1], vec![192, 0, 2, 5], [0, 25]),
        ];
        assert_eq!(*tried.lock().unwrap(), wire[..attempts]);
    }
}
/// A mapped address is sent as the IPv4 one, so it is refused and chosen as that.
#[test]
fn a_mapped_address_is_of_the_family_that_it_is_sent_as() {
    use straumr_proxy::{Dial, Dialling, Found, Looking, Lookup, Network, SystemNetwork};
    struct Mapped(Vec<SocketAddr>);
    impl Network for Mapped {
        fn lookup(&self, _: Lookup) -> Looking {
            let list = self.0.clone();
            Box::pin(async move { Ok(Found::Addresses(list)) })
        }
        fn connect(&self, ask: Dial) -> Dialling {
            SystemNetwork.connect(ask)
        }
    }
    const V4: &str = "[::ffff:192.0.2.1]:0";
    const V6: &str = "[2001:db8::1]:0";
    for (list, kinds) in [
        ([V4, "[::ffff:192.0.2.2]:0", V6], [1, 4]),
        ([V6, "[2001:db8::2]:0", V4], [4, 1]),
    ] {
        let tried = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&tried);
        let addr = serve(move |mut s| {
            socks_greeting(&mut s);
            s.write_all(&[5, 0]).unwrap();
            let mut request = [0; 4];
            s.read_exact(&mut request).unwrap();
            let mut rest = vec![0; if request[3] == 4 { 18 } else { 6 }];
            s.read_exact(&mut rest).unwrap();
            let mut seen = seen.lock().unwrap();
            seen.push(request[3]);
            let code = if seen.len() == 1 { 8 } else { 0 };
            s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        });
        let c = through(&[&format!("socks5://{addr}")])
            .with_network(Arc::new(Mapped(list.map(|a| a.parse().unwrap()).into())))
            .with_socks_addresses(std::num::NonZeroUsize::new(2).unwrap());
        let result = c.connect_blocking(&Target::new("x", "dual.test", 25).unwrap());
        assert_eq!(*tried.lock().unwrap(), kinds);
        result.unwrap();
    }
    let addr = serve(|mut s| {
        let mut request = [0; 9];
        s.read_exact(&mut request).unwrap();
        assert_eq!(request, [4, 1, 0, 25, 192, 0, 2, 1, 0]);
        s.write_all(&[0, 90, 0, 0, 0, 0, 0, 0]).unwrap();
    });
    let list = [V6, V4].map(|a| a.parse().unwrap()).into();
    let c = through(&[&format!("socks4://{addr}")]).with_network(Arc::new(Mapped(list)));
    c.connect_blocking(&Target::new("x", "dual.test", 25).unwrap())
        .unwrap();
}
/// The time passes when the connector waits for the proxy, and no sooner, so how
/// fast this machine is does not matter.
#[test]
fn timeouts() {
    let origin = greeter();
    let target = at(origin);
    // Roots of the test's own, so no host trust store (Windows has no root
    // bundle file) decides the outcome before the proxy is reached.
    let (_, policy) = identity(&[]);
    let clock = HandClock::new();
    let expect = |e: Error, expected| {
        let expected = matches!(
            e,
            Error::Timeout {
                step,
                limit: TimeLimit::Connector,
                shared_out: false,
            } if step == expected
        );
        assert!(expected, "{e:?}");
    };
    type Hear = fn(&mut Peer);
    for (scheme, hear, expected) in [
        ("http", whole_head as Hear, ConnectStep::Handshake),
        ("socks5h", socks_greeting, ConnectStep::Handshake),
        ("https", client_hello, ConnectStep::ProxyTls),
    ] {
        let (silent, asked) = silent_after(hear);
        let c =
            through_on(&clock, &[&format!("{scheme}://{silent}")]).with_proxy_tls(policy.clone());
        let mut attempt = Attempt::new(c.connect(&target));
        attempt.waits_after(|| asked.load(SeqCst) == 1);
        clock.advance(TEN);
        expect(why(attempt.end()), expected);
    }

    // Never silent for long, so a limit on each read would not end it.
    let (more, next) = mpsc::channel::<()>();
    let next = std::sync::Mutex::new(next);
    let heard = Asked::default();
    let asked = Arc::clone(&heard);
    let (slow, _) = silent_after(move |s| {
        whole_head(s);
        heard.fetch_add(1, SeqCst);
        let answer = b"HTTP/1.1 200 OK\r\nX: ".iter().chain(&[b'x'; 500]);
        for (b, ()) in answer.zip(next.lock().unwrap().iter()) {
            s.write_all(&[*b]).unwrap();
        }
    });
    let c = through_on(&clock, &[&format!("http://{slow}")]);
    let mut attempt = Attempt::new(c.connect(&target));
    attempt.waits_after(|| asked.load(SeqCst) == 1);
    for _ in 0..10 {
        more.send(()).unwrap();
        attempt.wake();
        attempt.waits();
        clock.advance(TEN / 10);
    }
    expect(why(attempt.end()), ConnectStep::Handshake);
    drop(more);

    // A silent proxy leaves time for the next route.
    let (silent, asked) = silent_after(whole_head);
    let c = through_on(&clock, &[&format!("http://{silent}"), "direct"]);
    let mut attempt = Attempt::new(c.connect(&target));
    attempt.waits_after(|| asked.load(SeqCst) == 1);
    clock.advance(TEN / 2);
    let mut tunnel = attempt.end().unwrap();
    block_on(talk_async(&mut tunnel));
    // Which was only given up for its part of the time.
    assert_eq!(tunnel.route(), &RouteTaken::Direct);
    let [first] = tunnel.earlier() else {
        panic!("{:?}", tunnel.earlier())
    };
    assert!(matches!(&first.route, RouteTaken::Proxy(p) if p.port() == silent.port()));
    assert!(matches!(
        first.error,
        Error::Timeout {
            step: ConnectStep::Handshake,
            shared_out: true,
            ..
        }
    ));
}
/// The time ran out during the first route. The second is not dialled with
/// none left, and not taken to be down for it.
#[test]
fn a_route_without_time_is_neither_dialled_nor_blamed() {
    let origin = greeter();
    let clock = HandClock::new();
    let jump = Arc::clone(&clock);
    let first = serve(move |mut s| {
        head(&mut s);
        jump.slip(Duration::from_secs(60));
        drop(s);
    });
    let second = TcpListener::bind("127.0.0.1:0").unwrap();
    second.set_nonblocking(true).unwrap();
    let second_addr = second.local_addr().unwrap();
    let (third, log) = proxy(Rules::default());
    let routes = [first, second_addr, third].map(|a| format!("http://{a}"));
    let c = through_on(&clock, &[&routes[0], &routes[1], &routes[2]]);
    let e = why(c.connect_blocking(&at(origin)));
    assert!(matches!(e, Error::Timeout { .. }), "{e:?}");
    let dialled = second.accept().map(|(_, from)| from);
    assert_eq!(
        dialled.as_ref().map_err(std::io::Error::kind).unwrap_err(),
        std::io::ErrorKind::WouldBlock,
        "{dialled:?}"
    );
    assert!(log.lock().unwrap().is_empty());
}
/// The time ran out while the TLS session was still being built. The proxy
/// was not waited for, so it is still the first one asked.
#[test]
fn a_proxy_reached_too_late_is_not_blamed() {
    use straumr_proxy::straumr_tls::tls::{
        CertificateVerifier, ClientConfig, ClientPolicy, PeerCertificates, VerifierError,
    };
    struct Any;
    impl CertificateVerifier for Any {
        fn verify(&self, _: &PeerCertificates<'_>) -> Result<(), VerifierError> {
            Ok(())
        }
    }
    let origin = greeter();
    let (server, _) = identity(&[]);
    let (first, seen) = proxy(Rules {
        tls: Some(server),
        ..Rules::default()
    });
    let (second, passed_over) = proxy(Rules::default());
    let clock = HandClock::new();
    let jump = Arc::clone(&clock);
    let late = std::sync::Once::new();
    let policy = TlsPolicy::custom(move |name, offer| {
        late.call_once(|| jump.slip(Duration::from_secs(60)));
        ClientConfig::builder(
            ClientPolicy::public(),
            Trust::platform_verifier(Arc::new(Any)),
        )
        .server_name(name)
        .alpn(offer.iter().map(|p| p.to_vec()).collect())
        .build()
        .map_err(std::io::Error::other)
    });
    let first = format!("https://localhost:{}", first.port());
    let c = through_on(&clock, &[&first, &format!("http://{second}")]).with_proxy_tls(policy);
    let e = why(c.connect_blocking(&at(origin)));
    assert!(matches!(e, Error::Timeout { .. }), "{e:?}");
    talk(&mut c.connect_blocking(&at(origin)).unwrap());
    assert!(passed_over.lock().unwrap().is_empty());
    assert!(seen.lock().unwrap().iter().any(|l| !l.is_empty()));
}
/// The same with time left: the share of the proxy ran out on this side. So it is not
/// silent, and has the rest of the time. The direct route is not dialled.
#[test]
fn a_share_spent_before_the_dial_leaves_the_rest() {
    let clock = HandClock::new();
    let jump = Arc::clone(&clock);
    let policy = TlsPolicy::custom(move |name, _| {
        jump.slip(Duration::from_secs(6));
        straumr_proxy::straumr_tls::tls::ClientConfig::builder(
            straumr_proxy::straumr_tls::tls::ClientPolicy::public(),
            Trust::dangerously_accept_invalid_certificates(),
        )
        .server_name(name)
        .build()
        .map_err(std::io::Error::other)
    });
    let quiet = [(); 2].map(|()| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        listener
    });
    let [proxy, origin] = quiet.each_ref().map(|l| l.local_addr().unwrap());
    let c = through_on(&clock, &[&format!("https://{proxy}"), "direct"]).with_proxy_tls(policy);
    let target = at(origin);
    let mut attempt = Attempt::new(c.connect(&target));
    let [proxy, origin] = quiet;
    let asked = std::cell::RefCell::new(None);
    attempt.waits_after(|| {
        let mut asked = asked.borrow_mut();
        if asked.is_none() {
            *asked = proxy.accept().ok();
        }
        asked.is_some()
    });
    clock.advance(TEN);
    let e = why(attempt.end());
    assert!(matches!(e, Error::Timeout { .. }), "{e:?}");
    let dialled = origin.accept().map(|(_, from)| from);
    assert!(dialled.is_err(), "{dialled:?}");
}
/// The proxy's answer is read after the time is up. The next message, which
/// can hold a password, is not sent.
#[test]
fn an_answer_that_comes_too_late_is_not_followed_up() {
    let clock = HandClock::new();
    let (tx, rest) = mpsc::channel();
    let (go, late) = mpsc::channel::<()>();
    let late = std::sync::Mutex::new(late);
    let asked = Asked::default();
    let greeted = Arc::clone(&asked);
    let addr = serve(move |mut s| {
        s.set_read_timeout(None);
        socks_greeting(&mut s);
        greeted.fetch_add(1, SeqCst);
        late.lock().unwrap().recv().unwrap();
        let answered = s.write_all(&[5, 2]).is_ok();
        let mut rest = Vec::new();
        drop(s.read_to_end(&mut rest));
        tx.send((answered, rest)).unwrap();
    });
    let c = through_on(&clock, &[&format!("socks5h://u:p@{addr}")]);
    let target = Target::new("x", "o.x", 1).unwrap();
    let mut attempt = Attempt::new(c.connect(&target));
    attempt.waits_after(|| asked.load(SeqCst) == 1);
    // Nobody is woken for that. The answer does it.
    clock.slip(Duration::from_secs(60));
    go.send(()).unwrap();
    let e = why(attempt.end());
    assert!(matches!(e, Error::Timeout { .. }), "{e:?}");
    assert_eq!(rest.recv().unwrap(), (true, Vec::new()));
}
/// A settings read hangs without a limit, and every connection that asked for
/// it was given up. Another connector still gets its lookup done.
#[test]
fn a_lookup_that_hangs_leaves_places_for_other_connectors() {
    let (release, hang) = mpsc::channel::<()>();
    let hang = std::sync::Mutex::new(hang);
    let entered = Asked::default();
    let hangs = Arc::clone(&entered);
    let clock = HandClock::new();
    let with = |b: straumr_proxy::ResolverBuilder| {
        let b = b.environment([("", ""); 0]).lookup_timeout(Duration::MAX);
        ProxyConnector::new_with_clock(b.build(), clock.handle()).with_timeout(TEN)
    };
    let hung = with(
        Resolver::builder().settings(straumr_proxy::SettingsSource::reader(move |_| {
            hangs.fetch_add(1, SeqCst);
            hang.lock().unwrap().recv().unwrap();
            Ok(None)
        })),
    );
    let target = Target::new("smtp", "origin.example", 25).unwrap();
    for _ in 0..40 {
        let mut attempt = Attempt::new(hung.connect(&target));
        attempt.waits_after(|| entered.load(SeqCst) > 0 && clock.waits(TEN));
        clock.advance(TEN);
        let e = why(attempt.end());
        assert!(matches!(e, Error::Timeout { .. }), "{e:?}");
    }
    let other =
        with(Resolver::builder().settings(straumr_proxy::SettingsSource::reader(|_| Ok(None))));
    let (tx, found) = mpsc::channel();
    thread::spawn(move || tx.send(block_on(other.check(&target))));
    let found = found.recv_timeout(LIMIT);
    release.send(()).unwrap();
    found.expect("no place for the lookup").unwrap();
}
/// With no limit, or the longest finite one, the peers are still waited for,
/// and a route that fails still gives way to the next.
#[test]
fn a_timeout_can_be_off_or_huge() {
    let origin = greeter();
    let slow = serve(|mut s| {
        head(&mut s);
        thread::sleep(Duration::from_millis(100));
        drop(s.write_all(b"HTTP/1.1 200 OK\r\n\r\nhello\n"));
        drop(s.read(&mut [0]));
    });
    let closed = ClosedPort::new();
    for timeout in [Duration::MAX, Duration::MAX - Duration::from_nanos(1)] {
        let routes = [closed.address(), slow].map(|a| format!("http://{a}"));
        let c = through(&[&routes[0], &routes[1]]).with_timeout(timeout);
        let hello = |s: &mut dyn Read| {
            let mut hello = [0; 6];
            s.read_exact(&mut hello).unwrap();
            assert_eq!(&hello, b"hello\n");
        };
        hello(&mut c.connect_blocking(&at(origin)).unwrap());
        #[cfg(feature = "tokio")]
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                // A connector that has not learned that the first is down.
                let c = through(&[&routes[0], &routes[1]]).with_timeout(timeout);
                let mut s = c.connect_tokio(&at(origin)).await.unwrap();
                let mut hello = [0; 6];
                AsyncReadExt::read_exact(&mut s, &mut hello).await.unwrap();
                assert_eq!(&hello, b"hello\n");
            });
        #[cfg(feature = "http-connector")]
        {
            use straumr_http::{BlockingClient, Config, Request};
            let proxy = serve(|mut s| {
                head(&mut s);
                thread::sleep(Duration::from_millis(100));
                s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
                head(&mut s);
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .unwrap();
            });
            let c = through(&[&routes[0], &format!("http://{proxy}")]).with_timeout(timeout);
            let client = BlockingClient::new(Config {
                connector: Arc::new(straumr_proxy::HttpConnector::new(c)),
                connect_timeout: timeout,
                total_timeout: timeout,
                ..Config::default()
            });
            let request = Request::get("http://example.invalid/").unwrap();
            assert_eq!(client.send(request).unwrap().text().unwrap(), "ok");
        }
    }
}
#[test]
fn bytes_after_the_reply_belong_to_the_tunnel() {
    const REPLY: &[u8] = b"HTTP/1.1 200 OK\r\n\r\nhello\nHTTP/1.1 407 No\r\n\r\n";
    let plain = serve(|mut s| {
        head(&mut s);
        drop(s.write_all(REPLY));
        thread::sleep(Duration::from_millis(200));
    });
    let (server, policy) = identity(&[]);
    let secure = serve(move |s| {
        use straumr_proxy::straumr_tls::{TlsStream, tls::Connection};
        let mut s = TlsStream::new(s, Connection::server(&server)).unwrap();
        head(&mut s);
        // One record, so the session decrypts all of it at once.
        s.write_all(REPLY).unwrap();
        s.close().unwrap();
    });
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
fn half_a_reply_to_a_password_slows_the_next_attempt() {
    let seen = Arc::new(AtomicUsize::new(0));
    let count = std::sync::Arc::<_>::clone(&seen);
    let addr = serve(move |mut s| {
        head(&mut s);
        count.fetch_add(1, SeqCst);
        drop(s.write_all(b"H"));
    });
    let clock = HandClock::new();
    let half = Duration::from_millis(500);
    let c = through_on(&clock, &[&format!("http://u:p@{addr}")]).with_timeout(half);
    let target = Target::new("x", "o.x", 1).unwrap();
    assert!(matches!(why(c.connect_blocking(&target)), Error::Closed));
    let mut attempt = Attempt::new(c.connect(&target));
    // For its turn with the password, and for the end of its own time.
    attempt.waits_after(|| clock.waits(Duration::from_secs(2)) && clock.waits(half));
    clock.advance(half);
    let e = why(attempt.end());
    let login = ConnectStep::Login;
    assert!(
        matches!(e, Error::Timeout { step, .. } if step == login),
        "{e:?}"
    );
    assert_eq!(seen.load(SeqCst), 1);
}
#[test]
fn tls_traffic_without_data_comes_to_an_end() {
    use straumr_proxy::straumr_tls::tls::{Connection, Step};
    let (server, policy) = identity(&[]);
    let addr = serve(move |mut s| {
        let mut conn = Connection::server(&server);
        let mut buf = [0; 16384];
        while !conn.is_handshake_complete() {
            match conn.drive().unwrap() {
                Step::WantWrite => s.write_all(&conn.pop()).unwrap(),
                _ => {
                    let n = s.read(&mut buf).unwrap();
                    conn.feed(&buf[..n]).unwrap();
                }
            }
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
    // Its time does not pass, so nothing but a limit on such traffic ends it.
    let route = format!("https://localhost:{}", addr.port());
    let c = through_on(&HandClock::new(), &[&route]).with_proxy_tls(policy);
    let e = why(c.connect_blocking(&Target::new("x", "o.x", 1).unwrap()));
    let flood = straumr_proxy::straumr_tls::tls::Error::Limit(
        straumr_proxy::straumr_tls::tls::TlsLimit::ConsecutiveKeyUpdates,
    );
    assert!(
        matches!(e.tls(), Some((straumr_proxy::TlsPeer::Proxy, cause)) if *cause == flood),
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
        head(&mut s);
        drop(s.write_all(b"HTTP/1.1 403 No\r\n\r\n"));
    });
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
        e.error(),
        Error::Dial {
            target: DialTarget::Origin,
            step: DialStep::Connect,
            source: DialError::Unreachable(_),
        }
    ));
    let [other] = e.others() else { panic!("{e:?}") };
    let address = Proxy::parse(&first).unwrap().address();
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
    let io = std::io::Error::from(e);
    assert_eq!(io.kind(), std::io::ErrorKind::ConnectionRefused);
    assert!(io.get_ref().unwrap().is::<ConnectError>());

    // A refusal is final, and tells of the one before.
    let c = through(&[&first, &format!("http://{refusing}"), "direct"]);
    let e = c.connect_blocking(&target).unwrap_err();
    assert!(matches!(e.error(), Error::Refused { .. }));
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

/// The same byte is a reason to go on only where it means that the proxy could not
/// get to this address.
#[test]
fn a_socks_code_is_read_by_its_version() {
    for (scheme, greeting, code, reply, tries) in [
        ("socks5", &[5, 0][..], 3, SocksReply::V5(3.into()), 2),
        ("socks5", &[5, 0], 1, SocksReply::V5(1.into()), 1),
        ("socks5", &[5, 0], 91, SocksReply::V5(91.into()), 1),
        ("socks4", &[], 3, SocksReply::V4(3.into()), 1),
        ("socks4", &[], 91, SocksReply::V4(91.into()), 1),
    ] {
        let count = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&count);
        let addr = serve(move |mut s| {
            seen.fetch_add(1, SeqCst);
            let mut buf = [0; 64];
            if !greeting.is_empty() {
                drop(s.read(&mut buf));
                drop(s.write_all(greeting));
            }
            drop(s.read(&mut buf));
            let version = if greeting.is_empty() { 0 } else { 5 };
            drop(s.write_all(&[version, code]));
        });
        // `localhost` has two addresses, one of which SOCKS 4 can take.
        let c = through(&[&format!("{scheme}://{addr}")]);
        let e = why(c.connect_blocking(&Target::new("x", "localhost", 9).unwrap()));
        assert!(matches!(e, Error::Socks(r) if r == reply), "{e:?}");
        assert_eq!(count.load(SeqCst), tries, "{scheme} {code}");
    }
}

/// Whoever is refused is not sent the password again, whatever limit of ours the
/// refusal met.
#[test]
fn a_refusal_counts_whatever_limit_it_meets() {
    let refusal = |length: usize| {
        format!(
            "HTTP/1.1 407 No\r\nProxy-Authenticate: Basic realm=p\r\nContent-Length: {length}\r\n\r\n"
        )
    };
    let all = 1 << 17;
    for (length, total, requests) in [
        // The last request, the last byte, and more to come than is read.
        (0, all, 1),
        (0, refusal(0).len(), 6),
        (all + 1, all, 6),
    ] {
        let count = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&count);
        let reply = refusal(length);
        let addr = serve(move |mut s| {
            head(&mut s);
            seen.fetch_add(1, SeqCst);
            drop(s.write_all(reply.as_bytes()));
        });
        let limits = straumr_proxy::Limits::new(1024, total, requests).unwrap();
        let c = through(&[&format!("http://u:p@{addr}")]).with_limits(limits);
        for remembered in [false, true] {
            let e = why(c.connect_blocking(&Target::new("x", "o.x", 1).unwrap()));
            let expected = matches!(
                e,
                Error::AuthenticationRejected { remembered: r } if r == remembered
            );
            assert!(expected, "{length} {e:?}");
        }
        assert_eq!(count.load(SeqCst), 1);
    }
}

/// The first message of NTLM is the same for everybody, so nothing that a proxy
/// says to it is about the password.
#[test]
fn a_login_is_judged_only_by_answers_to_a_proof() {
    use straumr_proxy::{LoginPolicy, Ntlm};
    let count = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&count);
    let addr = serve(move |mut s| {
        seen.fetch_add(1, SeqCst);
        while !head(&mut s).is_empty() {
            drop(s.write_all(
                b"HTTP/1.1 407 No\r\nProxy-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n",
            ));
        }
    });
    let ntlm = Ntlm::new(LoginPolicy::new(["127.0.0.1"]).unwrap());
    let c = through(&[&format!("http://u:p@{addr}")]).with_login(Arc::new(ntlm));
    for _ in 0..2 {
        let e = why(c.connect_blocking(&Target::new("x", "o.x", 1).unwrap()));
        let fresh = matches!(e, Error::AuthenticationRejected { remembered: false });
        assert!(fresh, "{e:?}");
    }
    assert_eq!(count.load(SeqCst), 2);
}

/// A provider that runs out of answers before it has proved anything leaves the
/// credentials unjudged as well.
#[test]
fn an_exchange_without_an_answer_refuses_only_what_was_sent() {
    use straumr_proxy::{Exchange, LoginError, LoginProvider, LoginScheme, LoginToken, Proof};
    #[derive(Clone, Copy)]
    struct Mute(Proof);
    impl LoginProvider for Mute {
        fn wants(&self, _: &Proxy) -> bool {
            true
        }
        fn uses_credentials(&self, _: &Proxy) -> bool {
            true
        }
        fn start(&self, _: LoginScheme, _: &Proxy) -> Result<Box<dyn Exchange>, LoginError> {
            Ok(Box::new(*self))
        }
    }
    impl Exchange for Mute {
        fn step(&mut self, token: Option<&[u8]>) -> Result<Option<LoginToken>, LoginError> {
            Ok(token.is_none().then(|| b"token".to_vec().into()))
        }
        fn proof(&self) -> Proof {
            self.0
        }
    }
    let addr = serve(|mut s| {
        for challenge in ["NTLM", "NTLM dG9rZW4="] {
            head(&mut s);
            let reply = format!(
                "HTTP/1.1 407 No\r\nProxy-Authenticate: {challenge}\r\nContent-Length: 0\r\n\r\n"
            );
            drop(s.write_all(reply.as_bytes()));
        }
    });
    for (proof, kept) in [(Proof::None, false), (Proof::Partial, true)] {
        let c = through(&[&format!("http://u:p@{addr}")]).with_login(Arc::new(Mute(proof)));
        for again in [false, true] {
            let e = why(c.connect_blocking(&Target::new("x", "o.x", 1).unwrap()));
            let expected = again && kept;
            assert!(
                matches!(e, Error::AuthenticationRejected { remembered } if remembered == expected),
                "{proof:?} {e:?}"
            );
        }
    }
}

/// Somebody else's login neither waits for the password's turn nor suffers from its
/// refusal. If the proxy wants the password after all, both hold.
#[test]
fn a_login_as_somebody_else_leaves_the_password_alone() {
    use straumr_proxy::{Exchange, LoginError, LoginProvider, LoginScheme, LoginToken, Proof};
    struct Other;
    impl LoginProvider for Other {
        fn wants(&self, _: &Proxy) -> bool {
            true
        }
        fn uses_credentials(&self, _: &Proxy) -> bool {
            false
        }
        fn start(&self, _: LoginScheme, _: &Proxy) -> Result<Box<dyn Exchange>, LoginError> {
            Ok(Box::new(Self))
        }
    }
    impl Exchange for Other {
        fn step(&mut self, _: Option<&[u8]>) -> Result<Option<LoginToken>, LoginError> {
            Ok(Some(b"token".to_vec().into()))
        }
        fn proof(&self) -> Proof {
            Proof::Complete
        }
    }
    // Takes any token, and no password.
    let negotiates = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let offers = Arc::clone(&negotiates);
    let heads = Log::default();
    let log = Arc::clone(&heads);
    let addr = serve(move |mut s| {
        loop {
            let request = head(&mut s);
            if request.is_empty() {
                return;
            }
            let text = String::from_utf8_lossy(&request).into_owned();
            log.lock().unwrap().push(request);
            let reply = if text.contains("Negotiate dG9rZW4=") {
                "HTTP/1.1 200 OK\r\n\r\n".to_owned()
            } else {
                let scheme = if offers.load(SeqCst) {
                    "Negotiate"
                } else {
                    "Basic realm=p"
                };
                format!(
                    "HTTP/1.1 407 No\r\nProxy-Authenticate: {scheme}\r\nContent-Length: 0\r\n\r\n"
                )
            };
            drop(s.write_all(reply.as_bytes()));
        }
    });
    let target = Target::new("x", "o.x", 1).unwrap();
    let plain = through(&[&format!("http://u:p@{addr}")]);
    let other = plain.clone().with_login(Arc::new(Other));
    negotiates.store(false, SeqCst);
    assert!(matches!(
        why(plain.connect_blocking(&target)),
        Error::AuthenticationRejected { remembered: false }
    ));
    negotiates.store(true, SeqCst);
    block_on(other.check(&target)).unwrap();
    assert!(block_on(plain.check(&target)).is_err());
    drop(other.connect_blocking(&target).unwrap());
    negotiates.store(false, SeqCst);
    heads.lock().unwrap().clear();
    for c in [&other, &plain] {
        assert!(matches!(
            why(c.connect_blocking(&target)),
            Error::AuthenticationRejected { remembered: true }
        ));
    }
    let heads = heads.lock().unwrap();
    assert!(
        heads
            .iter()
            .all(|h| !String::from_utf8_lossy(h).contains("Basic"))
    );
}

/// A proxy that asks for Digest is not sent Basic again, also if the login could
/// not go on.
#[test]
fn a_challenge_is_kept_when_the_login_ends_behind_it() {
    const CHALLENGE: &[u8] = b"HTTP/1.1 407 No\r\nProxy-Authenticate: Digest realm=r, nonce=n, qop=auth\r\nContent-Length: 0\r\n\r\n";
    let heads = Log::default();
    let log = Arc::clone(&heads);
    let addr = serve(move |mut s| {
        log.lock().unwrap().push(head(&mut s));
        drop(s.write_all(CHALLENGE));
    });
    // The last byte of the head is the last that is read.
    let limits = straumr_proxy::Limits::new(1024, CHALLENGE.len(), 6).unwrap();
    let c = through(&[&format!("http://u:p@{addr}")]).with_limits(limits);
    let target = Target::new("x", "o.x", 1).unwrap();
    assert!(matches!(
        why(c.connect_blocking(&target)),
        Error::Protocol(_)
    ));
    drop(c.connect_blocking(&target));
    let heads = heads.lock().unwrap();
    let sent: Vec<_> = heads.iter().map(|h| String::from_utf8_lossy(h)).collect();
    assert!(sent[0].contains("Proxy-Authorization: Basic "));
    assert!(sent[1].contains("Proxy-Authorization: Digest "));
}

/// A connection that begins without a login, since a provider wants the proxy, knows
/// what became of the Digest nonces before. A proxy that calls every nonce stale has
/// the password twice, however many connections that takes, and is never sent Basic.
#[test]
fn a_provider_does_not_make_the_nonces_forgotten() {
    use straumr_proxy::{Exchange, LoginError, LoginProvider, LoginScheme};
    struct Idle {
        own: bool,
    }
    impl LoginProvider for Idle {
        fn wants(&self, _: &Proxy) -> bool {
            true
        }
        fn uses_credentials(&self, _: &Proxy) -> bool {
            self.own
        }
        fn start(&self, _: LoginScheme, _: &Proxy) -> Result<Box<dyn Exchange>, LoginError> {
            panic!("the proxy offers no scheme of a provider's");
        }
    }
    for own in [false, true] {
        let heads = Log::default();
        let log = Arc::clone(&heads);
        let basic = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let only_basic = Arc::clone(&basic);
        let addr = serve(move |mut s| {
            loop {
                let request = head(&mut s);
                if request.is_empty() {
                    return;
                }
                let count = {
                    let mut log = log.lock().unwrap();
                    log.push(request);
                    log.len()
                };
                let challenge = if only_basic.load(SeqCst) {
                    "Basic realm=r".to_owned()
                } else {
                    format!("Digest realm=r, nonce=n{count}, qop=auth, stale=true")
                };
                let reply = format!(
                    "HTTP/1.1 407 No\r\nProxy-Authenticate: {challenge}\r\nContent-Length: 0\r\n\r\n"
                );
                drop(s.write_all(reply.as_bytes()));
            }
        });
        // One request without a login and one with.
        let limits = straumr_proxy::Limits::new(1024, 1 << 17, 2).unwrap();
        let c = through(&[&format!("http://u:p@{addr}")])
            .with_limits(limits)
            .with_login_backoff(Duration::ZERO)
            .with_login(Arc::new(Idle { own }));
        let target = Target::new("x", "o.x", 1).unwrap();
        let with = |scheme: &str| {
            let scheme = format!("Proxy-Authorization: {scheme} ");
            let heads = heads.lock().unwrap();
            let has = |h: &&Vec<u8>| String::from_utf8_lossy(h).contains(&scheme);
            heads.iter().filter(has).count()
        };
        assert!(matches!(
            why(c.connect_blocking(&target)),
            Error::Protocol(_)
        ));
        // It is known to want Digest.
        basic.store(true, SeqCst);
        assert!(matches!(
            why(c.connect_blocking(&target)),
            Error::AuthenticationRequired
        ));
        basic.store(false, SeqCst);
        for remembered in [false, true] {
            let e = why(c.connect_blocking(&target));
            let expected = matches!(
                e,
                Error::AuthenticationRejected { remembered: r } if r == remembered
            );
            assert!(expected, "{own} {e:?}");
        }
        assert_eq!((with("Digest"), with("Basic")), (2, 0), "{own}");
    }

    // The challenge is known as well if the login gets no turn behind it. Whoever
    // has the same login without a provider begins with Digest.
    let heads = Log::default();
    let log = Arc::clone(&heads);
    let addr = serve(move |mut s| {
        log.lock().unwrap().push(head(&mut s));
        drop(s.write_all(b"HTTP/1.1 407 No\r\nProxy-Authenticate: Digest realm=r, nonce=n, qop=auth\r\nContent-Length: 0\r\n\r\n"));
    });
    let limits = straumr_proxy::Limits::new(1024, 1 << 17, 1).unwrap();
    let plain = through(&[&format!("http://u:p@{addr}")]).with_limits(limits);
    let provided = plain.clone().with_login(Arc::new(Idle { own: false }));
    let target = Target::new("x", "o.x", 1).unwrap();
    for c in [&provided, &plain] {
        drop(c.connect_blocking(&target).unwrap_err());
    }
    let heads = heads.lock().unwrap();
    let sent: Vec<_> = heads.iter().map(|h| String::from_utf8_lossy(h)).collect();
    assert!(!sent[0].contains("Proxy-Authorization"));
    assert!(sent[1].contains("Proxy-Authorization: Digest "));
}

/// What a provider says of its own login is remembered only for the credentials
/// that it was made with, and only a denial is.
#[test]
fn a_provider_that_fails_here_is_not_a_proxy_that_refuses() {
    use straumr_proxy::{Exchange, LoginError, LoginProvider, LoginScheme, LoginToken, Proof};
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Fails {
        Start,
        First,
        Later,
        /// It has given its token, and the proxy asks again.
        Done,
    }
    #[derive(Clone)]
    struct Local {
        at: Fails,
        denied: bool,
        own: bool,
        asked: Arc<AtomicUsize>,
    }
    impl Local {
        fn failure(&self) -> LoginError {
            if self.denied {
                LoginError::denied("the controller says no")
            } else {
                LoginError::other("no controller")
            }
        }
    }
    impl LoginProvider for Local {
        fn wants(&self, _: &Proxy) -> bool {
            true
        }
        fn uses_credentials(&self, _: &Proxy) -> bool {
            self.own
        }
        fn start(&self, _: LoginScheme, _: &Proxy) -> Result<Box<dyn Exchange>, LoginError> {
            self.asked.fetch_add(1, SeqCst);
            if self.at == Fails::Start {
                return Err(self.failure());
            }
            Ok(Box::new(self.clone()))
        }
    }
    impl Exchange for Local {
        fn step(&mut self, token: Option<&[u8]>) -> Result<Option<LoginToken>, LoginError> {
            if self.at == Fails::First || token.is_some() {
                return Err(self.failure());
            }
            Ok(Some(b"token".to_vec().into()))
        }
        fn proof(&self) -> Proof {
            if self.at == Fails::Done {
                Proof::Complete
            } else {
                Proof::Partial
            }
        }
    }
    let addr = serve(|mut s| {
        for challenge in ["NTLM", "NTLM dG9rZW4="] {
            if head(&mut s).is_empty() {
                return;
            }
            let reply = format!(
                "HTTP/1.1 407 No\r\nProxy-Authenticate: {challenge}\r\nContent-Length: 0\r\n\r\n"
            );
            drop(s.write_all(reply.as_bytes()));
        }
    });
    let target = Target::new("x", "o.x", 1).unwrap();
    for at in [Fails::Start, Fails::First, Fails::Later, Fails::Done] {
        for denied in [false, true] {
            for own in [false, true] {
                let asked = Arc::new(AtomicUsize::new(0));
                let provider = Local {
                    at,
                    denied,
                    own,
                    asked: Arc::clone(&asked),
                };
                let c = through(&[&format!("http://u:p@{addr}")]).with_login(Arc::new(provider));
                let fresh = |e: &Error| match e {
                    Error::AuthenticationRejected { remembered: false } => at == Fails::Done,
                    Error::LoginDenied(_) => denied && at != Fails::Done,
                    Error::LoginProvider(_) => !denied && at != Fails::Done,
                    _ => false,
                };
                let e = why(c.connect_blocking(&target));
                assert!(fresh(&e), "{at:?} {denied} {e:?}");
                let e = why(c.connect_blocking(&target));
                let kept = own && (denied || at == Fails::Done);
                let remembered = matches!(e, Error::AuthenticationRejected { remembered: true });
                assert_eq!(remembered, kept, "{at:?} {denied} {own} {e:?}");
                assert!(remembered || fresh(&e));
                assert_eq!(asked.load(SeqCst), if kept { 1 } else { 2 });
            }
        }
    }
}

/// The rest of a challenge is the proxy's to send, whatever was prepared meanwhile.
#[test]
fn the_step_goes_back_to_the_proxy_after_a_login() {
    use straumr_proxy::straumr_crypto::rng::{EntropySource, OsRng, RngError};
    /// Digest asks for some when the login is prepared.
    struct Prepared(Asked);
    impl EntropySource for Prepared {
        fn try_fill(&self, dest: &mut [u8]) -> Result<(), RngError> {
            self.0.fetch_add(1, SeqCst);
            OsRng.try_fill(dest)
        }
    }
    let (challenge, _) = silent_after(|s| {
        whole_head(s);
        s.write_all(b"HTTP/1.1 407 No\r\nProxy-Authenticate: Digest realm=r, nonce=n, qop=auth\r\nContent-Length: 1\r\n\r\n")
            .unwrap();
    });
    let clock = HandClock::new();
    let prepared = Asked::default();
    let c = through_on(&clock, &[&format!("http://u:p@{challenge}")])
        .with_entropy(Arc::new(Prepared(Arc::clone(&prepared))));
    let target = Target::new("x", "o.x", 1).unwrap();
    let mut attempt = Attempt::new(c.connect(&target));
    attempt.waits_after(|| prepared.load(SeqCst) > 0);
    clock.advance(TEN);
    let e = why(attempt.end());
    let handshake = ConnectStep::Handshake;
    assert!(
        matches!(e, Error::Timeout { step, .. } if step == handshake),
        "{e:?}"
    );
}

#[test]
fn provider_selection_and_password_admission_use_one_decision() {
    use straumr_proxy::{Exchange, LoginError, LoginProvider, LoginScheme};

    // A policy update becomes visible on the next lookup.
    struct Changing(AtomicBool);
    impl LoginProvider for Changing {
        fn wants(&self, _: &Proxy) -> bool {
            self.0.swap(true, SeqCst)
        }
        fn uses_credentials(&self, _: &Proxy) -> bool {
            false
        }
        fn start(&self, _: LoginScheme, _: &Proxy) -> Result<Box<dyn Exchange>, LoginError> {
            panic!("no provider scheme offered");
        }
    }
    let addr = serve(|mut s| {
        drop(head(&mut s));
        drop(s.write_all(
            b"HTTP/1.1 407 No\r\nProxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n",
        ));
    });
    let target = Target::new("x", "o.x", 1).unwrap();
    let plain = through(&[&format!("http://u:p@{addr}")]);
    let changing = plain
        .clone()
        .with_login(Arc::new(Changing(AtomicBool::new(false))));
    assert!(matches!(
        why(changing.connect_blocking(&target)),
        Error::AuthenticationRejected { remembered: false }
    ));
    assert!(matches!(
        why(block_on(plain.check(&target))),
        Error::AuthenticationRejected { remembered: true }
    ));
}

/// A SOCKS proxy that asks for no password has none to judge. A connection whose origin
/// is slow keeps nobody else waiting.
#[test]
fn a_proxy_that_wants_no_password_keeps_nobody_waiting() {
    let asked = Asked::default();
    let count = Arc::clone(&asked);
    let addr = serve(move |mut s| {
        socks_greeting(&mut s);
        s.write_all(&[5, 0]).unwrap();
        // The request for an IPv4 address.
        s.read_exact(&mut [0; 10]).unwrap();
        if count.fetch_add(1, SeqCst) == 0 {
            drop(std::io::copy(&mut s, &mut std::io::sink()));
        } else {
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        }
    });
    let c = through(&[&format!("socks5://u:p@{addr}")]);
    let target = Target::new("x", "192.0.2.1", 1).unwrap();
    let mut slow = Attempt::new(c.connect(&target));
    slow.waits_after(|| asked.load(SeqCst) == 1);
    drop(c.connect_blocking(&target).unwrap());
    assert_eq!(asked.load(SeqCst), 2);
}

#[test]
fn a_late_read_does_not_start_more_reads_to_finish_a_head() {
    let clock = HandClock::new();
    let (go, wait) = mpsc::channel();
    let wait = std::sync::Mutex::new(wait);
    let asked = Asked::default();
    let ready = Arc::clone(&asked);
    let addr = serve(move |mut s| {
        whole_head(&mut s);
        ready.fetch_add(1, SeqCst);
        wait.lock().unwrap().recv().unwrap();
        // The outstanding read takes only the first four bytes.
        s.write_all(b"HTTP/1.1 403 Refused\r\n\r\n").unwrap();
    });
    let c = through_on(&clock, &[&format!("http://{addr}")]);
    let target = Target::new("x", "o.x", 1).unwrap();
    let mut attempt = Attempt::new(c.connect(&target));
    attempt.waits_after(|| asked.load(SeqCst) == 1);
    clock.slip(TEN);
    go.send(()).unwrap();
    let failure = why(attempt.end());
    assert!(
        matches!(
            failure,
            Error::Timeout {
                step: ConnectStep::Handshake,
                ..
            }
        ),
        "{failure:?}"
    );
}
