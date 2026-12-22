//! Tunnels through real proxies, and proxies that misbehave.
#![allow(clippy::disallowed_methods, reason = "tests measure elapsed real time")]
mod support;
use futures_lite::{AsyncReadExt, AsyncWriteExt, future::block_on};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    thread,
    time::{Duration, Instant},
};
use straumr_proxy::{
    DialError, DialTarget, Error, Proxy, ProxyConnector, ProxyTlsFault, Resolver, Route, Target,
    TlsPolicy,
};
use straumr_test_support::ClosedPort;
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
fn through_on(clock: Arc<Ahead>, routes: &[&str]) -> ProxyConnector {
    ProxyConnector::new_with_clock(resolver(routes), clock).with_timeout(TEN)
}
fn at(addr: SocketAddr) -> Target {
    Target::new("smtp", "localhost", addr.port()).unwrap()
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
            with("").connect_blocking(&at(origin)),
            Err(Error::AuthenticationRequired)
        ));
        let wrong = with("u:wrong@");
        block_on(wrong.check(&at(origin))).unwrap();
        log.lock().unwrap().clear();
        // Together or in turn, a wrong password is sent once.
        thread::scope(|s| {
            for _ in 0..6 {
                s.spawn(|| {
                    assert!(matches!(
                        wrong.connect_blocking(&at(origin)),
                        Err(Error::AuthenticationRejected)
                    ));
                });
            }
        });
        assert_eq!(log.lock().unwrap().len(), 1);
        assert!(matches!(
            block_on(wrong.check(&at(origin))),
            Err(Error::AuthenticationRejected)
        ));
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
        let e = c.connect_blocking(&at(origin)).unwrap_err();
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
    let any = TlsPolicy::dangerously_accept_invalid_certificates();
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
        let e = c.connect_blocking(&at(origin)).unwrap_err();
        assert!(matches!(e, Error::ProxyTlsSetup(_)), "{e:?}");
        let e = block_on(c.connect(&at(origin))).unwrap_err();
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

/// Linux takes a keepalive idle time of 1 to 32767 whole seconds. One outside
/// that is a setting that cannot be used: nobody is dialled, neither the
/// proxy nor the origin behind its back, however often it is asked.
#[cfg(target_os = "linux")]
#[test]
fn a_socket_option_that_fails_never_falls_through() {
    // Never accepted from: a dial would sit in the backlog.
    let quiet = || {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        (listener, addr)
    };
    let local = |e: &Error| {
        matches!(
            e,
            Error::Dial {
                target: DialTarget::Proxy,
                source: DialError::Local(_),
            }
        )
    };
    for idle in [
        Duration::from_millis(500),
        Duration::from_secs(32_768),
        // Only the maximum itself is off.
        Duration::MAX - Duration::from_nanos(1),
    ] {
        for scheme in ["http", "socks5"] {
            let ((proxy, proxy_addr), (origin, origin_addr)) = (quiet(), quiet());
            let c = through(&[&format!("{scheme}://{proxy_addr}"), "direct"])
                .with_keepalive(Some(idle))
                .with_timeout(Duration::from_secs(2));
            for _ in 0..2 {
                let e = c.connect_blocking(&at(origin_addr)).unwrap_err();
                assert!(local(&e), "{e:?}");
                let e = block_on(c.connect(&at(origin_addr))).unwrap_err();
                assert!(local(&e), "{e:?}");
            }
            for (who, listener) in [("origin", origin), ("proxy", proxy)] {
                let dialled = listener.accept().map(|(_, from)| from);
                assert_eq!(
                    dialled.as_ref().map_err(std::io::Error::kind).unwrap_err(),
                    std::io::ErrorKind::WouldBlock,
                    "{who} was dialled with a keepalive of {idle:?}"
                );
            }
        }
    }
}

/// The deadline is judged by what it interrupted. A verifier still checking
/// the proxy's certificate is work on this side, after the proxy answered:
/// final. A proxy that accepted and then said nothing never answered: the
/// direct route is still tried, in the time left.
#[test]
fn a_deadline_is_judged_by_what_it_interrupted() {
    use straumr_proxy::straumr_tls::tls::{
        CertificateVerifier, Config, PeerCertificates, VerifierError,
    };
    struct Slow;
    impl CertificateVerifier for Slow {
        fn verify(&self, _: &PeerCertificates<'_>) -> Result<(), VerifierError> {
            thread::sleep(Duration::from_secs(3));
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
    let slow = TlsPolicy::custom(|name, offer| {
        Config::builder()
            .os_rng()
            .server_name(name)
            .alpn(offer.iter().map(|p| p.to_vec()).collect())
            .platform_verifier(Arc::new(Slow))
            .build()
            .map_err(std::io::Error::other)
    });
    let route = format!("https://localhost:{}", secure.port());
    let c = through(&[&route, "direct"])
        .with_proxy_tls(slow)
        .with_timeout(Duration::from_millis(600));
    let e = c.connect_blocking(&at(origin)).unwrap_err();
    assert!(matches!(e, Error::Timeout), "{e:?}");

    let silent = serve(|_s| thread::sleep(LIMIT));
    let (_, policy) = identity(&[]);
    let c = through(&[&format!("https://{silent}"), "direct"])
        .with_proxy_tls(policy)
        .with_timeout(Duration::from_secs(2));
    talk(&mut c.connect_blocking(&at(origin)).unwrap());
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
        block_on(connector.connect(&target)),
        Err(Error::AuthenticationRejected)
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
        Err(Error::AuthenticationRejected)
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
        through(&[&down]).connect_blocking(&at(origin)),
        Err(Error::Dial {
            target: DialTarget::Proxy,
            source: DialError::Unreachable(_),
        })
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
    // localhost has one address on some machines, so ask for a name that
    // always has several only through the first refusal.
    let origin = greeter();
    let tries = Arc::new(AtomicUsize::new(0));
    let seen = std::sync::Arc::<_>::clone(&tries);
    let addr = serve(move |mut s| {
        let mut buf = [0; 64];
        drop(s.read(&mut buf));
        drop(s.write_all(&[5, 2]));
        drop(s.read(&mut buf));
        drop(s.write_all(&[1, 0]));
        drop(s.read(&mut buf));
        if seen.fetch_add(1, SeqCst) == 0 {
            drop(s.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]));
        }
        // The second connection goes silent.
        thread::sleep(Duration::from_secs(3));
    });
    let c = through(&[&format!("socks5://u:p@{addr}"), "direct"])
        .with_timeout(Duration::from_millis(1500));
    let e = c.connect_blocking(&at(origin)).unwrap_err();
    // The refusal survives the silence, and direct is never tried.
    assert!(matches!(e, Error::Socks(4)), "{e:?}");
}
#[test]
fn timeouts() {
    let origin = greeter();
    let slow = serve(|mut s| {
        head(&mut s);
        // Never silent for long, so a limit on each read would not end it.
        for b in b"HTTP/1.1 200 OK\r\nX: ".iter().chain(&[b'x'; 500]) {
            if s.write_all(&[*b]).is_err() {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
    });
    let silent = serve(|_s| thread::sleep(LIMIT));
    // Roots of the test's own, so no host trust store (Windows has no root
    // bundle file) decides the outcome before the proxy is reached.
    let (_, policy) = identity(&[]);
    for route in [
        format!("http://{slow}"),
        format!("http://{silent}"),
        format!("socks5h://{silent}"),
        format!("https://{silent}"),
    ] {
        let start = Instant::now();
        let c = through(&[&route])
            .with_proxy_tls(policy.clone())
            .with_timeout(Duration::from_millis(400));
        let e = c.connect_blocking(&at(origin)).unwrap_err();
        assert!(matches!(e, Error::Timeout), "{route} {e:?}");
        assert!(start.elapsed() < Duration::from_secs(4));
    }
    // A silent proxy leaves time for the next route.
    let c = through(&[&format!("http://{silent}"), "direct"]).with_timeout(Duration::from_secs(2));
    talk(&mut c.connect_blocking(&at(origin)).unwrap());
}
/// The system's clock, moved ahead by hand, as for an executor held up.
struct Ahead(std::sync::Mutex<Duration>);
impl Ahead {
    fn new() -> Arc<Self> {
        Arc::new(Self(std::sync::Mutex::default()))
    }
    fn jump(&self, by: Duration) {
        *self.0.lock().unwrap() += by;
    }
}
impl straumr_http::Clock for Ahead {
    fn now(&self) -> Instant {
        Instant::now() + *self.0.lock().unwrap()
    }
    fn sleep_until(&self, end: Instant) -> straumr_http::Sleep {
        if self.now() >= end {
            return Box::pin(std::future::ready(()));
        }
        let real = end - *self.0.lock().unwrap();
        straumr_http::SystemClock.sleep_until(real)
    }
}
/// The time ran out during the first route. The second is not dialled with
/// none left, and not taken to be down for it.
#[test]
fn a_route_without_time_is_neither_dialled_nor_blamed() {
    let origin = greeter();
    let clock = Ahead::new();
    let jump = Arc::clone(&clock);
    let first = serve(move |mut s| {
        head(&mut s);
        jump.jump(Duration::from_secs(60));
        drop(s);
    });
    let second = TcpListener::bind("127.0.0.1:0").unwrap();
    second.set_nonblocking(true).unwrap();
    let second_addr = second.local_addr().unwrap();
    let (third, log) = proxy(Rules::default());
    let routes = [first, second_addr, third].map(|a| format!("http://{a}"));
    let c = through_on(clock, &[&routes[0], &routes[1], &routes[2]]);
    let e = c.connect_blocking(&at(origin)).unwrap_err();
    assert!(matches!(e, Error::Timeout), "{e:?}");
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
        CertificateVerifier, Config, PeerCertificates, VerifierError,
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
    let clock = Ahead::new();
    let jump = Arc::clone(&clock);
    let late = std::sync::Once::new();
    let policy = TlsPolicy::custom(move |name, offer| {
        late.call_once(|| jump.jump(Duration::from_secs(60)));
        Config::builder()
            .os_rng()
            .server_name(name)
            .alpn(offer.iter().map(|p| p.to_vec()).collect())
            .platform_verifier(Arc::new(Any))
            .build()
            .map_err(std::io::Error::other)
    });
    let first = format!("https://localhost:{}", first.port());
    let c = through_on(clock, &[&first, &format!("http://{second}")]).with_proxy_tls(policy);
    let e = c.connect_blocking(&at(origin)).unwrap_err();
    assert!(matches!(e, Error::Timeout), "{e:?}");
    talk(&mut c.connect_blocking(&at(origin)).unwrap());
    assert!(passed_over.lock().unwrap().is_empty());
    assert!(seen.lock().unwrap().iter().any(|l| !l.is_empty()));
}
/// The same with time left for the direct route: the share of the proxy ran
/// out on this side, which is final. Nobody is dialled.
#[test]
fn a_share_spent_before_the_dial_dials_nobody() {
    let clock = Ahead::new();
    let jump = Arc::clone(&clock);
    let policy = TlsPolicy::custom(move |name, _| {
        jump.jump(Duration::from_secs(6));
        straumr_proxy::straumr_tls::tls::Config::builder()
            .os_rng()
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
    let c = through_on(clock, &[&format!("https://{proxy}"), "direct"]).with_proxy_tls(policy);
    let e = c.connect_blocking(&at(origin)).unwrap_err();
    assert!(matches!(e, Error::Timeout), "{e:?}");
    for listener in quiet {
        let dialled = listener.accept().map(|(_, from)| from);
        assert!(dialled.is_err(), "{dialled:?}");
    }
}
/// The proxy's answer is read after the time is up. The next message, which
/// can hold a password, is not sent.
#[test]
fn an_answer_that_comes_too_late_is_not_followed_up() {
    let clock = Ahead::new();
    let jump = Arc::clone(&clock);
    let (tx, rest) = std::sync::mpsc::channel();
    let addr = serve(move |mut s| {
        let mut greeting = [0; 2];
        s.read_exact(&mut greeting).unwrap();
        s.read_exact(&mut vec![0; greeting[1].into()]).unwrap();
        jump.jump(Duration::from_secs(60));
        s.write_all(&[5, 2]).unwrap();
        let mut rest = Vec::new();
        drop(s.read_to_end(&mut rest));
        tx.send(rest).unwrap();
    });
    let c = through_on(clock, &[&format!("socks5h://u:p@{addr}")]);
    let target = Target::new("x", "o.x", 1).unwrap();
    let e = c.connect_blocking(&target).unwrap_err();
    assert!(matches!(e, Error::Timeout), "{e:?}");
    assert_eq!(rest.recv().unwrap(), b"");
}
/// A settings read hangs without a limit, and every connection that asked for
/// it was given up. Another connector still gets its lookup done.
#[test]
fn a_lookup_that_hangs_leaves_places_for_other_connectors() {
    let (release, hang) = std::sync::mpsc::channel::<()>();
    let hang = std::sync::Mutex::new(hang);
    let with = |b: straumr_proxy::ResolverBuilder| {
        let b = b.environment([("", ""); 0]).pac_timeout(Duration::MAX);
        ProxyConnector::new(b.build()).with_timeout(Duration::from_millis(20))
    };
    let hung = with(Resolver::builder().settings_reader(move |_| {
        hang.lock().unwrap().recv().unwrap();
        Ok(None)
    }));
    let target = Target::new("smtp", "origin.example", 25).unwrap();
    for _ in 0..40 {
        let e = hung.connect_blocking(&target).unwrap_err();
        assert!(matches!(e, Error::Timeout), "{e:?}");
    }
    let other = with(Resolver::builder().settings_reader(|_| Ok(None)));
    let (tx, found) = std::sync::mpsc::channel();
    thread::spawn(move || tx.send(block_on(other.check(&target))));
    let found = found.recv_timeout(Duration::from_secs(5));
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
        let mut s = TlsStream::new(s, Connection::server(&server).unwrap()).unwrap();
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
        let e = c.connect_blocking(&at(origin)).unwrap_err();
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
    let c = through(&[&format!("http://u:p@{addr}")]).with_timeout(Duration::from_millis(500));
    let target = Target::new("x", "o.x", 1).unwrap();
    assert!(matches!(c.connect_blocking(&target), Err(Error::Closed)));
    assert!(matches!(c.connect_blocking(&target), Err(Error::Timeout)));
    assert_eq!(seen.load(SeqCst), 1);
}
#[test]
fn tls_traffic_without_data_comes_to_an_end() {
    use straumr_proxy::straumr_tls::tls::{Connection, Step};
    let (server, policy) = identity(&[]);
    let addr = serve(move |mut s| {
        let mut conn = Connection::server(&server).unwrap();
        let mut buf = [0; 16384];
        while !conn.is_handshake_complete() {
            match conn.drive().unwrap() {
                Step::WantWrite => s.write_all(&conn.pop().unwrap()).unwrap(),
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
                out.extend(conn.pop().unwrap());
            }
            if s.write_all(&out).is_err() {
                return;
            }
        }
    });
    let start = Instant::now();
    let c = through(&[&format!("https://localhost:{}", addr.port())]).with_proxy_tls(policy);
    assert!(
        c.connect_blocking(&Target::new("x", "o.x", 1).unwrap())
            .is_err()
    );
    assert!(start.elapsed() < Duration::from_secs(12));
}
#[test]
#[ignore = "reads the host desktop proxy settings"]
fn this_machine_can_be_read() {
    let clock = Arc::new(straumr_proxy::SystemClock);
    let end = straumr_proxy::Cutoff::after(clock, Duration::from_secs(5));
    straumr_proxy::SystemSettings::read(&end).unwrap();
}
