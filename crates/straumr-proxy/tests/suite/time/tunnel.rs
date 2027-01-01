use crate::tunnel::*;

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
    let origin = origin.address();
    let (server, _) = identity(&[]);
    let (secure, _) = proxy(Rules {
        tls: Some(server),
        ..Rules::default()
    });
    let asked = Asked::default();
    let (let_go, held) = mpsc::channel();
    let slow = Arc::new(Slow(Arc::clone(&asked), std::sync::Mutex::new(held)));
    let slow = TlsPolicy::custom(move |_, offer| {
        ClientConfig::builder(
            ClientPolicy::public(),
            Trust::platform_verifier(Arc::<Slow>::clone(&slow)),
        )
        .alpn_offer(offer.clone())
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
    clock.advance(CONNECT_TIME / 2);
    attempt.waits();
    clock.advance(CONNECT_TIME / 2);
    let e = why(attempt.end());
    drop(let_go);
    let whole = matches!(
        e,
        Error::Timeout {
            limit: straumr_proxy::TimeLimit::Connector,
            ..
        }
    );
    assert!(whole, "{e:?}");

    let (silent, asked) = silent_after(client_hello);
    let silent = silent.address();
    let (_, policy) = identity(&[]);
    let c = through_on(&clock, &[&format!("https://{silent}"), "direct"]).with_proxy_tls(policy);
    let mut attempt = Attempt::new(c.connect(&target));
    attempt.waits_after(|| asked.load(SeqCst) == 1);
    clock.advance(CONNECT_TIME / 2);
    block_on(talk_async(&mut attempt.end().unwrap()));
}

/// The time passes when the connector waits for the proxy, and no sooner, so how
/// fast this machine is does not matter.
#[test]
fn timeouts() {
    let origin = greeter();
    let origin = origin.address();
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
                limit: TimeLimit::Connector,..
            } if step == expected
        );
        assert!(expected, "{e:?}");
    };
    type Hear = fn(&mut Peer);
    for (scheme, hear, expected) in [
        ("http", whole_head as Hear, RouteStep::Handshake),
        ("socks5h", socks_greeting, RouteStep::Handshake),
        ("https", client_hello, RouteStep::ProxyTls),
    ] {
        let (silent, asked) = silent_after(hear);
        let silent = silent.address();
        let c =
            through_on(&clock, &[&format!("{scheme}://{silent}")]).with_proxy_tls(policy.clone());
        let mut attempt = Attempt::new(c.connect(&target));
        attempt.waits_after(|| asked.load(SeqCst) == 1);
        clock.advance(CONNECT_TIME);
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
    let slow = slow.address();
    let c = through_on(&clock, &[&format!("http://{slow}")]);
    let mut attempt = Attempt::new(c.connect(&target));
    attempt.waits_after(|| asked.load(SeqCst) == 1);
    for _ in 0..10 {
        more.send(()).unwrap();
        attempt.wake();
        attempt.waits();
        clock.advance(CONNECT_TIME / 10);
    }
    expect(why(attempt.end()), RouteStep::Handshake);
    drop(more);

    // A silent proxy leaves time for the next route.
    let (silent, asked) = silent_after(whole_head);
    let silent = silent.address();
    let c = through_on(&clock, &[&format!("http://{silent}"), "direct"]);
    let mut attempt = Attempt::new(c.connect(&target));
    attempt.waits_after(|| asked.load(SeqCst) == 1);
    clock.advance(CONNECT_TIME / 2);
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
            step: RouteStep::Handshake,
            limit: straumr_proxy::TimeLimit::ConnectorShare,
            ..
        }
    ));
}
/// The time ran out during the first route. The second is not dialled with
/// none left, and not taken to be down for it.
#[test]
fn a_route_without_time_is_neither_dialled_nor_blamed() {
    let origin = greeter();
    let origin = origin.address();
    let clock = HandClock::new();
    let jump = Arc::clone(&clock);
    let first = serve(move |mut s| {
        head_so_far(&mut s);
        jump.slip(Duration::from_secs(60));
        drop(s);
    });
    let first = first.address();
    let second = TcpListener::bind("127.0.0.1:0").unwrap();
    second.set_nonblocking(true).unwrap();
    let second_addr = second.local_addr().unwrap();
    let (third, log) = proxy(Rules::default());
    let routes = [first, second_addr, third.address()].map(|a| format!("http://{a}"));
    let c = through_on(&clock, &[&routes[0], &routes[1], &routes[2]]);
    let e = c.connect_blocking(&at(origin)).unwrap_err();
    assert!(
        matches!(
            e.error(),
            straumr_proxy::ConnectFailure::BeforeNextRoute(straumr_proxy::TimeLimit::Connector)
        ),
        "{e:?}"
    );
    assert!(e.route().is_none());
    assert_eq!(e.others().len(), 1);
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
    let origin = origin.address();
    let (server, _) = identity(&[]);
    let (first, seen) = proxy(Rules {
        tls: Some(server),
        ..Rules::default()
    });
    let (second, passed_over) = proxy(Rules::default());
    let clock = HandClock::new();
    let jump = Arc::clone(&clock);
    let late = std::sync::Once::new();
    let policy = TlsPolicy::custom(move |_, offer| {
        late.call_once(|| jump.slip(Duration::from_secs(60)));
        ClientConfig::builder(
            ClientPolicy::public(),
            Trust::platform_verifier(Arc::new(Any)),
        )
        .alpn_offer(offer.clone())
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
/// silent, and has the rest of the time. After that none is left for the direct route,
/// which is not dialled.
#[test]
fn a_share_spent_before_the_dial_leaves_the_rest() {
    let clock = HandClock::new();
    let jump = Arc::clone(&clock);
    let policy = TlsPolicy::custom(move |_, _| {
        jump.slip(Duration::from_secs(6));
        straumr_proxy::straumr_tls::tls::ClientConfig::builder(
            straumr_proxy::straumr_tls::tls::ClientPolicy::public(),
            Trust::dangerously_accept_invalid_certificates(),
        )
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
    // Not just the connection: the system takes that before the client knows, and what the
    // time runs out on would be the one or the other.
    attempt.waits_after(|| {
        let mut asked = asked.borrow_mut();
        if asked.is_none() {
            *asked = proxy.accept().ok().map(|(socket, _)| {
                socket.set_nonblocking(true).unwrap();
                socket
            });
        }
        asked
            .as_ref()
            .is_some_and(|socket| socket.peek(&mut [0]).is_ok_and(|n| n == 1))
    });
    clock.advance(CONNECT_TIME);
    let e = attempt.end().unwrap_err();
    assert!(
        matches!(
            e.error(),
            straumr_proxy::ConnectFailure::BeforeNextRoute(TimeLimit::Connector)
        ),
        "{e:?}"
    );
    let [first] = e.others() else {
        panic!("{:?}", e.others())
    };
    assert!(
        matches!(
            first.error,
            Error::Timeout {
                step: RouteStep::ProxyTls,
                limit: TimeLimit::Connector,
                ..
            }
        ),
        "{first:?}"
    );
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
        s.set_read_timeout(straumr_base::time::Timeout::Off);
        socks_greeting(&mut s);
        greeted.fetch_add(1, SeqCst);
        late.lock().unwrap().recv().unwrap();
        let answered = s.write_all(&[5, 2]).is_ok();
        let mut rest = Vec::new();
        drop(s.read_to_end(&mut rest));
        tx.send((answered, rest)).unwrap();
    });
    let addr = addr.address();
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
        let b = b
            .environment([("", ""); 0])
            .lookup_timeout(straumr_base::time::Timeout::Off);
        ProxyConnector::new_with_clock(b.build(), clock.handle())
            .with_timeout(straumr_base::time::Timeout::After(CONNECT_TIME))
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
        attempt.waits_after(|| {
            entered.load(SeqCst) > 0 && clock.waiting(straumr_test_support::Wait::One(CONNECT_TIME))
        });
        clock.advance(CONNECT_TIME);
        let e = attempt.end().unwrap_err();
        assert!(
            matches!(
                e.error(),
                straumr_proxy::ConnectFailure::LookupTimeout(TimeLimit::Connector)
            ),
            "{e:?}"
        );
    }
    let other =
        with(Resolver::builder().settings(straumr_proxy::SettingsSource::reader(|_| Ok(None))));
    let (tx, found) = mpsc::channel();
    let lookup = thread::spawn(move || tx.send(block_on(other.check(&target))).unwrap());
    let found = found.recv_timeout(straumr_test_wait::patience());
    release.send(()).unwrap();
    straumr_test_wait::joined("lookup", straumr_test_wait::patience(), lookup);
    found.expect("no place for the lookup").unwrap();
}
/// With no limit, or the longest finite one, the peers are still waited for,
/// and a route that fails still gives way to the next.
#[test]
fn a_timeout_can_be_off_or_huge() {
    let origin = greeter();
    let origin = origin.address();
    let slow = serve(|mut s| {
        head_so_far(&mut s);
        // real-time: the client goes by the system's clock, and has to wait.
        thread::sleep(Duration::from_millis(100));
        drop(s.write_all(b"HTTP/1.1 200 OK\r\n\r\nhello\n"));
        drop(s.read(&mut [0]));
    });
    let slow = slow.address();
    let closed = ClosedPort::new();
    for timeout in [
        straumr_base::time::Timeout::Off,
        straumr_base::time::Timeout::After(Duration::MAX - Duration::from_nanos(1)),
    ] {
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
                head_so_far(&mut s);
                // real-time: as above.
                thread::sleep(Duration::from_millis(100));
                s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
                head_so_far(&mut s);
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .unwrap();
            });
            let proxy = proxy.address();
            let c = through(&[&routes[0], &format!("http://{proxy}")]).with_timeout(timeout);
            let client = BlockingClient::try_new(Config {
                connector: straumr_base::Shared::new(Arc::new(straumr_proxy::HttpConnector::new(
                    c,
                ))),
                connect_timeout: match timeout {
                    straumr_base::time::Timeout::After(span) => {
                        straumr_http::NonZeroDuration::new(span).unwrap().into()
                    }
                    straumr_base::time::Timeout::Off => straumr_base::time::Timeout::Off,
                },
                total_timeout: timeout,
                ..Config::default()
            })
            .unwrap();
            let request = Request::get("http://example.invalid/").build().unwrap();
            assert_eq!(client.send(request).unwrap().text().unwrap(), "ok");
        }
    }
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
    let addr = addr.address();
    let c = through_on(&clock, &[&format!("http://{addr}")]);
    let target = Target::new("x", "o.x", 1).unwrap();
    let mut attempt = Attempt::new(c.connect(&target));
    attempt.waits_after(|| asked.load(SeqCst) == 1);
    clock.slip(CONNECT_TIME);
    go.send(()).unwrap();
    let failure = why(attempt.end());
    assert!(
        matches!(
            failure,
            Error::Timeout {
                step: RouteStep::Handshake,
                ..
            }
        ),
        "{failure:?}"
    );
}
