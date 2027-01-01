use super::*;
#[cfg(feature = "http-connector")]
use crate::logins::{Key, test_route};
use crate::{
    ConnectFailure, DialTarget, HandshakeError as H, Route, RouteError as Error, RouteTaken,
    SystemNetwork, network,
};
use std::time::{Duration, Instant};

#[cfg(feature = "tokio")]
#[test]
fn a_missing_runtime_is_reported_before_lookup() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    let heard = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&heard);
    let connector = ProxyConnector::new(Resolver::direct()).on_failure(move |_, error| {
        assert!(matches!(error.error(), ConnectFailure::Clock(_)));
        assert_eq!(error.error().step(), None);
        count.fetch_add(1, SeqCst);
    });
    let target = Target::parse("http://o.example/").unwrap();
    assert!(futures_lite::future::block_on(connector.connect_tokio(&target)).is_err());
    assert_eq!(heard.load(SeqCst), 1);
}

#[test]
fn a_clock_that_blocking_code_cannot_use_is_told_to_the_observer() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    struct OfRuntime(straumr_base::time::TimeSource<Instant>);
    // own clock: it has a runtime's base, and nobody may wait by it.
    impl Clock for OfRuntime {
        fn base(&self) -> straumr_base::time::TimeBase {
            self.0.base()
        }
        fn now(&self) -> Instant {
            *self.0
        }
        fn sleep_until(&self, _: Instant) -> straumr_base::time::Sleep {
            panic!("a wait by the clock of a runtime")
        }
    }
    let clock = Arc::new(OfRuntime(straumr_base::time::TimeSource::runtime(
        crate::testing::monotonic_now(),
    )));
    let heard = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&heard);
    let connector =
        ProxyConnector::new_with_clock(Resolver::direct(), straumr_base::Shared::new(clock))
            .on_failure(move |_, e| {
                assert!(matches!(
                    e.error(),
                    ConnectFailure::Lookup(crate::LookupError::Unsupported(
                        crate::UnsupportedFeature::BlockingClock
                    ))
                ));
                count.fetch_add(1, SeqCst);
            });
    let target = Target::parse("http://o.example/").unwrap();
    assert!(connector.connect_blocking(&target).is_err());
    assert_eq!(heard.load(SeqCst), 1);
}

/// What was seen before the change is held against a proxy, or forgiven it, only for those
/// who began before it.
#[test]
fn a_network_change_begins_the_memory_of_proxies_anew() {
    let proxy = Proxy::parse("p.test").unwrap();
    let resolver = Resolver::direct();
    let connector = ProxyConnector::new(resolver.clone()).with_network(Arc::new(SystemNetwork));
    let reader = connector.reader(connector.config.timeout.budget(), &[Route::Direct]);
    let before = connector.config.memory.down();
    assert!(before.failed(&proxy, reader));
    assert!(connector.clone().config.memory.down().holds(&proxy));
    resolver.network_changed();
    let after = connector.config.memory.down();
    assert!(before.holds(&proxy) && !after.holds(&proxy));
    assert!(after.failed(&proxy, reader));
    before.answered(&proxy);
    assert!(!before.holds(&proxy) && after.holds(&proxy));
    assert!(connector.config.memory.down().holds(&proxy));
}

/// The second proxy is dialled after the change and belongs to the same search.
#[test]
fn a_search_keeps_its_memory_across_a_network_change() {
    use network::{Dial, Dialling, Looking, Lookup};
    struct Changes(Resolver);
    impl Network for Changes {
        fn lookup(&self, _: Lookup) -> Looking {
            panic!("an address needs no lookup")
        }
        fn connect(&self, _: Dial) -> Dialling {
            self.0.network_changed();
            let refused = std::io::ErrorKind::ConnectionRefused.into();
            Dialling::local(
                async move { Err(straumr_dial::socket::DialError::Unreachable(refused)) },
            )
        }
    }
    let proxies = ["10.0.0.1", "10.0.0.2"].map(|p| Proxy::parse(p).unwrap());
    let resolver = Resolver::routes(proxies.iter().cloned().map(Route::Proxy).collect());
    let connector = ProxyConnector::new(resolver.clone()).with_network(Arc::new(Changes(resolver)));
    let before = connector.config.memory.down();
    let target = Target::parse("http://o.example/").unwrap();
    assert!(future::block_on(connector.connect(&target)).is_err());
    let after = connector.config.memory.down();
    for proxy in &proxies {
        assert!(before.holds(proxy) && !after.holds(proxy));
    }
}

#[test]
fn check_observes_the_lookup_deadline() {
    let connector = ProxyConnector::new(Resolver::direct())
        .with_timeout(straumr_base::time::Timeout::After(Duration::ZERO));
    let target = Target::parse("http://o.example/").unwrap();
    let error = future::block_on(connector.check(&target)).unwrap_err();
    assert!(matches!(
        error.error(),
        ConnectFailure::LookupTimeout(TimeLimit::Connector)
    ));
}

#[cfg(feature = "http-connector")]
#[test]
fn check_and_dial_agree_on_which_refusals_count() {
    use straumr_dial::{HttpProtocol, OriginHost, RouteRequirement};
    let clock = straumr_test_support::HandClock::new();
    let first = Proxy::parse("u:p@first.test").unwrap();
    let winner = Proxy::parse("u:p@winner.test").unwrap();
    let routes = vec![
        Route::Proxy(first.clone()),
        Route::Proxy(winner.clone()),
        Route::Direct,
    ];
    let target = Target::parse("http://o.example/").unwrap();
    let c = ProxyConnector::new_with_clock(Resolver::routes(routes.clone()), clock.handle());
    let reader = c.reader(c.config.timeout.budget(), &routes);
    c.config
        .memory
        .down()
        .opened(&target, &winner, [(&first, ())].into_iter(), reader);
    let http = crate::HttpConnector::new(c.clone()).forward_http();
    let mut request = straumr_dial::Target {
        origin: OriginHost::from_url("http://o.example/".parse().unwrap()).unwrap(),
        address: None,
        preferred_protocol: HttpProtocol::Http1,
        context: DialContext::new(Default::default()),
        driver: Driver::Blocking,
        deadline: Cutoff::after(clock.handle(), straumr_base::time::Timeout::Off),
        requirement: RouteRequirement::Any,
    };
    let refuse = |proxy: &Proxy| {
        let key = Key::configured(proxy).unwrap();
        let mut permit = future::block_on(c.admit(test_route(), &key, None)).unwrap();
        permit.record(crate::LoginVerdict::Refused);
    };
    refuse(&winner);
    // The earlier candidate still has a chance, even after a winner failed.
    future::block_on(c.check(&target)).unwrap();
    refuse(&first);
    let check = |error: ConnectError, other: bool| {
        assert!(matches!(
            error.error(),
            ConnectFailure::Route(crate::FailedRoute {
                error: Error::Handshake(H::AuthenticationRejected { remembered: true }),
                ..
            })
        ));
        assert_eq!(error.route(), Some(&RouteTaken::from(&routes[0])));
        assert_eq!(error.others().len(), usize::from(other));
        if other {
            assert_eq!(error.others()[0].route, RouteTaken::from(&routes[1]));
        }
    };
    // Forwarding has no tunnel winner. The first refusal rules out both later routes.
    check(
        future::block_on(http.check_route(&request)).unwrap_err(),
        false,
    );
    request.requirement = RouteRequirement::Tunnel;
    check(
        future::block_on(http.check_route(&request)).unwrap_err(),
        true,
    );
    check(future::block_on(c.check(&target)).unwrap_err(), true);
    check(future::block_on(c.connect(&target)).unwrap_err(), true);
}

#[cfg(feature = "http-connector")]
#[test]
fn lookup_samples_the_budget_once() {
    struct Tick(
        straumr_base::time::TimeSource<Instant>,
        std::sync::atomic::AtomicUsize,
    );
    // own clock: every reading advances by one second, including the first cap.
    impl Clock for Tick {
        fn base(&self) -> straumr_base::time::TimeBase {
            self.0.base()
        }
        fn now(&self) -> Instant {
            *self.0
                + Duration::from_secs(
                    self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed) as u64
                )
        }
        fn sleep_until(&self, _: Instant) -> straumr_base::time::Sleep {
            unreachable!()
        }
    }
    let start = Instant::now();
    let clock = Arc::new(Tick(
        straumr_base::time::TimeSource::new(start),
        Default::default(),
    ));
    let outer = Cutoff::from_engine(
        Arc::clone(&clock) as Arc<dyn Clock>,
        straumr_base::time::Deadline::after(
            clock.base().reading(start),
            Duration::from_millis(1500),
        ),
    );
    let c = ProxyConnector::new(Resolver::direct())
        .with_timeout(straumr_base::time::Timeout::After(Duration::from_secs(1)));
    let (own, end, first) = c.lookup_budget(&outer);
    assert_eq!(own.end(), end.end());
    assert!(first == TimeLimit::Connector);
}

/// The limit that is first decides whether a timeout is the proxy's.
#[cfg(feature = "http-connector")]
#[test]
fn a_shorter_deadline_from_outside_is_shared() {
    let clock = straumr_test_support::HandClock::new();
    let second = Duration::from_secs(1);
    for (own, outer, limit) in [
        (
            straumr_base::time::Timeout::After(second),
            straumr_base::time::Timeout::After(second * 2),
            TimeLimit::Connector,
        ),
        (
            straumr_base::time::Timeout::After(second),
            straumr_base::time::Timeout::After(second),
            TimeLimit::Connector,
        ),
        (
            straumr_base::time::Timeout::After(second * 2),
            straumr_base::time::Timeout::After(second),
            TimeLimit::Caller,
        ),
        (
            straumr_base::time::Timeout::After(second),
            straumr_base::time::Timeout::Off,
            TimeLimit::Connector,
        ),
        (
            straumr_base::time::Timeout::Off,
            straumr_base::time::Timeout::After(second),
            TimeLimit::Caller,
        ),
        (
            straumr_base::time::Timeout::Off,
            straumr_base::time::Timeout::Off,
            TimeLimit::Connector,
        ),
    ] {
        let c = ProxyConnector::new(Resolver::direct()).with_timeout(own);
        let (end, first) = c.within(&Cutoff::after(clock.handle(), outer));
        assert!(first == limit, "{own:?} {outer:?}");
        assert_eq!(end.left(), own.min(outer).budget());
    }
}

#[test]
fn socks4_without_an_ipv4_destination_leaves_the_configured_direct_route() {
    use network::{Dial, Dialling, Found, Looking, Lookup, NetworkStream};

    struct V6;
    impl Network for V6 {
        fn lookup(&self, ask: Lookup) -> Looking {
            assert_eq!(ask.target(), DialTarget::Origin);
            assert_eq!(ask.host(), "only.test");
            let address = "2001:db8::1".parse().unwrap();
            Looking::local(async move { Ok(Found::Addresses(vec![address])) })
        }

        fn connect(&self, ask: Dial) -> Dialling {
            assert_eq!(ask.target(), DialTarget::Origin);
            let stream = futures_lite::io::Cursor::new(Vec::<u8>::new());
            Dialling::local(async move { Ok(NetworkStream::new(stream)) })
        }
    }

    for (scheme, host) in [
        ("socks4", "2001:db8::1"),
        ("socks4a", "2001:db8::1"),
        ("socks4", "only.test"),
    ] {
        let proxy = Proxy::parse(&format!("{scheme}://p.test")).unwrap();
        let target = Target::new("http", host, 80).unwrap();
        let routes = vec![Route::Proxy(proxy.clone()), Route::Direct];
        let connector = ProxyConnector::new(Resolver::routes(routes)).with_network(Arc::new(V6));
        let tunnel = future::block_on(connector.connect(&target)).unwrap();
        assert_eq!(tunnel.route(), &RouteTaken::Direct);
        let [failed] = tunnel.earlier() else {
            panic!("expected just the SOCKS route before DIRECT");
        };
        assert_eq!(failed.route, RouteTaken::Proxy(proxy.address().clone()));
        assert!(matches!(
            failed.error,
            Error::Handshake(H::Unsupported(crate::Incompatibility::Ipv6ThroughSocks4))
        ));
        assert!(!connector.config.memory.down().holds(&proxy));
    }
}

/// The proxy listens on the second address of its name only. The time ends
/// behind each reading of the clock in turn, until it was the network that was
/// waited for and the second address was never tried.
#[test]
fn a_proxy_with_an_untried_address_stays_up() {
    use std::{net::TcpListener, sync::Mutex};
    struct Jump {
        start: straumr_base::time::TimeSource<Instant>,
        reads: Mutex<usize>,
        at: usize,
    }
    // own clock: a sleep is over at once if its time has come, and never otherwise.
    impl Clock for Jump {
        fn base(&self) -> straumr_base::time::TimeBase {
            self.start.base()
        }
        fn now(&self) -> Instant {
            let mut reads = self.reads.lock().unwrap();
            *reads += 1;
            let passed = if *reads > self.at { 11 } else { 0 };
            *self.start + Duration::from_secs(passed)
        }
        fn sleep_until(&self, end: Instant) -> straumr_base::time::Sleep {
            if self.now() >= end {
                Box::pin(std::future::ready(()))
            } else {
                Box::pin(std::future::pending())
            }
        }
    }
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    // `localhost` is 127.0.0.1 and then ::1, without a lookup.
    let (_first, second) = loop {
        let first = straumr_test_host::ClosedPort::new();
        match TcpListener::bind(("::1", first.address().port())) {
            Ok(second) => break (first, second),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {}
            Err(e) => panic!("no IPv6 loopback address: {e}"),
        }
    };
    let (tx, seen) = std::sync::mpsc::channel();
    // Closed without a reply, so that no attempt waits for one.
    let second = straumr_test_host::Server::serial(second, move |peer| {
        if let Ok(from) = peer.peer_addr() {
            let _sent = tx.send(from);
        }
    });
    let target = Target::new("x", "127.0.0.1", origin.local_addr().unwrap().port()).unwrap();
    let proxy = Proxy::parse(&format!("http://localhost:{}", second.address().port())).unwrap();
    let untried = (1..60).any(|at| {
        let routes = vec![Route::Proxy(proxy.clone()), Route::Direct];
        let mut c = ProxyConnector::new(Resolver::routes(routes))
            .with_timeout(straumr_base::time::Timeout::After(Duration::from_secs(10)));
        Arc::make_mut(&mut c.config).clock = Some(straumr_base::Shared::new(Arc::new(Jump {
            start: straumr_base::time::TimeSource::new(crate::testing::monotonic_now()),
            reads: Mutex::default(),
            at,
        })));
        let opened = future::block_on(c.connect(&target));
        // Connections are served in order: any earlier one is the proxy's.
        let own = std::net::TcpStream::connect(second.address()).unwrap();
        let own = own.local_addr().unwrap();
        let tried = std::iter::from_fn(|| seen.recv().ok())
            .take_while(|from| *from != own)
            .count();
        // The next route would have been tried if there was time for it.
        let retried = |e: ConnectError| e.route().is_none() && e.others().len() == 1;
        let untried = opened.err().is_some_and(retried) && tried == 0;
        assert!(!untried || !c.config.memory.down().holds(&proxy), "{at}");
        untried
    });
    assert!(untried, "the time never ended between the two addresses");
}

#[test]
fn builders_detach_the_settings_but_keep_the_login_memory() {
    let original = ProxyConnector::new(Resolver::direct());
    let other = original.clone();
    assert!(std::sync::Arc::ptr_eq(&original.config, &other.config));
    let changed = other.with_timeout(straumr_base::time::Timeout::Off);
    assert_ne!(original.settings().timeout, changed.settings().timeout);
    assert!(std::sync::Arc::ptr_eq(
        &original.config.memory,
        &changed.config.memory
    ));
}
