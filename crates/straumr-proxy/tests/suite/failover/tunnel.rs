use crate::tunnel::*;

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
