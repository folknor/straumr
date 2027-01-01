use super::*;
#[test]
fn resolver_failure_keeps_its_cause_and_origin() {
    struct Missing;
    impl Resolver for Missing {
        fn resolve(&self, host: &str, port: u16) -> Resolve {
            assert_eq!((host, port), ("example.invalid", 80));
            let missing = io::Error::new(io::ErrorKind::NotFound, "test resolver");
            Box::pin(async { Err(socket::LookupError::Missing(missing.into())) })
        }
    }

    let client = BlockingClient::try_new(Config {
        dial: straumr_dial::DialOptions {
            resolver: Some(straumr_base::Shared::new(Arc::new(Missing))),
            ..Default::default()
        },
        ..setup()
    })
    .unwrap();
    let error = client
        .send(
            Request::get("http://example.invalid/test?secret=value")
                .build()
                .unwrap(),
        )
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
    type Answer = fn() -> std::result::Result<Vec<std::net::SocketAddr>, socket::LookupError>;
    struct Fixed(Answer);
    impl Resolver for Fixed {
        fn resolve(&self, _: &str, _: u16) -> Resolve {
            let answer = (self.0)();
            Box::pin(async move { answer })
        }
    }
    let socket = ErrorKind::Local(LocalKind::Socket);
    #[derive(PartialEq, Debug)]
    enum Failure {
        Unreachable,
        Unknown,
        Local,
    }
    for (answer, kind, whose) in [
        (
            (|| Ok(vec![])) as Answer,
            ErrorKind::Connect,
            Failure::Unreachable,
        ),
        (
            || Err(socket::LookupError::Unknown(io::ErrorKind::TimedOut.into())),
            ErrorKind::Connect,
            Failure::Unknown,
        ),
        (
            || {
                Err(socket::LookupError::Local(
                    io::Error::from(io::ErrorKind::PermissionDenied).into(),
                ))
            },
            socket,
            Failure::Local,
        ),
    ] {
        let client = BlockingClient::try_new(Config {
            dial: straumr_dial::DialOptions {
                resolver: Some(straumr_base::Shared::new(Arc::new(Fixed(answer)))),
                ..Default::default()
            },
            ..setup()
        })
        .unwrap();
        let error = client
            .send(Request::get("http://a.test/").build().unwrap())
            .err()
            .unwrap();
        assert_eq!(error.kind(), kind);
        assert_eq!(error.connect_stage(), Some(ConnectStage::Resolve));
        let observed = match dialled(&error) {
            DialError::Unreachable(_) => Failure::Unreachable,
            DialError::UnknownName(_) => Failure::Unknown,
            DialError::Local(_) => Failure::Local,
            other => panic!("{other:?}"),
        };
        assert_eq!(observed, whose);
    }
}
#[test]
fn driver_loopback_is_direct_and_cannot_be_overridden_off_host() {
    let never = Arc::new(Never(AtomicUsize::new(0)));
    let mut cfg = Config {
        connector: straumr_base::Shared::new(std::sync::Arc::<Never>::clone(&never)),
        scheme_policy: SchemePolicy::HttpsOrLoopback,
        addresses: [("localhost", "192.0.2.1:80".parse().unwrap())]
            .try_into()
            .unwrap(),
        ..setup()
    };
    let error = BlockingClient::try_new(cfg.clone()).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::Invalid);
    assert_eq!(
        std::error::Error::source(&error)
            .unwrap()
            .downcast_ref::<InvalidSetting>(),
        Some(&InvalidSetting::NonlocalPin)
    );
    cfg.addresses.clear();
    let c = BlockingClient::try_new(cfg).unwrap();
    assert_eq!(
        c.send(Request::get("http://a.test/").build().unwrap())
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::Invalid)
    );
    let (url, t) = server(|mut s| {
        head(&mut s);
        s.write_all(b"HTTP/1.1 407 Origin\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
    });
    assert_eq!(
        c.send(Request::get(&url).build().unwrap()).unwrap().status,
        407
    );
    straumr_test_wait::joined("the peer", patience(), t);
    assert_eq!(never.0.load(Ordering::SeqCst), 0);
}

#[test]
fn a_refused_connection_is_a_dial_failure() {
    let closed = straumr_test_host::ClosedPort::new();
    let error = BlockingClient::try_new(Config {
        addresses: [("localhost", closed.address())].try_into().unwrap(),
        ..Config::default()
    })
    .unwrap()
    .send(Request::get("https://localhost").build().unwrap())
    .err()
    .unwrap();
    assert_eq!(error.kind(), ErrorKind::Connect, "{error:?}");
    assert_eq!(error.connect_stage(), Some(ConnectStage::Dial));
    assert!(matches!(
        dialled(&error),
        socket::DialError::Unreachable(e) if e.kind() == io::ErrorKind::ConnectionRefused
    ));
}
