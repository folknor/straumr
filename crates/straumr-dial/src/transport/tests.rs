use crate::*;

use futures_lite::future;
use std::time::{Duration, Instant};
fn run(connector: &dyn Connector, target: Target) -> ConnectResult<Transport> {
    future::block_on(target.connect(connector))
}

struct FailingConnector(ConnectError);

impl Connector for FailingConnector {
    fn connect(&self, _: Target) -> Connect<'_> {
        let error = self.0.clone();
        Box::pin(async move { Err(error) })
    }
}

fn target(url: &str) -> Target {
    Target {
        origin: OriginHost::from_url(Url::parse(url).unwrap()).unwrap(),
        address: Some("127.0.0.1:1".parse().unwrap()),
        preferred_protocol: HttpProtocol::Http1,
        context: DialContext::new(DialOptions::default()),
        driver: Driver::Blocking,
        deadline: Cutoff::after(
            Driver::Blocking.try_clock().unwrap(),
            straumr_test_wait::patience(),
        ),
        requirement: RouteRequirement::Any,
    }
}

#[test]
fn a_plain_plan_never_calls_a_factory_and_wrapping_keeps_tls_ownership() {
    let policy = TlsPolicy::custom(|_, _| panic!("plain origin"));
    let plain = target("http://example.test/");
    assert!(matches!(
        future::block_on(plain.session(&policy)),
        Ok(OriginSession::Plain(HttpProtocol::Http1))
    ));
    for protocol in [HttpProtocol::Http1, HttpProtocol::Http2] {
        for hop in [Hop::Plain, Hop::Opaque, Hop::ProxyTls] {
            let transport = Transport::tunnel(
                futures_lite::io::Cursor::new(Vec::<u8>::new()),
                protocol,
                hop,
            )
            .wrap(|io| io);
            assert_eq!(transport.protocol(), protocol);
            assert_eq!(
                transport.tls_peer(),
                (hop == Hop::ProxyTls).then_some(TlsPeer::Proxy)
            );
            assert!(transport.origin_handshake().is_none());
            assert_eq!(
                transport.into_parts().security.is_plain(),
                hop == Hop::Plain
            );
        }
    }
}
#[test]
fn connector_answers_are_checked_against_the_original_target() {
    struct Answer(fn() -> Transport);
    impl Connector for Answer {
        fn connect(&self, _: Target) -> Connect<'_> {
            Box::pin(async move { Ok((self.0)()) })
        }
    }
    struct Proxy;
    impl ForwardProxy for Proxy {
        fn request(&mut self, _: &OriginHost, _: &Cutoff) -> Box<dyn ForwardRequest> {
            panic!("no request before route validation")
        }
    }
    fn io() -> impl Duplex {
        futures_lite::io::Cursor::new(Vec::<u8>::new())
    }
    fn rejected<T>(result: ConnectResult<T>) {
        let error = result.err().expect("incompatible transport accepted");
        assert_eq!(error.kind(), ErrorKind::Invalid);
        assert!(matches!(error.reason(), ConnectReason::InvalidRoute));
    }

    let http = target("http://example.test/");
    let https = target("https://example.test/");
    let plain = Answer(|| Transport::origin(io(), HttpProtocol::Http1));
    let proxy = Answer(|| Transport::tunnel(io(), HttpProtocol::Http1, Hop::ProxyTls));
    let opaque = Answer(|| Transport::tunnel(io(), HttpProtocol::Http1, Hop::Opaque));
    let tls = Answer(|| Transport::origin_tls(io(), HttpProtocol::Http1, None));
    let forward = Answer(|| Transport::forward(io(), Box::new(Proxy), Hop::Opaque));
    let h2 = Answer(|| Transport::origin_tls(io(), HttpProtocol::Http2, None));

    for answer in [&plain, &proxy, &opaque, &tls, &forward, &h2] {
        run(answer, http.clone()).unwrap();
    }
    for answer in [&plain, &proxy, &forward] {
        rejected(run(answer, https.clone()));
    }
    for answer in [&opaque, &tls, &h2] {
        run(answer, https.clone()).unwrap();
    }
    let mut upgrade = http.clone();
    upgrade.requirement = RouteRequirement::Tunnel;
    {
        rejected(run(&h2, upgrade.clone()));
        let mut limited = http.clone();
        limited.requirement = RouteRequirement::Http1;
        rejected(run(&h2, limited.clone()));
        run(&forward, limited.clone()).unwrap();
        limited.preferred_protocol = HttpProtocol::Http2;
        rejected(run(&plain, limited));
    }
    rejected(run(&forward, upgrade));
    rejected(future::block_on(http.connect_tunnel(&forward)));
    rejected(future::block_on(https.clone().connect_tunnel(&h2)));
    let tunnel = future::block_on(https.connect_tunnel(&tls)).unwrap();
    assert_eq!(tunnel.security, Security::Origin(None));
}

#[test]
fn bracketed_ipv6_origin_checks_ip_san_without_sni() {
    use std::net::TcpListener;
    use straumr_tls::tls::{
        AlertDescription, Connection, Error as TlsError, ServerConfig, ServerPolicy,
    };

    // Route both URLs to one local socket so the test needs no IPv6
    // interface and cannot authenticate the dial address by accident.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let own = straumr_test_tls::ServerCertificate::loopback(&["2001:db8::1"]);
    let server = ServerConfig::builder(ServerPolicy::public(), own.identity())
        .build()
        .unwrap();
    let peer = std::thread::spawn(move || {
        let accept = || {
            let socket = straumr_test_host::Peer::accept(&listener, straumr_test_wait::patience());
            TlsStream::new(socket, Connection::server(&server))
        };
        assert_eq!(accept().unwrap().connection().peer_server_name(), None);
        let error = accept().unwrap_err();
        assert_eq!(
            error.get_ref().unwrap().downcast_ref::<TlsError>(),
            Some(&TlsError::AlertReceived(AlertDescription::BadCertificate))
        );
    });
    let direct = Direct(TlsPolicy::with_trust(own.trust()));
    let open = |url| {
        let mut request = target(url);
        request.address = Some(address);
        run(&direct, request)
    };
    drop(open("https://[2001:db8::1]/").unwrap());
    let Err(error) = open("https://[2001:db8::2]/") else {
        panic!("wrong IP accepted")
    };
    assert_eq!(error.kind(), ErrorKind::OriginCertificate);
    assert_eq!(Some(error.stage()), Some(ConnectorStage::Tls));
    assert!(std::error::Error::source(&error).unwrap().is::<io::Error>());
    let (owner, cause) = error.tls().unwrap();
    assert_eq!(owner, TlsPeer::Origin);
    let refusal = cause.certificate().unwrap();
    assert_eq!(refusal.alert(), AlertDescription::BadCertificate);
    assert_eq!(
        refusal.reason(),
        &straumr_pki::CertificateReason::NameMismatch
    );
    peer.join().unwrap();
}

#[test]
fn connector_timeout_uses_kind_and_stage_even_with_a_source() {
    let source = || io::Error::from(io::ErrorKind::TimedOut);
    for (error, stage) in [
        (
            ConnectError::timeout(ConnectorStage::Connector, ConnectLimit::Share)
                .with_source(source()),
            ConnectorStage::Connector,
        ),
        (
            ConnectError::timeout(ConnectorStage::Connector, ConnectLimit::Share)
                .with_source(source())
                .at_stage(ConnectorStage::Tls),
            ConnectorStage::Tls,
        ),
    ] {
        let route = FailingConnector(error);
        assert!(matches!(
            run(&route, target("https://example.test")),
            Err(error) if error.kind() == ErrorKind::ConnectTimeout && Some(error.stage()) == Some(stage)
        ));
    }
    let error = ConnectError::new(ConnectReason::Other).with_source(source());
    let route = FailingConnector(error);
    assert!(matches!(
        run(&route, target("https://example.test")),
        Err(error) if error.kind() == ErrorKind::Connect
    ));
}

/// Without a client around it, too: the target says whose time it is.
#[test]
fn the_built_in_connectors_judge_the_deadline_on_its_own_clock() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let short = Duration::from_millis(20);
    let clock = straumr_test_support::HandClock::at(Instant::now() - short * 2);
    let direct = Direct::default();
    for connector in [&Tcp as &dyn Connector, &direct] {
        for (left, open) in [(short, true), (Duration::ZERO, false)] {
            let mut target = target("http://example.test");
            target.address = Some(listener.local_addr().unwrap());
            target.deadline = Cutoff::after(clock.handle(), left);
            let result = future::block_on(connector.connect(target));
            assert_eq!(result.is_ok(), open);
        }
    }
}

/// No origin has another scheme than the two, so this is all that a connector can
/// be asked for and not have.
#[test]
fn plain_tcp_refuses_https_before_the_dial() {
    assert!(matches!(
        run(&Tcp, target("https://example.test")),
        Err(error) if error.kind() == ErrorKind::Invalid
            && matches!(error.reason(),ConnectReason::UnsupportedScheme)
    ));
}

/// The factory fails with what looks like the origin's certificate, from
/// a connection of its own.
#[test]
fn a_policy_that_cannot_be_used_reaches_nobody() {
    use straumr_pki::CertificateReason;
    use straumr_tls::tls::Error as TlsError;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let elsewhere = TlsPolicy::custom(|_, _| {
        let error = TlsError::Certificate(CertificateReason::Expired.into());
        Err(io::Error::new(io::ErrorKind::InvalidData, error))
    });
    let setup = futures_lite::future::block_on(
        elsewhere.client(elsewhere.target("example.test", &[]).unwrap()),
    )
    .err()
    .unwrap();
    let as_io = io::Error::from(setup);
    assert_eq!(as_io.kind(), io::ErrorKind::InvalidInput);
    assert!(TlsError::of(&as_io).is_none());
    let setup = as_io
        .get_ref()
        .unwrap()
        .downcast_ref::<TlsSetupError>()
        .unwrap();
    let original = std::error::Error::source(setup)
        .unwrap()
        .downcast_ref::<io::Error>()
        .unwrap();
    assert!(matches!(
        TlsError::of(original),
        Some(TlsError::Certificate(_))
    ));

    let mut request = target("https://example.test/");
    request.address = Some(listener.local_addr().unwrap());
    let error = run(&Direct(elsewhere), request).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::TlsSetup);
    assert_eq!(Some(error.stage()), Some(ConnectorStage::Tls));
    assert_eq!(error.tls(), None);
    let cause = std::error::Error::source(&error).unwrap();
    let TlsSetupError::Factory(cause) = cause.downcast_ref::<TlsSetupError>().unwrap() else {
        panic!()
    };
    assert!(TlsError::of(cause).is_some());
    assert_eq!(
        listener.accept().err().map(|e| e.kind()),
        Some(io::ErrorKind::WouldBlock)
    );
}

mod unused;
