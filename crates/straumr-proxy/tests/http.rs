//! The connector under a straumr-http client, and PAC scripts over HTTP.
#![cfg(feature = "http-connector")]
mod support;
use std::sync::{Arc, Mutex, atomic::Ordering::SeqCst};
use straumr_http::{BlockingClient, Config, Request};
use straumr_proxy::{
    ConnectError, HttpConnector, ProxyConfig, ProxyConnector, Resolver, TlsPolicy, straumr_tls,
};
use support::*;

fn client(c: ProxyConnector) -> BlockingClient {
    BlockingClient::new(Config {
        connector: Arc::new(HttpConnector::new(c)),
        ..Config::default()
    })
}
fn explicit(proxy: &str) -> Resolver {
    Resolver::explicit(&ProxyConfig {
        all: proxy.into(),
        ..Default::default()
    })
    .unwrap()
}
/// What the connector says ended it.
fn own(error: &straumr_http::Error) -> Option<&straumr_proxy::Error> {
    let source = std::error::Error::source(error)?;
    Some(source.downcast_ref::<ConnectError>()?.error())
}
fn contains(log: &Log, text: &str) -> bool {
    let text = text.as_bytes();
    log.lock()
        .unwrap()
        .iter()
        .any(|l| l.windows(text.len()).any(|w| w.eq_ignore_ascii_case(text)))
}

#[test]
fn requests_through_every_proxy() {
    let (http, http_log) = http_origin();
    let (https, https_log, origin_tls) = https_origin();
    let (server, proxy_tls) = identity(&[b"http/1.1"]);
    let rules = |login: &str| Rules {
        login: Some(login.into()),
        ..Rules::default()
    };
    let (plain, plain_log) = proxy(rules("Basic dTpw"));
    let (socks, socks_log) = proxy(rules("u\0p"));
    let (secure, secure_log) = proxy(Rules {
        tls: Some(server),
        ..rules("Basic dTpw")
    });
    for (route, log) in [
        (format!("http://u:p@{plain}"), &plain_log),
        (format!("socks5h://u:p@{socks}"), &socks_log),
        (
            format!("https://u:p@localhost:{}", secure.port()),
            &secure_log,
        ),
    ] {
        let c = client(
            ProxyConnector::new(explicit(&route))
                .with_proxy_tls(proxy_tls.clone())
                .with_origin_tls(origin_tls.clone()),
        );
        for url in [
            format!("http://localhost:{}/page?token=sesame", http.port()),
            format!("https://localhost:{}/page?token=sesame", https.port()),
        ] {
            // Twice, so that the tunnel is used again.
            for _ in 0..2 {
                let request = Request::get(&url).unwrap().bearer("hunter2").unwrap();
                assert_eq!(c.send(request).unwrap().text().unwrap(), "origin");
            }
        }
        // One tunnel for each origin. The proxy learns no more than it needs.
        assert_eq!(log.lock().unwrap().len(), 2, "{route}");
        for secret in ["sesame", "hunter2", "page"] {
            assert!(!contains(log, secret), "{route}");
        }
    }
    // The origin hears nothing of the proxy or its login.
    for log in [&http_log, &https_log] {
        assert_eq!(log.lock().unwrap().len(), 6);
        assert!(contains(log, "GET /page?token=sesame HTTP/1.1\r\n"));
        for secret in ["proxy-", "dTpw", "CONNECT"] {
            assert!(!contains(log, secret));
        }
    }
}
#[test]
fn errors_hold_no_secrets() {
    let (addr, _) = proxy(Rules {
        login: Some("other".into()),
        ..Rules::default()
    });
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = std::sync::Arc::<_>::clone(&seen);
    let connector = ProxyConnector::new(explicit(&format!("http://alice:hunter2@{addr}")))
        .on_failure(move |t, e| log.lock().unwrap().push(format!("{t:?} {e:?} {e}")));
    let url = "https://bob:sesame@o.x/secret?token";
    let shown = format!("{connector:?} {:?}", connector.resolver());
    assert!(!shown.contains("hunter2"));
    let target = straumr_proxy::Target::parse(url).unwrap();
    let error = connector.connect_blocking(&target).unwrap_err();
    let error: std::io::Error = error.into();
    seen.lock()
        .unwrap()
        .push(format!("{error:?} {error} {target:?}"));
    let e = client(connector).send(Request::get("https://o.x/secret?token").unwrap());
    assert!(matches!(
        e.err(),
        Some(e) if e.kind() == straumr_http::ErrorKind::ProxyAuthenticationRejected
    ));
    let seen = seen.lock().unwrap();
    assert!(seen.len() >= 3 && seen[0].contains("remembered: false"));
    for text in seen.iter() {
        for secret in ["hunter2", "alice", "YWxpY2", "sesame", "secret", "token"] {
            assert!(!text.contains(secret), "{text}");
        }
    }
}
#[test]
fn origin_certificates_and_address_overrides() {
    let (https, log, policy) = https_origin();
    let (addr, proxy_log) = proxy(Rules::default());
    let route = format!("http://{addr}");
    let url = format!("https://localhost:{}/", https.port());
    let refused = |trust| {
        let c = client(ProxyConnector::new(explicit(&route)).with_origin_tls(trust));
        let Err(error) = c.send(Request::get(&url).unwrap()) else {
            panic!("untrusted origin accepted")
        };
        error
    };
    let cause = |error: &straumr_http::Error| {
        let source = own(error);
        let Some(straumr_proxy::Error::OriginTls(io) | straumr_proxy::Error::OriginTlsSetup(io)) =
            source
        else {
            panic!("{error:?}")
        };
        let certificate = io
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<straumr_tls::tls::Error>())
            .is_some_and(|cause| cause.certificate().is_some());
        (io.kind(), certificate)
    };
    let (_, other) = identity(&[]);
    let mut untrusting = vec![
        other,
        TlsPolicy::with_trust(
            straumr_tls::tls::Trust::roots(straumr_tls::tls::RootCertStore::mozilla()).unwrap(),
        ),
    ];
    // The default also wants the installed roots where `native-roots` is on. Windows
    // has no bundle of them, nor has every other host, and then no handshake begins.
    match TlsPolicy::configured() {
        Ok(_) => untrusting.push(TlsPolicy::default()),
        Err(missing) => {
            assert_eq!(missing.kind(), std::io::ErrorKind::NotFound, "{missing}");
            let error = refused(TlsPolicy::default());
            assert_eq!(error.kind(), straumr_http::ErrorKind::TlsSetup);
            assert_eq!(cause(&error), (std::io::ErrorKind::NotFound, false));
        }
    }
    for trust in untrusting {
        let error = refused(trust);
        assert_eq!(error.kind(), straumr_http::ErrorKind::OriginCertificate);
        let (peer, tls) = error.tls().unwrap();
        assert_eq!(peer, straumr_proxy::TlsPeer::Origin);
        assert_eq!(
            tls.certificate().unwrap().alert(),
            straumr_tls::tls::AlertDescription::UnknownCa
        );
        assert!(cause(&error).1);
    }
    assert!(log.lock().unwrap().is_empty());
    // The address goes to the proxy while the certificate still has to match
    // the name.
    proxy_log.lock().unwrap().clear();
    let c = BlockingClient::new(Config {
        connector: Arc::new(HttpConnector::new(
            ProxyConnector::new(explicit(&route)).with_origin_tls(policy),
        )),
        addresses: [("localhost".to_string(), https)].into(),
        ..Config::default()
    });
    let page = c.send(Request::get(&url).unwrap()).unwrap().text();
    assert_eq!(page.unwrap(), "origin");
    assert!(contains(&proxy_log, &format!("CONNECT {https} ")));
}
#[cfg(feature = "system-trust")]
mod trust {
    use straumr_tls::SystemTrust;

    include!("../../straumr-tls/tests/support/trust.rs");
}

/// The forwarded `system-trust` feature: the machine does not know the test
/// origin's certificate, so a tunnelled request to it is refused.
#[cfg(feature = "system-trust")]
#[test]
fn system_trust_refuses_a_private_origin() {
    straumr_test_support::on_test_machine(|| {
        let (https, log, _) = https_origin();
        let (addr, _) = proxy(Rules::default());
        let trust = trust::test_trust([]);
        let c = client(
            ProxyConnector::new(explicit(&format!("http://{addr}"))).with_origin_tls(
                TlsPolicy::with_trust(straumr_tls::tls::Trust::system(&trust)),
            ),
        );
        let url = format!("https://localhost:{}/", https.port());
        let Err(e) = c.send(Request::get(&url).unwrap()) else {
            panic!("the private origin was accepted");
        };
        assert_eq!(e.kind(), straumr_http::ErrorKind::OriginCertificate);
        assert!(log.lock().unwrap().is_empty());
    });
}
#[test]
fn http2_is_negotiated_with_the_origin() {
    // This server offers only HTTP/1.1, which a client that prefers version 2
    // has to fall back to.
    let (https, _, policy) = https_origin();
    let (addr, _) = proxy(Rules::default());
    let connector =
        ProxyConnector::new(explicit(&format!("http://{addr}"))).with_origin_tls(policy);
    let c = BlockingClient::new(Config {
        protocol: straumr_http::ProtocolPolicy::NegotiateHttp2OverTls,
        connector: Arc::new(HttpConnector::new(connector)),
        ..Config::default()
    });
    let url = format!("https://localhost:{}/", https.port());
    match c.send(Request::get(&url).unwrap()) {
        Ok(r) => assert_eq!(r.protocol, straumr_http::Protocol::Http1),
        Err(e) => panic!("{e}"),
    }
    let _ = straumr_tls::tls::ProtocolVersion::TLSv1_3;
}
#[cfg(feature = "tokio")]
#[tokio::test(flavor = "multi_thread")]
async fn the_tokio_client() {
    let (https, _, policy) = https_origin();
    let (addr, _) = proxy(Rules::default());
    let connector =
        ProxyConnector::new(explicit(&format!("http://{addr}"))).with_origin_tls(policy);
    let c = straumr_http::Client::tokio(Config {
        connector: Arc::new(HttpConnector::new(connector)),
        ..Config::default()
    });
    let url = format!("https://localhost:{}/", https.port());
    let page = c.send(Request::get(&url).unwrap()).await.unwrap();
    assert_eq!(page.text().await.unwrap(), "origin");
}

/// Whose TLS a failure is about, where there is TLS with the proxy, with the
/// origin, or one inside the other.
mod whose_tls {
    use super::*;
    use std::io::{self, Read, Write};
    use straumr_http::{ErrorKind, TlsPeer};
    use straumr_proxy::{
        Error, Exchange, LoginError, LoginProvider, LoginScheme, Proxy, ProxyTlsFault,
    };
    use straumr_tls::{
        TlsStream,
        tls::{Connection, Error as TlsError, ServerConfig},
        transport_error,
    };

    /// What the proxy does once it has read the head it breaks off at.
    #[derive(Clone, Copy, PartialEq)]
    enum End {
        /// A record that nobody has the keys for.
        Garbage,
        /// It hangs up without a `close_notify`.
        Cut,
    }
    fn break_off(socket: &mut straumr_test_support::Peer, end: End) {
        if end == End::Garbage {
            let record = [&[23, 3, 3, 0, 32][..], &[0; 32]].concat();
            drop(socket.write_all(&record));
            drop(io::copy(socket, &mut io::sink()));
        }
    }
    fn say(stream: &mut (impl Read + Write), reply: &[u8]) {
        head(stream);
        stream.write_all(reply).unwrap();
        stream.flush().unwrap();
    }
    const OPEN: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n";
    const PART: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\npart";

    /// `replies` are given by the proxy in turn, and `origin` is the TLS that is
    /// spoken inside the tunnel after the first of them.
    fn breaking(
        replies: &'static [&'static [u8]],
        origin: Option<ServerConfig>,
        end: End,
    ) -> Route {
        let (server, policy) = identity(&[b"http/1.1"]);
        let addr = serve(move |socket| {
            let session = Connection::server(&server);
            let mut outer = TlsStream::new(socket, session).unwrap();
            let Some(origin) = &origin else {
                for reply in replies {
                    say(&mut outer, reply);
                }
                head(&mut outer);
                return break_off(outer.get_mut(), end);
            };
            say(&mut outer, OPEN);
            let mut inner = TlsStream::new(outer, Connection::server(origin)).unwrap();
            say(&mut inner, PART);
            break_off(inner.get_mut().get_mut(), end);
        });
        let url = format!("https://localhost:{}", addr.port());
        Route { url, policy }
    }
    struct Route {
        url: String,
        policy: TlsPolicy,
    }
    fn fails(route: &Route, forward: bool, origin: TlsPolicy, url: &str) -> straumr_http::Error {
        let routes = ProxyConnector::new(explicit(&route.url))
            .with_proxy_tls(route.policy.clone())
            .with_origin_tls(origin);
        let connector = HttpConnector::new(routes);
        let client = BlockingClient::new(Config {
            connector: Arc::new(if forward {
                connector.forward_http()
            } else {
                connector
            }),
            ..Config::default()
        });
        client
            .send(Request::get(url).unwrap())
            .and_then(straumr_http::BlockingResponse::bytes)
            .unwrap_err()
    }

    #[test]
    fn the_proxys_tls_is_the_proxys_whatever_it_carries() {
        let anyone = || {
            TlsPolicy::with_trust(
                straumr_tls::tls::Trust::dangerously_accept_invalid_certificates(),
            )
        };
        let url = "http://origin.test/";
        // Asked for a tunnel, behind one, and with the request itself.
        for (replies, forward) in [(&[][..], false), (&[OPEN], false), (&[], true)] {
            let route = breaking(replies, None, End::Garbage);
            let error = fails(&route, forward, anyone(), url);
            assert_eq!(error.kind(), ErrorKind::ProxyTls, "{error:?}");
            let expected = Some((TlsPeer::Proxy, &TlsError::BadRecordMac));
            assert_eq!(error.tls(), expected);
            if let Some(own) = own(&error) {
                assert!(matches!(
                    own,
                    Error::ProxyTls {
                        fault: ProxyTlsFault::Handshake,
                        ..
                    }
                ));
                assert_eq!(own.tls(), expected);
            }
        }
        // An end that is not announced is the end of the answer, as without TLS.
        let route = breaking(&[OPEN], None, End::Cut);
        let error = fails(&route, false, anyone(), url);
        assert_eq!(error.kind(), ErrorKind::Truncated);
        assert_eq!(error.tls(), Some((TlsPeer::Proxy, &TlsError::Truncated)));
    }

    #[test]
    fn the_proxys_tls_under_the_origins_is_not_the_origins() {
        for (end, kind) in [
            (End::Garbage, ErrorKind::Transport),
            (End::Cut, ErrorKind::Truncated),
        ] {
            let (origin, policy) = identity(&[b"http/1.1"]);
            let route = breaking(&[], Some(origin), end);
            let error = fails(&route, false, policy, "https://localhost/");
            assert_eq!(error.kind(), kind, "{error:?}");
            assert_eq!(error.tls(), None);
            // It is there for whoever asks for the stream below.
            let own = std::error::Error::source(&error).unwrap();
            let below = transport_error(own.downcast_ref::<io::Error>().unwrap()).unwrap();
            let expected = match end {
                End::Garbage => TlsError::BadRecordMac,
                End::Cut => TlsError::Truncated,
            };
            assert_eq!(TlsError::of(below), Some(&expected));
        }
    }

    /// Never accepted from while the client runs: a dial waits in the queue.
    fn unasked() -> (std::net::TcpListener, std::net::SocketAddr) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        (listener, addr)
    }
    fn nobody_asked(listener: &std::net::TcpListener) {
        let asked = listener.accept().map(|(_, from)| from);
        assert_eq!(asked.unwrap_err().kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn an_origin_policy_that_cannot_be_used_reaches_no_proxy() {
        let (listener, addr) = unasked();
        let unusable = TlsPolicy::custom(|_, _| Err(io::Error::other("hunter2")));
        let c = client(
            ProxyConnector::new(explicit(&format!("http://{addr}"))).with_origin_tls(unusable),
        );
        let request = Request::get("https://localhost/").unwrap();
        let error = c.send(request).err().unwrap();
        assert_eq!(error.kind(), ErrorKind::TlsSetup);
        assert_eq!(error.tls(), None);
        assert!(!format!("{error:?}").contains("hunter2"));
        nobody_asked(&listener);
    }

    /// It logs in with what it gets through another proxy, and passes on what goes
    /// wrong there.
    struct Elsewhere;
    impl Elsewhere {
        fn failure(proxy: &Proxy) -> Error {
            if proxy.host() == "localhost" {
                return Error::AuthenticationRejected { remembered: false };
            }
            Error::ProxyTls {
                source: io::Error::other(TlsError::BadRecordMac),
                fault: ProxyTlsFault::Handshake,
            }
        }
    }
    impl LoginProvider for Elsewhere {
        fn wants(&self, _: &Proxy) -> bool {
            true
        }
        fn uses_credentials(&self, _: &Proxy) -> bool {
            true
        }
        fn start(&self, _: LoginScheme, proxy: &Proxy) -> Result<Box<dyn Exchange>, LoginError> {
            Err(Self::failure(proxy))?
        }
    }

    #[test]
    fn what_a_login_provider_meets_elsewhere_is_not_about_this_proxy() {
        let addr = serve(|mut s| {
            let refusal =
                b"HTTP/1.1 407 No\r\nProxy-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n";
            say(&mut s, refusal);
        });
        for host in ["localhost", "127.0.0.1"] {
            let route = format!("http://u:p@{host}:{}", addr.port());
            let c = client(ProxyConnector::new(explicit(&route)).with_login(Arc::new(Elsewhere)));
            // Nor is it remembered as a refusal of this login.
            for _ in 0..2 {
                let error = c
                    .send(Request::get("http://o.test/").unwrap())
                    .err()
                    .unwrap();
                assert_eq!(error.kind(), ErrorKind::Proxy, "{error:?}");
                assert_eq!(error.tls(), None);
                let own = own(&error).unwrap();
                let Error::LoginProvider(cause) = own else {
                    panic!("{own:?}")
                };
                assert!(cause.is::<Error>());
                assert_eq!(own.tls(), None);
            }
        }
    }
}

/// The connector judges the client's deadline on the client's clock.
mod clocks {
    use super::*;
    use std::time::Duration;
    use straumr_http::{Clock, SystemClock};
    use straumr_proxy::{Proxy, Route};
    use straumr_test_support::HandClock;

    /// An hour ahead, so on the system's clock its deadlines are far off.
    fn ahead() -> Arc<HandClock> {
        HandClock::at(SystemClock.now() + Duration::from_secs(3600))
    }
    /// Lets `time` pass on this clock once it has been asked, and does not answer.
    fn silent(clock: &Arc<HandClock>, time: Duration) -> std::net::SocketAddr {
        let clock = Arc::clone(clock);
        serve(move |mut s| {
            s.set_read_timeout(None);
            assert!(head(&mut s).ends_with(b"\r\n\r\n"));
            clock.advance(time);
            drop(std::io::copy(&mut s, &mut std::io::sink()));
        })
    }

    fn config(resolver: Resolver, timeout: Duration) -> Config {
        Config {
            connector: Arc::new(HttpConnector::new(ProxyConnector::new(resolver))),
            connect_timeout: timeout,
            ..Config::default()
        }
    }

    #[test]
    fn a_fresh_deadline_is_not_taken_for_a_late_one() {
        let (origin, _) = http_origin();
        let (addr, _) = proxy(Rules::default());
        let timeout = Duration::from_millis(50);
        // Stands still, so on the system's clock its deadlines are soon past.
        let clock = HandClock::new();
        std::thread::sleep(timeout * 2);
        let c = BlockingClient::new(Config {
            clock: Some(clock.handle()),
            ..config(explicit(&format!("http://{addr}")), timeout)
        });
        let url = format!("http://localhost:{}/", origin.port());
        let page = c.send(Request::get(&url).unwrap()).unwrap();
        assert_eq!(page.text().unwrap(), "origin");
    }

    /// The first proxy never answers. Its share of the time is a share of what
    /// the client gives, not of the connector's own longer limit.
    #[test]
    fn a_silent_proxy_leaves_time_on_the_clients_clock() {
        let (origin, _) = http_origin();
        let (live, _) = proxy(Rules::default());
        let clock = ahead();
        let begun = clock.time();
        let second = Duration::from_secs(1);
        let routes = [silent(&clock, second), live]
            .map(|a| Route::Proxy(Proxy::parse(&format!("http://{a}")).unwrap()))
            .to_vec();
        let c = BlockingClient::new(Config {
            clock: Some(clock.handle()),
            ..config(Resolver::routes(routes), second * 2)
        });
        let url = format!("http://localhost:{}/", origin.port());
        let page = c.send(Request::get(&url).unwrap()).unwrap();
        assert_eq!(page.text().unwrap(), "origin");
        // It was asked, and had its share.
        assert_eq!(clock.time() - begun, second);
    }

    /// The time that ran out was the client's. The connector says so itself.
    #[test]
    fn a_deadline_of_the_client_is_reported_with_its_cause() {
        let clock = ahead();
        let second = Duration::from_secs(1);
        let silent = silent(&clock, second);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        let routes = ProxyConnector::new(explicit(&format!("http://{silent}")))
            .on_failure(move |_, e| log.lock().unwrap().push(format!("{e:?}")));
        let c = BlockingClient::new(Config {
            clock: Some(clock.handle()),
            connector: Arc::new(HttpConnector::new(routes)),
            ..config(Resolver::direct(), second)
        });
        let error = c.send(Request::get("http://o.x/").unwrap()).err().unwrap();
        assert_eq!(error.kind(), straumr_http::ErrorKind::ConnectTimeout);
        use straumr_proxy::{ConnectStep, TimeLimit};
        assert!(matches!(
            own(&error),
            Some(straumr_proxy::Error::Timeout {
                step: ConnectStep::Handshake,
                limit: TimeLimit::Caller,
                shared_out: false,
            })
        ));
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    /// Two requests wait for one dial through a silent proxy, the second since half
    /// a second later. A limit of the connector ends the wait of both. The deadline
    /// of the first is only its own, and the second goes on to dial.
    #[test]
    fn only_the_connectors_own_limit_ends_the_wait_of_others() {
        use straumr_http::{ErrorKind, ProtocolPolicy};
        let second = Duration::from_secs(1);
        for (own, client, dials) in [(second, second * 60, 1), (second * 60, second, 2)] {
            let held = Arc::new(Mutex::new(Vec::new()));
            let keep = Arc::clone(&held);
            let silent = serve(move |s| keep.lock().unwrap().push(s));
            let until = |done: &dyn Fn() -> bool| {
                let give_up = SystemClock.now() + LIMIT;
                while !done() {
                    // Without a panic, which would wait for both threads.
                    if SystemClock.now() > give_up {
                        eprintln!("a dial too few, or a request that does not end");
                        std::process::exit(1);
                    }
                    std::thread::yield_now();
                }
            };
            let accepted = |count| until(&|| held.lock().unwrap().len() >= count);
            let clock = HandClock::new();
            let routes = ProxyConnector::new(explicit(&format!("http://{silent}")));
            let c = BlockingClient::new(Config {
                clock: Some(clock.handle()),
                connector: Arc::new(HttpConnector::new(routes.with_timeout(own))),
                protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
                connect_timeout: client,
                ..Config::default()
            });
            let send = || {
                let request = Request::get("http://o.test/").unwrap();
                let error = c.send(request).err().unwrap();
                assert_eq!(error.kind(), ErrorKind::ConnectTimeout);
                // It is the connector's in both, and not that of the wait.
                assert!(std::error::Error::source(&error).is_some());
            };
            std::thread::scope(|s| {
                let first = s.spawn(send);
                accepted(1);
                clock.advance(second / 2);
                let other = s.spawn(send);
                // It has joined the dial before it waits.
                until(&|| clock.waits(client));
                clock.advance(second / 2);
                accepted(dials);
                if dials == 2 {
                    clock.advance(second / 2);
                }
                until(&|| first.is_finished() && other.is_finished());
            });
            assert_eq!(held.lock().unwrap().len(), dials);
        }
    }

    /// Tokio's clock stands still, so on the system's its deadlines are past.
    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn the_runtimes_clock_need_not_be_the_systems() {
        let (origin, _) = http_origin();
        let (addr, _) = proxy(Rules::default());
        let timeout = Duration::from_millis(50);
        // Paused time goes on by itself when all are idle, but not while there is
        // blocking work. It ends with the sender, also if the test fails.
        let (_held, hold) = std::sync::mpsc::channel::<()>();
        drop(tokio::task::spawn_blocking(move || hold.recv()));
        tokio::time::pause();
        std::thread::sleep(timeout * 2);
        let c = straumr_http::Client::tokio(config(explicit(&format!("http://{addr}")), timeout));
        let url = format!("http://localhost:{}/", origin.port());
        let page = c.send(Request::get(&url).unwrap()).await.unwrap();
        assert_eq!(page.text().await.unwrap(), "origin");
    }
}

#[cfg(all(feature = "pac", not(windows), not(target_os = "macos")))]
mod pac {
    use super::*;
    use std::{io::Write, time::Duration};
    use straumr_proxy::{Error, Origin, PacFailure, Route, SystemSettings, Target};

    fn script_server(reply: String) -> String {
        let addr = serve(move |mut s| {
            head(&mut s);
            drop(s.write_all(reply.as_bytes()));
        });
        format!("http://{addr}/proxy.pac")
    }
    fn ok(body: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }
    fn system(url: &str, failure: PacFailure) -> Resolver {
        let mut s = SystemSettings::new(Origin::Application);
        s.pac = Some(straumr_proxy::PacSource::Location(url.into()));
        s.proxies.https =
            straumr_proxy::ProxySlot::from(straumr_proxy::Proxy::parse("manual:1").unwrap());
        Resolver::builder()
            .environment([("", ""); 0])
            .settings(s)
            .pac_failure(failure)
            .lookup_timeout(Duration::from_secs(1))
            .build()
    }
    #[test]
    fn a_script_picks_the_proxy() {
        let (https, _, policy) = https_origin();
        let (addr, log) = proxy(Rules::default());
        let body = format!(
            "function FindProxyForURL(url, host) {{
                if (url.indexOf('secret') >= 0) return 'PROXY leak:1';
                return host == 'localhost' ? 'PROXY {addr}' : 'DIRECT';
            }}"
        );
        let resolver = Resolver::pac_url(&script_server(ok(&body)));
        let c = client(ProxyConnector::new(resolver).with_origin_tls(policy));
        let url = format!("https://localhost:{}/secret", https.port());
        let page = c.send(Request::get(&url).unwrap()).unwrap();
        assert_eq!(page.text().unwrap(), "origin");
        assert_eq!(log.lock().unwrap().len(), 1);
    }
    #[test]
    fn scripts_that_cannot_be_had() {
        let target = Target::parse("https://a.x/").unwrap();
        let closed = straumr_test_support::ClosedPort::new();
        let gone = format!("http://{}/proxy.pac", closed.address());
        let manual = system(&gone, PacFailure::NextSource).lookup(&target);
        assert!(matches!(&manual.unwrap()[..], [Route::Proxy(p)] if p.host() == "manual"));
        let strict = system(&gone, PacFailure::Error).lookup(&target);
        assert!(matches!(strict, Err(Error::PacLookup { .. })));
        assert!(Resolver::pac_url(&gone).lookup(&target).is_err());
        // A server that answers and a script that is broken are never passed
        // over, whatever the policy.
        for reply in [
            "HTTP/1.1 404 No\r\nContent-Length: 0\r\n\r\n".to_string(),
            ok("not a script"),
            ok("function FindProxyForURL() { return 'CARRIER pigeon'; }"),
            ok("function FindProxyForURL() { throw 1; }"),
            ok(&" ".repeat(2 << 20)),
        ] {
            let url = script_server(reply);
            let result = system(&url, PacFailure::NextSource).lookup(&target);
            assert!(matches!(result, Err(Error::PacLookup { .. })), "{result:?}");
        }
        let url = script_server(format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{}/private-pac-token\r\nContent-Length: 0\r\n\r\n",
            closed.address(),
        ));
        let error = system(&url, PacFailure::NextSource)
            .lookup(&target)
            .unwrap_err();
        let failure = fetched(&error);
        assert_eq!(failure.kind(), straumr_http::ErrorKind::Connect);
        assert!(failure.redirected());
        assert_eq!(error.tls(), None);
        no_place(&error, closed.address().port());
        // Nor is one whose server cannot prove who it is, whoever sent us there.
        let (https, _, _) = https_origin();
        let secure = format!("https://localhost:{}/private-pac-token", https.port());
        let sent = script_server(format!(
            "HTTP/1.1 302 Found\r\nLocation: {secure}\r\nContent-Length: 0\r\n\r\n"
        ));
        for (url, redirected) in [(secure, false), (sent, true)] {
            let error = system(&url, PacFailure::NextSource)
                .lookup(&target)
                .unwrap_err();
            let failure = fetched(&error);
            assert_eq!(failure.kind(), straumr_http::ErrorKind::OriginCertificate);
            assert_eq!(failure.redirected(), redirected);
            // It is the server of the script, and not the origin of any request.
            let (peer, cause) = error.tls().unwrap();
            assert_eq!(peer, straumr_proxy::TlsPeer::PacServer);
            assert!(cause.certificate().is_some());
            no_place(&error, https.port());
            // The request that needed the script has it as a failure of the proxy.
            let c = client(ProxyConnector::new(system(&url, PacFailure::NextSource)));
            let error = c.send(Request::get("https://a.x/").unwrap()).err().unwrap();
            assert_eq!(error.kind(), straumr_http::ErrorKind::Proxy);
            assert_eq!(error.tls().unwrap().0, straumr_proxy::TlsPeer::PacServer);
        }
    }
    /// The policy is for the server that was named and for the one that a redirect names. What
    /// the connector says of origins is not asked.
    #[test]
    fn a_script_from_a_server_that_the_application_trusts() {
        use std::sync::atomic::AtomicUsize;
        let target = Target::parse("https://a.x/").unwrap();
        let (config, policy) = identity(&[b"http/1.1"]);
        let fetches = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&fetches);
        let server = serve(move |s| {
            let server = straumr_tls::tls::Connection::server(&config);
            if let Ok(mut s) = straumr_proxy::TlsStream::new(s, server) {
                head(&mut s);
                count.fetch_add(1, SeqCst);
                let reply = ok("function FindProxyForURL() { return 'PROXY secure:1'; }");
                drop(s.write_all(reply.as_bytes()));
                drop(s.close());
            }
        });
        let secure = format!("https://localhost:{}/proxy.pac", server.port());
        let sent = script_server(format!(
            "HTTP/1.1 302 Found\r\nLocation: {secure}\r\nContent-Length: 0\r\n\r\n"
        ));
        let picks = |resolver: &Resolver| {
            let routes = resolver.lookup(&target).unwrap();
            assert!(matches!(&routes[..], [Route::Proxy(p)] if p.host() == "secure"));
        };
        for url in [&secure, &sent] {
            for plain in [Resolver::pac_url(url), system(url, PacFailure::NextSource)] {
                assert!(plain.lookup(&target).is_err());
                let before = fetches.load(SeqCst);
                let trusting = plain.with_pac_tls(policy.clone());
                assert!(trusting.validate().is_empty(), "{:?}", trusting.validate());
                // Once for all that share it, and never for the other one.
                picks(&trusting);
                picks(&trusting.clone());
                assert_eq!(fetches.load(SeqCst), before + 1);
                assert!(plain.lookup(&target).is_err());
            }
        }
        let connector = ProxyConnector::new(Resolver::pac_url(&secure));
        let origins = connector.clone().with_tls(policy.clone());
        assert!(origins.resolver().lookup(&target).is_err());
        picks(connector.with_pac_tls(policy).resolver());
    }
    /// A failure on this side is not remembered: the next lookup asks the policy again.
    #[test]
    fn a_policy_that_fails_is_asked_again() {
        use std::sync::atomic::AtomicUsize;
        let calls = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&calls);
        let policy = straumr_proxy::TlsPolicy::custom(move |name, _| {
            assert_eq!(name, "localhost");
            count.fetch_add(1, SeqCst);
            Err(std::io::ErrorKind::NotFound.into())
        });
        let target = Target::parse("https://a.x/").unwrap();
        let resolver = Resolver::pac_url("https://localhost:1/proxy.pac").with_pac_tls(policy);
        for asked in 1..=2 {
            let error = resolver.lookup(&target).unwrap_err();
            assert_eq!(fetched(&error).kind(), straumr_http::ErrorKind::TlsSetup);
            assert_eq!(calls.load(SeqCst), asked);
        }
    }
    /// Resolvers that trust differently read the settings once, and go on sharing them when
    /// they are read again.
    #[test]
    fn settings_are_shared_whoever_is_trusted() {
        use std::sync::atomic::AtomicUsize;
        let reads = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&reads);
        let clock = straumr_test_support::HandClock::new();
        let one = Resolver::builder()
            .environment([("", ""); 0])
            .clock(clock.handle())
            .settings(straumr_proxy::SettingsSource::reader(move |_| {
                count.fetch_add(1, SeqCst);
                Ok(None)
            }))
            .build();
        let other = one.with_pac_tls(straumr_proxy::TlsPolicy::disabled());
        for expected in 1..=3 {
            for resolver in [&other, &one] {
                assert!(resolver.settings().unwrap().is_none());
                assert_eq!(reads.load(SeqCst), expected);
            }
            clock.advance(Duration::from_secs(60));
        }
    }
    /// The lease that a search begins with is asked for in the environment that was
    /// pinned, also where the settings are the application's own.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn a_pinned_environment_reaches_the_lease() {
        use std::os::unix::fs::PermissionsExt;
        let scratch = straumr_test_support::Scratch::new("pinned-lease");
        let program = scratch.path().join("nmcli");
        std::fs::write(
            &program,
            "#!/bin/sh\n[ -z \"$HOME\" ] && echo \"DHCP4.OPTION[1]:wpad = $LEASED\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let target = Target::parse("https://a.x/").unwrap();
        let resolver = |leased: &str| {
            let mut s = SystemSettings::new(Origin::Application);
            s.auto_detect = true;
            Resolver::builder()
                .environment([("PATH", "/nowhere")])
                .settings(s)
                .helper_environment([
                    ("PATH", scratch.path().to_str().unwrap()),
                    ("LEASED", leased),
                ])
                .unwrap()
                .lookup_timeout(Duration::from_secs(10))
                .build()
        };
        let ask = |leased: &str| resolver(leased).lookup(&target);
        let leased = script_server(ok(
            "function FindProxyForURL() { return 'PROXY leased:1'; }",
        ));
        let routes = ask(&leased).unwrap();
        assert!(matches!(&routes[..], [Route::Proxy(p)] if p.host() == "leased"));
        // The trust for scripts is that for a leased one too.
        let (secure, _, policy) = https_origin();
        let secure = format!("https://localhost:{}/proxy.pac", secure.port());
        let kind = |resolver: Resolver| match resolver.lookup(&target).unwrap_err() {
            Error::PacLookup { cause, .. } => cause.http().map(straumr_http::Error::kind),
            other => panic!("{other:?}"),
        };
        let refused = Some(straumr_http::ErrorKind::OriginCertificate);
        assert_eq!(kind(resolver(&secure)), refused);
        // The server is let in now, and what it has is no script.
        assert_eq!(kind(resolver(&secure).with_pac_tls(policy)), None);
        let error = ask("file:///etc/hosts").unwrap_err();
        assert!(matches!(
            error,
            Error::PacLookup {
                discovery: straumr_proxy::PacDiscovery::Wpad(Some(
                    straumr_proxy::WpadCandidate::Lease { index: 0 }
                )),
                ..
            }
        ));
    }
    /// What the fetch of a script came to.
    fn fetched(error: &Error) -> &straumr_http::Error {
        let Error::PacLookup { discovery, cause } = error else {
            panic!("{error:?}");
        };
        assert_eq!(*discovery, straumr_proxy::PacDiscovery::Named);
        assert!(matches!(**cause, straumr_proxy::PacFailureCause::Fetch(_)));
        cause.http().unwrap()
    }
    /// Neither the text nor any error of the chain says where the script is.
    fn no_place(error: &Error, port: u16) {
        fn origins(error: &straumr_http::Error) {
            assert!(error.origin().is_none());
            error.lost_attempts().iter().for_each(origins);
        }
        let mut link: Option<&(dyn std::error::Error + 'static)> = Some(error);
        while let Some(this) = link {
            let shown = format!("{this:?} {this}");
            for secret in ["private-pac-token", "localhost", &port.to_string()] {
                assert!(!shown.contains(secret), "{secret} in {shown}");
            }
            if let Some(http) = this.downcast_ref::<straumr_http::Error>() {
                origins(http);
            }
            link = this.source();
        }
    }
    #[test]
    fn pac_connection_closed_before_the_response() {
        let target = Target::parse("https://a.x/").unwrap();
        let url = script_server(String::new());
        let routes = system(&url, PacFailure::NextSource)
            .lookup(&target)
            .unwrap();
        assert!(matches!(&routes[..], [Route::Proxy(p)] if p.host() == "manual"));

        let url = script_server(String::new());
        assert!(matches!(
            system(&url, PacFailure::Error).lookup(&target),
            Err(Error::PacLookup { cause, .. }) if matches!(
                &*cause,
                straumr_proxy::PacFailureCause::Unreachable(
                    straumr_proxy::PacUnreachable::Http(error)
                ) if error.kind() == straumr_http::ErrorKind::Truncated
            )
        ));

        let url = script_server("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nx".into());
        assert!(matches!(
            system(&url, PacFailure::NextSource).lookup(&target),
            Err(Error::PacLookup { cause, .. })
                if matches!(*cause, straumr_proxy::PacFailureCause::Fetch(_))
        ));
    }
    #[test]
    fn scripts_from_files_and_text() {
        let target = Target::parse("https://a.x/").unwrap();
        let text = "function FindProxyForURL(u, h) { return 'SOCKS5 s:1; DIRECT'; }";
        let scratch = straumr_test_support::Scratch::new("pac");
        let path = scratch.path().join("proxy-test.pac");
        std::fs::write(&path, text).unwrap();
        for r in [
            Resolver::pac_script(text),
            Resolver::pac_url(&format!("file://{}", path.display())),
        ] {
            let routes = r.lookup(&target).unwrap();
            assert!(matches!(&routes[..], [Route::Proxy(p), Route::Direct]
                if p.to_string() == "socks5h://s:1"));
        }
        assert!(
            Resolver::pac_url("file:///no/such.pac")
                .lookup(&target)
                .is_err()
        );
    }
}

fn forward(routes: ProxyConnector) -> BlockingClient {
    BlockingClient::new(Config {
        connector: Arc::new(HttpConnector::new(routes).forward_http()),
        ..Config::default()
    })
}

#[test]
fn forward_absolute_form_and_redirect_isolation() {
    use std::io::Write;
    let (origin, seen) = http_origin();
    let log = Log::default();
    let requests = std::sync::Arc::<_>::clone(&log);
    let proxy = serve(move |mut s| {
        requests.lock().unwrap().push(head(&mut s));
        write!(
            s,
            "HTTP/1.1 302 Found\r\nLocation: http://{origin}/target\r\nContent-Length: 0\r\n\r\n"
        )
        .unwrap();
    });
    let resolver = Resolver::explicit(&ProxyConfig {
        all: format!("http://u:p@{proxy}").into(),
        no_proxy: "127.0.0.1".into(),
        ..Default::default()
    })
    .unwrap();
    let c = forward(ProxyConnector::new(resolver));
    let mut req = Request::get("http://example.invalid:81/path?q=one#fragment")
        .unwrap()
        .bearer("secret")
        .unwrap();
    req.redirects = Some(straumr_http::Redirect::Follow(
        std::num::NonZeroUsize::new(1).unwrap(),
    ));
    assert_eq!(c.send(req).unwrap().text().unwrap(), "origin");
    assert!(contains(
        &log,
        "GET http://example.invalid:81/path?q=one HTTP/1.1\r\n"
    ));
    assert!(contains(&log, "host: example.invalid:81\r\n"));
    assert!(contains(&log, "proxy-authorization: Basic dTpw\r\n"));
    assert!(contains(&log, "connection: close\r\n"));
    assert!(contains(&seen, "GET /target "));
    assert!(!contains(&seen, "authorization"));
}

/// Forwarding is for HTTP/1.1, which plain `http` stays unless HTTP/2 is known to be
/// spoken there.
#[test]
fn only_prior_knowledge_keeps_plain_http_in_a_tunnel() {
    use std::io::Write;
    use straumr_http::{Protocol, ProtocolPolicy};
    let forwarded = &["GET http://o.test/a HTTP/1.1"][..];
    // In the tunnel, HTTP/2 begins with what looks like a head.
    let tunnelled = &["CONNECT o.test:80 HTTP/1.1", "PRI * HTTP/2.0"][..];
    for (policy, expected) in [
        (ProtocolPolicy::Http1, forwarded),
        (ProtocolPolicy::NegotiateHttp2OverTls, forwarded),
        (ProtocolPolicy::Http2PriorKnowledgeOnHttp, tunnelled),
    ] {
        let log = Log::default();
        let heads = Arc::clone(&log);
        let addr = serve(move |mut s| {
            let first = head(&mut s);
            let tunnel = first.starts_with(b"CONNECT ");
            heads.lock().unwrap().push(first);
            if tunnel {
                s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
                // And no more, so the request fails.
                heads.lock().unwrap().push(head(&mut s));
            } else {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .unwrap();
            }
        });
        let routes = ProxyConnector::new(explicit(&format!("http://{addr}")));
        let c = BlockingClient::new(Config {
            protocol: policy,
            connector: Arc::new(HttpConnector::new(routes).forward_http()),
            ..Config::default()
        });
        let response = c.send(Request::get("http://o.test/a").unwrap());
        if policy == ProtocolPolicy::Http2PriorKnowledgeOnHttp {
            assert!(response.is_err());
        } else {
            assert_eq!(response.unwrap().protocol, Protocol::Http1);
        }
        let heads = log.lock().unwrap();
        let lines = heads
            .iter()
            .map(|head| std::str::from_utf8(head).unwrap().lines().next().unwrap());
        assert!(lines.eq(expected.iter().copied()), "{policy:?} {heads:?}");
    }
}

#[test]
fn forward_health_tracks_establishing_the_proxy_connection() {
    use std::io::Write;
    use straumr_proxy::{Proxy, Route};
    let (server, policy) = identity(&[]);
    // With TLS, so that one that hangs up at once was never reached.
    let rules = Rules {
        tls: Some(server),
        ..Rules::default()
    };
    let door = Arc::clone(&rules.door);
    door.shut.store(true, SeqCst);
    let (first, _) = proxy(rules);
    let second = serve(|mut socket| {
        head(&mut socket);
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
    });
    let routes = [
        format!("https://localhost:{}", first.port()),
        format!("http://{second}"),
    ]
    .map(|url| Route::Proxy(Proxy::parse(&url).unwrap()));
    let connector = ProxyConnector::new(Resolver::routes(routes.to_vec()));
    let client = forward(connector.with_proxy_tls(policy));
    let request = || Request::get("http://origin.invalid/").unwrap();
    assert_eq!(client.send(request()).unwrap().text().unwrap(), "ok");
    assert_eq!(door.knocks.load(SeqCst), 1);
    // Back up, and it has to wait behind the proxy that works.
    door.shut.store(false, SeqCst);
    assert_eq!(client.send(request()).unwrap().text().unwrap(), "ok");
    assert_eq!(door.knocks.load(SeqCst), 1);
}

#[test]
fn redirect_distinguishes_connect_and_forward_challenges() {
    use std::io::Write;
    use straumr_http::{ConnectStage, ErrorKind, Redirect};

    for scheme in ["http", "https"] {
        let proxy = serve(move |mut s| {
            let request = head(&mut s);
            if request.starts_with(b"GET http://first.invalid/ ") {
                write!(s, "HTTP/1.1 303 See Other\r\nLocation: {scheme}://second.invalid/private?token\r\nContent-Length: 0\r\n\r\n").unwrap();
            } else {
                s.write_all(b"HTTP/1.1 407 Login\r\nContent-Length: 0\r\n\r\n")
                    .unwrap();
            }
        });
        let client = forward(ProxyConnector::new(explicit(&format!("http://{proxy}"))));
        let mut request = Request::get("http://first.invalid/").unwrap();
        request.redirects = Some(Redirect::Follow(std::num::NonZeroUsize::new(1).unwrap()));
        let error = client.send(request).err().unwrap();
        let origin = url::Url::parse(&format!("{scheme}://second.invalid"))
            .unwrap()
            .origin();
        assert_eq!(error.origin(), Some(&origin));
        assert_eq!(error.stream(), None);
        let stage = (scheme == "https").then_some(ConnectStage::Connector);
        assert_eq!(error.connect_stage(), stage);
        assert_eq!(error.kind(), ErrorKind::ProxyAuthenticationRequired);
        assert_eq!(error.dispatch(), Some(straumr_http::Dispatch::Sent));
        assert!(error.redirected() && !error.unprocessed());
        assert!(matches!(
            own(&error),
            Some(straumr_proxy::Error::AuthenticationRequired)
        ));
    }
}

/// Both paths see the same sequence of heads. CONNECT answers 407s on
/// the same socket, while forwarding leaves every retry to the caller.
fn scripted_login(user: &str, replies: &'static [(u16, bool)]) -> (ProxyConnector, Log) {
    use std::io::Write;
    let log = Log::default();
    let requests = Arc::clone(&log);
    let address = serve(move |mut socket| {
        loop {
            let request = head(&mut socket);
            if request.is_empty() {
                return;
            }
            let index = {
                let mut requests = requests.lock().unwrap();
                requests.push(request);
                requests.len() - 1
            };
            let Some(&(status, stale)) = replies.get(index) else {
                return;
            };
            let challenge = if status == 407 {
                let flag = if stale { ", stale=true" } else { "" };
                format!("Proxy-Authenticate: Digest realm=r, nonce=n{index}, qop=auth{flag}\r\n")
            } else {
                String::new()
            };
            write!(
                socket,
                "HTTP/1.1 {status} Reply\r\n{challenge}Content-Length: 0\r\n\r\n"
            )
            .unwrap();
            if status != 407 {
                return;
            }
        }
    });
    (
        ProxyConnector::new(explicit(&format!("http://{user}:p@{address}"))),
        log,
    )
}

#[test]
fn only_success_proves_digest_and_only_one_stale_retry_is_allowed() {
    use straumr_http::{ErrorKind, StatusCode};
    const ERRORS: &[(u16, bool)] = &[(407, false), (403, false), (502, false), (407, false)];
    const STALE: &[(u16, bool)] = &[(407, false), (407, true), (407, true)];
    for replies in [ERRORS, STALE] {
        for forwarded in [false, true] {
            let (routes, log) = scripted_login("u", replies);
            let c = if forwarded {
                forward(routes)
            } else {
                client(routes)
            };
            let send = || {
                c.send(Request::get("http://example.invalid/").unwrap())
                    .map(|r| r.status)
                    .map_err(|e| e.kind())
            };
            for &(status, _) in &replies[..replies.len() - 1] {
                let status = StatusCode::from_u16(status).unwrap();
                if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
                    if forwarded {
                        assert_eq!(send(), Err(ErrorKind::ProxyAuthenticationRequired));
                    }
                } else if forwarded {
                    assert_eq!(send(), Ok(status));
                } else {
                    assert_eq!(send(), Err(ErrorKind::ProxyRefused(status)));
                }
            }
            for _ in 0..2 {
                assert_eq!(send(), Err(ErrorKind::ProxyAuthenticationRejected));
            }
            assert_eq!(log.lock().unwrap().len(), replies.len());
            assert!(contains(&log, "proxy-authorization: Digest "));
        }
    }
}

#[test]
fn forward_waits_for_digest_if_basic_cannot_carry_the_user() {
    use straumr_http::ErrorKind;
    let (routes, log) = scripted_login("a%3Ab", &[(407, false), (200, false)]);
    let c = forward(routes);
    let send = || c.send(Request::get("http://example.invalid/").unwrap());
    assert_eq!(
        send().err().map(|e| e.kind()),
        Some(ErrorKind::ProxyAuthenticationRequired)
    );
    assert!(!contains(&log, "proxy-authorization:"));
    assert_eq!(send().unwrap().status, 200);
    assert!(contains(&log, "proxy-authorization: Digest "));
}

/// A request that cannot have its login is not sent without one either.
#[test]
fn a_forwarded_request_without_random_numbers_is_not_sent() {
    use straumr_crypto::rng::{EntropySource, RngError};
    use straumr_http::{Dispatch, ErrorKind, LocalKind};
    let (addr, heads) = until_gone(|head| {
        if head.contains("proxy-authorization: Digest ") {
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_owned()
        } else {
            asks("Digest realm=r, nonce=n, qop=auth")
        }
    });
    let source = Arc::new(Halting::default());
    let c = forward(
        ProxyConnector::new(explicit(&format!("http://u:p@{addr}")))
            .with_entropy(Arc::clone(&source) as Arc<dyn EntropySource>),
    );
    let send = || c.send(Request::get("http://example.invalid/").unwrap());
    // That the proxy wants Digest is learned first.
    let error = send().err().unwrap();
    assert_eq!(error.kind(), ErrorKind::ProxyAuthenticationRequired);
    assert_eq!(heads.recv_timeout(LIMIT).unwrap().len(), 1);

    let error = send().err().unwrap();
    assert_eq!(error.kind(), ErrorKind::Local(LocalKind::Random));
    assert!(matches!(
        own(&error),
        Some(straumr_proxy::Error::Entropy(RngError::Os(5)))
    ));
    assert_eq!(error.dispatch(), Some(Dispatch::NotSent));
    assert!(error.unprocessed());
    assert_eq!(error.connect_stage(), None);
    assert_eq!(error.connection_reused(), None);
    let silent = heads.recv_timeout(LIMIT).unwrap();
    assert!(silent.is_empty(), "{silent:?}");

    source.0.store(true, SeqCst);
    assert_eq!(send().unwrap().status, 200);
    let answer = heads.recv_timeout(LIMIT).unwrap();
    assert_eq!(answer.len(), 1, "{answer:?}");
    assert!(answer[0].contains("nonce=\"n\", nc=00000001"));
}

#[test]
fn success_restores_the_digest_renewal_allowance() {
    use straumr_http::{ErrorKind, StatusCode};
    let (routes, log) = scripted_login(
        "u",
        &[
            (407, false),
            (407, true),
            (200, false),
            (407, true),
            (200, false),
        ],
    );
    let c = forward(routes);
    let send = || {
        c.send(Request::get("http://example.invalid/").unwrap())
            .map(|r| r.status)
            .map_err(|e| e.kind())
    };
    let required = Err(ErrorKind::ProxyAuthenticationRequired);
    assert_eq!(send(), required);
    assert_eq!(send(), required);
    assert_eq!(send(), Ok(StatusCode::OK));
    assert_eq!(send(), required);
    assert_eq!(send(), Ok(StatusCode::OK));
    assert_eq!(log.lock().unwrap().len(), 5);
}

#[test]
fn forward_407_is_terminal_and_remembered() {
    use std::io::Write;
    use straumr_http::ErrorKind;
    for (login, error) in [
        ("", ErrorKind::ProxyAuthenticationRequired),
        ("u:p@", ErrorKind::ProxyAuthenticationRejected),
    ] {
        let log = Log::default();
        let requests = std::sync::Arc::<_>::clone(&log);
        let proxy = serve(move |mut s| {
            requests.lock().unwrap().push(head(&mut s));
            s.write_all(b"HTTP/1.1 407 Login\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        });
        let route = ProxyConnector::new(explicit(&format!("http://{login}{proxy}")));
        let c = forward(route.clone());
        let send = || {
            c.send(Request::new(straumr_http::Method::POST, "http://example.invalid/").unwrap())
                .err()
        };
        let challenged = send().unwrap();
        assert_eq!(challenged.kind(), error);
        assert_eq!(challenged.connect_stage(), None);
        let cause = own(&challenged);
        assert!(match login {
            "" => matches!(cause, Some(straumr_proxy::Error::AuthenticationRequired)),
            _ => matches!(
                cause,
                Some(straumr_proxy::Error::AuthenticationRejected { remembered: false })
            ),
        });
        if !login.is_empty() {
            let again = send().unwrap();
            assert_eq!(again.kind(), error);
            assert!(matches!(
                own(&again),
                Some(straumr_proxy::Error::AuthenticationRejected { remembered: true })
            ));
            assert_eq!(log.lock().unwrap().len(), 1);
            route.clear_refusals();
            assert_eq!(send().unwrap().kind(), error);
            assert_eq!(log.lock().unwrap().len(), 2);
        } else {
            assert!(!contains(&log, "proxy-authorization"));
            assert_eq!(log.lock().unwrap().len(), 1);
        }
    }
}

#[test]
fn direct_tls_and_tunnel_refusals_keep_their_meaning() {
    use std::io::Write;
    use straumr_http::ErrorKind;
    let proxy = serve(|mut s| {
        head(&mut s);
        s.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").unwrap();
    });
    let c = forward(ProxyConnector::new(explicit(&format!("http://{proxy}"))));
    let error = c
        .send(Request::get("https://example.invalid/").unwrap())
        .err()
        .unwrap();
    assert_eq!(
        error.kind(),
        ErrorKind::ProxyRefused(straumr_http::StatusCode::FORBIDDEN)
    );
    assert_eq!(
        error.origin(),
        Some(&url::Url::parse("https://example.invalid").unwrap().origin())
    );
    assert!(matches!(
        own(&error),
        Some(straumr_proxy::Error::Refused {
            status: straumr_http_core::status::FORBIDDEN
        })
    ));
}

#[cfg(all(feature = "pac", not(windows), not(target_os = "macos")))]
#[test]
fn pac_path_changes_do_not_reuse_direct_connections() {
    let (origin, seen) = http_origin();
    let (proxy, log) = proxy(Rules::default());
    let script = format!(
        "function FindProxyForURL(url,host) {{ return url.endsWith('/direct') ? 'DIRECT' : 'PROXY {proxy}'; }}"
    );
    let c = BlockingClient::new(Config {
        max_connections_per_host: 1,
        connector: Arc::new(HttpConnector::new(ProxyConnector::new(
            Resolver::pac_script(&script),
        ))),
        ..Config::default()
    });
    for path in ["direct", "tunnel"] {
        let r = c
            .send(Request::get(&format!("http://{origin}/{path}")).unwrap())
            .unwrap();
        assert_eq!(r.text().unwrap(), "origin");
    }
    assert_eq!(seen.lock().unwrap().len(), 2);
    assert_eq!(log.lock().unwrap().len(), 1);
}

/// The same where the system names the script. Each path has a proxy of its own,
/// so none can be right without the script.
#[cfg(all(feature = "pac", not(windows), not(target_os = "macos")))]
#[test]
fn a_script_of_the_system_is_asked_for_each_path() {
    use straumr_proxy::{Origin, PacSource, SystemSettings};
    let (origin, _) = http_origin();
    let ((one, one_log), (other, other_log)) = (proxy(Rules::default()), proxy(Rules::default()));
    let script = format!(
        "function FindProxyForURL(url,host) {{ return url.endsWith('/one') ? 'PROXY {one}' : 'PROXY {other}'; }}"
    );
    // The origin is on loopback, which no script is asked about otherwise.
    let resolver = Resolver::builder()
        .environment([("NO_PROXY", "<-loopback>")])
        .settings(straumr_proxy::SettingsSource::reader(move |_| {
            let mut s = SystemSettings::new(Origin::Application);
            s.pac = Some(PacSource::Text(script.clone()));
            Ok(Some(s))
        }))
        .build();
    let c = client(ProxyConnector::new(resolver));
    let tunnels = || [&one_log, &other_log].map(|log| log.lock().unwrap().len());
    // The last two are on the connections of the first two.
    for (path, expected) in [
        ("one", [1, 0]),
        ("other", [1, 1]),
        ("one", [1, 1]),
        ("other", [1, 1]),
    ] {
        let r = c
            .send(Request::get(&format!("http://{origin}/{path}")).unwrap())
            .unwrap();
        assert_eq!(r.text().unwrap(), "origin");
        assert_eq!(tunnels(), expected, "{path}");
    }
}

/// Without a script the route is that of the origin, and a connection can be used
/// again for another path.
#[test]
fn one_connection_serves_every_path_without_a_script() {
    use std::io::Write;
    use straumr_http::Redirect;
    let (proxy, _) = proxy(Rules::default());
    let builder = || Resolver::builder().environment([("", ""); 0]);
    for (case, resolver) in [
        ("direct", Resolver::direct()),
        ("explicit", explicit(&format!("http://{proxy}"))),
        (
            "no system",
            builder()
                .settings(straumr_proxy::SettingsSource::Disabled)
                .build(),
        ),
        // No script of the system is asked about loopback.
        (
            "bypassed",
            builder()
                .settings(straumr_proxy::SettingsSource::reader(|_| Ok(None)))
                .build(),
        ),
    ] {
        // The heads of each connection.
        let log: Arc<Mutex<Vec<Vec<String>>>> = Arc::default();
        let heads = Arc::clone(&log);
        let origin = serve(move |mut s| {
            let index = {
                let mut heads = heads.lock().unwrap();
                heads.push(Vec::new());
                heads.len() - 1
            };
            loop {
                let head = String::from_utf8(head(&mut s)).unwrap();
                let Some(path) = head.split(' ').nth(1).map(str::to_owned) else {
                    return;
                };
                let reply = match &*path {
                    "/moved" => "302 Found\r\nLocation: /there",
                    _ => "200 OK",
                };
                heads.lock().unwrap()[index].push(path);
                write!(s, "HTTP/1.1 {reply}\r\nContent-Length: 0\r\n\r\n").unwrap();
            }
        });
        let c = client(ProxyConnector::new(resolver));
        for path in ["a", "b", "moved"] {
            let mut request = Request::get(&format!("http://{origin}/{path}")).unwrap();
            request.redirects = Some(Redirect::Follow(std::num::NonZeroUsize::MIN));
            let response = c.send(request).unwrap();
            assert_eq!(response.status, 200);
            assert_eq!(response.text().unwrap(), "");
        }
        let expected = [["/a", "/b", "/moved", "/there"]];
        assert_eq!(*log.lock().unwrap(), expected, "{case}");
    }
}

#[test]
#[ignore = "requires public Internet and trusted roots"]
fn public_https_through_local_tunnels() {
    use straumr_http::{Protocol, ProtocolPolicy};
    let (addr, log) = proxy(Rules::default());
    for scheme in ["http", "socks5h"] {
        for (url, policy, protocol) in [
            (
                "https://example.com/",
                ProtocolPolicy::Http1,
                Protocol::Http1,
            ),
            (
                "https://www.cloudflare.com/",
                ProtocolPolicy::NegotiateHttp2OverTls,
                Protocol::Http2,
            ),
        ] {
            let connector =
                HttpConnector::new(ProxyConnector::new(explicit(&format!("{scheme}://{addr}"))))
                    .forward_http();
            let c = BlockingClient::new(Config {
                connector: Arc::new(connector),
                protocol: policy,
                ..Config::default()
            });
            let r = c.send(Request::get(url).unwrap()).unwrap();
            eprintln!("{scheme} {url} {:?} {}", r.protocol, r.status);
            assert_eq!(r.protocol, protocol);
            assert!(!r.bytes().unwrap().is_empty());
        }
    }
    assert_eq!(log.lock().unwrap().len(), 4);
}

#[test]
fn node_forward_and_curl_through_local_routes() {
    use std::{
        io::{BufRead, BufReader},
        process::Stdio,
    };
    let Some(node) = straumr_test_support::test_peer("node") else {
        return;
    };
    // Our client goes the same ways without it.
    let curl = straumr_test_support::test_peer("curl");
    let mut node = node
        .command()
        .args([
            "-e",
            r#"
const http = require('node:http')
const origin = http.createServer((req,res) => {
    res.end(req.headers['proxy-authorization'] ? 'leaked' : req.url)
})
origin.listen(0,'127.0.0.1',()=>{
    const base = 'http://127.0.0.1:'+origin.address().port
    const proxy = http.createServer((req,res)=>{
        if(req.url !== base+'/test?q=1' || req.headers['proxy-authorization'] !== 'Basic dTpw') {
            res.writeHead(407).end()
            return
        }
        http.get(req.url,up=>up.pipe(res))
    })
    proxy.listen(0,'127.0.0.1',()=>console.log(base+' '+proxy.address().port))
})
process.stdin.resume()
process.stdin.on('end',()=>process.exit(0))
"#,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(node.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let (origin, port) = line.trim().split_once(' ').unwrap();
    let url = format!("{origin}/test?q=1");
    let (addr, log) = proxy(Rules::default());
    for (route, tunnel) in [
        (format!("http://u:p@127.0.0.1:{port}"), false),
        (format!("http://{addr}"), true),
        (format!("socks5h://{addr}"), true),
    ] {
        let routes = ProxyConnector::new(explicit(&route));
        let c = if tunnel {
            client(routes)
        } else {
            forward(routes)
        };
        let r = c.send(Request::get(&url).unwrap()).unwrap();
        assert_eq!(r.text().unwrap(), "/test?q=1");
        let Some(curl) = &curl else {
            continue;
        };
        let mut curl = curl.command();
        curl.args(["-q", "-fsS", "--noproxy", "", "--proxy", &route]);
        if tunnel && route.starts_with("http:") {
            curl.arg("--proxytunnel");
        }
        let output = curl.arg(&url).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"/test?q=1");
    }
    drop(node.stdin.take());
    assert!(node.wait().unwrap().success());
    let clients = 1 + usize::from(curl.is_some());
    assert_eq!(log.lock().unwrap().len(), 2 * clients);
}

/// A 407 to a forwarded request can be had as it came. The login is judged as
/// without that, once.
#[test]
fn a_forwarded_407_can_be_the_response() {
    use std::io::Write;
    let count = |log: &Log| log.lock().unwrap().len();
    for login in ["", "u:p@", "a%3Ab:p@"] {
        let heads = Log::default();
        let log = Arc::clone(&heads);
        let proxy = serve(move |mut s| {
            log.lock().unwrap().push(head(&mut s));
            s.write_all(b"HTTP/1.1 407 Login\r\nProxy-Authenticate: Basic realm=p\r\nX-Why: this\r\nContent-Length: 4\r\n\r\npage")
                .unwrap();
        });
        let seen = Arc::new(Mutex::new(Vec::new()));
        let told = Arc::clone(&seen);
        let routes = ProxyConnector::new(explicit(&format!("http://{login}{proxy}")))
            .on_failure(move |_, e| told.lock().unwrap().push(format!("{:?}", e.error())));
        let connector = HttpConnector::new(routes).forward_http();
        let c = BlockingClient::new(Config {
            connector: Arc::new(connector.refusals_as_responses()),
            ..Config::default()
        });
        let response = c.send(Request::get("http://o.test/").unwrap()).unwrap();
        assert_eq!(response.status, 407);
        assert_eq!(response.headers["x-why"], "this");
        assert_eq!(response.text().unwrap(), "page");
        assert_eq!((count(&heads), seen.lock().unwrap().len()), (1, 1));
        let again = c.send(Request::get("http://o.test/").unwrap());
        if login == "u:p@" {
            // Refused, so it does not go out again, and there is no response.
            let error = again.err().unwrap();
            let remembered = matches!(
                own(&error),
                Some(straumr_proxy::Error::AuthenticationRejected { remembered: true })
            );
            assert!(remembered, "{error:?}");
            assert_eq!(count(&heads), 1);
        } else {
            assert_eq!(again.unwrap().status, 407);
            assert_eq!(count(&heads), 2);
        }
    }
}

/// The same trouble has the same name whether there is a proxy in between or not.
#[test]
fn a_dial_that_fails_is_named_as_without_a_proxy() {
    use straumr_http::{ConnectStage, Direct, ErrorKind};
    let closed = straumr_test_support::ClosedPort::new();
    let url = format!("http://{}/", closed.address());
    let through = |route: Option<String>| -> Arc<dyn straumr_http::Connector> {
        match route {
            None => Arc::new(Direct::default()),
            Some(route) => Arc::new(HttpConnector::new(ProxyConnector::new(explicit(&route)))),
        }
    };
    for connector in [
        through(None),
        // No proxy for this target, one that is down, and one that has to be asked
        // for an address found here.
        through(Some(String::new())),
        through(Some(format!("http://{}", closed.address()))),
        through(Some(format!("socks5://{}", closed.address()))),
    ] {
        let c = BlockingClient::new(Config {
            connector,
            ..Config::default()
        });
        let error = c.send(Request::get(&url).unwrap()).err().unwrap();
        assert_eq!(error.kind(), ErrorKind::Connect, "{error:?}");
        assert_eq!(error.connect_stage(), Some(ConnectStage::Dial));
    }
}

/// A connector without any time left has nothing to say of TLS where there is
/// none.
#[test]
fn plain_http_never_runs_out_of_time_in_tls() {
    use straumr_proxy::{ConnectStep, Error};
    let c = BlockingClient::new(Config {
        connector: Arc::new(HttpConnector::new(
            ProxyConnector::new(explicit("http://127.0.0.1:9"))
                .with_timeout(std::time::Duration::ZERO),
        )),
        ..Config::default()
    });
    for (url, expected) in [
        ("http://o.test/", ConnectStep::Routes),
        ("https://o.test/", ConnectStep::OriginTls),
    ] {
        let error = c.send(Request::get(url).unwrap()).err().unwrap();
        let named = matches!(own(&error), Some(Error::Timeout { step, .. }) if *step == expected);
        assert!(named, "{url} {error:?}");
    }
}

/// Whoever asks which group a response came over is told of the origin's TLS, through
/// a proxy too, and never of the proxy's own.
#[test]
fn a_response_has_the_handshake_of_its_origin() {
    use straumr_http::Direct;
    let (plain, _) = http_origin();
    let (secure, _, trust) = https_origin();
    let (server, proxy_trust) = identity(&[b"http/1.1"]);
    let (outer, _) = proxy(Rules {
        tls: Some(server),
        ..Rules::default()
    });
    let routes = ProxyConnector::new(explicit(&format!("https://localhost:{}", outer.port())))
        .with_proxy_tls(proxy_trust)
        .with_origin_tls(trust.clone());
    let connectors: [Arc<dyn straumr_http::Connector>; 2] = [
        Arc::new(Direct(trust)),
        Arc::new(HttpConnector::new(routes)),
    ];
    for connector in connectors {
        let c = BlockingClient::new(Config {
            connector,
            ..Config::default()
        });
        let get = |url: String| c.send(Request::get(&url).unwrap()).unwrap();
        let response = get(format!("http://localhost:{}/", plain.port()));
        assert_eq!(response.handshake, None);
        assert_eq!(response.text().unwrap(), "origin");
        // The second is on the same connection.
        for _ in 0..2 {
            let response = get(format!("https://localhost:{}/", secure.port()));
            let settled = response.handshake.unwrap();
            assert_eq!(settled.version, straumr_tls::tls::ProtocolVersion::TLSv1_3);
            assert!(!settled.retried);
            assert_eq!(response.text().unwrap(), "origin");
        }
    }
}
