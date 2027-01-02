#![cfg(feature = "http-connector")]
use crate::network::*;

use straumr_dial::{ForwardRequest, PreparedForward, TransportRoute};

/// What a driver asks a connection that forwards for the next request, one for `http://o.test/`.
fn request(route: &mut TransportRoute, clock: &Arc<HandClock>) -> Box<dyn ForwardRequest> {
    let TransportRoute::Forward(proxy) = route else {
        panic!("it leads to the origin");
    };
    let origin = straumr_dial::OriginHost::from_url("http://o.test/".parse().unwrap()).unwrap();
    let deadline = straumr_http::Cutoff::after(clock.handle(), Duration::from_secs(10));
    proxy.request(&origin, &deadline)
}
/// Whether it has the turn with its login, if there is one.
fn has_turn(request: &mut Box<dyn ForwardRequest>) -> bool {
    let mut cx = Context::from_waker(Waker::noop());
    request.poll_ready(&mut cx).is_ready()
}
fn authorize(mut request: Box<dyn ForwardRequest>) -> straumr_dial::ConnectResult<PreparedForward> {
    assert!(has_turn(&mut request));
    request.authorize(&straumr_http::Method::GET, "http://o.test/")
}

// This peer answers once. Announce the close so the pool cannot lend the
// connection again between the end of the page and the read that finds EOF.
const LAST_REFUSAL: &[u8] = b"HTTP/1.1 407 Login\r\nProxy-Authenticate: Basic realm=p\r\n\
    X-Why: this\r\nConnection: close\r\nContent-Length: 4\r\n\r\npage";

fn assert_remembered(error: &straumr_http::Error) {
    assert!(matches!(
        own(error),
        straumr_proxy::RouteError::Handshake(
            straumr_proxy::HandshakeError::AuthenticationRejected { remembered: true }
        )
    ));
}

/// Hold the first connection open until the second GET has asked the pool for a
/// connection. A silent hangup then wins the read before the next login check.
#[cfg(feature = "tokio")]
#[tokio::test]
async fn a_forwarded_refusal_before_eof() {
    for (reply, announced) in [(REFUSED, false), (LAST_REFUSAL, true)] {
        let (close, gate) = async_channel::bounded(1);
        let (fake, heard) = Fake::peers(move || Peer {
            after: AfterReply::Wait(Box::pin(gate.clone())),
            ..Peer::new(reply)
        });
        let routes = through(&["http://u:p@proxy.test:8080"], &fake);
        let connector = HttpConnector::new(routes)
            .forward_http()
            .refusals_as_responses();
        let c = straumr_http::Client::try_tokio(Config {
            connector: straumr_base::Shared::new(Arc::new(connector)),
            ..Config::default()
        })
        .unwrap();
        let response = c.send(get("http://o.test/a?b")).await.unwrap();
        assert_eq!(response.status, 407);
        assert_eq!(response.text().await.unwrap(), "page");
        let first = heard.lock().unwrap().clone();
        let mut next = Box::pin(c.send(get("http://o.test/")));
        let result = poll_once(&mut next).await;
        drop(close);
        let error = match result {
            Some(result) => result,
            None => next.await,
        }
        .unwrap_err();
        if announced {
            assert_remembered(&error);
        } else {
            assert_eq!(error.kind(), ErrorKind::ConnectionClosed);
            assert!(error.connection().is_some());
            assert_eq!(error.connection_reused(), None);
            assert_eq!(error.dispatch(), Some(straumr_dial::Dispatch::NotSent));
            assert!(error.unprocessed());
        }
        assert_eq!(fake.dialled(), ["proxy.test:8080"]);
        assert_eq!(*heard.lock().unwrap(), first);
    }
}

/// All of a configured connector under a client: what the proxy hears, the response, and
/// what is remembered of the login.
#[test]
fn a_forwarded_refusal_without_a_socket() {
    let (fake, heard) = Fake::peers(|| Peer::new(LAST_REFUSAL));
    let told = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&told);
    let routes = through(&["http://u:p@proxy.test:8080"], &fake).on_failure(move |_, e| {
        log.lock()
            .unwrap()
            .push(format!("{:?}", e.route_error().unwrap()));
    });
    let connector = HttpConnector::new(routes).forward_http();
    let c = client(connector.clone().refusals_as_responses());
    let response = c.send(get("http://o.test/a?b")).unwrap();
    assert_eq!(response.status, 407);
    assert_eq!(response.headers["x-why"], "this");
    assert_eq!(response.text().unwrap(), "page");
    let head = String::from_utf8(heard.lock().unwrap().clone()).unwrap();
    assert!(head.starts_with("GET http://o.test/a?b HTTP/1.1\r\n"));
    let mut logins = head
        .lines()
        .filter_map(|line| line.split_once(": "))
        .filter(|(name, _)| name.eq_ignore_ascii_case("proxy-authorization"));
    assert_eq!(logins.next().unwrap().1, "Basic dTpw");
    assert_eq!(fake.dialled(), ["proxy.test:8080"]);
    let fresh = "Handshake(AuthenticationRejected { remembered: false })";
    assert_eq!(*told.lock().unwrap(), [fresh]);

    let error = c.send(get("http://o.test/")).err().unwrap();
    assert_remembered(&error);
    assert!(fake.dialled().is_empty());

    // Without the option the same reply is an error.
    let c = client(HttpConnector::new(through(&["http://u:p@p.test"], &fake)).forward_http());
    let error = c.send(get("http://o.test/")).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::ProxyAuthenticationRejected);
}

/// For a driver of somebody else's. Whoever waits to try the same password goes on as
/// soon as the login fails, though the connection is still held.
#[test]
fn a_login_that_cannot_be_made_gives_up_its_turn() {
    use straumr_base::entropy::EntropySource;
    use straumr_dial::{Connector, TransportParts};
    use straumr_http::Cutoff;
    let (fake, _) = Fake::peers(|| {
        Peer::new(straumr_test_proxy::asks("Digest realm=r, nonce=n, qop=auth").as_bytes())
    });
    let source = Arc::new(straumr_test_proxy::Halting::default());
    // One clock for the login's backoff and the deadlines, which stands still.
    let clock = HandClock::new();
    let route = Route::Proxy(Proxy::parse("http://u:p@proxy.test").unwrap());
    let failures = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&failures);
    let network: Arc<dyn Network> = Arc::<Fake>::clone(&fake);
    let routes = ProxyConnector::new_with_clock(Resolver::routes(vec![route]), clock.handle())
        .with_network(network)
        .on_failure(move |_, e| {
            if matches!(
                e.route_error().unwrap(),
                straumr_proxy::RouteError::Handshake(straumr_proxy::HandshakeError::Entropy(_))
            ) {
                seen.fetch_add(1, SeqCst);
            }
        })
        .with_entropy(straumr_base::entropy::SharedEntropy::from_arc(
            Arc::clone(&source) as Arc<dyn EntropySource>,
        ));
    let connector = HttpConnector::new(routes).forward_http();
    let error = client(connector.clone()).send(get("http://o.test/"));
    let error = error.err().unwrap();
    assert_eq!(error.kind(), ErrorKind::ProxyAuthenticationRequired);
    assert_eq!(fake.dialled().len(), 1);

    let connect = || {
        connector.connect(crate::dial_target(
            "http://o.test/",
            Cutoff::after(clock.handle(), Duration::from_secs(10)),
        ))
    };
    let TransportParts { mut route, io, .. } = block_on(poll_once(connect()))
        .expect("it waits for nobody")
        .unwrap()
        .into_parts();
    let mut turn = request(&mut route, &clock);
    assert!(has_turn(&mut turn));
    assert_eq!(fake.dialled().len(), 1);
    let mut waiting = connect();
    assert!(block_on(poll_once(&mut waiting)).is_none());
    assert!(fake.dialled().is_empty());

    let error = authorize(turn).err().unwrap();
    assert_eq!(
        error.kind(),
        straumr_dial::ErrorKind::Local(straumr_dial::LocalKind::Random)
    );
    assert!(matches!(
        own(&error),
        straumr_proxy::RouteError::Handshake(straumr_proxy::HandshakeError::Entropy(_))
    ));
    assert_eq!(failures.load(SeqCst), 1);
    let next = block_on(poll_once(&mut waiting)).expect("still waits");
    assert_eq!(fake.dialled().len(), 1);
    drop(io);

    source.0.store(true, SeqCst);
    let next = request(&mut next.unwrap().into_parts().route, &clock);
    let header = authorize(next).unwrap().header.unwrap();
    let header = header.to_str().unwrap();
    assert!(header.starts_with("Digest ") && header.contains("nc=00000001"));
}

/// A head with Basic waits for its socket while another connection hears that the proxy wants
/// Digest. The request goes out with that, and once.
#[test]
fn a_head_that_waits_goes_out_with_the_login_that_is_wanted_by_then() {
    #[derive(Default)]
    struct Gate {
        open: std::sync::atomic::AtomicBool,
        waker: Mutex<Option<Waker>>,
    }
    struct Gated(Peer, Arc<Gate>, std::sync::mpsc::Sender<bool>);
    impl AsyncRead for Gated {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for Gated {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            *self.1.waker.lock().unwrap() = Some(cx.waker().clone());
            if self.1.open.load(SeqCst) {
                return Pin::new(&mut self.0).poll_write(cx, buf);
            }
            // Later ones can have Digest, and the test may be gone.
            let _unheard = self.2.send(buf.windows(6).any(|w| w == b"Basic "));
            Poll::Pending
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_close(cx)
        }
    }
    const DONE: &[u8] = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    let gate = Arc::<Gate>::default();
    let (tells, waits) = std::sync::mpsc::channel();
    let heard = Heard::default();
    let (log, shut, dials) = (Arc::clone(&heard), Arc::clone(&gate), AtomicUsize::new(0));
    let fake = Fake::new(move |_| match dials.fetch_add(1, SeqCst) {
        0 => open(Peer::new(DONE)),
        1 => {
            let heard = Arc::clone(&log);
            let peer = Peer {
                heard,
                ..Peer::new(DONE)
            };
            let stream = Gated(peer, Arc::clone(&shut), tells.clone());
            Dialling::local(async { Ok(NetworkStream::new(stream)) })
        }
        _ => open(Peer::new(
            straumr_test_proxy::asks("Digest realm=r, nonce=n, qop=auth, algorithm=SHA-256")
                .as_bytes(),
        )),
    });
    let routes = through(&["http://u:p@proxy.test"], &fake)
        .on_failure(|target, _| assert_eq!(target.port(), 81, "only the one that is asked"));
    let c = client(HttpConnector::new(routes).forward_http());
    // Proven, so that two requests can have the login at once.
    assert_eq!(c.send(get("http://o.test/")).unwrap().status, 200);
    let sending = {
        let c = c.clone();
        std::thread::spawn(move || {
            let body = straumr_http::Body::bytes("body\r\n\r\n");
            let request = Request::builder(straumr_http::Method::POST, "http://o.test/a?b").build();
            c.send(request.unwrap().into_builder().body(body).build().unwrap())
                .map(|r| r.status)
        })
    };
    let basic = waits.recv_timeout(straumr_test_wait::patience());
    assert!(basic.unwrap(), "nothing else is known yet");
    let error = c.send(get("http://o.test:81/")).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::ProxyAuthenticationRequired);
    gate.open.store(true, SeqCst);
    let waker = gate.waker.lock().unwrap().take();
    waker.unwrap().wake();
    let status = straumr_test_wait::joined("request", straumr_test_wait::patience(), sending);
    assert_eq!(status.unwrap(), 200);
    let heard = String::from_utf8(heard.lock().unwrap().clone()).unwrap();
    assert!(heard.starts_with("POST http://o.test/a?b HTTP/1.1\r\n"));
    assert!(!heard.contains("Basic "), "{heard}");
    assert_eq!(heard.matches("proxy-authorization: Digest ").count(), 1);
    assert!(heard.ends_with("\r\n\r\nbody\r\n\r\n"));
    // It is one to this very request.
    let login = crate::logins::field(&heard, "proxy-authorization").unwrap();
    let part = |name: &str| {
        let mut parts = login["Digest ".len()..].split(", ");
        let value = parts.find_map(|part| part.strip_prefix(name)?.strip_prefix('='));
        value.unwrap().trim_matches('"')
    };
    assert_eq!((part("uri"), part("nc")), ("http://o.test/a?b", "00000001"));
    let user = crate::logins::hex(&["u:r:p"]);
    let request = crate::logins::hex(&["POST:http://o.test/a?b"]);
    let expected = crate::logins::hex(&[&user, ":n:00000001:", part("cnonce"), ":auth:", &request]);
    assert_eq!(part("response"), expected);
}

/// A login that Basic cannot carry waits to be asked, and has the turn meanwhile. A tunnel that
/// logs in as somebody else needs none, and hears first that the proxy wants Digest. From
/// then on the request that has not begun has the password, and whether that is out counts for the
/// next one.
#[test]
fn a_head_without_a_login_gets_the_password_with_its_turn() {
    use straumr_dial::{BeforeWrite, Connector, UnsentHead};
    use straumr_http::Cutoff;
    use straumr_proxy::{Exchange, LoginError, LoginIdentity, LoginProvider, LoginScheme};
    struct Other;
    impl LoginProvider for Other {
        fn select(&self, _: &Proxy) -> Option<LoginIdentity> {
            Some(LoginIdentity::INDEPENDENT)
        }
        fn start(&self, _: LoginScheme, _: &Proxy) -> Result<Box<dyn Exchange>, LoginError> {
            panic!("the proxy offers nothing of it")
        }
    }
    for sent in [false, true] {
        let dials = AtomicUsize::new(0);
        let fake = Fake::new(move |_| {
            open(if dials.fetch_add(1, SeqCst) == 0 {
                Peer {
                    full: !sent,
                    takes: 1,
                    ..Peer::new(OPEN)
                }
            } else {
                Peer::new(straumr_test_proxy::asks("Digest realm=r, nonce=n, qop=auth").as_bytes())
            })
        });
        let clock = HandClock::new();
        let route = Route::Proxy(Proxy::parse("http://a%3Ab:p@proxy.test").unwrap());
        let routes = ProxyConnector::new_with_clock(Resolver::routes(vec![route]), clock.handle())
            .with_network(Arc::<Fake>::clone(&fake) as Arc<dyn Network>);
        let other = routes.clone().with_login(Arc::new(Other));
        let connector = HttpConnector::new(routes).forward_http();
        let connect = || {
            connector.connect(crate::dial_target(
                "http://o.test/",
                Cutoff::after(clock.handle(), Duration::from_secs(10)),
            ))
        };
        let opened = block_on(poll_once(connect())).unwrap().unwrap();
        let mut opened = opened.into_parts();
        let mut prepared = authorize(request(&mut opened.route, &clock)).unwrap();
        assert!(prepared.header.is_none());
        let mut approve = || {
            let head = UnsentHead {
                method: &straumr_http::Method::GET,
                uri: "http://o.test/",
            };
            prepared.exchange.before_first_write(head).unwrap()
        };
        assert!(matches!(approve(), BeforeWrite::Go));
        // It has its challenge, and waits for the turn to answer it.
        assert!(block_on(poll_once(other.connect(&origin()))).is_none());
        assert_eq!(fake.dialled().len(), 2);
        let BeforeWrite::Replace(login) = approve() else {
            panic!("it goes without a login")
        };
        assert!(login.to_str().unwrap().starts_with("Digest "));
        assert!(matches!(approve(), BeforeWrite::Go));
        let mut cx = Context::from_waker(Waker::noop());
        let written = Pin::new(&mut *opened.io).poll_write(&mut cx, b"GET");
        assert_eq!(matches!(written, Poll::Ready(Ok(1))), sent);
        let mut next = connect();
        assert!(block_on(poll_once(&mut next)).is_none(), "it has the turn");
        drop(prepared);
        let mut opened = block_on(poll_once(&mut next));
        assert_eq!(opened.is_none(), sent, "whether the password is out");
        if sent {
            clock.advance(Duration::from_secs(2));
            opened = block_on(poll_once(&mut next));
        }
        assert!(matches!(opened, Some(Ok(_))));
    }
}

/// A refusal on another connection can stop an already authorized head.
#[test]
fn a_failure_before_writing_is_reported_once() {
    use straumr_dial::{Connector, Dispatch};
    use straumr_http::Cutoff;
    use straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED;
    let (fake, _) = Fake::peers(|| Peer::new(OPEN));
    let clock = HandClock::new();
    let told = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&told);
    let routes = through(&["http://u:p@proxy.test"], &fake).on_failure(move |_, e| {
        if let straumr_proxy::RouteError::Handshake(
            straumr_proxy::HandshakeError::AuthenticationRejected { remembered },
        ) = e.route_error().unwrap()
        {
            log.lock().unwrap().push(*remembered);
        }
    });
    let connector = HttpConnector::new(routes).forward_http();
    let connect = || {
        block_on(connector.connect(crate::dial_target(
            "http://o.test/",
            Cutoff::after(clock.handle(), Duration::from_secs(10)),
        )))
        .unwrap()
    };
    let (mut one, mut other) = (connect().into_parts(), connect().into_parts());
    let prepare = |route: &mut TransportRoute| authorize(request(route, &clock)).unwrap().exchange;
    // Prove the password so that two requests can have it at once.
    prepare(&mut one.route)
        .response(
            straumr_http_core::Status::new(200).unwrap(),
            &[],
            Dispatch::Sent,
        )
        .unwrap();
    let mut ready = prepare(&mut one.route);
    ready.before_write().unwrap();
    let mut refused = prepare(&mut other.route);
    let error = refused
        .response(PROXY_AUTHENTICATION_REQUIRED, &[], Dispatch::Sent)
        .unwrap_err();
    assert_eq!(
        error.kind(),
        straumr_dial::ErrorKind::ProxyAuthenticationRejected
    );
    let error = ready.before_write().unwrap_err();
    assert!(matches!(
        own(&error),
        straumr_proxy::RouteError::Handshake(
            straumr_proxy::HandshakeError::AuthenticationRejected { remembered: true }
        )
    ));
    assert_eq!(*told.lock().unwrap(), [false, true]);
}

/// The next attempt with a password waits only if this one can have sent it, whatever
/// becomes of the write, and whoever still holds the connection.
#[test]
fn a_login_is_in_doubt_once_the_stream_can_have_taken_it() {
    use straumr_dial::Connector;
    use straumr_http::Cutoff;
    #[derive(Clone, Copy, Debug)]
    enum Write {
        Takes(usize),
        Waits,
        Fails,
        Panics,
    }
    use Write::*;
    struct Scripted(std::slice::Iter<'static, Write>);
    impl AsyncRead for Scripted {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
    }
    impl AsyncWrite for Scripted {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            match self.0.next() {
                Some(&Takes(n)) => Poll::Ready(Ok(n)),
                Some(Waits) | None => Poll::Pending,
                Some(Fails) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                Some(Panics) => panic!("a stream that panics"),
            }
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    let (basic, waits_to_be_asked) = ("http://u:p@proxy.test", "http://a%3Ab:p@proxy.test");
    for (login, bytes, writes, doubt) in [
        (basic, &b"GET"[..], &[][..], false),
        (basic, b"GET", &[Waits], false),
        (basic, b"GET", &[Takes(0), Waits], false),
        (basic, b"", &[Fails], false),
        (basic, b"GET", &[Takes(1)], true),
        (basic, b"GET", &[Takes(1), Waits, Takes(0)], true),
        (basic, b"GET", &[Waits, Fails], true),
        (basic, b"GET", &[Panics], true),
        // The password is not in it.
        (waits_to_be_asked, b"GET", &[Takes(3), Fails], false),
    ] {
        let case = format!("{login} {writes:?}");
        let fake = Fake::new(move |_| {
            let stream = Scripted(writes.iter());
            Dialling::local(async { Ok(NetworkStream::new(stream)) })
        });
        let clock = HandClock::new();
        let route = Route::Proxy(Proxy::parse(login).unwrap());
        let routes = ProxyConnector::new_with_clock(Resolver::routes(vec![route]), clock.handle())
            .with_network(Arc::<Fake>::clone(&fake) as Arc<dyn Network>);
        let connector = HttpConnector::new(routes).forward_http();
        let connect = || {
            connector.connect(crate::dial_target(
                "http://o.test/",
                Cutoff::after(clock.handle(), Duration::from_secs(10)),
            ))
        };
        let opened = block_on(poll_once(connect()))
            .unwrap()
            .unwrap()
            .into_parts();
        let (mut route, mut io) = (opened.route, opened.io);
        let mut prepared = authorize(request(&mut route, &clock)).unwrap();
        assert_eq!(prepared.header.is_some(), login == basic, "{case}");
        prepared.exchange.before_write().unwrap();
        for step in writes {
            prepared.exchange.before_write().unwrap();
            let mut cx = Context::from_waker(Waker::noop());
            let write =
                std::panic::AssertUnwindSafe(|| Pin::new(&mut *io).poll_write(&mut cx, bytes));
            let written = std::panic::catch_unwind(write);
            let as_scripted = match (step, &written) {
                (Takes(n), Ok(Poll::Ready(Ok(taken)))) => n == taken,
                (Waits, Ok(Poll::Pending))
                | (Fails, Ok(Poll::Ready(Err(_))))
                | (Panics, Err(_)) => true,
                _ => false,
            };
            assert!(as_scripted, "{case}: {written:?}");
        }
        let mut next = connect();
        assert!(block_on(poll_once(&mut next)).is_none(), "{case}: no turn");
        drop(prepared);
        let mut opened = block_on(poll_once(&mut next));
        assert_eq!(opened.is_none(), doubt, "{case}");
        if doubt {
            clock.advance(Duration::from_secs(2));
            opened = block_on(poll_once(&mut next));
        }
        assert!(matches!(opened, Some(Ok(_))), "{case}");
        drop(io);
    }
}

/// What the requests before have written says nothing of the one that is on the connection now.
/// An answer that proves nothing of the password leaves the next one in doubt as ever.
#[test]
fn each_request_of_a_connection_has_a_doubt_of_its_own() {
    use straumr_dial::{Connector, Dispatch};
    use straumr_http::Cutoff;
    let (fake, _) = Fake::peers(|| Peer::new(OPEN));
    let clock = HandClock::new();
    let route = Route::Proxy(Proxy::parse("http://u:p@proxy.test").unwrap());
    let routes = ProxyConnector::new_with_clock(Resolver::routes(vec![route]), clock.handle())
        .with_network(Arc::<Fake>::clone(&fake) as Arc<dyn Network>);
    let connector = HttpConnector::new(routes).forward_http();
    let connect = || {
        connector.connect(crate::dial_target(
            "http://o.test/",
            Cutoff::after(clock.handle(), Duration::from_secs(10)),
        ))
    };
    let opened = block_on(poll_once(connect()))
        .unwrap()
        .unwrap()
        .into_parts();
    let (mut route, mut io) = (opened.route, opened.io);
    let mut write = || {
        let written = Pin::new(&mut *io).poll_write(&mut Context::from_waker(Waker::noop()), b"G");
        assert!(matches!(written, Poll::Ready(Ok(1))));
    };
    for _ in 0..2 {
        let mut first = authorize(request(&mut route, &clock)).unwrap();
        write();
        let status = straumr_http_core::status::BAD_GATEWAY;
        first
            .exchange
            .response(status, &[], Dispatch::Sent)
            .unwrap();
        // Nothing of this one goes out.
        drop(authorize(request(&mut route, &clock)).unwrap());
    }
    let last = authorize(request(&mut route, &clock)).unwrap();
    write();
    drop(last);
    let mut next = request(&mut route, &clock);
    assert!(!has_turn(&mut next));
    clock.advance(Duration::from_secs(2));
    assert!(has_turn(&mut next));
    assert!(authorize(next).unwrap().header.is_some());
}

/// The same under the client: the proxy accepts connections and takes nothing.
#[test]
fn a_request_that_never_left_does_not_slow_the_next() {
    let (fake, heard) = Fake::peers(|| Peer {
        full: true,
        ..Peer::new(OPEN)
    });
    // The login's backoff would never end.
    let clock = HandClock::new();
    let route = Route::Proxy(Proxy::parse("http://u:p@proxy.test").unwrap());
    let routes = ProxyConnector::new_with_clock(Resolver::routes(vec![route]), clock.handle())
        .with_network(Arc::<Fake>::clone(&fake) as Arc<dyn Network>);
    let c = client(HttpConnector::new(routes).forward_http());
    for _ in 0..2 {
        let request = get("http://o.test/")
            .into_builder()
            .head_timeout(straumr_base::time::Timeout::After(Duration::from_millis(
                20,
            )))
            .build()
            .unwrap();
        let error = c.send(request).err().unwrap();
        assert_eq!(error.kind(), ErrorKind::HeadTimeout);
        assert_eq!(fake.dialled().len(), 1);
    }
    assert!(heard.lock().unwrap().is_empty());
}

/// A proxy that did not wait for the login has not refused it.
#[test]
fn an_early_refusal_is_not_remembered() {
    let (fake, _) = Fake::peers(|| Peer {
        takes: 5,
        ..Peer::new(REFUSED)
    });
    let routes = through(&["http://u:p@proxy.test"], &fake)
        .with_login_backoff(straumr_base::time::Timeout::After(Duration::ZERO));
    let c = client(
        HttpConnector::new(routes)
            .forward_http()
            .refusals_as_responses(),
    );
    for _ in 0..2 {
        assert_eq!(c.send(get("http://o.test/")).unwrap().status, 407);
        assert_eq!(fake.dialled().len(), 1);
    }
}

#[test]
fn a_refused_tunnel_is_an_error_whatever_the_option() {
    let (fake, heard) = Fake::peers(|| Peer::new(REFUSED));
    let routes = through(&["http://u:p@proxy.test"], &fake);
    let c = client(HttpConnector::new(routes).refusals_as_responses());
    let error = c.send(get("http://o.test/")).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::ProxyAuthenticationRejected);
    assert_eq!(error.connect_stage(), Some(ConnectStage::Connector));
    assert!(heard.lock().unwrap().starts_with(b"CONNECT o.test:80 "));
}

/// A Basic refusal has the same lifetime through CONNECT and forwarding.
/// Only the exchange that actually reached the peer discloses a password.
#[test]
fn both_routes_remember_a_rejected_basic_login() {
    for forward in [false, true] {
        let (fake, heard) = Fake::peers(|| Peer::new(REFUSED));
        let log = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&log);
        let routes = through(&["http://u:p@proxy.test"], &fake).on_failure(move |_, failure| {
            let straumr_proxy::RouteError::Handshake(
                straumr_proxy::HandshakeError::AuthenticationRejected { remembered },
            ) = failure.route_error().unwrap()
            else {
                panic!("{failure:?}")
            };
            seen.lock().unwrap().push(*remembered);
        });
        let mut connector = HttpConnector::new(routes);
        if forward {
            connector = connector.forward_http();
        }
        let client = client(connector);
        for expected in [false, true] {
            let error = client.send(get("http://o.test/")).err().unwrap();
            assert!(
                matches!(own(&error),straumr_proxy::RouteError::Handshake(straumr_proxy::HandshakeError::AuthenticationRejected{remembered}) if *remembered==expected),
                "{error:?}"
            );
        }
        assert_eq!(fake.dialled(), ["proxy.test:80"]);
        assert_eq!(*log.lock().unwrap(), [false, true]);
        let wire = String::from_utf8(heard.lock().unwrap().clone())
            .unwrap()
            .to_ascii_lowercase();
        assert!(
            wire.starts_with(if forward {
                "get http://o.test/ "
            } else {
                "connect o.test:80 "
            }),
            "{wire}"
        );
        assert_eq!(wire.matches("proxy-authorization: basic dtpw").count(), 1);
    }
}

#[test]
fn forwarded_digest_exhaustion_is_lifted_by_an_outstanding_success() {
    use straumr_dial::{Connector, Dispatch};
    use straumr_http::Cutoff;
    use straumr_http_core::status::{OK, PROXY_AUTHENTICATION_REQUIRED as REQUIRED};
    use straumr_proxy::model::{ForwardDispatch, ForwardLogin};
    use straumr_proxy::telemetry::Event;
    for responses in [false, true] {
        let (fake, _) = Fake::peers(|| Peer::new(OPEN));
        let clock = HandClock::new();
        let routes = through(&["http://u:p@proxy.test"], &fake);
        let mut connector = HttpConnector::new(routes.clone()).forward_http();
        if responses {
            connector = connector.refusals_as_responses();
        }
        let connect = || {
            block_on(connector.connect(crate::dial_target(
                "http://o.test/",
                Cutoff::after(clock.handle(), Duration::from_secs(10)),
            )))
            .unwrap()
            .into_parts()
        };
        let mut a = connect();
        let mut b = connect();
        let ask = |route: &mut TransportRoute| authorize(request(route, &clock)).unwrap().exchange;
        let stale = [&b"Digest realm=r, nonce=n, qop=auth, stale=true"[..]];
        let challenge =
            |route: &mut TransportRoute| ask(route).response(REQUIRED, &stale, Dispatch::Sent);
        assert_eq!(challenge(&mut a.route).is_ok(), responses);
        ask(&mut a.route).response(OK, &[], Dispatch::Sent).unwrap();
        let mut pending = ask(&mut b.route);
        // Even a proven login cannot register two heads on the same stream.
        assert!(authorize(request(&mut b.route, &clock)).is_err());
        assert_eq!(challenge(&mut a.route).is_ok(), responses);
        let (result, events) =
            straumr_test_events::observed_as::<Event, _>(|| challenge(&mut a.route));
        if responses {
            result.unwrap();
        } else {
            let error = result.unwrap_err();
            assert_eq!(
                error.kind(),
                straumr_dial::ErrorKind::ProxyDigestRenewalExhausted
            );
            assert!(matches!(
                own(&error),
                straumr_proxy::RouteError::Handshake(
                    straumr_proxy::HandshakeError::DigestRenewalExhausted { remembered: false }
                )
            ));
        }
        assert!(
            events
                .iter()
                .any(|e| matches!(e, Event::ProxyLoginExhausted { .. }))
        );
        assert!(events.iter().any(|e| matches!(
            e,
            Event::ProxyForward407 {
                dispatch: ForwardDispatch::Sent(ForwardLogin::Exhausted),
                ..
            }
        )));
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, Event::ProxyPasswordRefused { .. }))
        );
        let error = block_on(routes.check(&origin())).unwrap_err();
        assert!(matches!(
            error.route_error().unwrap(),
            straumr_proxy::RouteError::Handshake(
                straumr_proxy::HandshakeError::DigestRenewalExhausted { remembered: true }
            )
        ));
        pending.response(OK, &[], Dispatch::Sent).unwrap();
        block_on(routes.check(&origin())).unwrap();
        assert_eq!(routes.refusal_count(), 0);
        drop(ask(&mut b.route));
    }
}
