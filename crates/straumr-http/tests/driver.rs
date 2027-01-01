#![cfg(feature = "blocking")]
use std::{
    io::{self, Read, Write},
    net::TcpListener,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, SystemTime},
};
use straumr_dial::*;
use straumr_http::*;
use straumr_http::{ErrorKind, LocalKind};
#[cfg(feature = "h2")]
use straumr_http_core::h2;
use straumr_test_support::{HandClock, Peer, patience, read_head};

#[path = "driver/bodies.rs"]
mod bodies;
#[path = "driver/deadlines.rs"]
mod deadlines;
#[path = "driver/downloads.rs"]
mod downloads;
#[cfg(feature = "h2")]
#[path = "driver/http2.rs"]
mod http2;
#[path = "driver/pool.rs"]
mod pool;
#[path = "driver/redirects.rs"]
mod redirects;
#[cfg(feature = "tokio")]
#[path = "driver/runtimes.rs"]
mod runtimes;
#[path = "driver/settings.rs"]
mod settings;
#[cfg(unix)]
#[path = "driver/unix.rs"]
mod unix;

const PROTOCOLS: &[HttpProtocol] = &[
    HttpProtocol::Http1,
    #[cfg(feature = "h2")]
    HttpProtocol::Http2,
];
const T: Duration = Duration::from_millis(70);
/// Later than every deadline here that is on a clock moved by hand.
#[cfg(feature = "h2")]
const PAST_ALL: Duration = Duration::from_secs(3600);
fn setup() -> Config {
    Config {
        total_timeout: straumr_base::time::Timeout::After(patience()),
        ..Config::default()
    }
}
fn accept(listener: &TcpListener) -> Peer {
    Peer::accept(listener, patience())
}
fn head(s: &mut Peer) -> String {
    read_head(s).to_ascii_lowercase()
}
/// Say no more, and read until the client hangs up. Closing with the client's
/// frames unread or still on their way makes the system reset the connection,
/// and a reset on Windows discards what the client had not read yet: the answer
/// under test.
fn until_closed(s: &mut Peer) {
    drop(s.shutdown(std::net::Shutdown::Write));
    drop(io::copy(s, &mut io::sink()));
}
/// Why the dial failed, which is the direct cause.
fn dialled(error: &Error) -> &socket::DialError {
    std::error::Error::source(error)
        .and_then(|e| e.downcast_ref())
        .unwrap()
}
fn server(f: impl FnOnce(Peer) + Send + 'static) -> (String, thread::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", l.local_addr().unwrap());
    (url, thread::spawn(move || f(accept(&l))))
}
#[expect(
    clippy::unwrap_in_result,
    reason = "A malformed fixture request or a panicked peer must fail the test independently of the HTTP result"
)]
fn exchange(cfg: Config, serve: impl FnOnce(&mut Peer) + Send + 'static) -> Result<Vec<u8>> {
    let (url, t) = server(move |mut s| {
        head(&mut s);
        serve(&mut s);
    });
    let result = BlockingClient::try_new(cfg)
        .unwrap()
        .send(Request::get(&url).unwrap())
        .and_then(BlockingResponse::bytes);
    straumr_test_support::joined("the peer", patience(), t);
    result
}

#[test]
fn driver_hostile_framing() {
    for prefix in ["", "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nhi"] {
        let error =
            exchange(setup(), move |s| s.write_all(prefix.as_bytes()).unwrap()).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Truncated);
        #[cfg(feature = "h2")]
        assert_eq!(error.stream(), None);
    }
    for response in [
        "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na".into(),
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            .into(),
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n".into(),
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nG\r\n".into(),
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
            .into(),
        format!("HTTP/1.1 200 OK\r\nx: {}\r\n\r\n", "A".repeat(66000)),
        "HTTP/1.1 103 Early Hints\r\n\r\n".repeat(20),
    ] {
        assert!(
            exchange(setup(), move |s| {
                drop(s.write_all(response.as_bytes()));
            })
            .is_err()
        );
    }
    assert_eq!(
        exchange(setup(), |s| s
            .write_all(b"HTTP/1.0 200 OK\r\n\r\nhello")
            .unwrap())
        .unwrap(),
        b"hello"
    );
}
#[test]
fn driver_expect() {
    for mode in 0..3 {
        let clock = HandClock::new();
        let timer = Arc::clone(&clock);
        let (url, t) = server(move |mut s| {
            let h = head(&mut s);
            assert!(h.contains("expect: 100-continue"));
            assert!(h.contains("content-length: 4"));
            if mode == 0 {
                s.write_all(b"HTTP/1.1 103 Hints\r\n\r\nHTTP/1.1 100 Continue\r\n\r\n")
                    .unwrap();
            }
            if mode == 1 {
                s.write_all(b"HTTP/1.1 417 No\r\nContent-Length: 0\r\n\r\n")
                    .unwrap();
                assert_eq!(s.read(&mut [0]).unwrap(), 0);
                return;
            }
            if mode == 2 {
                let at = timer.time() + T;
                until("the continue timer", || waiting_for(&timer, at) > 0, || {});
                timer.advance(T);
            }
            let mut body = [0; 4];
            s.read_exact(&mut body).unwrap();
            assert_eq!(&body, b"test");
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        });
        let mut req = Request::new(Method::POST, &url)
            .unwrap()
            .body(Body::bytes("test"));
        req.expect_continue = true;
        let c = BlockingClient::try_new(Config {
            clock: Some(clock),
            continue_timeout: straumr_base::time::Timeout::After(T),
            ..setup()
        })
        .unwrap();
        let r = c.send(req).unwrap();
        assert_eq!(r.status, if mode == 1 { 417 } else { 200 });
        r.bytes().unwrap();
        straumr_test_support::joined("the peer", patience(), t);
    }
}
/// What makes a client speak this to the `http` servers here.
fn spoken(protocol: HttpProtocol) -> ProtocolPolicy {
    match protocol {
        HttpProtocol::Http1 => ProtocolPolicy::Http1,
        #[cfg(feature = "h2")]
        HttpProtocol::Http2 => ProtocolPolicy::Http2PriorKnowledgeOnHttp,
        _ => unreachable!("{protocol:?}"),
    }
}
struct Never(AtomicUsize);
impl Connector for Never {
    fn connect(&self, _: Target) -> Connect<'_> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::pending())
    }
}
/// How many sleeps there are for this very time.
fn waiting_for(clock: &HandClock, end: straumr_base::time::Reading) -> usize {
    clock.pending().iter().filter(|at| **at == end).count()
}
/// Release blocked peers before failing so scoped joins can finish.
#[track_caller]
fn until(what: &str, done: impl Fn() -> bool, release: impl FnOnce()) {
    let begun = std::time::Instant::now();
    while !done() {
        if begun.elapsed() >= patience() {
            release();
            panic!("waiting for {what}");
        }
        thread::yield_now();
    }
}
/// A field that no list of credentials knows can hold one all the same, and so
/// can the path or the query of a URL in it.
#[test]
fn debug_output_has_header_names_and_no_values() {
    let mut request = Request::get("http://a/path-token?key=query-token")
        .unwrap()
        .header("referer", "http://b/path-token?key=query-token")
        .unwrap()
        .bearer("bearer-token")
        .unwrap();
    for value in ["first-token", "second-token"] {
        request
            .headers
            .append("x-tenant", http::HeaderValue::from_static(value));
    }
    let (url, t) = server(|mut s| {
        head(&mut s);
        s.write_all(
            b"HTTP/1.1 302 Found\r\nLocation: /path-token?key=query-token\r\nX-Tenant: first-token\r\nContent-Length: 0\r\n\r\n",
        )
        .unwrap();
    });
    let response = BlockingClient::try_new(setup())
        .unwrap()
        .send(Request::get(&url).unwrap())
        .unwrap();
    straumr_test_support::joined("the peer", patience(), t);
    for shown in [
        format!("{request:?}"),
        format!("{request:#?}"),
        format!("{:?}", *response),
        format!("{:#?}", *response),
    ] {
        assert!(!shown.contains("token"), "{shown}");
        assert!(!shown.contains("127.0.0.1"), "{shown}");
    }
    // Nothing beside the names either, such as a length.
    assert_eq!(
        format!("{request:?}"),
        r#"Request { method: GET, headers: ["referer", "..", "x-tenant", "x-tenant"], .. }"#
    );
    let shown = format!("{:?}", *response);
    let names = r#"headers: ["location", "x-tenant", "content-length"], .. }"#;
    assert!(shown.ends_with(names), "{shown}");
}
/// Reads until the client has had enough. A peer that hung up after a while
/// could be found gone before the timeout under test is judged.
fn hold(s: &mut Peer) {
    drop(io::copy(s, &mut io::sink()));
}
#[test]
fn driver_policy() {
    let mut h = HeaderMap::new();
    h.insert("retry-after", "123".parse().unwrap());
    assert_eq!(
        retry_after(&h, SystemTime::UNIX_EPOCH).unwrap(),
        Some(Duration::from_secs(123))
    );
    h.insert(
        "retry-after",
        "Thu, 01 Jan 1970 00:02:03 GMT".parse().unwrap(),
    );
    assert_eq!(
        retry_after(&h, SystemTime::UNIX_EPOCH).unwrap(),
        Some(Duration::from_secs(123))
    );
    assert_eq!(
        resume::next_expected(
            &serde_json::json!({"nextExpectedRanges":["10-","2-5"]}),
            resume::CompleteLength(15)
        )
        .unwrap()
        .start,
        resume::ByteOffset(2)
    );
    assert!(resume::download("http://localhost", resume::ByteOffset(3), "W/\"x\"").is_err());
    assert!(
        resume::upload(
            "http://localhost",
            resume::ByteOffset(u64::MAX),
            resume::CompleteLength(10),
            Body::bytes("a")
        )
        .is_err()
    );
    let form = Multipart::new().part(
        "file",
        Some("a"),
        "text/plain\r\nInjected: b",
        Body::empty(),
    );
    let request = Request::get("http://localhost").unwrap();
    assert!(request.multipart(form).is_err());
    let closed = straumr_test_support::ClosedPort::new();
    let error = BlockingClient::try_new(Config {
        addresses: [("localhost", closed.address())].try_into().unwrap(),
        ..Config::default()
    })
    .unwrap()
    .send(Request::get("https://localhost").unwrap())
    .err()
    .unwrap();
    assert_eq!(error.kind(), ErrorKind::Connect, "{error:?}");
    assert_eq!(error.connect_stage(), Some(ConnectStage::Dial));
    assert!(matches!(
        dialled(&error),
        socket::DialError::Unreachable(e) if e.kind() == io::ErrorKind::ConnectionRefused
    ));
    for name in [
        "content-length",
        "transfer-encoding",
        "host",
        "proxy-authorization",
    ] {
        assert!(matches!(
            BlockingClient::default().send(
                Request::get("http://localhost")
                    .unwrap()
                    .header(name, "a")
                    .unwrap()
            ),
            Err(e) if e.kind() == ErrorKind::Invalid
        ));
    }
}

#[cfg(feature = "h2")]
fn frame(kind: u8, flags: u8, id: u32, bytes: &[u8]) -> Vec<u8> {
    let mut data = u32::try_from(bytes.len()).unwrap().to_be_bytes()[1..].to_vec();
    data.extend_from_slice(&[kind, flags]);
    data.extend_from_slice(&id.to_be_bytes());
    data.extend_from_slice(bytes);
    data
}
#[cfg(feature = "h2")]
fn read_frame(s: &mut Peer) -> (u8, Vec<u8>) {
    let mut h = [0; 9];
    s.read_exact(&mut h).unwrap();
    let mut b = vec![0; u32::from_be_bytes([0, h[0], h[1], h[2]]) as usize];
    s.read_exact(&mut b).unwrap();
    (h[3], b)
}
#[cfg(feature = "h2")]
fn h2_peer(f: impl FnOnce(&mut Peer) + Send + 'static) -> (String, thread::JoinHandle<()>) {
    server(move |mut s| {
        let mut preface = [0; 24];
        s.read_exact(&mut preface).unwrap();
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        while read_frame(&mut s).0 != 1 {}
        s.write_all(&frame(4, 0, 0, &[])).unwrap();
        f(&mut s);
    })
}
#[expect(
    clippy::unwrap_in_result,
    reason = "A malformed fixture request or a panicked peer must fail the test independently of HTTP/2 handling"
)]
#[cfg(feature = "h2")]
fn h2_result(data: Vec<u8>) -> Result<Vec<u8>> {
    let (url, t) = h2_peer(move |s| {
        drop(s.write_all(&data));
        until_closed(s);
    });
    let result = BlockingClient::try_new(Config {
        protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
        ..setup()
    })
    .unwrap()
    .send(Request::get(&url).unwrap())
    .and_then(BlockingResponse::bytes);
    straumr_test_support::joined("the peer", patience(), t);
    if let Err(e) = &result {
        assert_eq!(e.dispatch(), Some(Dispatch::Sent));
        assert!(!e.redirected());
        assert_eq!(e.origin(), Some(&Url::parse(&url).unwrap().origin()));
        assert_eq!(e.stream(), h2::frame::StreamId::new(1));
    }
    result
}
#[test]
fn driver_trust_boundary_and_deadline_after_headers() {
    let (url, t) = server(|mut s| {
        head(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
            .unwrap();
    });
    let mut request = Request::get(&url).unwrap();
    request.timeout = Some(straumr_base::time::Timeout::After(T * 2));
    let clock = HandClock::new();
    let response = BlockingClient::try_new(Config {
        clock: Some(clock.handle()),
        ..setup()
    })
    .unwrap()
    .send(request)
    .unwrap();
    straumr_test_support::joined("the peer", patience(), t);
    clock.advance(T * 3);
    assert_eq!(
        response.bytes().unwrap_err().kind(),
        ErrorKind::TotalTimeout
    );
    let secure = BlockingClient::try_new(Config {
        scheme_policy: straumr_http::SchemePolicy::HttpsOnly,
        ..setup()
    })
    .unwrap();
    assert!(matches!(
        secure.send(Request::get(&url).unwrap()),
        Err(e) if e.kind() == ErrorKind::Invalid
    ));
}

#[test]
fn driver_auth_and_form() {
    let (url, t) = server(|mut s| {
        let h = head(&mut s);
        assert!(h.contains("authorization: basic dtpw"));
        assert!(h.contains("content-type: application/x-www-form-urlencoded"));
        let mut form = [0; 9];
        s.read_exact(&mut form).unwrap();
        assert_eq!(&form, b"field=a+b");
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntrue")
            .unwrap();
    });
    let request = Request::new(Method::POST, &url)
        .unwrap()
        .basic("u", "p")
        .unwrap()
        .form(&[("field", "a b")])
        .unwrap();
    assert!(
        BlockingClient::try_new(setup())
            .unwrap()
            .send(request)
            .unwrap()
            .json::<bool>()
            .unwrap()
    );
    straumr_test_support::joined("the peer", patience(), t);
}

#[test]
fn driver_loopback_is_direct_and_cannot_be_overridden_off_host() {
    let never = Arc::new(Never(AtomicUsize::new(0)));
    let mut cfg = Config {
        connector: std::sync::Arc::<Never>::clone(&never),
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
        c.send(Request::get("http://a.test/").unwrap())
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::Invalid)
    );
    let (url, t) = server(|mut s| {
        head(&mut s);
        s.write_all(b"HTTP/1.1 407 Origin\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
    });
    assert_eq!(c.send(Request::get(&url).unwrap()).unwrap().status, 407);
    straumr_test_support::joined("the peer", patience(), t);
    assert_eq!(never.0.load(Ordering::SeqCst), 0);
}

#[test]
fn forwarding_checks_credentials_only_while_writing_the_head() {
    struct Route(Arc<std::sync::atomic::AtomicBool>);
    impl ForwardProxy for Route {
        fn request(&mut self, _: &OriginHost, _: &Cutoff) -> Box<dyn ForwardRequest> {
            Box::new(Route(Arc::<_>::clone(&self.0)))
        }
    }
    impl ForwardRequest for Route {
        fn authorize(self: Box<Self>, _: &http::Method, _: &str) -> ConnectResult<PreparedForward> {
            Ok(PreparedForward {
                header: None,
                exchange: self,
            })
        }
    }
    impl ForwardExchange for Route {
        fn before_first_write(
            &mut self,
            _: straumr_dial::UnsentHead<'_>,
        ) -> ConnectResult<straumr_dial::BeforeWrite> {
            self.before_write().map(|()| straumr_dial::BeforeWrite::Go)
        }
        fn before_write(&mut self) -> ConnectResult<()> {
            if self.0.load(Ordering::SeqCst) {
                Err(ConnectError::new(ConnectReason::AuthenticationRejected))
            } else {
                Ok(())
            }
        }
        fn response(
            self: Box<Self>,
            _: straumr_http_core::Status,
            _: &[&[u8]],
            _: Dispatch,
        ) -> ConnectResult<()> {
            Ok(())
        }
    }
    impl Connector for Route {
        fn connect(&self, target: Target) -> Connect<'_> {
            let login = Route(std::sync::Arc::<_>::clone(&self.0));
            Box::pin(async move {
                let mut stream = Tcp.connect(target).await?;
                stream = Transport::forward(stream.into_parts().io, Box::new(login), Hop::Plain);
                Ok(stream)
            })
        }
    }
    let revoked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let c = BlockingClient::try_new(Config {
        connector: Arc::new(Route(std::sync::Arc::<_>::clone(&revoked))),
        ..setup()
    })
    .unwrap();
    let (url, t) = server(move |mut s| {
        assert!(head(&mut s).starts_with("put http://"));
        revoked.store(true, Ordering::SeqCst);
        s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").unwrap();
        let mut data = [0; 3];
        s.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"abc");
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
    });
    let mut req = Request::new(Method::PUT, &url)
        .unwrap()
        .body(Body::bytes("abc"));
    req.expect_continue = true;
    let r = c.send(req).unwrap();
    assert!(r.upload_complete());
    assert_eq!(r.text().unwrap(), "ok");
    straumr_test_support::joined("the peer", patience(), t);
}

#[test]
fn resolver_failure_keeps_its_cause_and_origin() {
    struct Missing;
    impl Resolver for Missing {
        fn resolve(&self, host: &str, port: u16) -> Resolve {
            assert_eq!((host, port), ("example.invalid", 80));
            let missing = io::Error::new(io::ErrorKind::NotFound, "test resolver");
            Box::pin(async { Err(socket::LookupError::Missing(missing)) })
        }
    }

    let client = BlockingClient::try_new(Config {
        dial: straumr_dial::DialOptions {
            resolver: Some(Arc::new(Missing)),
            ..Default::default()
        },
        ..setup()
    })
    .unwrap();
    let error = client
        .send(Request::get("http://example.invalid/test?secret=value").unwrap())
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
                Err(socket::LookupError::Local(io::Error::from(
                    io::ErrorKind::PermissionDenied,
                )))
            },
            socket,
            Failure::Local,
        ),
    ] {
        let client = BlockingClient::try_new(Config {
            dial: straumr_dial::DialOptions {
                resolver: Some(Arc::new(Fixed(answer))),
                ..Default::default()
            },
            ..setup()
        })
        .unwrap();
        let error = client
            .send(Request::get("http://a.test/").unwrap())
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
