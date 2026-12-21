#![cfg(all(feature = "high-level-client", feature = "blocking"))]
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, SystemTime},
};
use straumr_http::*;

const T: Duration = Duration::from_millis(70);
fn setup() -> Config {
    Config {
        total_timeout: Duration::from_secs(3),
        ..Config::default()
    }
}
fn accept(listener: &TcpListener) -> TcpStream {
    let (s, _) = listener.accept().unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s
}
fn head(s: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    while !buf.ends_with(b"\r\n\r\n") {
        let mut b = [0];
        s.read_exact(&mut b).unwrap();
        buf.push(b[0]);
    }
    String::from_utf8(buf).unwrap().to_ascii_lowercase()
}
fn server(f: impl FnOnce(TcpStream) + Send + 'static) -> (String, thread::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", l.local_addr().unwrap());
    (url, thread::spawn(move || f(accept(&l))))
}
#[expect(
    clippy::unwrap_in_result,
    reason = "A malformed fixture request or a panicked peer must fail the test independently of the HTTP result"
)]
fn exchange(cfg: Config, serve: impl FnOnce(&mut TcpStream) + Send + 'static) -> Result<Vec<u8>> {
    let (url, t) = server(move |mut s| {
        head(&mut s);
        serve(&mut s);
    });
    let result = BlockingClient::new(cfg)
        .send(Request::get(&url).unwrap())
        .and_then(BlockingResponse::bytes);
    t.join().unwrap();
    result
}

#[test]
fn driver_hostile_framing() {
    for prefix in ["", "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nhi"] {
        let error =
            exchange(setup(), move |s| s.write_all(prefix.as_bytes()).unwrap()).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Truncated);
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
            let mut body = [0; 4];
            s.read_exact(&mut body).unwrap();
            assert_eq!(&body, b"test");
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        });
        let mut req = Request::new(Method::POST, &url)
            .unwrap()
            .body(Body::bytes(b"test"));
        req.expect_continue = true;
        let c = BlockingClient::new(Config {
            continue_timeout: T,
            ..setup()
        });
        let r = c.send(req).unwrap();
        assert_eq!(r.status, if mode == 1 { 417 } else { 200 });
        r.bytes().unwrap();
        t.join().unwrap();
    }
}
struct Never(AtomicUsize);
impl Connector for Never {
    fn connect(&self, _: Target) -> Connect {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::pending())
    }
}
#[test]
fn driver_deadlines() {
    let never = Arc::new(Never(AtomicUsize::new(0)));
    let c = BlockingClient::new(Config {
        protocol: Protocol::Http2,
        connector: std::sync::Arc::<Never>::clone(&never),
        connect_timeout: T,
        ..setup()
    });
    let gate = std::sync::Barrier::new(4);
    thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                gate.wait();
                assert!(matches!(
                    c.send(Request::get("http://dummy/").unwrap()),
                    Err(Error::ConnectTimeout)
                ));
            });
        }
    });
    assert_eq!(never.0.load(Ordering::SeqCst), 1);
    assert_eq!(
        exchange(
            Config {
                idle_timeout: T,
                ..setup()
            },
            |s| {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na")
                    .unwrap();
                thread::sleep(T * 3);
            }
        ),
        Err(Error::IdleTimeout)
    );
    assert_eq!(
        exchange(
            Config {
                head_timeout: T,
                ..setup()
            },
            |_| thread::sleep(T * 3)
        ),
        Err(Error::HeadTimeout)
    );
    assert_eq!(
        exchange(
            Config {
                total_timeout: T * 2,
                idle_timeout: T,
                ..setup()
            },
            |s| {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n")
                    .unwrap();
                for _ in 0..12 {
                    thread::sleep(T / 3);
                    if s.write_all(b".").is_err() {
                        break;
                    }
                }
            }
        ),
        Err(Error::TotalTimeout)
    );
}
#[test]
fn driver_bad_upload() {
    for length in [3, 5] {
        let (url, t) = server(|mut s| {
            drop(io::copy(&mut s, &mut io::sink()));
        });
        let r = Request::new(Method::PUT, &url)
            .unwrap()
            .body(Body::reader(io::Cursor::new(*b"abcd"), Some(length)));
        assert!(matches!(
            BlockingClient::new(setup()).send(r),
            Err(Error::Upload)
        ));
        t.join().unwrap();
    }
}
#[test]
fn driver_override_redirect() {
    let (url, peer) = server(|mut s| {
        let received = head(&mut s);
        assert!(!received.contains("secret"));
        assert!(!received.contains("cookie"));
        assert!(received.starts_with("get / "));
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
    });
    let (from, t) = server(move |mut s| {
        let received = head(&mut s);
        assert!(received.contains("host: site.invalid\r\n"));
        assert!(received.contains("user-agent: secret"));
        write!(
            s,
            "HTTP/1.1 302 Found\r\nLocation: {url}\r\nContent-Length: 0\r\n\r\n"
        )
        .unwrap();
    });
    let mut cfg = Config {
        redirects: Redirect::Follow(std::num::NonZeroUsize::new(1).unwrap()),
        user_agent: Some({
            let mut agent = http::HeaderValue::from_static("secret");
            agent.set_sensitive(true);
            agent
        }),
        ..setup()
    };
    cfg.addresses.insert(
        "site.invalid".into(),
        from[7..from.len() - 1].parse().unwrap(),
    );
    let r = Request::get("http://site.invalid/")
        .unwrap()
        .bearer("secret")
        .unwrap()
        .header("X-Tenant", "secret")
        .unwrap()
        .header("cookie", "session=x")
        .unwrap();
    assert_eq!(
        BlockingClient::new(cfg).send(r).unwrap().text().unwrap(),
        "ok"
    );
    t.join().unwrap();
    peer.join().unwrap();
}
#[test]
fn driver_policy() {
    let mut h = HeaderMap::new();
    h.insert("retry-after", "123".parse().unwrap());
    assert_eq!(
        retry_after(&h, SystemTime::UNIX_EPOCH),
        Some(Duration::from_secs(123))
    );
    h.insert(
        "retry-after",
        "Thu, 01 Jan 1970 00:02:03 GMT".parse().unwrap(),
    );
    assert_eq!(
        retry_after(&h, SystemTime::UNIX_EPOCH),
        Some(Duration::from_secs(123))
    );
    assert_eq!(
        resume::next_expected(&serde_json::json!({"nextExpectedRanges":["10-","2-5"]}), 15),
        Ok(2)
    );
    assert!(resume::download("http://localhost", 3, "W/\"x\"").is_err());
    assert!(resume::upload("http://localhost", u64::MAX, 10, Body::bytes(b"a")).is_err());
    assert!(
        Multipart::new()
            .part("file", Some("bad\r\nInjected"), "text/plain", Body::empty())
            .is_err()
    );
    assert!(matches!(
        BlockingClient::default().send(Request::get("https://localhost").unwrap()),
        Err(e) if e == Error::Connect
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
            Err(Error::Invalid)
        ));
    }
}

fn frame(kind: u8, flags: u8, id: u32, bytes: &[u8]) -> Vec<u8> {
    let mut data = u32::try_from(bytes.len()).unwrap().to_be_bytes()[1..].to_vec();
    data.extend_from_slice(&[kind, flags]);
    data.extend_from_slice(&id.to_be_bytes());
    data.extend_from_slice(bytes);
    data
}
fn read_frame(s: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut h = [0; 9];
    s.read_exact(&mut h).unwrap();
    let mut b = vec![0; u32::from_be_bytes([0, h[0], h[1], h[2]]) as usize];
    s.read_exact(&mut b).unwrap();
    (h[3], b)
}
fn h2_peer(f: impl FnOnce(&mut TcpStream) + Send + 'static) -> (String, thread::JoinHandle<()>) {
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
fn h2_result(data: Vec<u8>) -> Result<Vec<u8>> {
    let (url, t) = h2_peer(move |s| {
        drop(s.write_all(&data));
        // Drain until the client hangs up. Closing with the client's frames
        // still unread makes Windows reset the connection, and a reset there
        // discards what the client had not read yet: the frame under test.
        drop(s.shutdown(std::net::Shutdown::Write));
        drop(std::io::copy(s, &mut std::io::sink()));
    });
    let result = BlockingClient::new(Config {
        protocol: Protocol::Http2,
        ..setup()
    })
    .send(Request::get(&url).unwrap())
    .and_then(BlockingResponse::bytes);
    t.join().unwrap();
    result
}
#[test]
fn driver_h2_framing_floods_and_refusal() {
    assert_eq!(
        h2_result(frame(3, 0, 1, &7u32.to_be_bytes())),
        Err(Error::Refused)
    );
    assert_eq!(h2_result(frame(7, 0, 0, &[0; 8])), Err(Error::Refused));
    assert_eq!(
        h2_result(frame(3, 0, 1, &8u32.to_be_bytes())),
        Err(Error::Reset(8))
    );
    let mut oversized = vec![0x88];
    oversized.extend_from_slice(&[0x90; 3000]);
    for bytes in [
        frame(1, 5, 1, &oversized),
        frame(1, 5, 1, b"\x88\x0f\x0d\x01\x33"),
        frame(1, 4, 1, b"\x88"),
        frame(1, 4, 1, b"\x48\x03\x31\x30\x33").repeat(20),
        frame(0, 1, 1, b"no head"),
        frame(6, 0, 0, &[0; 8]).repeat(1100),
        [frame(1, 1, 1, &[0x88]), frame(9, 0, 1, &[]).repeat(40)].concat(),
    ] {
        assert!(h2_result(bytes).is_err());
    }
}
#[test]
fn driver_h2_ping_timeout() {
    let (url, t) = h2_peer(|s| {
        loop {
            let (ty, mut bytes) = read_frame(s);
            if ty == 6 {
                bytes[0] ^= 1;
                s.write_all(&frame(6, 1, 0, &bytes)).unwrap();
                break;
            }
        }
        thread::sleep(T * 3);
    });
    let c = BlockingClient::new(Config {
        protocol: Protocol::Http2,
        ping_timeout: T,
        ping_interval: straumr_http::NonZeroDuration::new(T),
        ..setup()
    });
    assert!(matches!(
        c.send(Request::get(&url).unwrap()),
        Err(Error::PingTimeout)
    ));
    t.join().unwrap();
}
#[test]
fn driver_h2_expect_rejected_and_cancel() {
    let (url, t) = h2_peer(|s| {
        s.write_all(&frame(1, 5, 1, b"\x08\x03\x34\x31\x37"))
            .unwrap();
        loop {
            let (ty, _) = read_frame(s);
            assert_ne!(ty, 0);
            if ty == 3 {
                break;
            }
        }
    });
    let c = BlockingClient::new(Config {
        protocol: Protocol::Http2,
        ..setup()
    });
    let mut r = Request::new(Method::PUT, &url)
        .unwrap()
        .body(Body::bytes(b"secret"));
    r.expect_continue = true;
    let response = c.send(r).unwrap();
    assert_eq!(response.status, 417);
    response.bytes().unwrap();
    t.join().unwrap();
}

#[test]
fn driver_pool_expiry_and_unread_drop() {
    for unread in [false, true] {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", l.local_addr().unwrap());
        let t = thread::spawn(move || {
            let mut s = accept(&l);
            head(&mut s);
            let n = if unread { 10 } else { 1 };
            write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\na").unwrap();
            assert_eq!(s.read(&mut [0]).unwrap(), 0);
            let mut s = accept(&l);
            head(&mut s);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nb")
                .unwrap();
        });
        let c = BlockingClient::new(Config {
            idle_pool: Some(straumr_http::IdlePool {
                timeout: straumr_http::NonZeroDuration::new(T).unwrap(),
                ..Config::default().idle_pool.unwrap()
            }),
            ..setup()
        });
        let r = c.send(Request::get(&url).unwrap()).unwrap();
        if unread {
            drop(r);
        } else {
            assert_eq!(r.text().unwrap(), "a");
            thread::sleep(T * 3);
        }
        assert_eq!(
            c.send(Request::get(&url).unwrap()).unwrap().text().unwrap(),
            "b"
        );
        t.join().unwrap();
    }
}

#[test]
fn driver_resume_rejects_unverified_responses() {
    for (status, tag, range, body) in [
        (200, "\"one\"", "3-5/6", "abc"),
        (206, "\"two\"", "3-5/6", "abc"),
        (206, "\"one\"", "2-4/5", "abc"),
        (206, "\"one\"", "3-4/6", "ab"),
        (206, "\"one\"", "3-5/6", "ab"),
        (206, "\"one\"", "3-5/6", "abcd"),
    ] {
        let (url, t) = server(move |mut s| {
            let h = head(&mut s);
            assert!(h.contains("range: bytes=3-\r\n") && h.contains("accept-encoding: identity"));
            assert!(h.contains("if-range: \"one\""));
            write!(s,"HTTP/1.1 {status} Status\r\nETag: {tag}\r\nContent-Range: bytes {range}\r\nConnection: close\r\n\r\n{body}").unwrap();
        });
        let result = BlockingClient::new(setup())
            .send(resume::download(&url, 3, "\"one\"").unwrap())
            .and_then(BlockingResponse::bytes);
        assert_eq!(result, Err(Error::Resume));
        t.join().unwrap();
    }
}

#[test]
fn driver_manual_redirect_and_cross_origin_secrets() {
    let cap = std::num::NonZeroUsize::new(5).unwrap();
    for (policy, location, refusal) in [
        (Redirect::Manual, "http://other.invalid/", None),
        (
            Redirect::Follow(cap),
            "http://other.invalid/",
            Some(RedirectRefusal::CrossOriginBody),
        ),
        (
            Redirect::SameOrigin(cap),
            "http://other.invalid/",
            Some(RedirectRefusal::CrossOrigin),
        ),
        (
            Redirect::Follow(cap),
            "/next",
            Some(RedirectRefusal::UnreplayableBody),
        ),
        (Redirect::Follow(cap), "", None),
    ] {
        let (url, t) = server(move |mut s| {
            head(&mut s);
            let mut buf = [0; 6];
            s.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"secret");
            let location = if location.is_empty() {
                String::new()
            } else {
                format!("Location: {location}\r\n")
            };
            write!(
                s,
                "HTTP/1.1 307 Redirect\r\n{location}Content-Length: 4\r\n\r\nstay"
            )
            .unwrap();
        });
        let c = BlockingClient::new(Config {
            redirects: policy,
            ..setup()
        });
        let body = if refusal == Some(RedirectRefusal::UnreplayableBody) {
            Body::stream(futures_lite::io::Cursor::new(b"secret"), Some(6))
        } else {
            Body::bytes(b"secret")
        };
        let r = c
            .send(Request::new(Method::POST, &url).unwrap().body(body))
            .unwrap();
        assert_eq!(r.status, 307);
        assert_eq!(r.redirect_refused, refusal);
        assert_eq!(r.text().unwrap(), "stay");
        t.join().unwrap();
    }
}

#[test]
fn driver_continue_exact_length_and_late_excess() {
    // The extra byte arrives in a separate poll after the promised prefix.
    let reader = futures_lite::io::AsyncReadExt::chain(
        futures_lite::io::Cursor::new(b"abcd"),
        futures_lite::io::Cursor::new(b"e"),
    );
    let (url, t) = server(|mut s| {
        let mut request = Vec::new();
        s.read_to_end(&mut request).unwrap();
        assert!(!request.ends_with(b"abcd"));
    });
    let result = BlockingClient::new(setup()).send(
        Request::new(Method::PUT, &url)
            .unwrap()
            .body(Body::stream(reader, Some(4))),
    );
    assert!(matches!(result, Err(Error::Upload)));
    t.join().unwrap();
}

#[test]
fn driver_trust_boundary_and_deadline_after_headers() {
    let (url, t) = server(|mut s| {
        head(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
            .unwrap();
    });
    let mut request = Request::get(&url).unwrap();
    request.timeout = Some(T * 2);
    let response = BlockingClient::new(setup()).send(request).unwrap();
    t.join().unwrap();
    thread::sleep(T * 3);
    assert_eq!(response.bytes(), Err(Error::TotalTimeout));
    let secure = BlockingClient::new(Config {
        scheme_policy: straumr_http::SchemePolicy::HttpsOnly,
        ..setup()
    });
    assert!(matches!(
        secure.send(Request::get(&url).unwrap()),
        Err(Error::Invalid)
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
        BlockingClient::new(setup())
            .send(request)
            .unwrap()
            .json::<bool>()
            .unwrap()
    );
    t.join().unwrap();
}

#[test]
fn driver_duplicate_locations_are_refused_only_for_followed_statuses() {
    for (status, policy, refused) in [
        (
            300,
            Redirect::Follow(std::num::NonZeroUsize::new(1).unwrap()),
            false,
        ),
        (
            304,
            Redirect::SameOrigin(std::num::NonZeroUsize::new(1).unwrap()),
            false,
        ),
        (
            302,
            Redirect::Follow(std::num::NonZeroUsize::new(1).unwrap()),
            true,
        ),
        (302, Redirect::Manual, false),
    ] {
        let (url, peer) = server(move |mut stream| {
            head(&mut stream);
            write!(
                stream,
                "HTTP/1.1 {status} Status\r\nLocation: /first\r\nLocation: /second\r\n\r\n"
            )
            .unwrap();
        });
        let client = BlockingClient::new(Config {
            redirects: policy,
            total_timeout: Duration::from_secs(1),
            ..setup()
        });
        let result = client.send(Request::get(&url).unwrap());
        peer.join().unwrap();
        if refused {
            assert_eq!(result.err(), Some(Error::Redirect));
        } else {
            assert_eq!(result.unwrap().status, status);
        }
    }
}

#[test]
fn driver_redirect_errors_are_not_first_hop_refusals() {
    let (url, t) = server(|mut s| {
        assert!(head(&mut s).starts_with("post "));
        s.write_all(b"HTTP/1.1 303 See Other\r\nLocation: http://other.invalid/\r\nContent-Length: 0\r\n\r\n").unwrap();
    });
    let c = BlockingClient::new(Config {
        redirects: Redirect::Follow(std::num::NonZeroUsize::new(1).unwrap()),
        scheme_policy: straumr_http::SchemePolicy::HttpsOrLoopback,
        ..setup()
    });
    assert_eq!(
        c.send(Request::new(Method::POST, &url).unwrap()).err(),
        Some(Error::RedirectAfterDispatch)
    );
    t.join().unwrap();
}

#[test]
fn driver_redirect_proxy_setup_failure_reports_prior_dispatch() {
    struct Route(Error);
    impl Connector for Route {
        fn connect(&self, target: Target) -> Connect {
            let error = self.0.clone();
            Box::pin(async move {
                if target.url.host_str() == Some("other.invalid") {
                    return Err(error);
                }
                Tcp.connect(target).await
            })
        }
    }

    for (failure, expected) in [
        (Error::Proxy, Error::RedirectAfterDispatch),
        (Error::ProxyTls, Error::RedirectAfterDispatch),
        (Error::ProxyRefused(502), Error::RedirectAfterDispatch),
        (Error::Socks(1), Error::RedirectAfterDispatch),
        (
            Error::ProxyAuthenticationRequired,
            Error::ProxyAuthenticationRequired,
        ),
    ] {
        let (url, peer) = server(|mut stream| {
            head(&mut stream);
            stream.write_all(b"HTTP/1.1 303 See Other\r\nLocation: http://other.invalid/\r\nContent-Length: 0\r\n\r\n").unwrap();
        });
        let client = BlockingClient::new(Config {
            connector: Arc::new(Route(failure.clone())),
            redirects: Redirect::Follow(std::num::NonZeroUsize::new(1).unwrap()),
            ..setup()
        });
        let error = client
            .send(Request::new(Method::GET, &url).unwrap())
            .err()
            .unwrap();
        assert_eq!(error, expected);
        if expected == Error::RedirectAfterDispatch {
            assert_eq!(
                std::error::Error::source(&error).and_then(|e| e.downcast_ref::<Error>()),
                Some(&failure)
            );
        }
        peer.join().unwrap();
    }
}

#[test]
fn driver_loopback_is_direct_and_cannot_be_overridden_off_host() {
    let never = Arc::new(Never(AtomicUsize::new(0)));
    let c = BlockingClient::new(Config {
        connector: std::sync::Arc::<Never>::clone(&never),
        scheme_policy: straumr_http::SchemePolicy::HttpsOrLoopback,
        addresses: [("localhost".into(), "192.0.2.1:80".parse().unwrap())].into(),
        ..setup()
    });
    for url in ["http://localhost/", "http://a.test/"] {
        assert_eq!(
            c.send(Request::get(url).unwrap()).err(),
            Some(Error::Invalid)
        );
    }
    let (url, t) = server(|mut s| {
        head(&mut s);
        s.write_all(b"HTTP/1.1 407 Origin\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
    });
    assert_eq!(c.send(Request::get(&url).unwrap()).unwrap().status, 407);
    t.join().unwrap();
    assert_eq!(never.0.load(Ordering::SeqCst), 0);
}

#[test]
fn driver_head_and_idle_are_separate() {
    let result = exchange(
        Config {
            idle_timeout: T,
            head_timeout: T * 6,
            ..setup()
        },
        |s| {
            thread::sleep(T * 2);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .unwrap();
        },
    );
    assert_eq!(result.unwrap(), b"ok");
    let (url, t) = server(|mut s| {
        head(&mut s);
        thread::sleep(T * 3);
    });
    let mut req = Request::get(&url).unwrap();
    req.head_timeout = Some(T);
    assert_eq!(
        BlockingClient::new(setup()).send(req).err(),
        Some(Error::HeadTimeout)
    );
    t.join().unwrap();
}

#[test]
fn driver_resume_pins_size_and_representation() {
    for (size, extra) in [
        (7, ""),
        (6, "Content-Type: multipart/byteranges; boundary=x\r\n"),
    ] {
        let (url, t) = server(move |mut s| {
            head(&mut s);
            write!(s,"HTTP/1.1 206 Partial\r\nETag: \"a\"\r\nContent-Range: bytes 3-5/6\r\nContent-Length: 3\r\n{extra}\r\ndef").unwrap();
        });
        let request = resume::download_sized(&url, 3, "\"a\"", size).unwrap();
        assert_eq!(
            BlockingClient::new(setup()).send(request).err(),
            Some(Error::Resume)
        );
        t.join().unwrap();
    }
}

#[test]
fn driver_wire_limit_and_no_content_framing() {
    assert_eq!(
        exchange(
            Config {
                wire_limit: 2,
                ..setup()
            },
            |s| s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc")
                .unwrap()
        ),
        Err(Error::Limit)
    );
    assert_eq!(
        exchange(setup(), |s| s
            .write_all(b"HTTP/1.1 204 Empty\r\nContent-Length: 0\r\n\r\n")
            .unwrap()),
        Err(Error::Protocol)
    );
    assert!(
        Request::get("http://a/")
            .unwrap()
            .basic("x:y", "z")
            .is_err()
    );
    assert!(
        Request::get("http://a/")
            .unwrap()
            .bearer("x\r\nInjected: true")
            .is_err()
    );
    assert!(
        Request::get("http://a/")
            .unwrap()
            .bearer("secret")
            .unwrap()
            .headers["authorization"]
            .is_sensitive()
    );
}

#[test]
fn driver_deadline_reaches_connector_and_late_success_is_dropped() {
    struct Slow;
    impl Connector for Slow {
        fn connect(&self, target: Target) -> Connect {
            assert!(
                target
                    .deadline
                    .saturating_duration_since(std::time::Instant::now())
                    <= T
            );
            Box::pin(async move {
                thread::sleep(T * 2);
                Ok(Transport::origin(
                    futures_lite::io::Cursor::new(Vec::new()),
                    Protocol::Http1,
                ))
            })
        }
    }
    let c = BlockingClient::new(Config {
        connector: Arc::new(Slow),
        connect_timeout: T,
        ..setup()
    });
    assert_eq!(
        c.send(Request::get("http://a/").unwrap()).err(),
        Some(Error::ConnectTimeout)
    );
}

#[cfg(feature = "tokio")]
#[test]
fn driver_cancellation_releases_dial_and_task_loss_wakes_body() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let never = Arc::new(Never(AtomicUsize::new(0)));
    let c = Client::tokio(Config {
        connector: std::sync::Arc::<Never>::clone(&never),
        protocol: Protocol::Http2,
        max_connections_per_host: 1,
        ..setup()
    });
    runtime.block_on(async {
        for _ in 0..3 {
            assert!(
                futures_lite::future::poll_once(c.send(Request::get("http://a/").unwrap()))
                    .await
                    .is_none()
            );
        }
    });
    assert_eq!(never.0.load(Ordering::SeqCst), 3);
    let (url, t) = server(|mut s| {
        head(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\na")
            .unwrap();
        assert_eq!(s.read(&mut [0]).unwrap(), 0);
    });
    let response = runtime
        .block_on(Client::tokio(setup()).send(Request::get(&url).unwrap()))
        .unwrap();
    drop(runtime);
    assert_eq!(
        futures_lite::future::block_on(response.bytes()),
        Err(Error::Transport)
    );
    t.join().unwrap();
}

#[test]
fn early_success_preserves_status_and_reports_unsent_upload() {
    for protocol in [Protocol::Http1, Protocol::Http2] {
        let (url, t) = match protocol {
            Protocol::Http1 => server(|mut s| {
                head(&mut s);
                s.write_all(b"HTTP/1.1 204 Empty\r\n\r\n").unwrap();
            }),
            Protocol::Http2 => h2_peer(|s| {
                drop(s.write_all(&[frame(1, 5, 1, &[0x89]), frame(3, 0, 1, &[0; 4])].concat()));
            }),
        };
        let mut request = Request::new(Method::PUT, &url)
            .unwrap()
            .body(Body::bytes(b"not sent"));
        request.expect_continue = true;
        let response = BlockingClient::new(Config {
            protocol,
            ..setup()
        })
        .send(request)
        .unwrap();
        assert_eq!(response.status, 204);
        assert!(!response.upload_complete());
        assert_eq!(response.bytes(), Err(Error::Upload));
        t.join().unwrap();
    }
}

#[test]
fn zero_length_and_mutated_resume_are_checked_before_dial() {
    let never = Arc::new(Never(AtomicUsize::new(0)));
    let c = BlockingClient::new(Config {
        connector: std::sync::Arc::<Never>::clone(&never),
        ..setup()
    });
    let request = Request::new(Method::POST, "http://a/")
        .unwrap()
        .body(Body::reader(io::Cursor::new(b"extra"), Some(0)));
    assert_eq!(c.send(request).err(), Some(Error::Upload));
    for i in 0..5 {
        let mut request = resume::download("http://a/a#fragment", 123, "\"tag\"").unwrap();
        match i {
            0 => request.url.set_path("/b"),
            1 => request.method = Method::HEAD,
            2 => request.headers.clear(),
            3 => {
                request.redirects = Some(Redirect::Follow(std::num::NonZeroUsize::new(2).unwrap()));
            }
            _ => request = request.header("accept-encoding", "gzip").unwrap(),
        }
        assert_eq!(c.send(request).err(), Some(Error::Resume));
    }
    assert_eq!(never.0.load(Ordering::SeqCst), 0);
}

#[test]
fn forwarding_checks_credentials_only_while_writing_the_head() {
    struct Route(Arc<std::sync::atomic::AtomicBool>);
    impl ForwardProxy for Route {
        fn authorization(&self, _: &str, _: &str) -> Option<http::HeaderValue> {
            None
        }
        fn before_write(&mut self) -> Result<()> {
            if self.0.load(Ordering::SeqCst) {
                Err(Error::ProxyAuthenticationRejected)
            } else {
                Ok(())
            }
        }
        fn response(&mut self, _: StatusCode, _: &[&[u8]]) -> Result<()> {
            Ok(())
        }
    }
    impl Connector for Route {
        fn connect(&self, target: Target) -> Connect {
            let login = Route(std::sync::Arc::<_>::clone(&self.0));
            Box::pin(async move {
                let mut stream = Tcp.connect(target).await?;
                stream.forward = Some(Box::new(login));
                Ok(stream)
            })
        }
    }
    let revoked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let c = BlockingClient::new(Config {
        connector: Arc::new(Route(std::sync::Arc::<_>::clone(&revoked))),
        ..setup()
    });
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
        .body(Body::bytes(b"abc"));
    req.expect_continue = true;
    let r = c.send(req).unwrap();
    assert!(r.upload_complete());
    assert_eq!(r.text().unwrap(), "ok");
    t.join().unwrap();
}

/// The request reaches the socket with the URL's host in `Host`, as kvakk's
/// calls to tailscaled's LocalAPI need, and a silent peer runs into the head
/// deadline exactly as over TCP.
#[cfg(unix)]
#[test]
fn unix_socket_carries_host_and_keeps_deadlines() {
    let scratch = straumr_test_support::Scratch::new("driver-unix");
    let path = scratch.path().join("s.sock");
    let l = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let serve = thread::spawn(move || {
        let mut heads = Vec::new();
        for answer in [true, false] {
            let (mut s, _) = l.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            let mut buf = Vec::new();
            while !buf.ends_with(b"\r\n\r\n") {
                let mut b = [0];
                s.read_exact(&mut b).unwrap();
                buf.push(b[0]);
            }
            heads.push(String::from_utf8(buf).unwrap().to_ascii_lowercase());
            if answer {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    .unwrap();
            } else {
                // Hold the connection open and say nothing.
                drop(s.read(&mut [0]));
            }
        }
        heads
    });
    let c = BlockingClient::new(Config {
        connector: Arc::new(Unix::new(&path)),
        ..setup()
    });
    let url = "http://local-tailscaled.sock/localapi/v0/status";
    let body = c
        .send(Request::get(url).unwrap())
        .and_then(BlockingResponse::bytes)
        .unwrap();
    assert_eq!(body, b"ok");
    let mut quiet = Request::get(url).unwrap();
    quiet.head_timeout = Some(T);
    let started = std::time::Instant::now();
    assert_eq!(c.send(quiet).err(), Some(Error::HeadTimeout));
    assert!(started.elapsed() < Duration::from_secs(2));
    drop(c);
    let heads = serve.join().unwrap();
    assert!(
        heads[0].starts_with("get /localapi/v0/status http/1.1\r\n"),
        "{}",
        heads[0]
    );
    assert!(
        heads[0].contains("\r\nhost: local-tailscaled.sock\r\n"),
        "{}",
        heads[0]
    );
    // A path with nobody listening fails to connect.
    std::fs::remove_file(&path).unwrap();
    let c = BlockingClient::new(Config {
        connector: Arc::new(Unix::new(&path)),
        ..setup()
    });
    assert_eq!(
        c.send(Request::get(url).unwrap()).err(),
        Some(Error::Connect)
    );
}

#[cfg(all(unix, feature = "tokio"))]
#[test]
fn unix_socket_on_tokio() {
    let scratch = straumr_test_support::Scratch::new("driver-unix-tokio");
    let path = scratch.path().join("s.sock");
    let l = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let serve = thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut buf = Vec::new();
        while !buf.ends_with(b"\r\n\r\n") {
            let mut b = [0];
            s.read_exact(&mut b).unwrap();
            buf.push(b[0]);
        }
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
            .unwrap();
        String::from_utf8(buf).unwrap().to_ascii_lowercase()
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let body = runtime.block_on(async {
        let c = Client::tokio(Config {
            connector: Arc::new(Unix::new(&path)),
            ..setup()
        });
        let r = c.send(Request::get("http://daemon/v1").unwrap()).await?;
        r.bytes().await
    });
    assert_eq!(body.unwrap(), b"hello");
    assert!(serve.join().unwrap().contains("\r\nhost: daemon\r\n"));
}

#[test]
fn buffered_helpers_have_a_separate_limit() {
    let cfg = Config {
        limits: ClientLimits {
            buffered_body: 2,
            ..ClientLimits::default()
        },
        ..setup()
    };
    let reply = |s: &mut TcpStream| {
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc")
            .unwrap();
    };
    assert_eq!(exchange(cfg.clone(), reply), Err(Error::Limit));

    let (url, peer) = server(move |mut s| {
        head(&mut s);
        reply(&mut s);
    });
    let mut response = BlockingClient::new(cfg)
        .send(Request::get(&url).unwrap())
        .unwrap();
    let mut data = Vec::new();
    let mut total = 0;
    loop {
        let n = response.chunk_into(&mut data).unwrap();
        if n == 0 {
            break;
        }
        total += n;
    }
    assert_eq!(total, 3);
    peer.join().unwrap();
}

#[test]
fn resolver_failure_keeps_its_cause_and_origin() {
    struct Missing;
    impl Resolver for Missing {
        fn resolve(&self, host: &str, port: u16) -> Resolve {
            assert_eq!((host, port), ("example.invalid", 80));
            Box::pin(async { Err(io::Error::new(io::ErrorKind::NotFound, "test resolver")) })
        }
    }

    let client = BlockingClient::new(Config {
        resolver: Some(Arc::new(Missing)),
        ..setup()
    });
    let error = client
        .send(Request::get("http://example.invalid/test?secret=value").unwrap())
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::Connect);
    assert_eq!(error.origin(), Some("http://example.invalid"));
    let cause = std::error::Error::source(&error)
        .and_then(|source| source.downcast_ref::<io::Error>())
        .unwrap();
    assert_eq!(cause.kind(), io::ErrorKind::NotFound);
}
