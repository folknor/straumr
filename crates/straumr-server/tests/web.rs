#![cfg(feature = "web")]
#[cfg(any(feature = "compression", all(feature = "files", any(unix, windows))))]
use futures_lite::AsyncReadExt;
use futures_lite::{future::block_on, io::Cursor};
use std::{
    io::{Read as _, Write as _},
    net::{TcpListener, TcpStream},
    sync::Arc,
};
use straumr_http_core::{ServerConn, ServerEvent};
use straumr_server::{
    BodyLimit, OwnedRequestHead, Response,
    web::{forwarded::*, headers::*, *},
};
fn fails() -> Response {
    panic!("test handler panic")
}
fn head(fields: &str) -> OwnedRequestHead {
    let mut c = ServerConn::new();
    let msg = format!("GET /path?q=a%2Bb HTTP/1.1\r\nHost: example\r\n{fields}\r\n");
    assert_eq!(c.feed(msg.as_bytes()), msg.len());
    let ServerEvent::Request(h) = c.poll().unwrap() else {
        panic!()
    };
    h.to_owned()
}
/// The same answer in memory and from the blocking server.
fn wire(app: &Arc<App>, msg: &str) -> String {
    let out = block_on(app.exchange(msg.as_bytes(), Config::default())).unwrap();
    let out = String::from_utf8(out).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let mut server = blocking::Server::new(App::default()).tcp(listener);
    server.app = std::sync::Arc::<_>::clone(app);
    let stop = server.shutdown_handle();
    let task = std::thread::spawn(move || server.serve().unwrap());
    peer.write_all(msg.as_bytes()).unwrap();
    peer.shutdown(std::net::Shutdown::Write).unwrap();
    let mut live = String::new();
    peer.read_to_string(&mut live).unwrap();
    stop.shutdown();
    assert_eq!(task.join().unwrap(), 0);
    let undated = |s: &str| {
        let lines = s.split_inclusive("\r\n");
        lines
            .filter(|l| !l.starts_with("date:"))
            .collect::<String>()
    };
    assert_eq!(undated(&out), undated(&live));
    out
}
#[test]
fn streaming_and_admission() {
    assert_eq!(RawPath::new("a+b%252F").decode().as_deref(), Some("a+b%2F"));
    assert_eq!(RawPath::new("%zz").decode(), None);
    let mut app = App::default();
    app.permissive_cors();
    app.layer(|r, next| async move {
        if r.head.view().method_str() == "POST" && r.head.view().path() == "/deny" {
            return Response::new(straumr_server::FinalStatus::UNAUTHORIZED).into();
        }
        let reply = next.run(r).await;
        reply.header("test", "ok")
    });
    app.route(
        straumr_server::Method::POST,
        "/:a",
        BodyLimit(4),
        |r| async move {
            let data = r.body.collect(BodyLimit(4)).await.unwrap_or_default();
            Reply::stream(
                Response::new(straumr_server::FinalStatus::OK),
                None,
                Cursor::new(data),
            )
        },
    );
    app.route(
        straumr_server::Method::GET,
        "/static/*rest",
        BodyLimit(0),
        |r| async move {
            assert_eq!(r.param("rest").map(RawPath::as_str), Some("a/b"));
            Response::text(straumr_server::FinalStatus::OK, "hello")
        },
    );
    let app = Arc::new(app);
    let ok = wire(
        &app,
        "POST /ok HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n1\r\nc\r\n0\r\n\r\nHEAD /static/a/b HTTP/1.1\r\nHost: a\r\n\r\n",
    );
    assert!(
        ok.contains("test: ok")
            && ok.contains("3\r\nabc\r\n0\r\n\r\nHTTP/1.1 200")
            && !ok.contains("hello"),
        "{ok}"
    );
    for (path, fields, code) in [
        ("ok", "Content-Length: 5\r\n\r\n", 413),
        (
            "ok",
            "Transfer-Encoding: chunked\r\n\r\n5\r\n12345\r\n0\r\n\r\n",
            413,
        ),
        ("ok", "Transfer-Encoding: chunked\r\n\r\nZ\r\n", 400),
        ("deny", "Content-Length: 3\r\n\r\n", 401),
        (
            "ok",
            "Content-Encoding: gzip\r\nContent-Length: 1\r\n\r\n",
            415,
        ),
        (
            "ok",
            "Content-Encoding: zstd\r\nContent-Length: 1\r\n\r\n",
            415,
        ),
    ] {
        // Refused at the head. Where the chunks decide, whether a 100 goes out
        // first depends on how they arrive.
        let expect = if fields.contains("chunked") {
            ""
        } else {
            "Expect: 100-continue\r\n"
        };
        let out = wire(
            &app,
            &format!("POST /{path} HTTP/1.1\r\nHost: a\r\n{expect}{fields}"),
        );
        assert!(
            out.starts_with(&format!("HTTP/1.1 {code}")) && !out.contains("100 Continue"),
            "{out}"
        );
    }
    let missing = wire(&app, "GET /missing/route HTTP/1.1\r\nHost: a\r\n\r\n");
    assert!(missing.starts_with("HTTP/1.1 404") && missing.contains("test: ok"));
    let pre = wire(
        &app,
        "OPTIONS /deny HTTP/1.1\r\nHost: a\r\nOrigin: https://a\r\nAccess-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: Authorization, Content-Type\r\n\r\n",
    );
    assert!(pre.starts_with("HTTP/1.1 204") && pre.contains("Authorization, Content-Type"));
    for value in [
        "",
        ",X",
        "X,",
        "X, \t ,Y",
        "X\r\nAccess-Control-Request-Headers: Y",
    ] {
        let pre = wire(
            &app,
            &format!(
                "OPTIONS /deny HTTP/1.1\r\nHost: a\r\nOrigin: https://a\r\nAccess-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: {value}\r\n\r\n"
            ),
        );
        assert!(pre.starts_with("HTTP/1.1 400"), "{value:?}: {pre}");
    }
    assert!(
        wire(
            &app,
            "OPTIONS /deny HTTP/1.1\r\nHost: a\r\nAccess-Control-Request-Method: POST\r\n\r\n"
        )
        .starts_with("HTTP/1.1 405")
    );
    assert!(wire(&app,"OPTIONS /deny HTTP/1.1\r\nHost: a\r\nOrigin: a\r\nAccess-Control-Request-Method: X Y\r\n\r\n").starts_with("HTTP/1.1 400"));
    let old = wire(
        &app,
        "POST /ok HTTP/1.0\r\nConnection: keep-alive\r\nContent-Length: 1\r\n\r\nx",
    );
    assert!(old.starts_with("HTTP/1.1 200"));
    assert!(old.contains("connection: close\r\n"));
    assert!(!old.contains("transfer-encoding:") && !old.contains("content-length:"));
    assert!(old.ends_with("\r\n\r\nx"));
}
#[test]
fn escaped_body_cannot_read_another_request() {
    let mut app = App::default();
    let (tx, rx) = std::sync::mpsc::channel();
    app.route(
        straumr_server::Method::POST,
        "/",
        BodyLimit(100),
        move |req| {
            tx.send(req.body).unwrap();
            async { Response::new(straumr_server::FinalStatus::FORBIDDEN) }
        },
    );
    let app = Arc::new(app);
    let out = wire(
        &app,
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\n1234GET / HTTP/1.1\r\nHost: a\r\n\r\n",
    );
    assert!(out.contains("connection: close"));
    assert!(block_on(rx.recv().unwrap().collect(BodyLimit(100))).is_err());
}
#[test]
fn forwarding_spoofs() {
    use Forwarding::*;
    let resolve = |s: &str, which, hops| {
        client_ip(
            &head(s).view(),
            "127.0.0.1".parse().unwrap(),
            which,
            hops,
            |ip| ip.is_loopback(),
        )
    };
    assert_eq!(
        resolve(
            "X-Forwarded-For: 10.0.0.1, 192.0.2.3\r\nX-Forwarded-For: ::ffff:127.0.0.1\r\n",
            XForwardedFor,
            2
        )
        .unwrap()
        .to_string(),
        "192.0.2.3"
    );
    assert_eq!(
        resolve(
            "Forwarded: for=192.0.2.2, for=\"[2001:db8::2]:42\"\r\n",
            Forwarded,
            1
        )
        .unwrap()
        .to_string(),
        "2001:db8::2"
    );
    assert_eq!(
        resolve("X-Real-IP: 192.0.2.2\r\n", RealIp, 1)
            .unwrap()
            .to_string(),
        "192.0.2.2"
    );
    for (s, h) in [
        ("X-Real-IP: 1.2.3.4\r\nX-Real-IP: 5.6.7.8\r\n", RealIp),
        ("Forwarded: for=unknown\r\n", Forwarded),
        ("Forwarded: for=1.1.1.1;for=2.2.2.2\r\n", Forwarded),
        ("X-Forwarded-For: 1.2.3.4, bad\r\n", XForwardedFor),
        ("X-Forwarded-For: 1.2.3.4, ::1\r\n", XForwardedFor),
        ("X-Real-IP: 1.2.3.4\r\n", XForwardedFor),
    ] {
        assert!(resolve(s, h, 1).is_err());
        assert_eq!(
            client_ip(&head(s).view(), "192.0.2.9".parse().unwrap(), h, 1, |_| {
                false
            })
            .unwrap()
            .to_string(),
            "192.0.2.9"
        );
    }
}
#[test]
fn session_auth_events() {
    let h = head("Cookie: a=b; sid=123\r\nAuthorization: Bearer abc==\r\n");
    assert_eq!(bearer(&h.view()), Some("abc=="));
    assert_eq!(cookie(&h.view(), "sid"), Some("123"));
    let bad = head(
        "Cookie: sid=a\r\nCookie: sid=b\r\nAuthorization: Bearer abc\r\nAuthorization: Basic Zm9vOmJhcg==\r\n",
    );
    assert!(
        cookie(&bad.view(), "sid").is_none()
            && basic(&bad.view()).is_none()
            && bearer(&bad.view()).is_none()
    );
    assert_eq!(
        basic(&head("Authorization: Basic Zm9vOmJhcg==\r\n").view()).unwrap(),
        ("foo".into(), "bar".into())
    );
    assert!(basic(&head("Authorization: Basic garbage\r\n").view()).is_none());
    assert!(
        session("__Host-a", "1", false, None).is_err()
            && session("a", "x;bad", true, None).is_err()
    );
    assert!(
        session("sid", "a", true, Some(0))
            .unwrap()
            .contains("Secure; Max-Age=0")
    );
    assert_eq!(
        sse::event(Some("7"), Some("change"), "a\r\nb\rc").unwrap(),
        "id: 7\nevent: change\ndata: a\ndata: b\ndata: c\n\n"
    );
    assert!(sse::event(None, Some("x\ny"), "").is_err());
}
#[cfg(all(feature = "json", feature = "form"))]
#[test]
fn direct_router_oauth_json_form() {
    type Fields = std::collections::HashMap<String, String>;
    let mut app = App::default();
    app.route(
        straumr_server::Method::GET,
        "/path",
        BodyLimit(12),
        |r| async move {
            assert_eq!(r.query::<Fields>().unwrap()["q"], "a+b");
            let form = r.body.form::<Fields>(BodyLimit(12)).await.unwrap();
            Reply::json(straumr_server::FinalStatus::OK, &form).unwrap()
        },
    );
    let resp = block_on(app.call(Request::new(head(""), b"x=a+b".to_vec())));
    assert_eq!(resp.response().body_bytes().unwrap(), br#"{"x":"a b"}"#);
    let req = Request::new(head(""), br#"{"x":3}"#.to_vec());
    assert_eq!(
        block_on(req.body.json::<serde_json::Value>(BodyLimit(100))).unwrap()["x"],
        3
    );
}
#[cfg(feature = "multipart")]
#[test]
fn multipart_limits() {
    use multipart::*;
    let parse = |data: &str, limits: Limits| {
        block_on(async {
            let req = Request::new(
                head("Content-Type: multipart/form-data; boundary=\"abc\"\r\n"),
                data.as_bytes().to_vec(),
            );
            let mut m = Multipart::new(req, limits)?;
            let mut data = vec![];
            loop {
                let event = match m.next().await {
                    Ok(Some(event)) => event,
                    Ok(None) => break,
                    Err(error) => {
                        let again = m.next().await.unwrap_err();
                        assert_eq!(format!("{again:?}"), format!("{error:?}"));
                        return Err(error);
                    }
                };
                if let Event::Data(d) = event {
                    data.extend(d);
                }
            }
            Ok::<_, straumr_server::BodyError>(data)
        })
    };
    let limits = Limits::default();
    let sample = "--abc\r\nContent-Disposition: form-data; name=\"n\"; filename=\"../file;a\"\r\n\r\nfirst\r\n--abcXY\r\n--abc\r\nContent-Disposition: form-data; name=b\r\n\r\nlast\r\n--abc--\r\n";
    assert_eq!(parse(sample, limits).unwrap(), b"first\r\n--abcXYlast");
    for l in [
        Limits { parts: 1, ..limits },
        Limits { part: 3, ..limits },
        Limits {
            header: 10,
            ..limits
        },
        Limits {
            total: 10,
            ..limits
        },
    ] {
        let error = parse(sample, l).unwrap_err();
        assert!(matches!(error, straumr_server::BodyError::TooLarge));
    }
    for data in [
        sample.replace("name=b", "name=b; name=a"),
        sample.replace("last", "last\r\n--abc--"),
        sample.replace("--abc--", "--abc"),
        sample.replace("name=b", "name=b\r\nContent-Type: multipart/mixed"),
    ] {
        let error = parse(&data, limits).unwrap_err();
        assert!(matches!(error, straumr_server::BodyError::Content(_)));
    }
    assert_eq!(parse("--abc--\r\n", limits).unwrap(), b"");
    assert!(
        parse(
            &sample.replace("name=b", "name=b\r\nContent-Transfer-Encoding: base64"),
            limits
        )
        .is_err()
    );
    for n in 8090..8200 {
        let s = sample.replace("first", &"a".repeat(n));
        assert_eq!(parse(&s, limits).unwrap().len(), n + 13);
    }
}

#[cfg(feature = "files")]
#[test]
fn validators_before_ranges() {
    use files::*;
    let get = |fields: &str| {
        embedded(
            &head(fields).view(),
            "text/plain",
            &[Asset {
                data: b"abcdef",
                encoding: straumr_http_core::ContentCoding::Identity,
                etag: "\"v1\"",
            }],
        )
        .response()
        .clone()
    };
    for (span, status, data) in [
        ("bytes=1-3", 206, "bcd"),
        ("bytes=-2", 206, "ef"),
        ("bytes=4-", 206, "ef"),
        ("bytes=-0", 416, ""),
        ("bytes=999999999999999999999999-", 416, ""),
        ("bytes=5-999999999999999999999", 206, "f"),
        ("bytes=2-1", 200, "abcdef"),
        ("bytes=0-1,2-3", 200, "abcdef"),
    ] {
        let r = get(&format!("Range: {span}\r\n"));
        assert_eq!(r.status(), status);
        assert_eq!(r.body_bytes().unwrap(), data.as_bytes());
    }
    for (cond, status) in [
        ("If-Match: W/\"v1\"", 412),
        ("If-None-Match: W/\"v1\"", 304),
        ("If-Range: \"v1\"", 206),
        ("If-Range: W/\"v1\"", 200),
        ("Range: bytes=0-1", 200),
    ] {
        assert_eq!(
            get(&format!("Range: bytes=2-3\r\n{cond}\r\n")).status(),
            status
        );
    }
    assert_eq!(get("Accept-Encoding: *;q=0\r\n").status(), 406);
}
#[cfg(all(feature = "files", any(unix, windows)))]
#[test]
fn disk_variants_and_traversal() {
    use files::*;
    let scratch = straumr_test_support::Scratch::new("web");
    let root = scratch.path().join("public");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(scratch.path().join("Cargo.toml"), b"private").unwrap();
    std::fs::write(root.join("a"), b"original").unwrap();
    std::fs::write(root.join("a.br"), b"brotli").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("..", root.join("link")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("../Cargo.toml", root.join("a.gz")).unwrap();
    #[cfg(windows)]
    for link in [
        std::os::windows::fs::symlink_dir(scratch.path(), root.join("link")),
        std::os::windows::fs::symlink_file(scratch.path().join("Cargo.toml"), root.join("a.gz")),
    ] {
        if let Err(error) = link {
            // Windows requires Developer Mode or SeCreateSymbolicLinkPrivilege.
            assert_eq!(error.raw_os_error(), Some(1314), "{error}");
        }
    }
    let dir = Directory::open(&root).unwrap();
    for path in [
        "..",
        "../Cargo.toml",
        "a.gz",
        "%2e%2e/Cargo.toml",
        "link/Cargo.toml",
        "%00",
        "%2f",
        "a%5cb",
        "NUL",
        "/a",
        "a/",
        "%ff",
    ] {
        assert_eq!(
            dir.serve(&head("").view(), RawPath::new(path), "text/plain")
                .response()
                .status(),
            404
        );
    }
    let release = Directory::open_release(&root, 42).unwrap();
    let published = release.serve(
        &head("Accept-Encoding: br\r\n").view(),
        RawPath::new("a"),
        "text/plain",
    );
    assert_eq!(
        published.response().header_value("etag"),
        Some(&b"W/\"br-000000000000002a\""[..])
    );
    assert!(published.response().header_value("last-modified").is_none());

    let serve = |s: &str| dir.serve(&head(s).view(), RawPath::new("a"), "text/plain");
    let reply = serve("Accept-Encoding: br, gzip;q=0\r\nRange: bytes=1-2\r\n");
    assert_eq!(reply.response().status(), 206);
    assert_eq!(
        reply.response().header_value("content-encoding").unwrap(),
        b"br"
    );
    let mut out = vec![];
    block_on(reply.into_reader().unwrap().read_to_end(&mut out)).unwrap();
    assert_eq!(out, b"ro");
    let original = serve("");
    let date =
        std::str::from_utf8(original.response().header_value("last-modified").unwrap()).unwrap();
    assert_eq!(
        serve(&format!("If-Modified-Since: {date}\r\n"))
            .response()
            .status(),
        304
    );
    assert_eq!(
        serve("If-Unmodified-Since: Sun, 06 Nov 1994 08:49:37 GMT\r\n")
            .response()
            .status(),
        412
    );
}
#[cfg(feature = "compression")]
#[test]
fn compression_preserves_policy_and_existing_vary() {
    let denied = head("Accept-Encoding: gzip, identity;q=0\r\n");
    let response = Response::text(straumr_server::FinalStatus::OK, "original")
        .header("cache-control", "no-transform")
        .header("vary", "Origin");
    let reply = Reply::from(response).compress(&denied.view());
    assert_eq!(reply.response().status(), 200);
    assert_eq!(reply.response().body_bytes(), Some(&b"original"[..]));
    assert_eq!(reply.response().header_value("vary"), Some(&b"Origin"[..]));

    for vary in ["Origin, aCcEpT-EnCoDiNg", "*"] {
        let reply = Reply::from(
            Response::text(straumr_server::FinalStatus::OK, "original").header("vary", vary),
        )
        .compress(&denied.view());
        assert_eq!(
            reply.response().header_value("content-encoding"),
            Some(&b"gzip"[..])
        );
        assert_eq!(
            reply
                .response()
                .header_fields()
                .filter(|(name, _)| name.eq_ignore_ascii_case(b"vary"))
                .count(),
            1
        );
    }
}

#[cfg(feature = "compression")]
#[test]
fn independent_codecs() {
    use std::{io::Write, process::Stdio};
    for (coding, tool) in [("gzip", "gzip"), ("zstd", "zstd")] {
        let h = head(&format!("Accept-Encoding: {coding}\r\n"));
        let data = b"abcdefghijk".repeat(100000);
        let mut out = vec![];
        let reply = Reply::reader(
            Response::new(straumr_server::FinalStatus::OK),
            Some(data.len() as u64),
            std::io::Cursor::new(data.clone()),
        )
        .compress(&h.view());
        assert_eq!(
            reply.response().header_value("content-encoding").unwrap(),
            coding.as_bytes()
        );
        block_on(reply.into_reader().unwrap().read_to_end(&mut out)).unwrap();
        assert!(out.len() < data.len() / 10);
        let mut cmd = straumr_test_support::require_peer(tool)
            .arg("-dc")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = cmd.stdin.take().unwrap();
        let sender = std::thread::spawn(move || stdin.write_all(&out).unwrap());
        let got = cmd.wait_with_output().unwrap();
        sender.join().unwrap();
        assert!(got.status.success());
        assert!(got.stdout == data);
        for r in [
            Response::new(straumr_server::FinalStatus::PARTIAL_CONTENT),
            Response::new(straumr_server::FinalStatus::OK)
                .header("content-type", "text/event-stream"),
            Response::new(straumr_server::FinalStatus::OK).header("cache-control", "No-Transform"),
        ] {
            assert!(
                Reply::from(r)
                    .compress(&h.view())
                    .response()
                    .header_value("content-encoding")
                    .is_none()
            );
        }
        assert_eq!(
            Reply::from(
                Response::new(straumr_server::FinalStatus::OK).header("content-encoding", "br")
            )
            .compress(&h.view())
            .response()
            .header_value("content-encoding")
            .unwrap(),
            b"br"
        );
    }
    for (v, expected) in [
        ("gzip;q=0, *;q=1", "zstd"),
        ("gzip;q=1.1, zstd;q=0", ""),
        ("gzip;q=0.5, zstd;q=0.4", "gzip"),
        ("gzip;q=0.5, identity;q=1", ""),
    ] {
        let reply = Reply::from(Response::text(straumr_server::FinalStatus::OK, "x"))
            .compress(&head(&format!("Accept-Encoding: {v}\r\n")).view());
        assert_eq!(
            reply
                .response()
                .header_value("content-encoding")
                .unwrap_or_default(),
            expected.as_bytes()
        );
    }
}

#[cfg(feature = "compression")]
#[test]
fn reject_bombs_before_admission() {
    let mut app = App::default();
    app.route(
        straumr_server::Method::POST,
        "/",
        BodyLimit(65536),
        |_| async { fails() },
    );
    for coding in ["gzip", "zstd"] {
        let h = head(&format!("Accept-Encoding: {coding}\r\n"));
        let mut bomb = vec![];
        let reader = std::io::Read::take(std::io::repeat(0), 4 << 20);
        let reply = Reply::reader(
            Response::new(straumr_server::FinalStatus::OK),
            Some(4 << 20),
            reader,
        )
        .compress(&h.view());
        block_on(reply.into_reader().unwrap().read_to_end(&mut bomb)).unwrap();
        assert!(bomb.len() < 65536);
        let mut req=format!("POST / HTTP/1.1\r\nHost: a\r\nContent-Encoding: {coding}\r\nExpect: 100-continue\r\nContent-Length: {}\r\n\r\n",bomb.len()).into_bytes();
        req.extend(bomb);
        let out = block_on(app.exchange(&req, Config::default())).unwrap();
        assert!(out.starts_with(b"HTTP/1.1 415"));
    }
}

#[test]
fn direct_call_checks_buffered_length_before_dispatch() {
    let mut app = App::default();
    app.route(
        straumr_server::Method::GET,
        "/path",
        BodyLimit(3),
        |_| async { Response::new(straumr_server::FinalStatus::NO_CONTENT) },
    );
    for (data, status) in [("abc", 204), ("abcd", 413)] {
        let reply = block_on(app.call(Request::new(head(""), data.as_bytes().to_vec())));
        assert_eq!(reply.response().status(), status);
    }
}

#[test]
fn handoff_needs_both_state_and_driver_support() {
    for state in [false, true] {
        let mut app = App::default();
        app.layer(move |_, _| async move {
            let r = Response::new(straumr_server::FinalStatus::OK);
            if state {
                Reply::upgrade(r, ())
            } else {
                r.into()
            }
        });
        let app = Arc::new(app);
        let response = wire(
            &app,
            "CONNECT example:443 HTTP/1.1\r\nHost: example:443\r\n\r\n",
        );
        assert!(response.starts_with("HTTP/1.1 500"), "{response}");
    }
}

#[test]
fn synchronous_tile_requests_reuse_the_only_worker_slot() {
    let mut app = App::default();
    app.permissive_cors();
    app.sync_route(
        straumr_server::Method::GET,
        "/tiles/:z/:x/:y",
        BodyLimit(0),
        1,
        |r| {
            assert_eq!(r.param("z").map(RawPath::as_str), Some("3"));
            assert_eq!(r.param("x").map(RawPath::as_str), Some("2"));
            assert_eq!(r.param("y").map(RawPath::as_str), Some("1"));
            Response::new(straumr_server::FinalStatus::OK)
                .header("content-encoding", "br")
                .body(&b"tile"[..])
        },
    );
    let app = Arc::new(app);
    let out = wire(
        &app,
        &"GET /tiles/3/2/1 HTTP/1.1\r\nHost: example\r\nAccept-Encoding: br\r\n\r\n".repeat(16),
    );
    assert_eq!(out.matches("HTTP/1.1 200").count(), 16);
    assert_eq!(out.matches("access-control-allow-origin: *").count(), 16);
    assert_eq!(out.matches("content-encoding: br").count(), 16);
}

#[test]
fn blocking_web_handler_panic_reports_connection_identity() {
    use std::{sync::mpsc, time::Duration};
    use straumr_server::{ListenerEvent, Phase};

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut app = App::default();
    app.route(straumr_server::Method::GET, "/", BodyLimit(0), |_| async {
        fails()
    });
    let (tx, rx) = mpsc::sync_channel(4);
    let server = blocking::Server::new(app).tcp(listener).with_events(tx);
    let stop = server.shutdown_handle();
    let task = std::thread::spawn(move || server.serve().unwrap());
    let mut conn = TcpStream::connect(addr).unwrap();
    let peer_addr = conn.local_addr().unwrap();
    conn.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
        .unwrap();
    let result = rx.recv_timeout(Duration::from_secs(2));
    stop.shutdown();
    assert_eq!(task.join().unwrap(), 0);
    assert!(matches!(
        result.unwrap(),
        ListenerEvent::Panicked {
            id: 1,
            peer: Peer::Tcp(peer),
            phase: Phase::Handler,
            ..
        } if peer == peer_addr
    ));
}

#[test]
fn blocking_shutdown_counts_the_accepted_peer_waiting_for_admission() {
    use std::{sync::mpsc, time::Duration};
    use straumr_server::ListenerEvent;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (started, ready) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let released = std::sync::Mutex::new(released);
    let mut app = App::default();
    app.blocking_route(straumr_server::Method::GET, "/", BodyLimit(0), move |_| {
        started.send(()).unwrap();
        released.lock().unwrap().recv().unwrap();
        Response::new(straumr_server::FinalStatus::NO_CONTENT)
    });
    let (events, received) = mpsc::sync_channel(16);
    let mut server = blocking::Server::new(app).tcp(listener).with_events(events);
    server.admission.max_connections = 1;
    server.admission.max_pending = 1;
    server.admission.admission_timeout = Duration::from_secs(30);
    let stop = server.shutdown_handle();
    let task = std::thread::spawn(move || server.serve().unwrap());
    let mut active = TcpStream::connect(address).unwrap();
    active
        .write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
        .unwrap();
    ready.recv_timeout(Duration::from_secs(3)).unwrap();
    let _queued = TcpStream::connect(address).unwrap();
    let _extra = TcpStream::connect(address).unwrap();
    let rejected = received.recv_timeout(Duration::from_secs(3));
    stop.shutdown();
    release.send(()).unwrap();
    assert_eq!(task.join().unwrap(), 0);
    assert!(matches!(
        rejected.unwrap(),
        ListenerEvent::Rejected {
            id: 3,
            total: 1,
            ..
        }
    ));
    assert_eq!(stop.rejected(), 2);
    assert!(matches!(
        received.try_recv().unwrap(),
        ListenerEvent::Rejected {
            id: 2,
            total: 2,
            ..
        }
    ));
}

#[test]
fn synchronous_response_sources_share_the_apps_worker_limit() {
    use std::io::{self, Cursor};

    let mut app = App::default();
    app.max_workers(0);
    app.route(
        straumr_server::Method::GET,
        "/path",
        BodyLimit(0),
        |_| async {
            Reply::reader(
                Response::new(straumr_server::FinalStatus::OK),
                Some(1),
                Cursor::new(b"x"),
            )
        },
    );
    block_on(async {
        let reply = app.call(Request::new(head(""), Vec::new())).await;
        let error = reply.into_reader().err().unwrap();
        assert!(error.get_ref().unwrap().is::<NoWorker>());
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    });
}

#[test]
fn head_policy_precedes_cors_and_silent_failures_stay_silent() {
    use straumr_server::HeadErrors;
    let mut app = App::default();
    app.permissive_cors();
    for head_errors in [HeadErrors::Detailed, HeadErrors::Empty] {
        let config = Config {
            exchange: straumr_server::ExchangeConfig {
                head_errors,
                ..straumr_server::ExchangeConfig::streaming()
            },
            ..Config::default()
        };
        let call = |input: &[u8]| {
            String::from_utf8(block_on(app.exchange(input, config)).unwrap()).unwrap()
        };
        let malformed = call(b"GET / HTTP/1.1\r\n\r\n");
        assert!(malformed.starts_with("HTTP/1.1 400"));
        assert!(malformed.contains("connection: close\r\n"));
        assert!(malformed.contains("access-control-allow-origin: *"));
        let empty = head_errors == HeadErrors::Empty;
        assert_eq!(malformed.ends_with("\r\n\r\n"), empty);
        assert_eq!(call(b"GET /").is_empty(), empty);
        assert_eq!(call(straumr_http_core::H2_PREFACE).is_empty(), empty);
    }
}

#[test]
fn invalid_stream_never_runs_and_fallback_respects_head() {
    let mut app = App::default();
    app.route(straumr_server::Method::GET, "/", BodyLimit(0), |_| async {
        Reply::writer(Response::new(straumr_server::FinalStatus::OK), None, |_| {
            panic!("rejected producer")
        })
        .header("invalid field", "value")
    });
    let app = Arc::new(app);
    for method in ["HEAD", "GET"] {
        let response = wire(&app, &format!("{method} / HTTP/1.1\r\nHost: a\r\n\r\n"));
        assert!(response.starts_with("HTTP/1.1 500"));
        assert!(response.contains("connection: close\r\n"));
        assert_eq!(
            response.split_once("\r\n\r\n").unwrap().1,
            if method == "GET" {
                "Invalid response"
            } else {
                ""
            }
        );
    }
    for reply in [
        Reply::from(Response::new(straumr_server::FinalStatus::OK).chunked()),
        Reply::from(Response::switching_protocols("ws")),
        Reply::upgrade(Response::text(straumr_server::FinalStatus::OK, "body"), ()),
    ] {
        assert_eq!(reply.response().status(), 500);
        assert!(reply.response().closes());
        assert!(reply.error().is_some());
    }
}

#[test]
fn collection_cap_only_tightens_the_remaining_route_budget() {
    use futures_lite::AsyncReadExt;
    let mut app = App::default();
    app.route(
        straumr_server::Method::POST,
        "/",
        BodyLimit(3),
        |mut req| async move {
            let mut first = [0];
            req.body.read_exact(&mut first).await.unwrap();
            let limit = if first[0] == b'a' { 1 } else { u64::MAX };
            let bytes = req.body.collect(BodyLimit(limit)).await.unwrap_or_default();
            Response::new(straumr_server::FinalStatus::OK).body(bytes)
        },
    );
    for (data, code) in [("ab", 200), ("abc", 413), ("xyz", 200), ("xyzw", 413)] {
        let request = format!(
            "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n{}\r\n{data}\r\n0\r\n\r\n",
            data.len()
        );
        let out = block_on(app.exchange(request.as_bytes(), Config::default())).unwrap();
        assert!(out.starts_with(format!("HTTP/1.1 {code}").as_bytes()));
        if code == 200 {
            assert!(out.ends_with(&data.as_bytes()[1..]));
        }
    }
}

#[cfg(feature = "compression")]
#[test]
fn http10_compression_ends_at_close() {
    let mut app = App::default();
    app.route(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        |req| async move {
            Reply::from(Response::text(straumr_server::FinalStatus::OK, "payload"))
                .compress(&req.head.view())
        },
    );
    let out = block_on(app.exchange(
        b"GET / HTTP/1.0\r\nAccept-Encoding: gzip\r\n\r\n",
        Config::default(),
    ))
    .unwrap();
    let end = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = std::str::from_utf8(&out[..end]).unwrap();
    assert!(head.starts_with("HTTP/1.1 200"));
    assert!(head.contains("content-encoding: gzip") && head.contains("connection: close"));
    assert!(!head.contains("transfer-encoding:") && !head.contains("content-length:"));
    let body = &out[end + 4..];
    assert!(body.starts_with(&[31, 139, 8]));
    assert!(body.ends_with(&7u32.to_le_bytes()));
}

#[test]
fn expectation_policy_applies_before_preflight_and_can_route() {
    let mut app = App::default();
    app.permissive_cors();
    // A refusal skips the route, but logging middleware must still see it.
    app.layer(|req, next| async move {
        let reply = next.run(req).await;
        if reply.response().status() == 417 {
            reply.header("saw-refusal", "yes")
        } else {
            reply
        }
    });
    app.route(
        straumr_server::Method::POST,
        "/",
        BodyLimit(0),
        |req| async move {
            assert!(req.head.view().has_unknown_expectation());
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
        },
    );
    let app = Arc::new(app);
    let post = "POST / HTTP/1.1\r\nHost: a\r\nExpect: custom\r\n\r\n";
    let options = "OPTIONS / HTTP/1.1\r\nHost: a\r\nOrigin: http://a\r\nAccess-Control-Request-Method: POST\r\nExpect: custom\r\n\r\n";
    for input in [post, options] {
        let response = wire(&app, input);
        assert!(response.starts_with("HTTP/1.1 417 "));
        assert!(response.contains("\r\nsaw-refusal: yes\r\n"));
    }
    let mut cfg = Config::default();
    cfg.exchange.route_unknown_expectations = true;
    let reply = block_on(app.exchange(post.as_bytes(), cfg)).unwrap();
    assert!(reply.starts_with(b"HTTP/1.1 204 "));
}

#[cfg(all(feature = "files", feature = "compression"))]
#[test]
fn coding_aliases_exclusions_and_ties_agree() {
    use files::{Asset, embedded};
    use straumr_http_core::ContentCoding::*;
    let mut variants = [
        Asset {
            encoding: Zstd,
            data: b"z",
            etag: "\"z\"",
        },
        Asset {
            encoding: Gzip,
            data: b"g",
            etag: "\"g\"",
        },
        Asset {
            encoding: Identity,
            data: b"i",
            etag: "\"i\"",
        },
    ];
    for (offers, status, selected) in [
        ("X-GZIP", 200, Some("gzip")),
        ("identity, x-gzip, zstd", 200, Some("zstd")),
        ("gzip, x-gzip;q=0, identity;q=0", 406, None),
        ("x-gzip, gzip;q=0", 200, None),
        ("*;q=1, zstd;q=0, x-gzip;q=0, identity;q=0", 406, None),
    ] {
        let h = head(&format!("Accept-Encoding: {offers}\r\n"));
        let check = |r: Reply| {
            let r = r.response();
            assert_eq!(r.status(), status);
            assert_eq!(
                r.header_value("content-encoding"),
                selected.map(str::as_bytes)
            );
            assert_eq!(r.header_value("vary"), Some(&b"Accept-Encoding"[..]));
        };
        check(
            Reply::from(Response::text(straumr_server::FinalStatus::OK, "x")).compress(&h.view()),
        );
        for _ in 0..2 {
            check(embedded(&h.view(), "text/plain", &variants));
            variants.reverse();
        }
    }
}
