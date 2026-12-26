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
            && session("__secure-a", "1", false, None).is_err()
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
        |mut r| async move {
            assert_eq!(r.query::<Fields>().unwrap()["q"], "a+b");
            let form = r.form::<Fields>(BodyLimit(12)).await.unwrap();
            Reply::json(straumr_server::FinalStatus::OK, &form).unwrap()
        },
    );
    let kind = "Content-Type: application/x-www-form-urlencoded\r\n";
    let resp = block_on(app.call(Request::new(head(kind), b"x=a+b".to_vec())));
    assert_eq!(resp.response().body_bytes().unwrap(), br#"{"x":"a b"}"#);
}
/// What was not declared as such is left alone, and what was read is gone.
#[cfg(all(feature = "json", feature = "form"))]
#[test]
fn a_body_is_read_as_what_the_head_says() {
    use straumr_server::{BodyError, Format};
    type Fields = std::collections::HashMap<String, String>;
    const ALL: BodyLimit = BodyLimit(100);
    let request = |kind: &str| {
        let fields = format!("Content-Type: {kind}\r\n");
        Request::new(head(&fields), br#"{"x":"3"}"#.to_vec())
    };
    let unsupported = |error: BodyError, format| {
        assert_eq!(error.status(), 415);
        assert!(std::error::Error::source(&error).is_none());
        let shown = format!("{error} {error:?}");
        assert!(!shown.contains("text"), "{shown}");
        matches!(error, BodyError::UnsupportedType(of) if of == format)
    };
    for blocking in [false, true] {
        let json = |req: &mut Request| {
            if blocking {
                req.json_blocking::<Fields>(ALL)
            } else {
                block_on(req.json::<Fields>(ALL))
            }
        };
        let mut req = request("application/problem+json");
        let error = if blocking {
            req.form_blocking::<Fields>(ALL).unwrap_err()
        } else {
            block_on(req.form::<Fields>(ALL)).unwrap_err()
        };
        assert!(unsupported(error, Format::Form));
        // The handler goes on to the other format.
        assert_eq!(json(&mut req).unwrap()["x"], "3");
        // It was the application that asked twice, and no empty document.
        let again = json(&mut req).unwrap_err();
        assert!(matches!(again, BodyError::Unavailable), "{again:?}");
        assert!(block_on(req.body.collect(ALL)).is_err());

        let mut req = request("text/plain");
        assert!(unsupported(json(&mut req).unwrap_err(), Format::Json));
        let body = req.body;
        let fields = if blocking {
            body.blocking().json_any_type::<Fields>(ALL)
        } else {
            block_on(body.json_any_type::<Fields>(ALL))
        };
        assert_eq!(fields.unwrap()["x"], "3");
    }
    // One that was given up half way leaves no rest to be taken for a whole one.
    let mut req = request("application/json");
    drop(req.json::<Fields>(ALL));
    assert_eq!(block_on(req.json::<Fields>(ALL)).unwrap()["x"], "3");
    let mut req = Request::new(req.head, Vec::new());
    let mut app = App::default();
    let (tx, rx) = std::sync::mpsc::channel();
    app.route(
        straumr_server::Method::GET,
        "/path",
        BodyLimit(9),
        move |mut req| {
            let tx = tx.clone();
            async move {
                use futures_lite::future::poll_once;
                let first = poll_once(req.json::<u32>(BodyLimit(9))).await;
                tx.send((first.is_none(), req.json::<u32>(BodyLimit(9)).await))
                    .unwrap();
                straumr_server::FinalStatus::OK
            }
        },
    );
    let slow = "GET /path HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\nContent-Length: 3\r\n\r\n123";
    block_on(app.exchange(slow.as_bytes(), Config::default())).unwrap();
    let (gave_up, second) = rx.recv().unwrap();
    assert!(gave_up, "the body comes over a channel");
    assert!(matches!(second, Err(BodyError::Unavailable)));
    assert!(block_on(req.json::<u32>(ALL)).is_err());
}
/// `?` takes a bare status, and it is an answer and no error.
#[test]
fn a_bare_status_is_a_reply() {
    use straumr_server::{FinalStatus, RefusalStatus};
    let mut app = App::default();
    app.route(
        straumr_server::Method::GET,
        "/:name",
        BodyLimit(0),
        |req| async move {
            let name = req.param("name").unwrap();
            let known = (name.as_str() == "path").then_some(FinalStatus::NO_CONTENT);
            let status = known.ok_or(FinalStatus::NOT_FOUND)?;
            Ok::<Reply, FinalStatus>(status.into())
        },
    );
    app.blocking_route(
        straumr_server::Method::POST,
        "/refused",
        BodyLimit(0),
        |_| -> Result<Response, RefusalStatus> { Err(RefusalStatus::FORBIDDEN) },
    );
    let app = Arc::new(app);
    for (line, status) in [
        ("GET /path", 204),
        ("GET /other", 404),
        ("POST /refused", 403),
    ] {
        let out = wire(&app, &format!("{line} HTTP/1.1\r\nHost: a\r\n\r\n"));
        assert!(out.starts_with(&format!("HTTP/1.1 {status} ")), "{out}");
    }
    let reply = Reply::from(FinalStatus::NOT_FOUND);
    assert!(reply.error().is_none());
    assert_eq!(*reply.response(), Response::from(RefusalStatus::NOT_FOUND));
    // Nobody is there to take the connection over.
    let reply = Reply::from(FinalStatus::SWITCHING_PROTOCOLS);
    assert_eq!(reply.response().status(), 500);
    assert!(reply.error().is_some());
}
#[cfg(feature = "form")]
#[test]
fn a_query_that_does_not_fit_is_not_quoted() {
    // An enum, whose parser says which variant it does not know.
    type Choices = std::collections::HashMap<String, Result<String, String>>;
    let req = Request::new(head(""), Vec::new());
    let error = req.query::<Choices>().unwrap_err();
    assert_eq!(error.format(), straumr_server::Format::Query);
    assert!(!format!("{error:?} {error}").contains("a+b"));
}
#[cfg(feature = "multipart")]
fn form(data: &str, limits: multipart::Limits) -> multipart::Multipart {
    let kind = "Content-Type: multipart/form-data; boundary=\"abc\"\r\n";
    let mut req = Request::new(head(kind), data.as_bytes().to_vec());
    req.multipart(limits).unwrap()
}
/// Small fields whole, a large one as it comes, and one that nobody wants.
#[cfg(feature = "multipart")]
#[test]
fn a_part_is_read_whole_or_piece_by_piece_or_not_at_all() {
    use straumr_server::{BodyError, Format};
    const FILE: usize = 100_000;
    let part = |name: &str, data: &str| {
        format!("--abc\r\nContent-Disposition: form-data; name={name}\r\n\r\n{data}\r\n")
    };
    let wire = [
        part("title", "bl\u{e5}b\u{e6}r"),
        part("none", ""),
        part("file", &"x".repeat(FILE)),
        part("unwanted", &"y".repeat(FILE)),
        part("half", &"z".repeat(FILE)),
        part("last", "\r\n--ab"),
    ]
    .concat()
        + "--abc--";
    let limits = multipart::Limits::default();
    let (mut fields, mut size) = (Vec::new(), 0);
    let mut reader = form(&wire, limits);
    block_on(async {
        while let Some(mut part) = reader.next().await.unwrap() {
            match part.name.as_str() {
                "file" => {
                    while let Some(data) = part.data().await.unwrap() {
                        size += data.len();
                    }
                }
                "unwanted" => {}
                "half" => assert!(part.data().await.unwrap().is_some()),
                _ => fields.push((part.name.clone(), part.text(BodyLimit(9)).await.unwrap())),
            }
        }
    });
    let expected = [
        ("title", "bl\u{e5}b\u{e6}r"),
        ("none", ""),
        ("last", "\r\n--ab"),
    ];
    assert_eq!(fields, expected.map(|(a, b)| (a.to_owned(), b.to_owned())));
    assert_eq!(size, FILE);

    let mut reader = form(&wire, limits);
    let title = reader.next_blocking().unwrap().unwrap();
    assert_eq!(
        title.text_blocking(BodyLimit(8)).unwrap(),
        "bl\u{e5}b\u{e6}r"
    );
    let none = reader.next_blocking().unwrap().unwrap();
    assert!(none.collect_blocking(BodyLimit(0)).unwrap().is_empty());
    let mut file = reader.next_blocking().unwrap().unwrap();
    assert!(file.data_blocking().unwrap().is_some());

    // The cap, bytes that are no text, and a limit met by what is passed over: each is
    // the end of the form.
    let bytes = part("title", "bl\u{e5}b\u{e6}r") + "--abc--";
    let mut reader = form(&bytes, limits);
    let title = reader.next_blocking().unwrap().unwrap();
    let error = title.collect_blocking(BodyLimit(7)).unwrap_err();
    assert!(matches!(error, BodyError::TooLarge));
    assert!(matches!(reader.next_blocking(), Err(BodyError::TooLarge)));
    let kind = "Content-Type: multipart/form-data; boundary=abc\r\n";
    let mut data = bytes.into_bytes();
    let at = data.iter().position(|b| *b == 0xc3).unwrap();
    data[at] = 0xff;
    let mut req = Request::new(head(kind), data);
    let mut reader = req.multipart(limits).unwrap();
    let title = reader.next_blocking().unwrap().unwrap();
    for error in [
        title.text_blocking(BodyLimit(8)).unwrap_err(),
        reader.next_blocking().unwrap_err(),
    ] {
        assert!(matches!(error, BodyError::Content(of) if of.format() == Format::Multipart));
    }
    let small = multipart::Limits { part: 9, ..limits };
    let mut reader = form(&(part("a", &"x".repeat(10)) + "--abc--"), small);
    drop(reader.next_blocking().unwrap().unwrap());
    assert!(matches!(reader.next_blocking(), Err(BodyError::TooLarge)));
}
/// On the server whose thread waits for the client itself if it may, and has another
/// one do that if not. The two ways take turns, and the client is late every time.
#[cfg(feature = "multipart")]
#[test]
fn a_form_can_be_read_in_both_ways_by_turns() {
    use std::{sync::mpsc, time::Duration};
    let (asked, asks) = mpsc::channel();
    let mut app = App::default();
    app.blocking_route(
        straumr_server::Method::POST,
        "/",
        BodyLimit(1 << 10),
        move |mut req| {
            let mut form = req.multipart(multipart::Limits::default())?;
            let mut names = String::new();
            for turn in 0.. {
                asked.send(()).unwrap();
                let part = if turn % 2 == 0 {
                    form.next_blocking()?
                } else {
                    block_on(form.next())?
                };
                let Some(part) = part else { break };
                names.push_str(&part.name);
            }
            Ok::<_, straumr_server::BodyError>(Response::text(
                straumr_server::FinalStatus::OK,
                &names,
            ))
        },
    );
    let part =
        |name: &str| format!("--abc\r\nContent-Disposition: form-data; name={name}\r\n\r\nx\r\n");
    let pieces = [part("a"), part("b"), part("c"), part("d"), "--abc--".into()];
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let server = blocking::Server::new(app).tcp(listener);
    let stop = server.shutdown_handle();
    let task = std::thread::spawn(move || server.serve().unwrap());
    let length: usize = pieces.iter().map(String::len).sum();
    write!(
        peer,
        "POST / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: {length}\r\n\
         Content-Type: multipart/form-data; boundary=abc\r\n\r\n"
    )
    .unwrap();
    for piece in pieces {
        asks.recv_timeout(Duration::from_secs(10)).unwrap();
        std::thread::sleep(Duration::from_millis(30));
        peer.write_all(piece.as_bytes()).unwrap();
    }
    let mut out = String::new();
    peer.read_to_string(&mut out).unwrap();
    assert!(
        out.starts_with("HTTP/1.1 200 ") && out.ends_with("\r\n\r\nabcd"),
        "{out}"
    );
    stop.shutdown();
    assert_eq!(task.join().unwrap(), 0);
}
/// The head and the captures are still there beside the form.
#[cfg(feature = "multipart")]
#[test]
fn a_form_needs_its_type_and_a_boundary() {
    use straumr_server::BodyError;
    for (kind, status) in [
        ("multipart/form-data; boundary=abc", None),
        (
            "Multipart/Form-Data; charset=utf-8; Boundary=\"abc\";",
            None,
        ),
        ("", Some(415)),
        ("text/plain; boundary=abc", Some(415)),
        ("multipart/mixed; boundary=abc", Some(415)),
        ("multipart/form-data; boundary=", Some(415)),
        ("multipart/form-data; boundary = abc", Some(415)),
        ("multipart/form-data; boundary=\"a\tc\"", Some(400)),
        ("multipart/form-data", Some(400)),
        ("multipart/form-data; boundary=\"\"", Some(400)),
        ("multipart/form-data; boundary=abc; boundary=abc", Some(400)),
    ] {
        let data = b"--abc--".to_vec();
        let mut req = Request::new(head(&format!("Content-Type: {kind}\r\n")), data);
        let made = req.multipart(multipart::Limits::default());
        assert_eq!(req.head.view().path(), "/path");
        match (made, status) {
            (Ok(mut form), None) => assert!(form.next_blocking().unwrap().is_none(), "{kind}"),
            (Err(error), Some(status)) => {
                assert_eq!(error.status(), status, "{kind}");
                let own = matches!(error, BodyError::Content(_));
                assert_eq!(own, status == 400, "{kind}");
                // Nothing was read for that.
                assert_eq!(
                    block_on(req.body.collect(BodyLimit(7))).unwrap(),
                    b"--abc--"
                );
            }
            (made, _) => panic!("{kind}: {}", made.is_ok()),
        }
    }
}
#[cfg(feature = "multipart")]
#[test]
fn multipart_limits() {
    use multipart::*;
    let parse = |data: &str, limits: Limits| {
        block_on(async {
            let mut form = form(data, limits);
            let mut data = vec![];
            let read = async {
                while let Some(mut part) = form.next().await? {
                    while let Some(piece) = part.data().await? {
                        assert!(!piece.is_empty());
                        data.extend(piece);
                    }
                    // It says so again, though another part may be there.
                    assert!(part.data().await?.is_none());
                    assert!(part.collect(BodyLimit(0)).await?.is_empty());
                }
                Ok::<_, straumr_server::BodyError>(())
            };
            if let Err(error) = read.await {
                let again = form.next().await.unwrap_err();
                assert_eq!(format!("{again:?}"), format!("{error:?}"));
                return Err(error);
            }
            assert!(form.next().await.unwrap().is_none());
            Ok(data)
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
        // Behind a later boundary white space is no more content than behind
        // the first.
        sample.replacen("--abc\r\n", "--abc \r\n", 1),
        sample.replace("\r\n--abc\r\n", "\r\n--abc \r\n"),
        sample.replace("\r\n--abc\r\n", "\r\n--abc\t\r\n"),
        sample.replace("name=b", "name=b; name=a"),
        sample.replace("last", "last\r\n--abc--"),
        sample.replace("--abc--", "--abc"),
        sample.replace("name=b", "name=b\r\nContent-Type: multipart/mixed"),
    ] {
        let error = parse(&data, limits).unwrap_err();
        assert!(matches!(error, straumr_server::BodyError::Content(_)));
    }
    assert_eq!(parse("--abc--\r\n", limits).unwrap(), b"");
    // Behind `form-data`: what the reader makes of it, or that it refuses it.
    for (params, names) in [
        (
            "name=a; filename=b; filename*=UTF-8''c",
            Some(("a", Some("b"))),
        ),
        (
            "filename*=UTF-8''c; name=a; filename=b",
            Some(("a", Some("b"))),
        ),
        ("name=a; filename*=UTF-8''c", Some(("a", None))),
        ("name=a; name*=UTF-8''b; NAME*=c", Some(("a", None))),
        (
            "name=a; x=\"b; filename=c\"; filename=d; x=e",
            Some(("a", Some("d"))),
        ),
        ("Name=a; FileName=\"\"", Some(("a", Some("")))),
        ("name*=UTF-8''b", None),
        ("name=a; NAME=b", None),
        ("name=a; name=\"\"", None),
        ("name=\"\"; name=a", None),
        ("name=a; filename=b; FILENAME=c", None),
        ("name=a; filename=\"\"; filename=c", None),
        ("name=a; x=\"b", None),
        ("name=a; x = b", None),
        ("name=a; x", None),
    ] {
        let data = format!("--abc\r\nContent-Disposition: form-data; {params}\r\n\r\n\r\n--abc--");
        let mut form = form(&data, limits);
        let made = match form.next_blocking() {
            Ok(part) => {
                let part = part.unwrap();
                Some((part.name.clone(), part.filename.clone()))
            }
            Err(error) => {
                assert!(
                    matches!(error, straumr_server::BodyError::Content(of) if of.is_malformed())
                );
                None
            }
        };
        let names = names.map(|(name, file)| (name.to_owned(), file.map(str::to_owned)));
        assert_eq!(made, names, "{params}");
    }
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
/// Only dates with a year of two digits depend on it.
#[cfg(all(feature = "files", any(unix, windows)))]
const NOW: Option<std::time::SystemTime> = Some(std::time::SystemTime::UNIX_EPOCH);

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
            dir.serve(&head("").view(), RawPath::new(path), "text/plain", NOW)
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
        NOW,
    );
    assert_eq!(
        published.response().header_value("etag"),
        Some(&b"W/\"br-000000000000002a\""[..])
    );
    assert!(published.response().header_value("last-modified").is_none());

    let serve = |s: &str| dir.serve(&head(s).view(), RawPath::new("a"), "text/plain", NOW);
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
        if let Some(decoder) = straumr_test_support::test_peer(tool) {
            let mut cmd = decoder
                .command()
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
        }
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
        let reply = Reply::from(Response::text(
            straumr_server::FinalStatus::OK,
            &"x".repeat(256),
        ))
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
fn compression_leaves_what_does_not_gain() {
    use straumr_server::web::{BodyFilter, Compression};
    struct Swallow;
    impl BodyFilter for Swallow {
        fn push(&mut self, _: &[u8], _: &mut Vec<u8>) -> std::io::Result<()> {
            Ok(())
        }
        fn length(&self, _: Option<u64>) -> Option<u64> {
            Some(0)
        }
    }
    let ok = || Response::new(straumr_server::FinalStatus::OK);
    let sized = |n: usize| Reply::from(ok().body(vec![b'x'; n]));
    let typed = |kind: &[u8]| Reply::from(ok().header("content-type", kind).body(vec![b'x'; 300]));
    let from = |len| Reply::reader(ok(), len, std::io::Cursor::new([b'x'; 9]));
    for (what, reply, gains) in [
        ("a short body", sized(255), false),
        ("the shortest that gains", sized(256), true),
        ("a short stream", from(Some(9)), false),
        ("a stream of unknown length", from(None), true),
        ("nothing left", sized(300).filter_body(Swallow), false),
        ("json", typed(b"application/json; charset=utf-8"), true),
        ("an image", typed(b"IMAGE/PNG ;x=\"y\""), false),
        ("a vector image", typed(b"image/SVG+xml"), true),
        ("no type anybody could read", typed(b"image/\xff"), true),
    ] {
        let taken = head("Accept-Encoding: gzip\r\n");
        let r = reply.compress(&taken.view());
        let coded = r.response().header_value("content-encoding").is_some();
        assert_eq!(coded, gains, "{what}");
        // Another client might get another answer.
        let vary = r.response().header_value("vary");
        assert_eq!(vary, Some(&b"Accept-Encoding"[..]), "{what}");
    }
    // Gain is no permission, so it is not asked where the client insists.
    let insists = head("Accept-Encoding: gzip, identity;q=0\r\n");
    let picky = Compression {
        min_length: u64::MAX,
        worth_compressing: |_| false,
        ..Compression::default()
    };
    let mut out = Vec::new();
    let r = sized(0).compress_with(&insists.view(), picky);
    r.write_to(&mut out).unwrap();
    let empty = [
        31, 139, 8, 0, 0, 0, 0, 0, 4, 255, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    assert_eq!(out, empty);

    // A refusal varies by all that the reply did.
    let refuses = head("Accept-Encoding: identity;q=0\r\n");
    let r = sized(9)
        .header("vary", "Accept-Language")
        .compress(&refuses.view());
    assert_eq!(r.response().status(), 406);
    let vary: Vec<_> = r.response().header_list("vary").collect();
    assert_eq!(vary, [&b"Accept-Language"[..], b"Accept-Encoding"]);
}

#[cfg(feature = "compression")]
#[test]
fn an_app_compresses_what_its_layers_have_let_through() {
    use straumr_server::{FinalStatus, Method, web::Compression};
    let mut app = App::default();
    app.permissive_cors();
    app.compress(Compression::default());
    let text = "original ".repeat(100);
    let page = text.clone();
    app.layer(move |req, next| {
        let page = page.clone();
        async move {
            // The client's preferences count, whatever happens to the request.
            let mut req = req;
            req.head = head("");
            let reply = next.run(req).await;
            assert_eq!(reply.response().header_value("content-encoding"), None);
            if reply.response().status() == 200 {
                assert_eq!(reply.response().body_bytes(), Some(page.as_bytes()));
            }
            reply.header("seen", "yes")
        }
    });
    let mut inner = App::default();
    inner.compress(Compression {
        gzip_os: 3,
        ..Compression::default()
    });
    let page = text.clone();
    inner.blocking_route(Method::GET, "/path", BodyLimit(0), move |_| {
        Response::text(FinalStatus::OK, &page)
    });
    let page = text.clone();
    app.blocking_route(Method::GET, "/path", BodyLimit(0), move |_| {
        Response::text(FinalStatus::OK, &page)
    });
    let page = text.clone();
    app.blocking_route(Method::GET, "/private", BodyLimit(0), move |_| {
        Response::text(FinalStatus::OK, &page).header("cache-control", "no-transform")
    });
    let mut outer = App::default();
    outer.compress(Compression::default());
    outer.route(Method::GET, "/path", BodyLimit(0), {
        let inner = Arc::new(inner);
        move |req| {
            let inner = Arc::clone(&inner);
            async move { inner.call(req).await }
        }
    });
    let ask = |app: &App, path: &str| {
        let wire = format!("GET {path} HTTP/1.1\r\nHost: a\r\nAccept-Encoding: gzip\r\n\r\n");
        let mut conn = straumr_http_core::ServerConn::new();
        assert_eq!(conn.feed(wire.as_bytes()), wire.len());
        let Ok(straumr_http_core::ServerEvent::Request(h)) = conn.poll() else {
            panic!("request")
        };
        app.call_blocking(Request::new(h.to_owned(), Vec::new()))
    };
    let gunzip = |reply: Reply| {
        let mut packed = Vec::new();
        reply.write_to(&mut packed).unwrap();
        let mut plain = vec![0; 1000];
        let mut dec = zlib_rs::Inflate::new(true, 31);
        dec.decompress(&packed, &mut plain, zlib_rs::InflateFlush::Finish)
            .unwrap();
        plain.truncate(usize::try_from(dec.total_out()).unwrap());
        (packed, String::from_utf8(plain).unwrap())
    };

    let reply = ask(&app, "/path");
    let response = reply.response();
    assert_eq!(
        response.header_value("content-encoding"),
        Some(&b"gzip"[..])
    );
    assert_eq!(response.header_value("seen"), Some(&b"yes"[..]));
    let vary: Vec<_> = response.header_list("vary").collect();
    assert_eq!(vary, [&b"Accept-Encoding"[..], b"Origin"]);
    assert_eq!(gunzip(reply).1, text);

    let reply = ask(&app, "/private");
    assert_eq!(reply.response().body_bytes(), Some(text.as_bytes()));
    let reply = ask(&app, "/missing");
    assert_eq!(reply.response().status(), 404);
    assert_eq!(reply.response().header_value("content-encoding"), None);

    // The app that was asked first has done it, and nobody does it again.
    let (packed, plain) = gunzip(ask(&outer, "/path"));
    assert_eq!((packed[9], plain), (3, text));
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
        &straumr_server::web::Concurrency::new(1),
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
            String::from_utf8(block_on(app.exchange(input, config.clone())).unwrap()).unwrap()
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

/// Each app takes some of the upload before it calls the next. The last one
/// takes the rest and says how much that was.
fn nested(outer: &[(u64, usize)], innermost: u64) -> App {
    let mut app = App::default();
    let post = straumr_server::Method::POST;
    app.route(post, "/", BodyLimit(innermost), |req| async {
        let rest = req.body.collect(BodyLimit(u64::MAX)).await?;
        let ok = straumr_server::FinalStatus::OK;
        Ok::<_, straumr_server::BodyError>(Response::text(ok, &rest.len().to_string()))
    });
    for &(limit, takes) in outer.iter().rev() {
        let inner = Arc::new(std::mem::take(&mut app));
        let post = straumr_server::Method::POST;
        app.route(post, "/", BodyLimit(limit), move |mut req| {
            let inner = Arc::clone(&inner);
            async move {
                let mut taken = vec![0; takes];
                futures_lite::AsyncReadExt::read_exact(&mut req.body, &mut taken).await?;
                Ok::<_, std::io::Error>(inner.call(req).await)
            }
        });
    }
    app
}

#[test]
fn an_upload_is_held_to_every_limit_it_meets_from_its_first_byte() {
    type Case = (&'static [(u64, usize)], u64, usize, Option<usize>);
    let cases: [Case; 12] = [
        // The inner limit is the wider one.
        (&[(9, 3)], 20, 9, Some(6)),
        (&[(9, 3)], 20, 10, None),
        (&[(9, 9)], 20, 9, Some(0)),
        // The outer one is.
        (&[(20, 3)], 9, 9, Some(6)),
        (&[(20, 3)], 9, 10, None),
        // The inner app gets no byte of these.
        (&[(20, 9)], 9, 9, Some(0)),
        (&[(20, 10)], 9, 10, None),
        (&[(20, 10)], 0, 10, None),
        (&[(20, 2), (12, 3)], 15, 12, Some(7)),
        (&[(20, 2), (12, 3)], 15, 13, None),
        (&[(12, 2), (20, 3)], 15, 13, None),
        (&[(u64::MAX, 3)], u64::MAX, 10, Some(7)),
    ];
    for (outer, innermost, size, rest) in cases {
        let app = Arc::new(nested(outer, innermost));
        let data = "x".repeat(size);
        for framing in [
            format!("Content-Length: {size}\r\n\r\n{data}"),
            format!("Transfer-Encoding: chunked\r\n\r\n{size:x}\r\n{data}\r\n0\r\n\r\n"),
        ] {
            let out = wire(&app, &format!("POST / HTTP/1.1\r\nHost: a\r\n{framing}"));
            let at = format!("{outer:?} {innermost} {size}: {out}");
            match rest {
                Some(rest) => {
                    assert!(out.starts_with("HTTP/1.1 200 "), "{at}");
                    assert!(out.ends_with(&format!("\r\n\r\n{rest}")), "{at}");
                }
                None => assert!(out.starts_with("HTTP/1.1 413 "), "{at}"),
            }
        }
    }
}

/// One app refuses the upload, and a layer of it asks another with a wider limit.
#[test]
fn a_refused_upload_is_refused_everywhere() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use straumr_server::{FinalStatus, Method};
    for takes in [9, 10] {
        let ran = Arc::new(AtomicUsize::new(0));
        let runs = Arc::clone(&ran);
        let mut last = App::default();
        last.route(Method::POST, "/", BodyLimit(20), move |_| {
            runs.fetch_add(1, Ordering::SeqCst);
            async { Response::new(FinalStatus::NO_CONTENT) }
        });
        let last = Arc::new(last);
        let mut second = App::default();
        second.route(Method::POST, "/", BodyLimit(9), |_| async { fails() });
        second.layer(move |req, _| {
            let last = Arc::clone(&last);
            async move { last.call(req).await }
        });
        let second = Arc::new(second);
        let mut app = App::default();
        app.route(Method::POST, "/", BodyLimit(20), move |mut req| {
            let second = Arc::clone(&second);
            async move {
                let mut taken = vec![0; takes];
                futures_lite::AsyncReadExt::read_exact(&mut req.body, &mut taken).await?;
                Ok::<_, std::io::Error>(second.call(req).await)
            }
        });
        let app = Arc::new(app);
        let declared = "Content-Length: 10\r\n\r\n0123456789";
        let chunked = "Transfer-Encoding: chunked\r\n\r\na\r\n0123456789\r\n0\r\n\r\n";
        for (framing, refused) in [(declared, true), (chunked, takes == 10)] {
            ran.store(0, Ordering::SeqCst);
            let out = wire(&app, &format!("POST / HTTP/1.1\r\nHost: a\r\n{framing}"));
            // Nobody knows of the tenth byte of a chunked one before it is read.
            let status = if refused { 413 } else { 204 };
            assert!(
                out.starts_with(&format!("HTTP/1.1 {status} ")),
                "{takes}: {out}"
            );
            assert_eq!(ran.load(Ordering::SeqCst) == 0, refused, "{takes}: {out}");
        }
    }
}

/// A layer may put any head beside a body.
#[test]
fn the_length_of_a_body_is_not_what_the_head_says() {
    let get = straumr_server::Method::GET;
    let mut inner = App::default();
    // It never looks, so nothing but its limit can refuse.
    inner.route(get, "/path", BodyLimit(9), |_| async {
        Response::new(straumr_server::FinalStatus::NO_CONTENT)
    });
    let inner = Arc::new(inner);
    let stale = Request::new(head("Content-Length: 100\r\n"), vec![0; 9]);
    assert_eq!(block_on(inner.call(stale)).response().status(), 204);
    let more = Request::new(head("Content-Length: 1\r\n"), vec![0; 10]);
    assert_eq!(block_on(inner.call(more)).response().status(), 413);

    let mut app = App::default();
    let post = straumr_server::Method::POST;
    app.route(post, "/", BodyLimit(20), move |req| {
        let inner = Arc::clone(&inner);
        async move {
            let mut moved = Request::new(head(""), Vec::new());
            moved.body = req.body;
            inner.call(moved).await
        }
    });
    let app = Arc::new(app);
    for (size, status) in [(9, 204), (10, 413)] {
        let data = "x".repeat(size);
        let out = wire(
            &app,
            &format!("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: {size}\r\n\r\n{data}"),
        );
        assert!(out.starts_with(&format!("HTTP/1.1 {status} ")), "{out}");
    }
}

#[test]
fn a_route_gets_no_body_over_its_limit_from_a_layer_either() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    // What the first layer passes on and what the second does, how much of
    // that the third can read, and whether the handler is reached.
    for (first, second, read, status) in [
        (9, None, Some(9), 204),
        (10, None, None, 413),
        (9, Some(10), None, 413),
        // The route is out of reach by then, and its limit stays.
        (10, Some(3), Some(3), 413),
        (10, Some(100), None, 413),
    ] {
        for sync in [false, true] {
            let mut app = App::default();
            let made = |size| Request::new(head(""), vec![0; size]);
            if sync {
                app.sync_layer(move |_, next| next.run(made(first)));
            } else {
                app.layer(move |_, next| next.run(made(first)));
            }
            app.layer(move |req, next| next.run(second.map_or(req, made)));
            app.layer(move |mut req, next| async move {
                let mut data = Vec::new();
                let done = futures_lite::AsyncReadExt::read_to_end(&mut req.body, &mut data).await;
                assert_eq!(done.ok(), read);
                next.run(req).await
            });
            let ran = Arc::new(AtomicUsize::new(0));
            let runs = Arc::clone(&ran);
            app.route(
                straumr_server::Method::GET,
                "/path",
                BodyLimit(9),
                move |_| {
                    runs.fetch_add(1, Ordering::SeqCst);
                    async { Response::new(straumr_server::FinalStatus::NO_CONTENT) }
                },
            );
            let reply = block_on(app.call(made(0)));
            assert_eq!(reply.response().status(), status, "{first} {second:?}");
            assert_eq!(ran.load(Ordering::SeqCst), usize::from(status == 204));
        }
    }
}

/// Otherwise a script sees a refusal by its browser and not the status.
#[test]
fn what_goes_out_in_place_of_a_reply_has_the_cors_headers() {
    use straumr_server::{FinalStatus, Method};
    let replies = |app: &mut App| {
        app.route(Method::GET, "/header", BodyLimit(0), |_| async {
            Response::new(FinalStatus::OK).header("invalid field", "x")
        });
        app.route(Method::GET, "/content", BodyLimit(0), |_| async {
            Response::new(FinalStatus::NO_CONTENT).body(&b"x"[..])
        });
        app.route(Method::GET, "/switch", BodyLimit(0), |_| async {
            Reply::upgrade(Response::switching_protocols("demo"), ())
        });
        app.route(Method::GET, "/empty", BodyLimit(0), |_| async {
            Reply::writer(Response::new(FinalStatus::OK), Some(0), |out| {
                out.write_all(b"x")
            })
        });
        app.route(Method::GET, "/writer", BodyLimit(0), |_| async {
            Reply::writer(Response::new(FinalStatus::OK), None, |_| Ok(()))
        });
    };
    let open = |out: &str| {
        let fields = [
            "access-control-allow-origin: *\r\n",
            "access-control-expose-headers: *\r\n",
            "vary: Origin\r\n",
        ];
        let seen = fields.map(|field| out.matches(field).count());
        assert!(seen == [1; 3] || seen == [0; 3], "{out}");
        seen == [1; 3]
    };
    for cors in [false, true] {
        let mut app = App::default();
        replies(&mut app);
        if cors {
            app.permissive_cors();
        }
        let app = Arc::new(app);
        for path in ["/header", "/content", "/switch", "/empty"] {
            for method in ["GET", "HEAD"] {
                if (method, path) == ("HEAD", "/empty") {
                    // Nobody asks its writer.
                    continue;
                }
                let out = wire(
                    &app,
                    &format!("{method} {path} HTTP/1.1\r\nHost: a\r\n\r\n"),
                );
                assert!(out.starts_with("HTTP/1.1 500 "), "{out}");
                assert!(out.contains("connection: close\r\n"), "{out}");
                assert_eq!(out.ends_with("Invalid response"), method == "GET", "{out}");
                assert_eq!(open(&out), cors, "{out}");
            }
        }
        // The driver in memory needs a worker for it, and there is none.
        let mut app = Arc::into_inner(app).unwrap();
        app.max_workers(0);
        let get = b"GET /writer HTTP/1.1\r\nHost: a\r\n\r\n";
        let out = block_on(app.exchange(&get.repeat(2), Config::default())).unwrap();
        let out = String::from_utf8(out).unwrap();
        let (_, last) = out.rsplit_once("HTTP/1.1 503 ").unwrap();
        assert_eq!(out.matches("HTTP/1.1 503 ").count(), 2, "{out}");
        assert_eq!(open(last), cors, "{out}");
    }

    // The policy of an app is on what it returns. What takes the place of that
    // is the answer of the app that is served.
    let mut inner = App::default();
    inner.permissive_cors();
    replies(&mut inner);
    let inner = Arc::new(inner);
    let mut app = App::default();
    app.layer(move |req, _| {
        let inner = Arc::clone(&inner);
        async move { inner.call(req).await }
    });
    let app = Arc::new(app);
    for (path, policy) in [("/missing", true), ("/content", false)] {
        let out = wire(&app, &format!("GET {path} HTTP/1.1\r\nHost: a\r\n\r\n"));
        assert_eq!(open(&out), policy, "{out}");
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
            Reply::from(Response::text(
                straumr_server::FinalStatus::OK,
                &"payload".repeat(40),
            ))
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
    assert!(body.ends_with(&280u32.to_le_bytes()));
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
            Reply::from(Response::text(
                straumr_server::FinalStatus::OK,
                &"x".repeat(256),
            ))
            .compress(&h.view()),
        );
        for _ in 0..2 {
            check(embedded(&h.view(), "text/plain", &variants));
            variants.reverse();
        }
    }
}

#[test]
fn web_contract_nested_miss_has_no_route_parameters() {
    use straumr_server::Method;
    let mut inner = App::default();
    inner.layer(|req, next| async move {
        assert_eq!(req.param("outer"), None);
        next.run(req).await
    });
    let inner = Arc::new(inner);
    let mut outer = App::default();
    outer.route(Method::GET, "/:outer", BodyLimit(0), move |req| {
        let inner = Arc::clone(&inner);
        async move {
            assert_eq!(req.param("outer").unwrap().as_str(), "path");
            inner.call(req).await
        }
    });
    let reply = block_on(outer.call(Request::new(head(""), Vec::new())));
    assert_eq!(reply.response().status(), 404);
}

#[test]
fn web_contract_route_limit_keeps_the_probe_byte_private() {
    use straumr_server::{BodyError, FinalStatus, Method};
    let mut app = App::default();
    app.route(Method::POST, "/", BodyLimit(2), |mut req| async move {
        let mut out = [0; 4];
        let mut used = 0;
        loop {
            match futures_lite::AsyncReadExt::read(&mut req.body, &mut out[used..]).await {
                Ok(0) => panic!("expected an upload error"),
                Ok(n) => used += n,
                Err(error) => {
                    assert!(matches!(BodyError::of(&error), Some(BodyError::TooLarge)));
                    assert_eq!(&out[2..], &[0, 0]);
                    break;
                }
            }
        }
        Response::new(FinalStatus::OK)
    });
    let request =
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
    let out = block_on(app.exchange(request, Config::default())).unwrap();
    assert!(out.starts_with(b"HTTP/1.1 413 "));
}

#[test]
fn web_contract_forwarded_element_grammar() {
    let resolve = |entry: &str| {
        client_ip(
            &head(&format!("Forwarded: {entry}\r\n")).view(),
            "127.0.0.1".parse().unwrap(),
            Forwarding::Forwarded,
            2,
            |ip| ip.is_loopback(),
        )
    };
    for invalid in [
        "for=\"192.0.2.1:_\"",
        "for=\"192.0.2.1:_invalid:port\"",
        "for=192.0.2.1;proto=http;Proto=https",
        "for=192.0.2.1;ext=a;EXT=b",
    ] {
        assert_eq!(resolve(invalid), Err(WalkError::Malformed), "{invalid}");
    }
    assert_eq!(
        resolve("for=\"192.0.2.1:_a-1._\";proto=https, for=127.0.0.2;proto=http").unwrap(),
        "192.0.2.1".parse::<std::net::IpAddr>().unwrap()
    );
}

#[test]
fn web_contract_conditional_fields_are_one_list() {
    use conditional::{EntityTag, Plan, plan};
    let evaluate = |fields: &str| {
        plan(
            &head(fields).view(),
            EntityTag::parse(b"\"v,1\""),
            None,
            None,
            Some(std::time::SystemTime::UNIX_EPOCH),
        )
    };
    for invalid in [
        "If-Match: *\r\nIf-Match: \"old\"\r\n",
        "If-Match: *\r\nIf-Match: *\r\n",
        "If-Match: \"v,1\", *\r\n",
        "If-Match: \"v,1\"\r\nIf-Match: invalid\r\n",
    ] {
        assert_eq!(evaluate(invalid), Plan::PreconditionFailed, "{invalid}");
    }
    assert_eq!(evaluate("If-Match: *\r\n"), Plan::Full);
    assert_eq!(
        evaluate("If-Match: \"old\",,\r\nIf-Match: \"v,1\"\r\n"),
        Plan::Full
    );
}

#[cfg(feature = "compression")]
#[test]
fn web_contract_compression_respects_representation_metadata() {
    let h = head("Accept-Encoding: gzip\r\n");
    for (name, value) in [
        ("Repr-Digest", "sha-256=:YWJj:"),
        ("Last-Modified", "Sun, 06 Nov 1994 08:49:37 GMT"),
    ] {
        let text = "original".repeat(40);
        let response = Response::text(straumr_server::FinalStatus::OK, &text).header(name, value);
        let reply = Reply::from(response).compress(&h.view());
        assert_eq!(
            reply.response().header_value("content-encoding"),
            None,
            "{name}"
        );
        assert_eq!(reply.response().body_bytes(), Some(text.as_bytes()));
    }
}

#[cfg(feature = "multipart")]
#[test]
fn web_contract_multipart_debug_shows_only_lengths() {
    let data = "--abc\r\nContent-Disposition: form-data; name=field; filename=photo.png\r\nContent-Type: image/png\r\n\r\ncontents\r\n--abc--";
    let mut form = form(data, multipart::Limits::default());
    let part = form.next_blocking().unwrap().unwrap();
    assert_eq!(part.content_type.as_deref(), Some("image/png"));
    assert_eq!(
        format!("{part:?}"),
        "Part { name_len: 5, filename_len: Some(9), content_type_len: Some(9), .. }"
    );
}

#[cfg(feature = "files")]
#[test]
fn web_contract_file_method_precedes_negotiation() {
    let mut conn = ServerConn::new();
    let wire = b"POST / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: *;q=0\r\n\r\n";
    assert_eq!(conn.feed(wire), wire.len());
    let ServerEvent::Request(h) = conn.poll().unwrap() else {
        panic!("expected a request")
    };
    let check = |reply: Reply| {
        assert_eq!(reply.response().status(), 405);
        assert_eq!(
            reply.response().header_value("allow"),
            Some(&b"GET, HEAD"[..])
        );
    };
    check(files::embedded(
        &h,
        "text/plain",
        &[files::Asset {
            data: b"file",
            encoding: straumr_http_core::ContentCoding::Identity,
            etag: "\"file\"",
        }],
    ));
    #[cfg(any(unix, windows))]
    {
        let root = straumr_test_support::Scratch::new("file-method");
        std::fs::write(root.path().join("item"), b"file").unwrap();
        let dir = files::Directory::open(root.path()).unwrap();
        check(dir.serve(&h, RawPath::new("item"), "text/plain", NOW));
    }
}

/// Windows opens `.git` as `GIT~1` too, and that says nothing of the dot.
#[cfg(all(feature = "files", any(unix, windows)))]
#[test]
fn short_names_and_what_is_no_file_are_not_found() {
    let root = straumr_test_support::Scratch::new("short");
    let dir = files::Directory::open(root.path()).unwrap();
    let status = |name: &str| {
        let reply = dir.serve(&head("").view(), RawPath::new(name), "text/plain", NOW);
        assert!(reply.error().is_none(), "{name}: {:?}", reply.error());
        reply.response().status().as_u16()
    };
    for (name, expected) in [
        ("GIT~1", 404),
        ("web~12.con", 404),
        ("a~b.txt", 200),
        ("a~.txt", 200),
        ("a~1b.txt", 200),
        ("a~1.html", 200),
        ("a~1.b.c", 200),
        ("longer-name~1.txt", 200),
    ] {
        std::fs::write(root.path().join(name), b"x").unwrap();
        assert_eq!(status(name), expected, "{name}");
    }
    std::fs::create_dir(root.path().join("SUB~1")).unwrap();
    std::fs::create_dir(root.path().join("sub")).unwrap();
    for parent in ["SUB~1", "sub"] {
        std::fs::write(root.path().join(parent).join("item"), b"x").unwrap();
    }
    assert_eq!(status("SUB%7E1/item"), 404);
    assert_eq!(status("sub/item"), 200);
    // Neither is a file, nor is a file a directory.
    assert_eq!(status("sub"), 404);
    assert_eq!(status("a~b.txt/item"), 404);
    #[cfg(unix)]
    {
        let _listener = std::os::unix::net::UnixListener::bind(root.path().join("s")).unwrap();
        assert_eq!(status("s"), 404);
    }
}

#[cfg(all(feature = "files", unix))]
#[test]
fn web_contract_file_names_at_the_filesystem_limit() {
    let root = straumr_test_support::Scratch::new("file-name");
    let name = "x".repeat(255);
    let path = root.path().join(&name);
    std::fs::write(&path, b"file").unwrap();
    let error = files::Directory::open(&path).err().unwrap();
    assert_eq!(error.kind(), std::io::ErrorKind::NotADirectory);
    assert!(!error.to_string().contains(&name));

    let dir = files::Directory::open(root.path()).unwrap();
    for (offer, expected) in [("gzip", 200), ("gzip, identity;q=0", 406)] {
        let h = head(&format!("Accept-Encoding: {offer}\r\n"));
        let reply = dir.serve(&h.view(), RawPath::new(&name), "text/plain", NOW);
        assert_eq!(reply.response().status(), expected, "{:?}", reply.error());
    }
}
