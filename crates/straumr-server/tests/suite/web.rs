#![cfg(feature = "web")]
use crate::support;

#[path = "../web/body_limits.rs"]
mod body_limits;
#[cfg(feature = "compression")]
#[path = "../web/coding.rs"]
mod coding;
#[cfg(feature = "multipart")]
#[path = "../web/parts.rs"]
mod parts;
#[cfg(feature = "files")]
#[path = "../web/static_files.rs"]
mod static_files;

#[cfg(any(feature = "compression", all(feature = "files", any(unix, windows))))]
use futures_lite::AsyncReadExt;
use futures_lite::{future::block_on, io::Cursor};
use std::sync::Arc;
use straumr_http_core::{ServerConn, ServerEvent};
use straumr_server::{
    BodyLimit, OwnedRequestHead, Response,
    web::{forwarded::*, headers::*, *},
};
use support::Running;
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
    let mut server = blocking::Server::new(App::default());
    server.app = Arc::clone(app);
    let running = Running::start(server);
    let live = running.ask(msg);
    running.finish();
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
        Policy::new(which, hops, |ip| ip.is_loopback())
            .resolve(&head(s).view(), "127.0.0.1".parse().unwrap())
    };
    assert_eq!(
        resolve(
            "X-Forwarded-For: 10.0.0.1, 192.0.2.3\r\nX-Forwarded-For: ::ffff:127.0.0.1\r\n",
            XForwardedFor,
            2
        )
        .unwrap()
        .address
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
        .address
        .to_string(),
        "2001:db8::2"
    );
    assert_eq!(
        resolve("X-Real-IP: 192.0.2.2\r\n", RealIp, 1)
            .unwrap()
            .address
            .to_string(),
        "192.0.2.2"
    );
    let error = resolve("X-Real-IP: sentinel\r\n", RealIp, 3).unwrap_err();
    assert_eq!(error.field, RealIp);
    assert_eq!(error.max_hops, 3);
    assert_eq!(error.problem, WalkProblem::Malformed);
    assert!(!format!("{error} {error:?}").contains("sentinel"));
    for (s, h) in [
        ("X-Real-IP: 1.2.3.4\r\nX-Real-IP: 5.6.7.8\r\n", RealIp),
        ("Forwarded: for=unknown\r\n", Forwarded),
        ("Forwarded: for=1.1.1.1;for=2.2.2.2\r\n", Forwarded),
        ("X-Forwarded-For: 1.2.3.4, bad\r\n", XForwardedFor),
        ("X-Forwarded-For: 1.2.3.4, ::1\r\n", XForwardedFor),
        ("X-Real-IP: 1.2.3.4\r\n", XForwardedFor),
    ] {
        assert!(resolve(s, h, 1).is_err());
        let direct = Policy::new(h, 1, |_| false)
            .resolve(&head(s).view(), "192.0.2.9".parse().unwrap())
            .unwrap();
        assert_eq!(direct.address.to_string(), "192.0.2.9");
        assert_eq!(direct.origin, Origin::Peer);
    }
}
#[test]
fn session_auth_events() {
    let h = head("Cookie: a=b; sid=123\r\nAuthorization: Bearer abc==\r\n");
    use straumr_server::FieldError;
    assert_eq!(bearer(&h.view()), Ok(Some("abc==")));
    assert_eq!(cookie(&h.view(), "sid"), Ok(Some("123")));
    assert_eq!(cookie(&h.view(), "absent"), Ok(None));
    assert_eq!(bearer(&head("").view()), Ok(None));
    assert_eq!(basic(&h.view()), Err(FieldError::Unsupported));
    let bad = head(
        "Cookie: sid=a\r\nCookie: sid=b\r\nAuthorization: Bearer abc\r\nAuthorization: Basic Zm9vOmJhcg==\r\n",
    );
    assert_eq!(cookie(&bad.view(), "sid"), Err(FieldError::Duplicate));
    assert_eq!(basic(&bad.view()), Err(FieldError::Duplicate));
    assert_eq!(bearer(&bad.view()), Err(FieldError::Duplicate));
    let login = basic(&head("Authorization: Basic Zm9vOmJhcg==\r\n").view())
        .unwrap()
        .unwrap();
    assert_eq!(login.user, "foo");
    assert_eq!(login.password, "bar");
    assert_eq!(format!("{login:?}"), "Basic { .. }");
    assert_eq!(
        basic(&head("Authorization: Basic garbage\r\n").view()),
        Err(FieldError::Malformed)
    );
    for name in ["__Host-a", "__secure-a"] {
        assert!(matches!(
            SessionCookie::new(name, CookieTransport::Plain, Lifetime::Session),
            Err(CookieError::SecureRequired)
        ));
    }
    assert!(matches!(
        SessionCookie::new("bad name", CookieTransport::Plain, Lifetime::Session),
        Err(CookieError::InvalidName)
    ));
    let policy = SessionCookie::new("sid", CookieTransport::Secure, Lifetime::Delete).unwrap();
    let error = policy.encode("x;sentinel").unwrap_err();
    assert_eq!(error, CookieError::InvalidValue);
    let error = std::io::Error::from(error);
    assert!(!format!("{error} {error:?}").contains("sentinel"));
    assert!(policy.encode("a").unwrap().contains("Secure; Max-Age=0"));
    assert_eq!(
        sse::Event::new("a\r\nb\rc")
            .id("7")
            .unwrap()
            .name("change")
            .unwrap()
            .encode(),
        "id: 7\nevent: change\ndata: a\ndata: b\ndata: c\n\n"
    );
    let event = || sse::Event::new("");
    assert!(matches!(
        event().name("sentinel\ny"),
        Err(sse::InvalidField::Name)
    ));
    let error = event().id("sentinel\0").err().unwrap();
    assert_eq!(error, sse::InvalidField::Id);
    let converted = std::io::Error::from(error);
    assert!(!format!("{converted} {converted:?}").contains("sentinel"));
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
    use straumr_server::{BodyError, BodyFormat};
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
        matches!(error, BodyError::UnsupportedType(of) if of.requested == format)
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
        assert!(unsupported(error, BodyFormat::Form));
        // The handler goes on to the other format.
        assert_eq!(json(&mut req).unwrap()["x"], "3");
        // It was the application that asked twice, and no empty document.
        let again = json(&mut req).unwrap_err();
        assert!(matches!(again, BodyError::Unavailable), "{again:?}");
        assert!(block_on(req.body.collect(ALL)).is_err());

        let mut req = request("text/plain");
        assert!(unsupported(json(&mut req).unwrap_err(), BodyFormat::Json));
        let fields = if blocking {
            req.json_any_type_blocking::<Fields>(ALL)
        } else {
            block_on(req.json_any_type::<Fields>(ALL))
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
    use std::{io::Write as _, sync::mpsc};
    use straumr_server::{ListenerEvent, Phase};

    let mut app = App::default();
    app.route(straumr_server::Method::GET, "/", BodyLimit(0), |_| async {
        fails()
    });
    let (tx, rx) = mpsc::sync_channel(4);
    let running = Running::start(blocking::Server::new(app).with_events(tx));
    let mut conn = running.connect();
    let peer_addr = conn.local_addr().unwrap();
    conn.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
        .unwrap();
    let result = support::next(&rx);
    running.finish();
    assert!(matches!(
        result,
        ListenerEvent::Panicked {
            id: 1..,
            peer: Peer::Tcp(peer),
            phase: Phase::Handler,
            ..
        } if peer == peer_addr
    ));
}

#[test]
fn blocking_shutdown_counts_the_accepted_peer_waiting_for_admission() {
    use std::sync::mpsc;
    use straumr_server::ListenerEvent;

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
    let mut server = blocking::Server::new(app).with_events(events);
    server.admission.max_connections = 1;
    server.admission.max_pending = 1;
    server.admission.admission_timeout = support::BEYOND;
    let running = Running::start(server);
    let stats = running.stop.stats();
    let _active = running.send(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    ready
        .recv_timeout(straumr_test_support::patience())
        .unwrap();
    let _queued = running.connect();
    let _extra = running.connect();
    let rejected = support::next(&received);
    running.stop();
    release.send(()).unwrap();
    assert_eq!(running.ended(), 0);
    let ListenerEvent::Rejected {
        id: extra,
        total: 1,
        ..
    } = rejected
    else {
        panic!("{rejected:?}")
    };
    assert_eq!(stats.rejected(), 2);
    assert!(matches!(
        received.try_recv().unwrap(),
        ListenerEvent::Rejected { id: queued, total: 2, .. } if queued < extra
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
fn web_contract_forwarded_element_grammar() {
    let resolve = |entry: &str| {
        Policy::new(Forwarding::Forwarded, 2, |ip| ip.is_loopback()).resolve(
            &head(&format!("Forwarded: {entry}\r\n")).view(),
            "127.0.0.1".parse().unwrap(),
        )
    };
    for invalid in [
        "for=\"192.0.2.1:_\"",
        "for=\"192.0.2.1:_invalid:port\"",
        "for=192.0.2.1;proto=http;Proto=https",
        "for=192.0.2.1;ext=a;EXT=b",
    ] {
        assert_eq!(
            resolve(invalid),
            Err(WalkError {
                field: Forwarding::Forwarded,
                max_hops: 2,
                problem: WalkProblem::Malformed
            }),
            "{invalid}"
        );
    }
    assert_eq!(
        resolve("for=\"192.0.2.1:_a-1._\";proto=https, for=127.0.0.2;proto=http").unwrap(),
        ClientAddress {
            address: "192.0.2.1".parse::<std::net::IpAddr>().unwrap(),
            origin: Origin::Header {
                field: Forwarding::Forwarded,
                hops: 2
            }
        }
    );
}

#[test]
fn web_contract_conditional_fields_are_one_list() {
    use conditional::{Plan, plan};
    use straumr_http_core::EntityTag;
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

#[test]
fn malformed_preflight_keeps_the_field_problem() {
    let mut app = App::default();
    app.permissive_cors();
    for (method, problem) in [
        (b"X Y".as_slice(), straumr_server::FieldError::Malformed),
        (b"\xff", straumr_server::FieldError::NonText),
    ] {
        let request = Request::build(straumr_server::Method::OPTIONS, "/")
            .header("host", "a")
            .header("origin", "https://a")
            .header("access-control-request-method", method)
            .body("")
            .unwrap();
        let reply = app.call_blocking(request);
        assert_eq!(reply.response().status(), 400);
        assert_eq!(
            reply
                .error()
                .unwrap()
                .get_ref()
                .unwrap()
                .downcast_ref::<straumr_server::FieldError>(),
            Some(&problem)
        );
    }
}
