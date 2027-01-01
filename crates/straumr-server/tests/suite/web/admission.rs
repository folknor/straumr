use super::*;

#[test]
fn streaming_and_admission() {
    assert_eq!(RawPath::new("a+b%252F").decode().as_deref(), Some("a+b%2F"));
    assert_eq!(RawPath::new("%zz").decode(), None);
    let mut app = App::default();
    app.permissive_cors();
    app.layer(|r, next| async move {
        if r.head().method_str() == "POST" && r.head().path() == "/deny" {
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
            let data = r.body().collect(BodyLimit(4)).await.unwrap_or_default();
            Reply::stream(straumr_server::FinalStatus::OK, None, Cursor::new(data))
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
            tx.send(req.body()).unwrap();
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
fn handoff_needs_both_state_and_driver_support() {
    for state in [false, true] {
        let mut app = App::default();
        app.layer(move |_, _| async move {
            let r = Response::new(straumr_server::FinalStatus::OK);
            if state {
                Reply::upgrade(Response::tunnel(), ())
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
            info:straumr_server::ConnectionInfo{id:Some(_),peer: Peer::Tcp(peer),..},phase: Phase::Handler,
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
    server.admission.admission_timeout = straumr_base::time::Timeout::After(support::BEYOND);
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
        info: straumr_server::ConnectionInfo {
            id: Some(extra), ..
        },
        total: 1,
        ..
    } = rejected
    else {
        panic!("{rejected:?}")
    };
    assert_eq!(stats.rejected(), 2);
    assert!(matches!(
        received.try_recv().unwrap(),
        ListenerEvent::Rejected { info:straumr_server::ConnectionInfo{id:Some(queued),..}, total: 2, .. } if queued < extra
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
        |_| async { Reply::reader(straumr_server::FinalStatus::OK, Some(1), Cursor::new(b"x")) },
    );
    block_on(async {
        let reply = app.call(Request::new(head(""), Vec::new()).unwrap()).await;
        let error = reply.into_reader().err().unwrap();
        assert!(error.get_ref().unwrap().is::<NoWorker>());
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    });
}
