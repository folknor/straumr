use super::wire;
use futures_lite::{future::block_on, io::Cursor};
use std::sync::Arc;
use straumr_server::{BodyLimit, Response, web::*};
#[test]
fn streaming_and_admission() {
    assert_eq!(RawPath::new("a+b%252F").decode().as_deref(), Some("a+b%2F"));
    assert_eq!(RawPath::new("%zz").decode(), None);
    let mut app = App::default();
    app.permissive_cors();
    app.routes.layer(|r, next| async move {
        if r.head().method_str() == "POST" && r.head().path() == "/deny" {
            return Response::new(straumr_server::FinalStatus::UNAUTHORIZED).into();
        }
        let reply = next.run(r).await;
        reply.header("test", "ok")
    });
    app.routes.add(
        straumr_server::Method::POST,
        "/:a",
        BodyLimit(4),
        straumr_server::web::Handler::future(|r| async move {
            let data = r.body().collect(BodyLimit(4)).await.unwrap_or_default();
            Reply::stream(straumr_server::FinalStatus::OK, None, Cursor::new(data))
        }),
    );
    app.routes.add(
        straumr_server::Method::GET,
        "/static/*rest",
        BodyLimit(0),
        straumr_server::web::Handler::future(|r| async move {
            assert_eq!(r.param("rest").map(RawPath::as_str), Some("a/b"));
            Response::text(straumr_server::FinalStatus::OK, "hello")
        }),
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
    app.routes.add(
        straumr_server::Method::POST,
        "/",
        BodyLimit(100),
        straumr_server::web::Handler::future(move |req| {
            tx.send(req.body()).unwrap();
            async { Response::new(straumr_server::FinalStatus::FORBIDDEN) }
        }),
    );
    let app = Arc::new(app);
    let out = wire(
        &app,
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\n1234GET / HTTP/1.1\r\nHost: a\r\n\r\n",
    );
    assert!(out.contains("connection: close"));
    assert!(block_on(rx.recv().unwrap().collect(BodyLimit(100))).is_err());
}
