//! Who gets content in a coding, which this server never decodes.
use futures_lite::future::block_on;
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use straumr_server::{
    BodyError, BodyLimit, FinalStatus, Method, Response, Version,
    web::{App, Concurrency, Config, Reply, Request, SyncNext},
};

const LIMIT: BodyLimit = BodyLimit(8);

fn request(method: Method, path: &str, codings: &[&str], body: &[u8]) -> Request {
    let mut request = Request::build(method, path).header("host", "a");
    for coding in codings {
        request = request.header("content-encoding", coding);
    }
    request.body(body).unwrap()
}
fn status(reply: &Reply) -> u16 {
    reply.response().status().as_u16()
}
fn takes(reply: &Reply) -> Option<&[u8]> {
    reply.response().header_value("accept-encoding")
}
/// Whether the reply says that it is for the coding, to the client and to a layer.
fn is_refused(reply: &Reply) -> bool {
    let error = reply.outcome().failure().and_then(BodyError::of);
    let refused = matches!(error, Some(BodyError::UnsupportedCoding));
    assert_eq!(refused, status(reply) == 415);
    assert_eq!(refused, takes(reply) == Some(b"identity"));
    refused
}
/// With the same bytes as the answer.
fn echo(req: Request) -> Result<Response, BodyError> {
    let body = req.body().blocking().collect(LIMIT)?;
    Ok(Response::new(FinalStatus::OK).body(body))
}

#[test]
fn only_content_in_a_coding_is_refused() {
    let mut app = App::default();
    app.routes.add(
        Method::POST,
        "/",
        LIMIT,
        straumr_server::web::Handler::blocking(echo),
    );
    app.routes.add(
        Method::GET,
        "/",
        LIMIT,
        straumr_server::web::Handler::blocking(echo),
    );
    app.routes
        .add(
            Method::POST,
            "/any",
            LIMIT,
            straumr_server::web::Handler::blocking(echo),
        )
        .any_content_coding();
    for (codings, coded) in [
        (&[][..], false),
        (&["identity"], false),
        (&["IDENTITY, identity", "", ","], false),
        (&["gzip"], true),
        (&["zstd"], true),
        (&["unheard-of"], true),
        (&["identity, gzip"], true),
        (&["identity", "x-gzip"], true),
        (&["identity;q=1"], true),
        (&["\"identity\""], true),
    ] {
        for method in [Method::GET, Method::POST] {
            let ask = |body| app.call_blocking(request(method.clone(), "/", codings, body));
            let reply = ask(b"abc");
            assert_eq!(is_refused(&reply), coded, "{method} {codings:?}");
            assert_eq!(status(&reply), if coded { 415 } else { 200 });
            assert_eq!(
                status(&ask(b"")),
                if coded { 415 } else { 200 },
                "{method} {codings:?}"
            );
        }
        let reply = app.call_blocking(request(Method::POST, "/any", codings, b"abc"));
        assert_eq!(status(&reply), 200, "{codings:?}");
        assert_eq!(reply.body_bytes(), Some(&b"abc"[..]));
    }
}

/// Every other answer comes first, and so do the layers of the route.
#[test]
fn the_coding_is_the_last_thing_to_be_judged() {
    let ran = Arc::new(Mutex::new(Vec::new()));
    let pass = |name| {
        let ran = Arc::clone(&ran);
        move |req: Request, next: SyncNext| -> Reply {
            ran.lock().unwrap().push(name);
            if req.head().header("x-stop").is_some() {
                return FinalStatus::UNAUTHORIZED.into();
            }
            next.run(req)
        }
    };
    let mut app = App::default();
    app.routes
        .add(
            Method::POST,
            "/up",
            LIMIT,
            straumr_server::web::Handler::blocking(|_| -> Response {
                unreachable!("it is in a coding")
            }),
        )
        .sync_layer(pass("route"));
    app.routes
        .add(
            Method::POST,
            "/other",
            LIMIT,
            straumr_server::web::Handler::future(|_| async { FinalStatus::OK }),
        )
        .sync_layer(pass("other"));
    let seen = pass("app");
    app.routes.sync_layer(move |req, next| {
        // A check of the app is not what this is about.
        if req.head().header("x-stop").is_some() {
            return next.run(req);
        }
        seen(req, next)
    });
    for (line, fields, code, layers) in [
        ("POST /none", "Content-Length: 1\r\n", 404, &["app"][..]),
        ("PUT /up", "Content-Length: 1\r\n", 405, &["app"]),
        (
            "POST /up",
            "Content-Length: 1\r\nExpect: odd\r\n",
            417,
            &["app"],
        ),
        (
            "POST /up",
            "Content-Length: 1\r\nX-Stop: 1\r\n",
            401,
            &["route"],
        ),
        ("POST /up", "Content-Length: 9\r\n", 413, &["app", "route"]),
        ("POST /up", "Content-Length: 1\r\n", 415, &["app", "route"]),
        (
            "POST /up",
            "Transfer-Encoding: chunked\r\n",
            415,
            &["app", "route"],
        ),
        ("POST /other", "", 415, &["app", "other"]),
    ] {
        let expect = if fields.contains("Expect") {
            ""
        } else {
            "Expect: 100-continue\r\n"
        };
        let wire =
            format!("{line} HTTP/1.1\r\nHost: a\r\nContent-Encoding: gzip\r\n{expect}{fields}\r\n");
        let out = block_on(app.exchange(wire.as_bytes(), Config::default())).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.starts_with(&format!("HTTP/1.1 {code} ")), "{wire}{out}");
        assert_eq!(
            out.contains("\r\naccept-encoding: identity\r\n"),
            code == 415
        );
        assert_eq!(std::mem::take(&mut *ran.lock().unwrap()), layers, "{wire}");
    }
}

#[test]
fn content_moves_with_its_declaration_and_replacement_is_atomic() {
    let mut req = Request::build(Method::POST, "/")
        .header("host", "a")
        .header("content-type", "text/plain")
        .header("content-encoding", "gzip, zstd")
        .body("abc")
        .unwrap();
    let head = request(Method::POST, "/next", &["identity"], b"different").into_head();
    req.replace_head(head).unwrap();
    assert!(
        req.replace_content(b"changed".to_vec(), Some("bad\r\nfield"))
            .is_err()
    );
    assert_eq!(req.head().content_length(), Some(3));
    assert_eq!(
        req.head().header("content-encoding"),
        Some(b"gzip, zstd".as_slice())
    );
    let body = req.take_body();
    assert!(body.codings().eq([b"gzip".as_slice(), b"zstd"]));
    assert_eq!(body.length(), Some(3));
    assert_eq!(body.media_type().unwrap(), Some("text/plain"));
    assert_eq!(body.blocking().collect(LIMIT).unwrap(), b"abc");
    req.replace_content(b"plain".to_vec(), None).unwrap();
    assert_eq!(req.head().content_length(), Some(5));
    assert!(req.head().header("content-encoding").is_none());
    assert_eq!(req.content().length(), Some(5));
    assert_eq!(req.content().media_type().unwrap(), Some("text/plain"));
    assert!(!req.content().is_coded());
}

/// For the handler. What it gets is judged as it is then, and held to the same limit.
#[test]
fn a_layer_can_decode() {
    for (left, size, code) in [
        (None, 8, 200),
        (None, 9, 413),
        (Some("gzip"), 8, 415),
        // Even an empty representation is declared coded.
        (Some("gzip"), 0, 415),
    ] {
        let mut app = App::default();
        app.routes
            .add(
                Method::POST,
                "/",
                LIMIT,
                straumr_server::web::Handler::blocking(move |_| {
                    assert_eq!(
                        code, 200,
                        "nobody reads it, so only the route can refuse it"
                    );
                    FinalStatus::OK
                }),
            )
            .sync_layer(move |mut req, next| {
                req.replace_content(vec![b'x'; size], left).unwrap();
                next.run(req)
            });
        let reply = app.call_blocking(request(Method::POST, "/", &["gzip, zstd"], b"abc"));
        assert_eq!(status(&reply), code, "{left:?} {size}");
        assert_eq!(is_refused(&reply), code == 415);
    }
    // A request without a host is one of HTTP/1.0, and stays that.
    let mut app = App::default();
    app.routes
        .add(
            Method::POST,
            "/",
            LIMIT,
            straumr_server::web::Handler::blocking(|req| {
                let head = req.head();
                assert_eq!(
                    (req.http1().unwrap().version(), head.host()),
                    (Version::Http10, None)
                );
                assert_eq!(head.content_length(), Some(5));
                echo(req)
            }),
        )
        .sync_layer(|mut req, next| {
            req.replace_content(b"plain".to_vec(), None).unwrap();
            next.run(req)
        });
    let wire = b"POST / HTTP/1.0\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\nabc";
    let out = block_on(app.exchange(wire, Config::default())).unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.starts_with("HTTP/1.1 200 "), "{out}");
    assert!(out.ends_with("\r\n\r\nplain"), "{out}");
    // One that only reads the body has not decoded it, and it was not empty.
    let mut app = App::default();
    app.routes
        .add(
            Method::POST,
            "/",
            LIMIT,
            straumr_server::web::Handler::future(|_| async { FinalStatus::OK }),
        )
        .layer(|mut req, next| async move {
            let mut read = Vec::new();
            futures_lite::AsyncReadExt::read_to_end(req.reader(), &mut read)
                .await
                .unwrap();
            assert_eq!(read, b"abc");
            next.run(req).await
        });
    let reply = app.call_blocking(request(Method::POST, "/", &["gzip"], b"abc"));
    assert!(is_refused(&reply));
}

/// Neither the handler nor the coding is asked for after that, whatever a layer puts in the
/// place of the body.
#[test]
fn a_body_over_the_limit_stays_a_413() {
    for coding in [&["gzip"][..], &[]] {
        let mut app = App::default();
        app.routes
            .add(
                Method::POST,
                "/",
                LIMIT,
                straumr_server::web::Handler::blocking(|_| -> Response {
                    unreachable!("the first body was over the limit")
                }),
            )
            .sync_layer(|mut req, next| {
                req.replace_content(b"abc".to_vec(), None).unwrap();
                next.run(req)
            });
        let reply = app.call_blocking(request(Method::POST, "/", coding, &[0; 9]));
        assert_eq!(status(&reply), 413);
        assert!(!is_refused(&reply));
    }
}

/// It goes by the route of each app on the way.
#[test]
fn an_app_that_is_called_has_its_own_say() {
    let mut inner = App::default();
    inner.routes.add(
        Method::POST,
        "/plain",
        LIMIT,
        straumr_server::web::Handler::blocking(echo),
    );
    inner
        .routes
        .add(
            Method::POST,
            "/any",
            LIMIT,
            straumr_server::web::Handler::blocking(echo),
        )
        .any_content_coding();
    let inner = Arc::new(inner);
    for open in [false, true] {
        let inner = Arc::clone(&inner);
        let mut app = App::default();
        let route = app.routes.add(
            Method::POST,
            "/:name",
            LIMIT,
            straumr_server::web::Handler::blocking(move |req| inner.call_blocking(req)),
        );
        if open {
            route.any_content_coding();
        }
        for (path, taken) in [("/plain", false), ("/any", open)] {
            let reply = app.call_blocking(request(Method::POST, path, &["br"], b"abc"));
            assert_eq!(is_refused(&reply), !taken, "{open} {path}");
            if taken {
                assert_eq!(status(&reply), 200);
                assert_eq!(reply.body_bytes(), Some(&b"abc"[..]));
            }
        }
    }
}

/// An upload that is refused for it was not received, so it has taken no place either.
#[test]
fn a_refused_upload_takes_no_place() {
    let none = Concurrency::new(0).queue(0, straumr_base::time::Timeout::After(Duration::ZERO));
    let calls = Arc::new(AtomicUsize::new(0));
    let mut app = App::default();
    let count = Arc::clone(&calls);
    app.routes.add(
        Method::POST,
        "/collected",
        LIMIT,
        straumr_server::web::Handler::collected_bytes(&none, move |_, _| {
            count.fetch_add(1, Ordering::Relaxed);
            FinalStatus::OK
        }),
    );
    app.routes.add(
        Method::POST,
        "/sync",
        LIMIT,
        straumr_server::web::Handler::limited(&none, |_| FinalStatus::OK),
    );
    for path in ["/collected", "/sync"] {
        for (codings, code) in [(&["gzip"][..], 415), (&[], 503)] {
            let reply = app.call_blocking(request(Method::POST, path, codings, b"abc"));
            assert_eq!(status(&reply), code, "{path}");
        }
    }
    assert_eq!(calls.load(Ordering::Relaxed), 0);
}

/// A handler can return the error by itself or as that of an I/O error.
#[test]
fn both_ways_to_return_the_error_tell_the_client() {
    let error = BodyError::UnsupportedCoding;
    for reply in [
        Reply::from(error.clone()),
        std::io::Error::from(error).into(),
    ] {
        assert!(is_refused(&reply));
    }
    // The header would tell the client to mend the coding.
    #[cfg(any(feature = "json", feature = "form", feature = "multipart"))]
    {
        let other = BodyError::UnsupportedType(straumr_server::DeclarationError {
            requested: straumr_server::BodyFormat::Json,
            reason: straumr_server::FieldError::Missing,
        });
        for reply in [
            Reply::from(other.clone()),
            std::io::Error::from(other).into(),
        ] {
            assert_eq!((status(&reply), takes(&reply)), (415, None));
        }
    }
}

/// Whatever takes the bytes for the content refuses them itself, on a route that has them.
#[cfg(all(feature = "json", feature = "form", feature = "multipart"))]
#[test]
fn no_reader_takes_a_coding_for_the_content() {
    use straumr_server::web::multipart;
    type Fields = std::collections::HashMap<String, String>;
    type Read = fn(&mut Request) -> Result<(), BodyError>;
    let readers: [Read; 9] = [
        |req| block_on(req.json::<Fields>(LIMIT)).map(drop),
        |req| req.json_blocking::<Fields>(LIMIT).map(drop),
        |req| block_on(req.json_any_type::<Fields>(LIMIT)).map(drop),
        |req| req.json_any_type_blocking::<Fields>(LIMIT).map(drop),
        |req| block_on(req.form::<Fields>(LIMIT)).map(drop),
        |req| req.form_blocking::<Fields>(LIMIT).map(drop),
        |req| block_on(req.form_any_type::<Fields>(LIMIT)).map(drop),
        |req| req.form_any_type_blocking::<Fields>(LIMIT).map(drop),
        |req| req.multipart(multipart::Limits::default()).map(drop),
    ];
    for (at, read) in readers.into_iter().enumerate() {
        // An empty body as well: nothing in a coding is no empty form.
        for body in [&b"a=b"[..], b""] {
            let mut app = App::default();
            let route = app.routes.add(
                Method::POST,
                "/",
                LIMIT,
                straumr_server::web::Handler::blocking(move |mut req| {
                    let refused = read(&mut req).unwrap_err();
                    assert!(matches!(refused, BodyError::UnsupportedCoding), "{at}");
                    // It is all there still, for whoever knows what it is.
                    assert_eq!(req.body().blocking().collect(LIMIT).unwrap(), body);
                    FinalStatus::NO_CONTENT
                }),
            );
            route.any_content_coding();
            let reply = app.call_blocking(request(Method::POST, "/", &["gzip"], body));
            assert_eq!(status(&reply), 204, "{at}");
        }
    }
    // The type does not matter to these, and `identity` is no coding.
    for (at, body) in [(2, &b"{}"[..]), (3, b"{}"), (6, b"a=b"), (7, b"a=b")] {
        let mut req = request(Method::POST, "/", &["identity"], body);
        readers[at](&mut req).unwrap();
        // The body is gone, and an empty one is not made up.
        let again = readers[at](&mut req).unwrap_err();
        assert!(matches!(again, BodyError::Unavailable), "{at}: {again:?}");
    }
}
