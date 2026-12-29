use super::*;

#[test]
fn bearer_challenge_covers_every_refusal() {
    for fields in [
        "",
        "Authorization: Bearer abc!\r\n",
        "Authorization: Basic dTpw\r\n",
        "Authorization: Bearer abd\r\n",
        "Authorization: Bearer abc\r\nAuthorization: Bearer abc\r\n",
    ] {
        let reply = require_bearer(&head(fields).view(), b"abc").unwrap_err();
        assert_eq!(reply.response().status(), 401);
        assert_eq!(
            reply.response().header_value("www-authenticate"),
            Some(&b"Bearer"[..])
        );
    }
}

#[test]
fn session_auth_events() {
    let h = head("Cookie: a=b; sid=123\r\nAuthorization: Bearer abc==\r\n");
    use straumr_server::FieldError;
    let token = bearer(&h.view()).unwrap().unwrap();
    assert_eq!(format!("{token:?}"), "Bearer { .. }");
    assert_eq!(token.expose(), "abc==");
    assert!(token.matches(b"abc=="));
    assert!(!token.matches(b"abd=="));
    assert!(!token.matches(b"abc"));
    assert!(require_bearer(&h.view(), b"abc==").is_ok());
    assert_eq!(cookie(&h.view(), "sid"), Ok(Some("123")));
    assert_eq!(cookie(&h.view(), "absent"), Ok(None));
    assert!(bearer(&head("").view()).unwrap().is_none());
    assert_eq!(basic(&h.view()).unwrap_err(), FieldError::Unsupported);
    let bad = head(
        "Cookie: sid=a\r\nCookie: sid=b\r\nAuthorization: Bearer abc\r\nAuthorization: Basic Zm9vOmJhcg==\r\n",
    );
    assert_eq!(cookie(&bad.view(), "sid"), Err(FieldError::Duplicate));
    assert_eq!(basic(&bad.view()).unwrap_err(), FieldError::Duplicate);
    assert_eq!(bearer(&bad.view()).unwrap_err(), FieldError::Duplicate);
    let login = basic(&head("Authorization: Basic Zm9vOmJhcg==\r\n").view())
        .unwrap()
        .unwrap();
    assert_eq!(login.user(), "foo");
    assert!(login.password_matches(b"bar"));
    assert!(!login.password_matches(b"baz"));
    assert!(!login.password_matches(b"bar!"));
    assert_eq!(format!("{login:?}"), "Basic { .. }");
    assert_eq!(
        basic(&head("Authorization: Basic garbage\r\n").view()).unwrap_err(),
        FieldError::Malformed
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
fn capacity_errors_keep_the_reason_through_io() {
    use std::{error::Error, io};
    use straumr_server::BodyError;

    let cause = Arc::new(io::Error::other("private thread error"));
    let upload = BodyError::NoThread(Arc::clone(&cause));
    let reason = Refusal::Upload(Arc::clone(&cause));
    let wrapped = io::Error::other(reason.clone());
    assert!(matches!(Refusal::of(&wrapped), Some(Refusal::Upload(_))));
    for reply in [
        Reply::from(upload.clone()),
        Reply::from(io::Error::from(upload)),
        Reply::from(reason),
        Reply::from(wrapped),
    ] {
        assert_eq!(reply.response().status(), 503);
        assert!(reply.error().is_none());
        let refusal = reply.refusal().unwrap();
        assert!(matches!(refusal, Refusal::Upload(e) if Arc::ptr_eq(e, &cause)));
        assert!(!format!("{refusal:?}").contains("private thread error"));
        let source = refusal
            .source()
            .unwrap()
            .downcast_ref::<io::Error>()
            .unwrap();
        assert!(std::ptr::eq(source, cause.as_ref()));
    }
    for error in [
        io::Error::from(NoWorker::Full),
        io::Error::from(NoPlace::Full),
        io::Error::other(Refusal::Streams),
    ] {
        let reason = Refusal::of(&error).unwrap();
        let reply = Reply::from(error);
        assert_eq!(reply.response().status(), 503);
        assert_eq!(reply.refusal().unwrap().to_string(), reason.to_string());
        assert!(reply.error().is_none());
    }
    let nested = io::Error::other(io::Error::other(Refusal::Streams));
    assert!(Refusal::of(&nested).is_none());
    let reply = Reply::from(nested);
    assert_eq!(reply.response().status(), 500);
    assert!(reply.error().is_some());
    assert!(reply.refusal().is_none());
}
