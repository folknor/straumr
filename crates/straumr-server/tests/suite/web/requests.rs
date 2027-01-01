use super::{head, wire};
use futures_lite::future::block_on;
use std::sync::Arc;
use straumr_server::{BodyLimit, Response, web::*};
#[cfg(all(feature = "json", feature = "form"))]
#[test]
fn direct_router_oauth_json_form() {
    type Fields = std::collections::HashMap<String, String>;
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/path",
        BodyLimit(12),
        straumr_server::web::Handler::future(|mut r| async move {
            assert_eq!(r.query::<Fields>().unwrap()["q"], "a+b");
            let form = r.form::<Fields>(BodyLimit(12)).await.unwrap();
            Reply::json(straumr_server::FinalStatus::OK, &form).unwrap()
        }),
    );
    let kind = "Content-Type: application/x-www-form-urlencoded\r\n";
    let resp = block_on(app.call(Request::new(head(kind), b"x=a+b".to_vec()).unwrap()));
    assert_eq!(resp.body_bytes().unwrap(), br#"{"x":"a b"}"#);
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
        Request::new(head(&fields), br#"{"x":"3"}"#.to_vec()).unwrap()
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
        assert!(block_on(req.body().collect(ALL)).is_err());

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
    let mut req = Request::new(req.into_head(), Vec::new()).unwrap();
    let mut app = App::default();
    let (tx, rx) = std::sync::mpsc::channel();
    app.routes.add(
        straumr_server::Method::GET,
        "/path",
        BodyLimit(9),
        straumr_server::web::Handler::future(move |mut req| {
            let tx = tx.clone();
            async move {
                use futures_lite::future::poll_once;
                let first = poll_once(req.json::<u32>(BodyLimit(9))).await;
                tx.send((first.is_none(), req.json::<u32>(BodyLimit(9)).await))
                    .unwrap();
                straumr_server::FinalStatus::OK
            }
        }),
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
    app.routes.add(
        straumr_server::Method::GET,
        "/:name",
        BodyLimit(0),
        straumr_server::web::Handler::future(|req| async move {
            let name = req.param("name").unwrap();
            let known = (name.as_str() == "path").then_some(FinalStatus::NO_CONTENT);
            let status = known.ok_or(FinalStatus::NOT_FOUND)?;
            Ok::<Reply, FinalStatus>(status.into())
        }),
    );
    app.routes.add(
        straumr_server::Method::POST,
        "/refused",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(|_| -> Result<Response, RefusalStatus> {
            Err(RefusalStatus::FORBIDDEN)
        }),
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
    assert!(reply.outcome().failure().is_none());
    assert_eq!(reply.response(), &*Response::from(RefusalStatus::NOT_FOUND));
    assert!(FinalStatus::new(101).is_none());
}
#[cfg(feature = "form")]
#[test]
fn a_query_that_does_not_fit_is_not_quoted() {
    // An enum, whose parser says which variant it does not know.
    type Choices = std::collections::HashMap<String, Result<String, String>>;
    let req = Request::new(head(""), Vec::new()).unwrap();
    let error = req.query::<Choices>().unwrap_err();
    assert_eq!(error.format(), straumr_server::Format::Query);
    assert!(!format!("{error:?} {error}").contains("a+b"));
}
#[test]
fn direct_call_checks_buffered_length_before_dispatch() {
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/path",
        BodyLimit(3),
        straumr_server::web::Handler::future(|_| async {
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
        }),
    );
    for (data, status) in [("abc", 204), ("abcd", 413)] {
        let reply = block_on(app.call(Request::new(head(""), data.as_bytes().to_vec()).unwrap()));
        assert_eq!(reply.response().status(), status);
    }
}

#[test]
fn capacity_errors_keep_the_reason_through_io() {
    use std::{error::Error, io};
    use straumr_server::BodyError;

    let cause = straumr_base::Shared::from(io::Error::other("private thread error"));
    let upload = BodyError::NoThread(cause.clone());
    let reason = Refusal::Upload(cause.clone());
    let wrapped = io::Error::other(reason.clone());
    assert!(matches!(Refusal::of(&wrapped), Some(Refusal::Upload(_))));
    for reply in [
        Reply::from(upload.clone()),
        Reply::from(io::Error::from(upload)),
        Reply::from(reason),
        Reply::from(wrapped),
    ] {
        assert_eq!(reply.response().status(), 503);
        assert!(reply.outcome().failure().is_none());
        let refusal = reply.outcome().refusal().unwrap();
        assert!(matches!(refusal, Refusal::Upload(e) if straumr_base::Shared::ptr_eq(e, &cause)));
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
        assert_eq!(
            reply.outcome().refusal().unwrap().to_string(),
            reason.to_string()
        );
        assert!(reply.outcome().failure().is_none());
    }
    let nested = io::Error::other(io::Error::other(Refusal::Streams));
    assert!(Refusal::of(&nested).is_none());
    let reply = Reply::from(nested);
    assert_eq!(reply.response().status(), 500);
    assert!(reply.outcome().failure().is_some());
    assert!(reply.outcome().refusal().is_none());
}
