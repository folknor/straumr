use super::{head, wire};
use futures_lite::future::block_on;
use std::sync::Arc;
use straumr_server::{BodyLimit, Response, web::*};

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
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| async {
            Reply::writer(straumr_server::FinalStatus::OK, None, |_| {
                panic!("rejected producer")
            })
            .header("invalid field", "value")
        }),
    );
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
}

/// Otherwise a script sees a refusal by its browser and not the status.
#[test]
fn what_goes_out_in_place_of_a_reply_has_the_cors_headers() {
    use straumr_server::{FinalStatus, Method};
    let replies = |app: &mut App| {
        app.routes.add(
            Method::GET,
            "/header",
            BodyLimit(0),
            straumr_server::web::Handler::future(|_| async {
                Response::new(FinalStatus::OK).header("invalid field", "x")
            }),
        );
        app.routes.add(
            Method::GET,
            "/content",
            BodyLimit(0),
            straumr_server::web::Handler::future(|_| async {
                Response::new(FinalStatus::NO_CONTENT).body(&b"x"[..])
            }),
        );
        app.routes.add(
            Method::GET,
            "/switch",
            BodyLimit(0),
            straumr_server::web::Handler::future(|_| async {
                Reply::upgrade(Response::switching_protocols("demo"), ())
            }),
        );
        app.routes.add(
            Method::GET,
            "/empty",
            BodyLimit(0),
            straumr_server::web::Handler::future(|_| async {
                Reply::writer(FinalStatus::OK, Some(0), |out| out.write_all(b"x"))
            }),
        );
        app.routes.add(
            Method::GET,
            "/writer",
            BodyLimit(0),
            straumr_server::web::Handler::future(|_| async {
                Reply::writer(FinalStatus::OK, None, |_| Ok(()))
            }),
        );
    };
    let open = |out: &str| {
        let fields = [
            "access-control-allow-origin: *\r\n",
            "access-control-expose-headers: *\r\n",
        ];
        let seen = fields.map(|field| out.matches(field).count());
        assert!(seen == [1; 2] || seen == [0; 2], "{out}");
        // Every origin gets the same.
        assert!(!out.contains("vary: "), "{out}");
        seen == [1; 2]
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
    app.routes.layer(move |req, _| {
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
    app.routes.layer(|req, next| async move {
        let reply = next.run(req).await;
        if reply.response().status() == 417 {
            reply.header("saw-refusal", "yes")
        } else {
            reply
        }
    });
    app.routes.add(
        straumr_server::Method::POST,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(|req| async move {
            assert!(req.head().has_unknown_expectation());
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
        }),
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
    cfg.exchange.unknown_expectations = straumr_server::UnknownExpectations::Route;
    let reply = block_on(app.exchange(post.as_bytes(), cfg)).unwrap();
    assert!(reply.starts_with(b"HTTP/1.1 204 "));
}

#[test]
fn web_contract_nested_miss_has_no_route_parameters() {
    use straumr_server::Method;
    let mut inner = App::default();
    inner.routes.layer(|req, next| async move {
        assert_eq!(req.param("outer"), None);
        next.run(req).await
    });
    let inner = Arc::new(inner);
    let mut outer = App::default();
    outer.routes.add(
        Method::GET,
        "/:outer",
        BodyLimit(0),
        straumr_server::web::Handler::future(move |req| {
            let inner = Arc::clone(&inner);
            async move {
                assert_eq!(req.param("outer").unwrap().as_str(), "path");
                inner.call(req).await
            }
        }),
    );
    let reply = block_on(outer.call(Request::new(head(""), Vec::new()).unwrap()));
    assert_eq!(reply.response().status(), 404);
}

#[test]
fn web_contract_conditional_fields_are_one_list() {
    use conditional::{Plan, plan};
    use straumr_http_core::EntityTag;
    let tag = EntityTag::parse(b"\"v,1\"").unwrap();
    let evaluate = |fields: &str| {
        plan(
            conditional::Conditions::new(head(fields).view(), &Default::default()),
            conditional::Selected {
                tag: Some(&tag),
                modified: None,
                extent: None,
            },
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
                .outcome()
                .failure()
                .unwrap()
                .get_ref()
                .unwrap()
                .downcast_ref::<straumr_server::FieldError>(),
            Some(&problem)
        );
    }
}
