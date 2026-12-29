//! Which layers a request meets, in what order, and what they and the handler tell
//! each other.
#![cfg(feature = "web")]
use futures_lite::future::block_on;
use std::sync::{Arc, Mutex};
use straumr_server::{
    BodyLimit, FinalStatus, Method, Response,
    router::MountError,
    web::{App, NoValue, Reply, Request, Route, Routes, SyncNext, headers},
};

const NONE: BodyLimit = BodyLimit(0);

/// What ran for a request, in that order.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<&'static str>>>);
impl Log {
    fn add(&self, name: &'static str) {
        self.0.lock().unwrap().push(name);
    }
    fn take(&self) -> Vec<&'static str> {
        std::mem::take(&mut self.0.lock().unwrap())
    }
    fn handler(&self, name: &'static str) -> impl Fn(Request) -> Response + use<> {
        let log = self.clone();
        move |_| {
            log.add(name);
            Response::new(FinalStatus::OK)
        }
    }
    /// A check for one key, which says that it was asked.
    fn key(&self, key: &'static str) -> impl Fn(Request, SyncNext) -> Reply + use<> {
        let log = self.clone();
        move |req, next| {
            log.add(key);
            if headers::bearer(&req.head.view()) != Ok(Some(key)) {
                return Response::new(FinalStatus::UNAUTHORIZED).into();
            }
            next.run(req)
        }
    }
    fn pass(&self, name: &'static str) -> impl Fn(Request, SyncNext) -> Reply + use<> {
        let log = self.clone();
        move |req, next| {
            log.add(name);
            next.run(req)
        }
    }
}

fn request(line: &str, key: &str) -> Request {
    let (method, target) = line.split_once(' ').unwrap();
    let mut request = Request::build(method.parse().unwrap(), target).header("host", "a");
    if !key.is_empty() {
        request = request.header("authorization", format!("Bearer {key}"));
    }
    request.body("").unwrap()
}
/// On the thread, and on workers.
fn ask(app: &App, line: &str, key: &str) -> Reply {
    let reply = app.call_blocking(request(line, key));
    let other = block_on(app.call(request(line, key)));
    assert_eq!(reply.response().status(), other.response().status());
    assert_eq!(allow(&reply), allow(&other));
    reply
}
fn allow(reply: &Reply) -> Option<&str> {
    let value = reply.response().header_value("allow")?;
    Some(std::str::from_utf8(value).unwrap())
}

type Case<'a> = (&'a str, &'a str, u16, &'a [&'a str]);
fn check(app: &App, log: &Log, cases: &[Case<'_>]) {
    for (line, key, status, ran) in cases {
        let reply = ask(app, line, key);
        assert_eq!(reply.response().status(), *status, "{line} {key}");
        assert_eq!(log.take(), [*ran, *ran].concat(), "{line} {key}");
        assert_eq!(allow(&reply).is_some(), *status == 405, "{line} {key}");
    }
}

#[test]
fn only_the_layers_of_the_route_that_matches_run() {
    let log = Log::default();
    let mut app = App::default();
    app.blocking_route(Method::GET, "/open", NONE, log.handler("open"));
    app.blocking_route(Method::GET, "/news", NONE, log.handler("read"))
        .sync_layer(log.key("reader"));
    app.blocking_route(Method::POST, "/news", NONE, log.handler("write"))
        .sync_layer(log.key("admin"));
    let mut internal = Routes::default();
    internal.sync_layer(log.key("internal"));
    internal.blocking_route(Method::GET, "/a", NONE, log.handler("a"));
    app.mount("/internal", internal);
    app.sync_layer(log.pass("app"));
    check(
        &app,
        &log,
        &[
            ("GET /open", "", 200, &["app", "open"]),
            ("POST /open", "", 405, &["app"]),
            ("GET /unknown", "", 404, &["app"]),
            ("GET /news", "", 401, &["app", "reader"]),
            ("GET /news", "admin", 401, &["app", "reader"]),
            ("GET /news", "reader", 200, &["app", "reader", "read"]),
            ("HEAD /news", "", 401, &["app", "reader"]),
            ("HEAD /news", "reader", 200, &["app", "reader", "read"]),
            ("POST /news", "", 401, &["app", "admin"]),
            ("POST /news", "reader", 401, &["app", "admin"]),
            ("POST /news", "admin", 200, &["app", "admin", "write"]),
            ("PUT /news", "", 405, &["app"]),
            ("PUT /news", "admin", 405, &["app"]),
            ("GET /internal/a", "", 401, &["app", "internal"]),
            ("GET /internal/a", "reader", 401, &["app", "internal"]),
            (
                "GET /internal/a",
                "internal",
                200,
                &["app", "internal", "a"],
            ),
            ("POST /internal/a", "", 405, &["app"]),
            ("POST /internal/a", "internal", 405, &["app"]),
            ("GET /internal/b", "", 404, &["app"]),
            ("GET /internal/b", "internal", 404, &["app"]),
            ("GET /internal", "internal", 404, &["app"]),
        ],
    );
    for (line, methods) in [
        ("POST /open", "GET, HEAD"),
        ("PUT /news", "GET, HEAD, POST"),
        ("POST /internal/a", "GET, HEAD"),
    ] {
        assert_eq!(allow(&ask(&app, line, "")), Some(methods), "{line}");
    }
}

/// The same through a set in a set, whose prefix has a capture. Each has a check
/// for a key of its own, and that of the outer one comes first.
#[test]
fn nested_sets_check_from_the_outside_in() {
    let log = Log::default();
    let field = |name: &'static str| {
        let log = log.clone();
        move |req: Request, next: SyncNext| -> Reply {
            log.add(name);
            if req.head.view().header(name).is_none() {
                return Response::new(FinalStatus::FORBIDDEN).into();
            }
            next.run(req)
        }
    };
    let mut attachments = Routes::default();
    let seen = log.clone();
    attachments.blocking_route(Method::GET, "/", NONE, move |req| {
        seen.add("list");
        Response::text(FinalStatus::OK, req.param("id").unwrap().as_str())
    });
    let seen = log.clone();
    attachments
        .blocking_route(Method::GET, "/:name", NONE, move |req| {
            seen.add("one");
            let part = |key| req.param(key).unwrap().as_str().to_owned();
            Response::text(FinalStatus::OK, &format!("{} {}", part("id"), part("name")))
        })
        .sync_layer(log.pass("route 1"))
        .sync_layer(log.pass("route 2"));
    // After the routes, and they are covered all the same.
    attachments.sync_layer(field("x-license"));
    attachments.sync_layer(log.pass("inner"));

    let mut resources = Routes::default();
    resources.sync_layer(log.pass("outer"));
    resources.mount("/consignments/:id/attachments", attachments);
    resources.blocking_route(
        Method::GET,
        "/consignments/:id",
        NONE,
        log.handler("resource"),
    );
    resources.sync_layer(field("x-service"));

    let mut app = App::default();
    app.mount("/", resources);
    app.sync_layer(log.pass("app"));

    let list = "/consignments/7/attachments";
    let one = "/consignments/7/attachments/x";
    let resource = "/consignments/7";
    let outer = ["app", "outer", "x-service"];
    let ran = |more: &[&'static str]| [&outer[..], more].concat();
    let (none, service, license, both) = (
        &[][..],
        &["x-service"][..],
        &["x-license"][..],
        &["x-service", "x-license"][..],
    );
    for (method, path, keys, status, ran) in [
        (Method::GET, list, none, 403, ran(&[])),
        (Method::GET, list, license, 403, ran(&[])),
        (Method::GET, list, service, 403, ran(&["x-license"])),
        (
            Method::GET,
            list,
            both,
            200,
            ran(&["x-license", "inner", "list"]),
        ),
        (Method::GET, one, none, 403, ran(&[])),
        (Method::GET, one, license, 403, ran(&[])),
        (Method::GET, one, service, 403, ran(&["x-license"])),
        (
            Method::GET,
            one,
            both,
            200,
            ran(&["x-license", "inner", "route 1", "route 2", "one"]),
        ),
        (Method::GET, resource, license, 403, ran(&[])),
        (Method::GET, resource, service, 200, ran(&["resource"])),
        (Method::POST, list, none, 405, vec!["app"]),
        (Method::POST, one, both, 405, vec!["app"]),
        (
            Method::GET,
            "/consignments/7/attachments/x/y",
            both,
            404,
            vec!["app"],
        ),
        (
            Method::GET,
            "/consignments/7/attachments/",
            both,
            404,
            vec!["app"],
        ),
    ] {
        let mut request = Request::build(method.clone(), path).header("host", "a");
        for key in keys {
            request = request.header(key, "1");
        }
        let reply = app.call_blocking(request.body("").unwrap());
        assert_eq!(
            reply.response().status(),
            status,
            "{method} {path} {keys:?}"
        );
        assert_eq!(log.take(), ran, "{method} {path} {keys:?}");
        if status == 200 && path != resource {
            let mut body = Vec::new();
            reply.write_to(&mut body).unwrap();
            assert_eq!(body, if path == one { &b"7 x"[..] } else { b"7" });
        }
    }
}

/// A prefix that two sets have in common belongs to neither.
#[test]
fn a_more_specific_route_brings_its_own_layers() {
    let log = Log::default();
    let mut closed = Routes::default();
    closed.sync_layer(log.key("key"));
    closed.blocking_route(Method::GET, "/all", NONE, log.handler("all"));
    closed.blocking_route(Method::GET, "/", NONE, log.handler("root"));
    closed.blocking_route(Method::GET, "/x/:id", NONE, log.handler("get"));
    let mut open = Routes::default();
    open.blocking_route(Method::POST, "/:id", NONE, log.handler("post"));
    open.blocking_route(Method::HEAD, "/:id", NONE, log.handler("head"));
    open.blocking_route(Method::HEAD, "/x/:name", NONE, log.handler("exact"));
    open.blocking_route(Method::GET, "/*rest", NONE, log.handler("rest"));
    let mut app = App::default();
    app.mount("/news", closed);
    app.mount("/news", open);
    check(
        &app,
        &log,
        &[
            ("GET /news/all", "", 401, &["key"]),
            // The route for its method, though its path is less specific.
            ("POST /news/all", "", 200, &["post"]),
            // The path comes before the method itself, which decides only
            // between routes of the same shape.
            ("HEAD /news/all", "", 401, &["key"]),
            ("HEAD /news/x/1", "", 200, &["exact"]),
            ("GET /news/x/1", "", 401, &["key"]),
            ("GET /news", "", 401, &["key"]),
            ("GET /news/", "", 200, &["rest"]),
            ("GET /news/other", "", 200, &["rest"]),
            ("PUT /news/all", "", 405, &[]),
        ],
    );
    // Those of every route that matches, whichever set it is from.
    let reply = ask(&app, "PUT /news/all", "");
    assert_eq!(allow(&reply), Some("GET, HEAD, POST"));
}

#[test]
fn a_set_that_cannot_be_mounted_leaves_nothing_behind() {
    let set = |routes: &[(Method, &str)]| {
        let mut set = Routes::default();
        for (method, path) in routes {
            set.blocking_route(method.clone(), path, NONE, |_| {
                Response::new(FinalStatus::OK)
            });
        }
        set
    };
    let mut app = App::default();
    app.mount("/a/:id", set(&[(Method::GET, "/"), (Method::GET, "/x")]));
    for (prefix, routes, told) in [
        ("/b/", &[][..], r#""/b/": slash at the end of a prefix"#),
        ("", &[], r#""": invalid route pattern"#),
        ("b", &[], r#""b": invalid route pattern"#),
        ("/b?c", &[], r#""/b?c": invalid route pattern"#),
        ("/*b", &[], r#""/*b": rest capture in a prefix"#),
        ("/:b/:b", &[], r#""/:b/:b": duplicate capture name"#),
        (
            "/a/:other",
            &[(Method::POST, "/"), (Method::GET, "/x")],
            r#"GET "/a/:other/x": duplicate route"#,
        ),
        (
            "/a",
            &[(Method::POST, "/:id"), (Method::GET, "/:name")],
            r#"GET "/a/:name": duplicate route"#,
        ),
        (
            "/c/:id",
            &[(Method::POST, "/"), (Method::GET, "/x/:id")],
            r#"GET "/c/:id/x/:id": duplicate capture name"#,
        ),
        (
            "/",
            &[(Method::POST, "/a/:id"), (Method::GET, "/a/:id")],
            r#"GET "/a/:id": duplicate route"#,
        ),
    ] {
        let error = app.try_mount(prefix, set(routes)).unwrap_err();
        let identified = match &error {
            MountError::Prefix { prefix, reason } => format!("{prefix:?}: {reason}"),
            MountError::Route(error) => {
                format!("{} {:?}: {}", error.method, error.pattern, error.reason)
            }
            _ => panic!("unexpected mount failure"),
        };
        assert_eq!(identified, told);
        assert_eq!(error.to_string(), told.rsplit_once(": ").unwrap().1);
        assert_eq!(
            matches!(error, MountError::Prefix { .. }),
            routes.is_empty()
        );
        for (line, status) in [
            ("GET /a/1", 200),
            ("GET /a/1/x", 200),
            ("POST /a/1", 405),
            ("POST /c/1", 404),
        ] {
            let reply = ask(&app, line, "");
            assert_eq!(reply.response().status(), status, "{told}: {line}");
        }
    }
    // Another method of the same shape, with a name of its own.
    app.mount("/a/:other", set(&[(Method::POST, "/")]));
    assert_eq!(ask(&app, "POST /a/1", "").response().status(), 200);
    assert_eq!(ask(&app, "GET /a/1", "").response().status(), 200);
}

#[test]
#[should_panic(expected = "duplicate route")]
fn mount_panics_on_a_duplicate() {
    let mut app = App::default();
    app.route(Method::GET, "/a/b", NONE, |_| async {
        Response::new(FinalStatus::OK)
    });
    let mut set = Routes::default();
    set.route(Method::GET, "/b", NONE, |_| async {
        Response::new(FinalStatus::OK)
    });
    app.mount("/a", set);
}

/// A check of a set comes before the 413 of its route, whoever sent the body.
#[test]
fn a_body_over_the_limit_meets_all_the_layers_and_no_handler() {
    let log = Log::default();
    let mut set = Routes::default();
    set.sync_layer(log.key("key"));
    set.blocking_route(Method::POST, "/", BodyLimit(3), log.handler("handler"));
    let made = log.pass("larger");
    set.blocking_route(Method::POST, "/made", BodyLimit(3), log.handler("handler"))
        .sync_layer(move |mut req, next| {
            req.body = vec![0; 4].into();
            made(req, next)
        });
    let mut app = App::default();
    app.sync_layer(log.pass("app"));
    app.mount("/up", set);
    for (path, size, key, status, ran) in [
        ("/up", 3, "key", 200, &["app", "key", "handler"][..]),
        ("/up", 4, "key", 413, &["app", "key"]),
        ("/up", 4, "other", 401, &["app", "key"]),
        ("/up/made", 1, "key", 413, &["app", "key", "larger"]),
    ] {
        let request = Request::build(Method::POST, path)
            .header("host", "a")
            .header("authorization", format!("Bearer {key}"));
        let reply = app.call_blocking(request.body(vec![0; size]).unwrap());
        assert_eq!(reply.response().status(), status, "{path} {size}");
        assert_eq!(log.take(), ran, "{path} {size}");
    }
}

/// A script sees the status of a refusal only with these.
#[test]
fn refusals_of_every_layer_have_the_cors_headers() {
    let refuse = |status| move |_: Request, _: SyncNext| Response::new(status);
    let mut set = Routes::default();
    set.sync_layer(refuse(FinalStatus::UNAUTHORIZED));
    set.blocking_route(Method::GET, "/", NONE, |_| Response::new(FinalStatus::OK));
    let mut app = App::default();
    app.permissive_cors();
    app.mount("/set", set);
    app.blocking_route(Method::GET, "/route", NONE, |_| {
        Response::new(FinalStatus::OK)
    })
    .sync_layer(refuse(FinalStatus::TOO_MANY_REQUESTS));
    for (line, status) in [
        ("GET /set", 401),
        ("GET /route", 429),
        ("PUT /route", 405),
        ("GET /none", 404),
    ] {
        let reply = ask(&app, line, "");
        assert_eq!(reply.response().status(), status);
        let origin = reply.response().header_value("access-control-allow-origin");
        assert_eq!(origin, Some(&b"*"[..]), "{line}");
    }
}

fn trim(path: &str) -> std::borrow::Cow<'_, str> {
    path.trim_end_matches('/').into()
}

/// Both spellings of a path meet the same layers, those of the app included, and
/// nobody sees another path than the one that was matched.
#[test]
fn a_rewritten_path_is_the_only_one() {
    let log = Log::default();
    let mut set = Routes::default();
    set.sync_layer(log.key("key"));
    set.blocking_route(Method::GET, "/", NONE, log.handler("root"));
    set.blocking_route(Method::GET, "/x/:id", NONE, |req| {
        assert_eq!(req.param("id").unwrap().as_str(), "a%2f");
        Response::text(FinalStatus::OK, req.head.view().target())
    });
    let mut app = App::default();
    app.rewrite_path(trim);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let paths = Arc::clone(&seen);
    app.sync_layer(move |req, next| {
        let path = req.head.view().path().to_owned();
        paths.lock().unwrap().push(path);
        next.run(req)
    });
    app.mount("/in", set);
    app.blocking_route(Method::GET, "/", NONE, log.handler("top"));
    app.blocking_route(Method::GET, "/*rest", NONE, log.handler("rest"));
    app.blocking_route(Method::POST, "/up", BodyLimit(9), |req| {
        let body = req.body.blocking().collect(BodyLimit(9))?;
        Ok::<_, straumr_server::BodyError>(Response::new(FinalStatus::OK).body(body))
    });
    let last = || seen.lock().unwrap().pop().unwrap();
    for (line, status, path, ran) in [
        ("GET /in", 401, "/in", &["key"][..]),
        // Not the route for the rest, which has no layers.
        ("GET /in/", 401, "/in", &["key"]),
        ("GET /in//?q=/", 401, "/in", &["key"]),
        ("GET http://a/in/", 401, "/in", &["key"]),
        ("GET /", 200, "/", &["top"]),
        ("GET //", 200, "/", &["top"]),
        ("GET http://a", 200, "/", &["top"]),
        ("GET /other/", 200, "/other", &["rest"]),
        ("PUT /in/", 405, "/in", &[]),
        ("OPTIONS *", 404, "*", &[]),
        ("CONNECT a:1", 404, "a:1", &[]),
    ] {
        let reply = ask(&app, line, "");
        assert_eq!(reply.response().status(), status, "{line}");
        assert_eq!((last(), last()), (path.into(), path.into()), "{line}");
        assert_eq!(log.take(), [ran, ran].concat(), "{line}");
    }
    let reply = ask(&app, "GET /in/x/a%2f/?q=/", "key");
    assert_eq!(reply.response().body_bytes(), Some(&b"/in/x/a%2f?q=/"[..]));
    // There is no redirect, so the body is there.
    let wire = b"POST /up/ HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc";
    let out = block_on(app.exchange(wire, straumr_server::web::Config::default())).unwrap();
    assert!(out.starts_with(b"HTTP/1.1 200 ") && out.ends_with(b"\r\n\r\nabc"));
}

/// Each gets what the last one made of it, and an app that is called does it again
/// with its own.
#[test]
fn paths_are_rewritten_in_order_and_by_every_app() {
    let mut inner = App::default();
    inner.rewrite_path(|path| path.replace("/c", "/d").into());
    inner.blocking_route(Method::GET, "/d", NONE, |_| FinalStatus::NO_CONTENT);
    let mut app = App::default();
    app.rewrite_path(|path| {
        assert!(!path.contains('?'));
        path.strip_prefix("/v1").unwrap_or(path).into()
    });
    app.rewrite_path(|path| {
        assert!(!path.is_empty(), "that is a slash");
        path.replace("/b", "/c").into()
    });
    app.blocking_route(Method::GET, "/", NONE, |_| FinalStatus::OK);
    app.route(Method::GET, "/c", NONE, {
        let inner = Arc::new(inner);
        move |req| {
            let inner = Arc::clone(&inner);
            async move { inner.call(req).await }
        }
    });
    for (line, status) in [
        ("GET /v1/b?q", 204),
        ("GET /b", 204),
        ("GET /v1", 200),
        ("GET /d", 404),
    ] {
        assert_eq!(ask(&app, line, "").response().status(), status, "{line}");
    }
}

/// It is as if nobody had rewritten anything, but that no route is looked for.
#[test]
fn a_path_that_is_rewritten_into_none_is_a_500() {
    let log = Log::default();
    for to in ["b", "/a b", "/a?b", "/a#b", "http://b/", "/\u{e5}"] {
        let mut app = App::default();
        app.permissive_cors();
        app.rewrite_path(|path| [path, "/more"].concat().into());
        app.rewrite_path(move |_| to.into());
        app.rewrite_path(|_| unreachable!("the last one was none"));
        app.sync_layer(|req, next| {
            assert_eq!(req.head.view().target(), "/a?q");
            let reply = next.run(req);
            let error = reply.error().unwrap();
            assert!(error.to_string().contains("rewrite_path"));
            let error = error
                .get_ref()
                .unwrap()
                .downcast_ref::<straumr_server::web::RewriteError>()
                .unwrap();
            assert_eq!(error.step, 1);
            assert_eq!(error.cause, straumr_server::UsageError::InvalidTarget);
            reply
        });
        app.blocking_route(Method::GET, "/*rest", NONE, log.handler("rest"));
        let reply = ask(&app, "GET /a?q", "");
        assert_eq!(reply.response().status(), 500, "{to}");
        assert_eq!(reply.response().body_bytes(), Some(&b""[..]));
        assert!(log.take().is_empty());
        let preflight = Request::build(Method::OPTIONS, "/a?q")
            .header("host", "a")
            .header("origin", "http://b")
            .header("access-control-request-method", "GET");
        let reply = app.call_blocking(preflight.body("").unwrap());
        assert_eq!(reply.response().status(), 500, "{to}");
    }
}

#[test]
fn a_rewrite_that_exceeds_the_line_ceiling_keeps_the_refusal() {
    let mut app = App::default();
    app.rewrite_path(|_| {
        "/".repeat(straumr_server::Limits::ceilings().max_start_line())
            .into()
    });
    let reply = ask(&app, "GET /a", "");
    assert_eq!(reply.response().status(), 500);
    let error = reply
        .error()
        .unwrap()
        .get_ref()
        .unwrap()
        .downcast_ref::<straumr_server::web::RewriteError>()
        .unwrap();
    assert_eq!(error.step, 0);
    assert!(matches!(
        error.cause,
        straumr_server::UsageError::InvalidRequest(_)
    ));
    assert!(format!("{error:?}").len() < 512);
}

/// A set is made before anybody knows which app it goes into.
#[test]
fn mounted_routes_run_under_the_workers_of_their_app() {
    let plain = |set: &mut Routes| {
        set.blocking_route(Method::GET, "/", NONE, |_| Response::new(FinalStatus::OK));
    };
    let mut handler = Routes::default();
    plain(&mut handler);
    let mut layer = Routes::default();
    layer.sync_layer(|req, next| next.run(req));
    layer.route(Method::GET, "/", NONE, |_| async {
        Response::new(FinalStatus::OK)
    });
    let mut both = Routes::default();
    both.sync_layer(|req, next| next.run(req));
    plain(&mut both);
    let mut app = App::default();
    app.mount("/handler", handler);
    app.mount("/layer", layer);
    app.mount("/both", both);
    for (workers, status) in [(0, 503), (1, 200)] {
        app.max_workers(workers);
        for path in ["/handler", "/layer", "/both"] {
            let line = format!("GET {path}");
            let reply = block_on(app.call(request(&line, "")));
            assert_eq!(reply.response().status(), status, "{workers} {path}");
            // This thread is lent, so nobody else is needed.
            let reply = app.call_blocking(request(&line, ""));
            assert_eq!(reply.response().status(), 200, "{path}");
        }
    }
}

struct Tenant(&'static str);
struct Mark(&'static str);

fn tenant(route: &mut Route) {
    route.layer(|mut req, next| async move {
        req.values.insert(Tenant("a"));
        next.run(req).await
    });
}

#[test]
fn values_go_from_a_layer_to_the_handler_and_back() {
    let marks = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&marks);
    let mut app = App::default();
    app.sync_layer(move |req, next| {
        let reply = next.run(req);
        let mark = reply.value::<Mark>().map(|mark| mark.0);
        seen.lock().unwrap().push(mark.ok());
        reply
    });
    let handler = |req: Request| -> Result<Reply, NoValue> {
        let tenant = req.value::<Tenant>()?;
        let response = Response::text(FinalStatus::OK, tenant.0);
        Ok(Reply::from(response).with_value(Mark("full")))
    };
    tenant(app.blocking_route(Method::GET, "/with", NONE, handler));
    app.blocking_route(Method::GET, "/without", NONE, handler);
    app.route(Method::GET, "/io", NONE, |mut req| async move {
        let tenant: Tenant = req.values.remove()?;
        std::io::Result::Ok(Response::text(FinalStatus::OK, tenant.0))
    });
    let reply = app.call_blocking(request("GET /with", ""));
    assert_eq!(reply.response().status(), 200);
    assert_eq!(*marks.lock().unwrap(), [Some("full")]);
    for line in ["GET /without", "GET /io"] {
        let reply = app.call_blocking(request(line, ""));
        assert_eq!(reply.response().status(), 500, "{line}");
        let error = reply.error().unwrap().get_ref().unwrap();
        let missing: &NoValue = error.downcast_ref().unwrap();
        assert!(missing.type_name().ends_with("Tenant"), "{missing}");
        // Nothing of it goes out.
        assert_eq!(reply.response().body_bytes(), Some(&b""[..]));
    }
}

/// The captures are those of the route in the app that is called.
#[test]
fn values_go_along_to_another_app() {
    let mut inner = App::default();
    inner.sync_layer(|req, next| {
        let known = req.value::<Tenant>().map(|tenant| tenant.0);
        assert_eq!(known.ok(), Some("a"));
        assert!(req.param("outer").is_none());
        next.run(req)
    });
    inner.route(Method::GET, "/x", NONE, |_| async {
        Reply::from(Response::new(FinalStatus::OK)).with_value(Mark("inner"))
    });
    let inner = Arc::new(inner);
    let mut app = App::default();
    let route = app.blocking_route(Method::GET, "/:outer", NONE, move |req| {
        inner.call_blocking(req)
    });
    tenant(route);
    let reply = app.call_blocking(request("GET /x", ""));
    assert_eq!(reply.value::<Mark>().unwrap().0, "inner");
    let reply = app.call_blocking(request("GET /y", ""));
    assert_eq!(reply.response().status(), 404);
    assert!(reply.value::<Mark>().is_err());
}

/// What the handler has decided is known, whatever is sent in place of it.
#[test]
fn the_values_of_a_reply_outlive_its_response() {
    let mut app = App::default();
    app.route(Method::POST, "/", BodyLimit(2), |mut req| async move {
        // It hides the failure of the upload.
        let _failed = futures_lite::AsyncReadExt::read_to_end(&mut req.body, &mut Vec::new()).await;
        Reply::from(Response::new(FinalStatus::OK)).with_value(Mark("full"))
    });
    let seen = Arc::new(Mutex::new(None));
    let marks = Arc::clone(&seen);
    app.sync_layer(move |req, next| {
        let reply = next.run(req);
        let mark = reply.value::<Mark>().ok().map(|mark| mark.0);
        *marks.lock().unwrap() = Some((reply.response().status().as_u16(), mark));
        reply
    });
    let wire =
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
    let out = block_on(app.exchange(wire, straumr_server::web::Config::default())).unwrap();
    assert!(out.starts_with(b"HTTP/1.1 413 "));
    assert_eq!(*seen.lock().unwrap(), Some((413, Some("full"))));
}

#[cfg(feature = "compression")]
#[test]
fn a_406_keeps_what_is_known_and_drops_the_body() {
    struct Held(Arc<()>);
    impl std::io::Read for Held {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            unreachable!(
                "{} hold it, and nobody reads it",
                Arc::strong_count(&self.0)
            )
        }
    }
    let source = Arc::new(());
    let held = Arc::clone(&source);
    let mut app = App::default();
    app.compress(straumr_server::web::Compression::default());
    app.blocking_route(Method::GET, "/", NONE, move |_| {
        let head = Response::new(FinalStatus::OK).header("vary", "x");
        Reply::reader(head, None, Held(Arc::clone(&held))).with_value(Mark("full"))
    });
    let request = Request::build(Method::GET, "/")
        .header("host", "a")
        .header("accept-encoding", "identity;q=0");
    let reply = app.call_blocking(request.body("").unwrap());
    assert_eq!(reply.response().status(), 406);
    assert!(reply.response().header_value("vary").is_some());
    assert_eq!(reply.value::<Mark>().unwrap().0, "full");
    assert_eq!(Arc::strong_count(&source), 2);
    let mut body = Vec::new();
    reply.write_to(&mut body).unwrap();
    assert!(body.is_empty());
}

#[test]
fn route_registration_fails_atomically_for_every_handler_kind() {
    let parallel = straumr_server::web::Concurrency::new(1);
    for kind in 0..4 {
        let mut app = App::default();
        app.route(Method::GET, "/:old", NONE, |_| async {
            Response::new(FinalStatus::NO_CONTENT)
        });
        for path in ["invalid", "/:a/:a", "/:new"] {
            let response = || Response::new(FinalStatus::OK);
            let result = match kind {
                0 => app.try_route(Method::GET, path, NONE, move |_| async move { response() }),
                1 => app.try_blocking_route(Method::GET, path, NONE, move |_| response()),
                2 => app.try_sync_route(Method::GET, path, NONE, &parallel, move |_| response()),
                _ => app.try_collected_route(Method::GET, path, NONE, &parallel, move |_, _| {
                    response()
                }),
            };
            let error = result.err().unwrap();
            assert_eq!(error.pattern, path);
            assert_eq!(ask(&app, "GET /one", "").response().status(), 204);
            assert_eq!(ask(&app, "GET /one/two", "").response().status(), 404);
        }
    }
}
