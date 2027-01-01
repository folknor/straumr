//! What a watcher of a request body sees of it, and when it is over.
use futures_lite::{AsyncReadExt, future::block_on};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, Mutex},
};
use straumr_server::{
    BodyError, BodyLimit, FinalStatus, Method, Response,
    web::{App, Body, BodyWatch, Concurrency, Config, Request},
};

/// Everything that watchers were told, in that order, with the name of each.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<String>>>);
impl Log {
    fn add(&self, line: String) {
        self.0.lock().unwrap().push(line);
    }
    fn take(&self) -> Vec<String> {
        std::mem::take(&mut self.0.lock().unwrap())
    }
    fn watcher(&self, name: &'static str) -> Watcher {
        Watcher {
            log: self.clone(),
            name,
            seen: Vec::new(),
        }
    }
    /// An app that watches every body.
    fn app(&self) -> App {
        let log = self.clone();
        let mut app = App::default();
        app.routes.sync_layer(move |mut req, next| {
            req.watch(log.watcher("a"));
            next.run(req)
        });
        app
    }
}
struct Watcher {
    log: Log,
    name: &'static str,
    seen: Vec<u8>,
}
impl BodyWatch for Watcher {
    fn push(&mut self, data: &[u8]) {
        assert!(!data.is_empty());
        self.seen.extend_from_slice(data);
    }
    fn finish(&mut self) {
        self.log.add(format!("{} finish", self.name));
    }
}
impl Drop for Watcher {
    fn drop(&mut self) {
        let seen = String::from_utf8_lossy(&self.seen);
        self.log.add(format!("{} {seen:?}", self.name));
    }
}

fn post(path: &str, body: &str) -> Request {
    let request = Request::build(Method::POST, path).header("host", "a");
    request.body(body).unwrap()
}
fn wire(app: &App, path: &str, field: &str, body: &str) -> String {
    let request = format!("POST {path} HTTP/1.1\r\nHost: a\r\n{field}\r\n\r\n{body}");
    let out = block_on(app.exchange(request.as_bytes(), Config::default())).unwrap();
    String::from_utf8(out).unwrap()
}

/// With a length the last byte is the end, whether the body came over a wire or not,
/// and otherwise the end is.
#[test]
fn a_watcher_sees_what_is_read_and_when_that_is_all() {
    let log = Log::default();
    let mut app = log.app();
    let limit = BodyLimit(9);
    app.routes.add(
        Method::POST,
        "/all",
        limit,
        straumr_server::web::Handler::future(|req| async move {
            let body = req.body().collect(BodyLimit(9)).await?;
            Ok::<_, BodyError>(Response::new(FinalStatus::OK).body(body))
        }),
    );
    for (path, n) in [("/none", 0), ("/some", 2), ("/exact", 3), ("/end", 4)] {
        let log = log.clone();
        app.routes.add(
            Method::POST,
            path,
            limit,
            straumr_server::web::Handler::blocking(move |mut req| {
                let mut byte = [0];
                for _ in 0..n {
                    block_on(req.reader().read(&mut byte)).unwrap();
                }
                // What is told of the end is told by now, and not with the drop.
                log.add("handler".into());
                Response::new(FinalStatus::OK)
            }),
        );
    }
    let of = |lines: &[&str]| lines.iter().map(|l| (*l).to_owned()).collect::<Vec<_>>();
    let short = of(&["handler", r#"a "ab""#]);
    let whole = of(&["a finish", r#"a "abc""#, "handler"]);
    let late = of(&["handler", r#"a "abc""#]);
    let all = &whole[..2];
    for chunked in [false, true] {
        let (field, body) = if chunked {
            (
                "Transfer-Encoding: chunked",
                "2\r\nab\r\n1\r\nc\r\n0\r\n\r\n",
            )
        } else {
            ("Content-Length: 3", "abc")
        };
        for (path, told) in [
            ("/all", all),
            ("/none", &of(&["handler", r#"a """#])),
            ("/some", &short),
            // Nobody knows by then that there is no more.
            ("/exact", if chunked { &late } else { &whole }),
            ("/end", &whole),
        ] {
            let out = wire(&app, path, field, body);
            assert!(out.starts_with("HTTP/1.1 200 "), "{out}");
            assert_eq!(log.take(), told, "{path} {chunked}");
            if !chunked {
                app.call_blocking(post(path, "abc"));
                assert_eq!(log.take(), told, "{path} in process");
            }
        }
    }
}

/// Nothing was held back from anybody if there was nothing.
#[test]
fn a_body_that_is_over_has_ended_or_not() {
    let log = Log::default();
    let mut app = log.app();
    app.routes.add(
        Method::POST,
        "/",
        BodyLimit(2),
        straumr_server::web::Handler::blocking(|req| {
            req.body()
                .blocking()
                .collect(BodyLimit(2))
                .map(|_| FinalStatus::OK)
        }),
    );
    let nothing = [r#"a finish"#, r#"a """#];
    for (path, body, status, told) in [
        ("/", "", 200, &nothing[..]),
        ("/unknown", "", 404, &nothing),
        ("/unknown", "a", 404, &[r#"a """#]),
        ("/", "abc", 413, &[r#"a """#]),
    ] {
        let reply = app.call_blocking(post(path, body));
        assert_eq!(reply.response().status(), status, "{path} {body}");
        assert_eq!(log.take(), told, "{path} {body}");
        let field = format!("Content-Length: {}", body.len());
        let out = wire(&app, path, &field, body);
        assert!(out.starts_with(&format!("HTTP/1.1 {status} ")), "{out}");
        assert_eq!(log.take(), told, "{path} {body} on the wire");
    }
    // The byte that is over the limit is none that anybody gets.
    let out = wire(
        &app,
        "/",
        "Transfer-Encoding: chunked",
        "3\r\nabc\r\n0\r\n\r\n",
    );
    assert!(out.starts_with("HTTP/1.1 413 "), "{out}");
    assert_eq!(log.take(), [r#"a "ab""#]);
    // Neither is what a client has not sent.
    let told = log.clone();
    app.routes.add(
        Method::POST,
        "/cut",
        BodyLimit(2),
        straumr_server::web::Handler::blocking(move |mut req| {
            let mut byte = [0];
            let first = block_on(req.reader().read(&mut byte)).unwrap();
            let second = block_on(req.reader().read(&mut byte));
            // The watcher is gone with the read that failed, and not with the body.
            told.add(format!("{first} {}", second.is_err()));
            FinalStatus::OK
        }),
    );
    let out = wire(&app, "/cut", "Content-Length: 2", "a");
    assert!(out.starts_with("HTTP/1.1 400 "), "{out}");
    assert_eq!(log.take(), [r#"a "a""#, "1 true"]);
}

/// The first one to come is the first to be called, and one that comes late has
/// missed what was read.
#[test]
fn watchers_follow_the_body_wherever_it_goes() {
    let log = Log::default();
    let mut inner = App::default();
    let seen = log.clone();
    inner.routes.sync_layer(move |mut req, next| {
        let mut first = [0; 2];
        // There is no body if the limit has taken it.
        let _read = block_on(req.reader().read_exact(&mut first));
        req.watch(seen.watcher("b"));
        next.run(req)
    });
    let one = Concurrency::new(1);
    inner.routes.add(
        Method::POST,
        "/",
        BodyLimit(5),
        straumr_server::web::Handler::collected_bytes(&one, |_, body| {
            Response::new(FinalStatus::OK).body(body)
        }),
    );
    let mut app = log.app();
    app.routes.add(
        Method::POST,
        "/",
        BodyLimit(9),
        straumr_server::web::Handler::blocking(move |req| inner.call_blocking(req)),
    );
    let reply = app.call_blocking(post("/", "abcde"));
    assert_eq!(reply.body_bytes(), Some(&b"cde"[..]));
    let told = ["a finish", "b finish", r#"a "abcde""#, r#"b "cde""#];
    assert_eq!(log.take(), told);
    // It is known to be over the narrower limit before the layers there run.
    let reply = app.call_blocking(post("/", "abcdef"));
    assert_eq!(reply.response().status(), 413);
    let mut told = log.take();
    told.sort();
    assert_eq!(told, [r#"a """#, r#"b """#]);
}

/// What was taken out has them, and what stays is no body that has ended.
#[cfg(all(feature = "json", feature = "multipart"))]
#[test]
fn watchers_go_with_a_body_that_is_decoded() {
    let log = Log::default();
    let mut app = log.app();
    let seen = log.clone();
    app.routes.add(
        Method::POST,
        "/json",
        BodyLimit(9),
        straumr_server::web::Handler::blocking(move |mut req| {
            let sum: Vec<u32> = req.json_blocking(BodyLimit(9))?;
            req.watch(seen.watcher("late"));
            assert_eq!(sum, [1, 2]);
            Ok::<_, BodyError>(FinalStatus::OK)
        }),
    );
    app.routes.add(
        Method::POST,
        "/form",
        BodyLimit(99),
        straumr_server::web::Handler::blocking(|mut req| {
            let mut form = req.multipart(Default::default())?;
            let part = form.next_blocking()?.unwrap();
            assert_eq!(part.text_blocking(BodyLimit(9))?, "x");
            assert!(form.next_blocking()?.is_none());
            Ok::<_, BodyError>(FinalStatus::OK)
        }),
    );
    let form = "--b\r\nContent-Disposition: form-data; name=a\r\n\r\nx\r\n--b--\r\n";
    for (path, kind, body, late) in [
        ("/json", "application/json", "[1, 2]", &[r#"late """#][..]),
        ("/form", "multipart/form-data; boundary=b", form, &[]),
    ] {
        let request = Request::build(Method::POST, path)
            .header("host", "a")
            .header("content-type", kind);
        let reply = app.call_blocking(request.body(body).unwrap());
        assert_eq!(reply.response().status(), 200, "{path}");
        let whole = format!("a {body:?}");
        let told = [&["a finish", &whole][..], late].concat();
        assert_eq!(log.take(), told, "{path}");
    }
}

/// Whoever reads gets the panic, and reads on without the watchers.
#[test]
fn nobody_is_called_after_a_panic() {
    struct Panics(Watcher);
    impl BodyWatch for Panics {
        fn push(&mut self, data: &[u8]) {
            self.0.push(data);
            panic!("test watcher panic");
        }
        fn finish(&mut self) {
            unreachable!("after a panic");
        }
    }
    let log = Log::default();
    let mut body = Body::from(b"abc".to_vec());
    body.watch(log.watcher("a"));
    body.watch(Panics(log.watcher("b")));
    body.watch(log.watcher("c"));
    let mut byte = [0];
    let read = catch_unwind(AssertUnwindSafe(|| block_on(body.read(&mut byte))));
    assert!(read.is_err());
    assert_eq!(log.take(), [r#"a "a""#, r#"b "a""#, r#"c """#]);
    let rest = block_on(body.collect(BodyLimit(9))).unwrap();
    assert_eq!(rest, b"bc");
    assert!(log.take().is_empty());
}
