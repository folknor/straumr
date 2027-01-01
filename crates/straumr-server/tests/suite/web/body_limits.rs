use super::{fails, head, wire};
use futures_lite::future::block_on;
use std::sync::Arc;
use straumr_server::{BodyLimit, Response, web::*};

#[test]
fn collection_cap_only_tightens_the_remaining_route_budget() {
    use futures_lite::AsyncReadExt;
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::POST,
        "/",
        BodyLimit(3),
        straumr_server::web::Handler::future(|mut req| async move {
            let mut first = [0];
            req.reader().read_exact(&mut first).await.unwrap();
            let limit = if first[0] == b'a' { 1 } else { u64::MAX };
            let bytes = req
                .body()
                .collect(BodyLimit(limit))
                .await
                .unwrap_or_default();
            Response::new(straumr_server::FinalStatus::OK).body(bytes)
        }),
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
    app.routes.add(
        post,
        "/",
        BodyLimit(innermost),
        straumr_server::web::Handler::future(|req| async {
            let rest = req.body().collect(BodyLimit(u64::MAX)).await?;
            let ok = straumr_server::FinalStatus::OK;
            Ok::<_, straumr_server::BodyError>(Response::text(ok, &rest.len().to_string()))
        }),
    );
    for &(limit, takes) in outer.iter().rev() {
        let inner = Arc::new(std::mem::take(&mut app));
        let post = straumr_server::Method::POST;
        app.routes.add(
            post,
            "/",
            BodyLimit(limit),
            straumr_server::web::Handler::future(move |mut req| {
                let inner = Arc::clone(&inner);
                async move {
                    let mut taken = vec![0; takes];
                    futures_lite::AsyncReadExt::read_exact(req.reader(), &mut taken).await?;
                    Ok::<_, std::io::Error>(inner.call(req).await)
                }
            }),
        );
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
        last.routes.add(
            Method::POST,
            "/",
            BodyLimit(20),
            straumr_server::web::Handler::future(move |_| {
                runs.fetch_add(1, Ordering::SeqCst);
                async { Response::new(FinalStatus::NO_CONTENT) }
            }),
        );
        let last = Arc::new(last);
        let mut second = App::default();
        second.routes.add(
            Method::POST,
            "/",
            BodyLimit(9),
            straumr_server::web::Handler::future(|_| async { fails() }),
        );
        second.routes.layer(move |req, _| {
            let last = Arc::clone(&last);
            async move { last.call(req).await }
        });
        let second = Arc::new(second);
        let mut app = App::default();
        app.routes.add(
            Method::POST,
            "/",
            BodyLimit(20),
            straumr_server::web::Handler::future(move |mut req| {
                let second = Arc::clone(&second);
                async move {
                    let mut taken = vec![0; takes];
                    futures_lite::AsyncReadExt::read_exact(req.reader(), &mut taken).await?;
                    Ok::<_, std::io::Error>(second.call(req).await)
                }
            }),
        );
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
    inner.routes.add(
        get,
        "/path",
        BodyLimit(9),
        straumr_server::web::Handler::future(|_| async {
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
        }),
    );
    let inner = Arc::new(inner);
    let stale = Request::new(head("Content-Length: 100\r\n"), vec![0; 9]).unwrap();
    assert_eq!(block_on(inner.call(stale)).response().status(), 204);
    let more = Request::new(head("Content-Length: 1\r\n"), vec![0; 10]).unwrap();
    assert_eq!(block_on(inner.call(more)).response().status(), 413);

    let mut app = App::default();
    let post = straumr_server::Method::POST;
    app.routes.add(
        post,
        "/",
        BodyLimit(20),
        straumr_server::web::Handler::future(move |req| {
            let inner = Arc::clone(&inner);
            async move {
                let mut moved = req;
                moved.replace_head(head("")).unwrap();
                inner.call(moved).await
            }
        }),
    );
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
            let made = |size| Request::new(head(""), vec![0; size]).unwrap();
            if sync {
                app.routes.sync_layer(move |_, next| next.run(made(first)));
            } else {
                app.routes.layer(move |_, next| next.run(made(first)));
            }
            app.routes
                .layer(move |req, next| next.run(second.map_or(req, made)));
            app.routes.layer(move |mut req, next| async move {
                let mut data = Vec::new();
                let done = futures_lite::AsyncReadExt::read_to_end(req.reader(), &mut data).await;
                assert_eq!(done.ok(), read);
                next.run(req).await
            });
            let ran = Arc::new(AtomicUsize::new(0));
            let runs = Arc::clone(&ran);
            app.routes.add(
                straumr_server::Method::GET,
                "/path",
                BodyLimit(9),
                straumr_server::web::Handler::future(move |_| {
                    runs.fetch_add(1, Ordering::SeqCst);
                    async { Response::new(straumr_server::FinalStatus::NO_CONTENT) }
                }),
            );
            let reply = block_on(app.call(made(0)));
            assert_eq!(reply.response().status(), status, "{first} {second:?}");
            assert_eq!(ran.load(Ordering::SeqCst), usize::from(status == 204));
        }
    }
}

#[test]
fn web_contract_route_limit_keeps_the_probe_byte_private() {
    use straumr_server::{BodyError, FinalStatus, Method};
    let mut app = App::default();
    app.routes.add(
        Method::POST,
        "/",
        BodyLimit(2),
        straumr_server::web::Handler::future(|mut req| async move {
            let mut out = [0; 4];
            let mut used = 0;
            loop {
                match futures_lite::AsyncReadExt::read(req.reader(), &mut out[used..]).await {
                    Ok(0) => panic!("expected an upload error"),
                    Ok(n) => used += n,
                    Err(error) => {
                        assert!(matches!(
                            BodyError::of(&error),
                            Some(BodyError::Receive(straumr_server::ReceiveError::TooLarge))
                        ));
                        assert_eq!(&out[2..], &[0, 0]);
                        break;
                    }
                }
            }
            Response::new(FinalStatus::OK)
        }),
    );
    let request =
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
    let out = block_on(app.exchange(request, Config::default())).unwrap();
    assert!(out.starts_with(b"HTTP/1.1 413 "));
}
