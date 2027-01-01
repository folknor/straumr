use super::*;

/// Negotiating HTTP/2 on the blocking TLS listener can bring a request under
/// the worker limit even when the same request over HTTP/1.1 still succeeds.
#[test]
fn only_http2_needs_a_worker_on_the_blocking_connection_thread() {
    use straumr_server::web::NoWorker;

    fn check(got: &Got, status: u16) {
        assert!(got.ended && got.reset.is_none(), "{got:?}");
        assert_eq!(got.status, status);
        if status == 200 {
            assert_eq!(got.body, b"ok");
        }
    }

    let mut app = App::default();
    app.max_workers(1);
    let (entered, busy) = mpsc::channel();
    let (release, wait) = mpsc::channel();
    let wait = Mutex::new(wait);
    app.routes.add(
        Method::GET,
        "/hold",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |_| {
            entered.send(()).unwrap();
            let result = wait.lock().unwrap().recv_timeout(patience());
            assert_ne!(result, Err(mpsc::RecvTimeoutError::Timeout));
            ok().body(&b"ok"[..])
        }),
    );
    let (called, calls) = mpsc::channel();
    let handled = called.clone();
    app.routes.add(
        Method::GET,
        "/handler",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |_| {
            handled.send("handler").unwrap();
            ok().body(&b"ok"[..])
        }),
    );
    app.routes.add(
        Method::GET,
        "/writer",
        BodyLimit(0),
        straumr_server::web::Handler::future(move |_| {
            let written = called.clone();
            async move {
                Reply::writer(FinalStatus::OK, Some(2), move |out| {
                    written.send("writer").unwrap();
                    out.write_all(b"ok")
                })
            }
        }),
    );
    app.routes.add(
        Method::GET,
        "/async",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| async { ok().body(&b"ok"[..]) }),
    );

    let server = start_with((Kind::WebServer, true), app, |s| {
        s.config = Config::default();
    });
    let mut client = server.client();
    let held = client.get("/hold");
    busy.recv_timeout(patience()).unwrap();
    for path in ["/handler", "/writer"] {
        let mut one = server.stream(&[b"http/1.1"]);
        write!(
            one,
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut answer = String::new();
        one.read_to_string(&mut answer).unwrap();
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(answer.ends_with("\r\n\r\nok"), "{answer}");

        let stream = client.get(path);
        check(client.wait(stream), 503);
    }
    let buffered = client.get("/async");
    check(client.wait(buffered), 200);
    let mut other = server.client();
    let stream = other.get("/handler");
    check(other.wait(stream), 503);
    assert_eq!(calls.try_iter().collect::<Vec<_>>(), ["handler", "writer"]);

    release.send(()).unwrap();
    check(client.wait(held), 200);
    for path in ["/handler", "/writer"] {
        let stream = client.get(path);
        check(client.wait(stream), 200);
    }
    server.stop();
    client.dismissed();
    other.dismissed();
    let events = server.finish();
    assert_eq!(calls.try_iter().collect::<Vec<_>>(), ["handler", "writer"]);
    assert_eq!(events.len(), 3, "{events:?}");
    for event in events {
        assert!(
            matches!(
                event,
                ListenerEvent::Refused {
                    refusal: Refusal::Worker(NoWorker::Full),
                    ..
                }
            ),
            "{event:?}"
        );
    }
}

/// The server is asked for no more at a time than it has agreed to, whatever
/// becomes of the streams: work that goes on without its client counts too.
#[test]
fn work_that_outlives_its_stream_keeps_its_place() {
    everywhere(|at| {
        let (app, begun, dropped) = endless();
        let server = start_with(at, app, |setup| {
            setup.config.on_disconnect = OnDisconnect::Ignore;
            let limits = setup.config.http2.as_mut().unwrap();
            *limits = limits.try_max_concurrent_streams(3).unwrap();
            setup.expire_after(MOMENT);
        });
        let mut client = server.client();
        client.flush().unwrap();
        client.until(|client| client.conn.stream_limit() == 3);
        for n in 1..=3 {
            let stream = client.get("/forever");
            reaches(&begun, n);
            client.conn.reset(stream, ErrorCode::CANCEL);
            client.flush().unwrap();
        }
        let more = client.get("/forever");
        let cause = client.wait(more).reset.unwrap();
        assert!(matches!(cause, ResetCause::Peer(ErrorCode::REFUSED_STREAM)));
        assert_eq!(begun.load(Ordering::SeqCst), 3);
        assert_eq!(dropped.load(Ordering::SeqCst), 0);
        assert_eq!(out_of_streams(&server.finish()), 1);
        dropped_exactly(&dropped, 3);
    });
}

/// Each has a thread of its own, on a connection that has one at most.
#[test]
fn synchronous_handlers_of_one_connection_run_at_once() {
    everywhere(|at| {
        let mut app = app();
        app.max_workers(4);
        let meeting = Arc::new(Barrier::new(4));
        let begun = Arc::new(AtomicUsize::new(0));
        let (met, count) = (Arc::clone(&meeting), Arc::clone(&begun));
        app.routes.add(
            Method::GET,
            "/meet",
            BodyLimit(0),
            straumr_server::web::Handler::blocking(move |_| {
                count.fetch_add(1, Ordering::SeqCst);
                met.wait();
                ok().body(&b"met"[..])
            }),
        );
        app.routes.add(
            Method::GET,
            "/written",
            BodyLimit(0),
            straumr_server::web::Handler::future(|_| async {
                Reply::writer(FinalStatus::OK, None, |out| {
                    for _ in 0..64 {
                        out.write_all(&[1; 10_000])?;
                    }
                    Ok(())
                })
            }),
        );
        let server = start(at, app);
        let mut client = server.client();
        let meets: Vec<_> = (0..4).map(|_| client.get("/meet")).collect();
        for meet in meets {
            assert_eq!(client.wait(meet).body, b"met");
        }
        let written: Vec<_> = (0..3).map(|_| client.get("/written")).collect();
        for written in written {
            assert_eq!(client.wait(written).body, vec![1; 640_000]);
        }
        // There are four places, and none is waited for.
        let three: Vec<_> = (0..3).map(|_| client.get("/meet")).collect();
        client.flush().unwrap();
        reaches(&begun, 4 + 3);
        let last = client.get("/meet");
        assert_eq!(client.wait(last).status, 200);
        for meet in three {
            assert_eq!(client.wait(meet).status, 200);
        }
        drop(client);
        server.finish();
    });
}

/// A thread cannot be taken back from the handler that has it, so a client
/// that cancels gets no other in its place.
#[test]
fn a_synchronous_handler_keeps_its_place_until_it_returns() {
    everywhere(|at| {
        let gate = Arc::new(Barrier::new(2));
        let begun = Arc::new(AtomicUsize::new(0));
        let mut app = app();
        let (waits, count) = (Arc::clone(&gate), Arc::clone(&begun));
        app.routes.add(
            Method::GET,
            "/busy",
            BodyLimit(0),
            straumr_server::web::Handler::blocking(move |_| {
                count.fetch_add(1, Ordering::SeqCst);
                waits.wait();
                ok()
            }),
        );
        let server = start_with(at, app, |setup| {
            let limits = setup.config.http2.as_mut().unwrap();
            *limits = limits.try_max_concurrent_streams(1).unwrap();
        });
        let mut client = server.client();
        client.flush().unwrap();
        client.until(|client| client.conn.stream_limit() == 1);
        let busy = client.get("/busy");
        reaches(&begun, 1);
        client.conn.reset(busy, ErrorCode::CANCEL);
        client.flush().unwrap();
        let stream = client.get("/busy");
        let cause = client.wait(stream).reset.unwrap();
        assert!(matches!(cause, ResetCause::Peer(ErrorCode::REFUSED_STREAM)));
        assert_eq!(begun.load(Ordering::SeqCst), 1);
        let mut refused = 1;
        gate.wait();
        eventually("the place to be free", || {
            let next = client.get("/");
            let served = client.wait(next).status == 200;
            refused += usize::from(!served);
            served
        });
        drop(client);
        assert_eq!(out_of_streams(&server.finish()), refused);
    });
}

/// The same if whoever called it has given it up by itself, after the client did.
#[test]
fn a_synchronous_handler_that_was_given_up_keeps_its_place() {
    everywhere(|at| {
        let gate = Arc::new(Barrier::new(2));
        let begun = Arc::new(AtomicUsize::new(0));
        let quit = Arc::new(AtomicUsize::new(0));
        let given_up = Arc::new(AtomicUsize::new(0));
        let mut app = app();
        let (waits, count) = (Arc::clone(&gate), Arc::clone(&begun));
        app.routes.add(
            Method::GET,
            "/busy",
            BodyLimit(0),
            straumr_server::web::Handler::blocking(move |_| {
                count.fetch_add(1, Ordering::SeqCst);
                waits.wait();
                ok()
            }),
        );
        let (told, gave) = (Arc::clone(&quit), Arc::clone(&given_up));
        app.routes.layer(move |req, next| {
            let (told, gave) = (Arc::clone(&told), Arc::clone(&gave));
            async move {
                if req.head().path() != "/busy" {
                    return next.run(req).await;
                }
                let late = std::future::poll_fn(|cx| {
                    if told.load(Ordering::SeqCst) == 0 {
                        cx.waker().wake_by_ref();
                        return std::task::Poll::Pending;
                    }
                    std::task::Poll::Ready(Reply::from(ok()))
                });
                let reply = futures_lite::future::or(next.run(req), late).await;
                gave.fetch_add(1, Ordering::SeqCst);
                reply
            }
        });
        let server = start_with(at, app, |setup| {
            setup.config.on_disconnect = OnDisconnect::Ignore;
            let limits = setup.config.http2.as_mut().unwrap();
            *limits = limits.try_max_concurrent_streams(1).unwrap();
        });
        let mut client = server.client();
        client.flush().unwrap();
        client.until(|client| client.conn.stream_limit() == 1);
        let busy = client.get("/busy");
        reaches(&begun, 1);
        client.conn.reset(busy, ErrorCode::CANCEL);
        client.flush().unwrap();
        // The server has heard of it.
        server.event();
        quit.store(1, Ordering::SeqCst);
        reaches(&given_up, 1);
        let refused = client.get("/");
        let cause = client.wait(refused).reset.unwrap();
        assert!(matches!(cause, ResetCause::Peer(ErrorCode::REFUSED_STREAM)));
        gate.wait();
        eventually("the place to be free", || {
            let next = client.get("/");
            client.wait(next).status == 200
        });
        drop(client);
        server.finish();
    });
}
