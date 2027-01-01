use super::*;
use crate::{
    BodyLimit,
    web::{App, Concurrency, Request},
};
use crate::{FinalStatus, Method, OwnedRequestHead, Response};
use futures_lite::AsyncReadExt;
use std::{sync::mpsc, time::Duration};
use tokio::runtime::{Builder, Handle, Runtime};

fn maybe_compress(reply: Reply, compress: bool) -> Reply {
    #[cfg(feature = "compression")]
    if compress {
        return reply.compress(&head().view());
    }
    assert!(!compress);
    reply
}

fn runtime() -> Runtime {
    Builder::new_current_thread().build().unwrap()
}
fn head() -> OwnedRequestHead {
    let request = Request::build(Method::GET, "/")
        .header("host", "a")
        .header("accept-encoding", "gzip");
    request.body("").unwrap().into_head()
}
type Seen = (std::thread::ThreadId, Option<tokio::runtime::Id>);
fn seen() -> Seen {
    let runtime = Handle::try_current().ok().map(|h| h.id());
    (std::thread::current().id(), runtime)
}

#[test]
fn a_reused_worker_enters_the_runtime_of_each_request_and_keeps_none() {
    let (tx, rx) = mpsc::channel();
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::blocking(move |_| {
            tx.send(seen()).unwrap();
            Response::new(FinalStatus::OK)
        }),
    );
    let threads = Threads::new(straumr_base::time::Timeout::After(Duration::from_secs(60)));
    let request = || {
        // The last job has given its thread back.
        while threads.started() != 0 && threads.idle() == 0 {
            std::thread::yield_now();
        }
        let mut req = Request::new(head(), Vec::new()).unwrap();
        req.set_threads(threads.clone());
        req
    };
    let (a, b) = (runtime(), runtime());
    let mut workers = Vec::new();
    for rt in [Some(&a), Some(&b), None] {
        match rt {
            Some(rt) => rt.block_on(app.call(request())),
            None => block_on(app.call(request())),
        };
        let (worker, runtime) = rx.recv().unwrap();
        assert_eq!(runtime, rt.map(|rt| rt.handle().id()));
        workers.push(worker);
    }
    workers.dedup();
    assert_eq!(workers.len(), 1);
}

/// Also when the reply is compressed and read long after the call, from
/// inside another runtime.
#[test]
fn a_body_runs_where_its_request_was_called() {
    let (tx, rx) = mpsc::channel();
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::blocking(move |_| {
            let tx = tx.clone();
            Reply::writer(FinalStatus::OK, None, move |out| {
                tx.send(seen().1).unwrap();
                out.write_all(b"x")
            })
        }),
    );
    let (a, b) = (runtime(), runtime());
    for called in [Some(&a), None] {
        for (compress, written) in [
            (false, false),
            (false, true),
            #[cfg(feature = "compression")]
            (true, false),
            #[cfg(feature = "compression")]
            (true, true),
        ] {
            let call = app.call(Request::new(head(), Vec::new()).unwrap());
            let reply = match called {
                Some(rt) => rt.block_on(call),
                None => block_on(call),
            };
            let reply = maybe_compress(reply, compress);
            assert_eq!(
                reply.response().header_value("content-encoding").is_some(),
                compress
            );
            let mut bytes = Vec::new();
            if written {
                reply.write_to(&mut bytes).unwrap();
                assert!(Handle::try_current().is_err());
            } else {
                b.block_on(async { reply.into_reader().unwrap().read_to_end(&mut bytes).await })
                    .unwrap();
            }
            assert!(!bytes.is_empty());
            assert_eq!(rx.recv().unwrap(), called.map(|rt| rt.handle().id()));
        }
    }
}

/// Neither of the two may come out of a reader, where they mean to ask
/// again.
#[test]
fn an_empty_body_ends_with_whatever_its_producer_returns() {
    use io::ErrorKind::{InvalidData, Other};
    let run = |result: io::Result<()>| {
        let offload = Offload {
            workers: Workers::new(1, Threads::default()),
            whose: Whose::default(),
            ambient: Ambient::here(),
        };
        let mut reader = check(offload.admit().unwrap(), |_| result);
        block_on(reader.read(&mut [0]))
    };
    assert_eq!(run(Ok(())).unwrap(), 0);
    for (kind, seen) in [
        (io::ErrorKind::WouldBlock, Other),
        (io::ErrorKind::Interrupted, Other),
        (InvalidData, InvalidData),
    ] {
        assert_eq!(run(Err(kind.into())).unwrap_err().kind(), seen);
    }
}

/// A producer that fails for want of a worker says so through every reader
/// between it and whoever answers.
#[test]
fn a_missing_worker_is_recognised_through_a_pipe() {
    for (error, status) in [
        (io::Error::from(NoWorker::Full), 503),
        (io::ErrorKind::WouldBlock.into(), 500),
        (io::Error::new(io::ErrorKind::Interrupted, "x"), 500),
    ] {
        let reply = Reply::writer(FinalStatus::OK, None, |out| {
            out.write_all(b"x")?;
            out.flush()?;
            Err(error)
        });
        let mut reader = reply.into_reader().unwrap();
        let mut bytes = Vec::new();
        assert_eq!(block_on(reader.read(&mut [])).unwrap(), 0);
        let error = block_on(reader.read_to_end(&mut bytes)).unwrap_err();
        assert_eq!(bytes, b"x");
        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert_eq!(Reply::from(error).response().status(), status);
        // It is over, but that does not make it a whole body.
        let again = block_on(reader.read(&mut [0])).unwrap_err();
        assert_eq!(again.kind(), io::ErrorKind::UnexpectedEof);
    }
    let reply = Reply::writer(FinalStatus::OK, None, |_| Ok(()));
    let mut reader = reply.into_reader().unwrap();
    for _ in 0..2 {
        assert_eq!(block_on(reader.read(&mut [0])).unwrap(), 0);
    }
}

/// Whoever reads the body gets the panic itself, as if it had been written
/// right there, and only once the place is free again.
#[test]
fn a_panic_in_a_body_reaches_its_reader() {
    for compress in [
        false,
        #[cfg(feature = "compression")]
        true,
    ] {
        let mut app = App::default();
        app.max_workers(1);
        app.routes.add(
            Method::GET,
            "/",
            BodyLimit(0),
            crate::web::Handler::future(|_| async {
                Reply::writer(FinalStatus::OK, None, |out| {
                    out.write_all(&[b'x'; 3 * BLOCK])?;
                    out.flush()?;
                    std::panic::panic_any("test producer panic")
                })
            }),
        );
        for _ in 0..2 {
            let reply = maybe_compress(
                block_on(app.call(Request::new(head(), Vec::new()).unwrap())),
                compress,
            );
            let mut reader = reply.into_reader().unwrap();
            let read = catch_unwind(AssertUnwindSafe(|| {
                block_on(reader.read_to_end(&mut Vec::new()))
            }));
            let payload = read.expect_err("a panic");
            assert_eq!(payload.downcast_ref(), Some(&"test producer panic"));
        }
    }
}

/// Nobody waits for it, so it is not run. What it holds may panic then, and
/// that is nobody's but the worker's to catch.
#[test]
fn a_job_nobody_waits_for_is_dropped_where_its_panic_is_caught() {
    struct Bomb;
    impl Drop for Bomb {
        fn drop(&mut self) {
            panic!("test destructor panic");
        }
    }
    let workers = Permits::new(1);
    let (tx, rx) = async_channel::bounded::<Result<(), _>>(1);
    drop(rx);
    let (permit, bomb) = (workers.permit().unwrap(), Bomb);
    let ended = catch_unwind(AssertUnwindSafe(|| {
        let job = move |(): &mut ()| std::mem::forget(bomb);
        perform(
            tx,
            permit,
            Whose::default().owing(),
            Phase::Response,
            (),
            job,
        );
    }));
    // The thread ends with the panic handed on, not the panic itself.
    assert!(ended.unwrap_err().is::<()>());
    assert!(workers.permit().is_some());
}

/// A layer can replace the request, but not where the app's work runs,
/// unless it says so.
#[test]
fn a_replaced_request_stays_on_the_threads_of_its_call() {
    for chosen in [None, Some(Threads::default())] {
        let ours = Threads::default();
        let set = chosen.clone();
        let mut app = App::default();
        app.routes.layer(move |_, next| {
            let mut req = Request::new(head(), Vec::new()).unwrap();
            if let Some(threads) = set.clone() {
                req.set_threads(threads);
            }
            next.run(req)
        });
        app.routes.add(
            Method::GET,
            "/",
            BodyLimit(0),
            crate::web::Handler::blocking(|_| Reply::writer(FinalStatus::OK, None, |_| Ok(()))),
        );
        let mut req = Request::new(head(), Vec::new()).unwrap();
        req.set_threads(ours.clone());
        let reply = block_on(app.call(req));
        let runs = claimed(&reply).workers.threads.clone();
        let started = |threads: &Threads| threads.started();
        assert_eq!(started(&ours), u64::from(chosen.is_none()));
        let expected = chosen.as_ref().unwrap_or(&ours);
        assert_eq!(started(expected), 1);
        assert!(runs.is(expected));
    }
}

/// Both drivers of a stream of one's own run the work of a request where they are told to.
#[test]
fn a_connection_of_ones_own_has_the_threads_it_is_given() {
    use crate::streaming::{Config, ContextInfo, Resources, caller::serve_connection, runtime};
    const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    struct Wire(&'static [u8], Vec<u8>);
    impl crate::blocking::Stream for &mut Wire {
        fn write_policy(&self) -> crate::blocking::WritePolicy {
            crate::blocking::WritePolicy::Whole
        }
        fn has_left(&self) -> bool {
            true
        }
        fn read_within(
            &mut self,
            b: &mut [u8],
            _: Duration,
            _: crate::blocking::Bounds<'_>,
        ) -> io::Result<usize> {
            io::Read::read(&mut self.0, b)
        }
        fn write_within(
            &mut self,
            data: &[u8],
            _: crate::blocking::Bounds<'_>,
        ) -> io::Result<usize> {
            self.1.write(data)
        }
        fn flush_within(&mut self, _: crate::blocking::Bounds<'_>) -> io::Result<()> {
            Ok(())
        }
        fn finish_writing(&mut self, _: crate::blocking::Bounds<'_>) -> io::Result<()> {
            Ok(())
        }
    }
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::blocking(|_| Response::text(FinalStatus::OK, "done")),
    );
    let resources = Resources {
        threads: Threads::new(straumr_base::time::Timeout::Off),
        ..Resources::default()
    };
    let started = || resources.threads.started();
    assert_eq!(started(), 0);
    let (cfg, info) = (Config::default(), ContextInfo::default());
    let mut wire = Wire(GET, Vec::new());
    serve_connection(
        &mut wire,
        &app,
        cfg.clone(),
        info.clone(),
        resources.clone(),
    )
    .unwrap();
    assert!(wire.1.ends_with(b"done"));
    assert_eq!(started(), 1);
    // The thread is there for the next connection.
    while resources.threads.idle() == 0 {
        std::thread::yield_now();
    }
    let mut output = Vec::new();
    let stream = tokio::io::join(GET, &mut output);
    let served = runtime::serve_connection(
        runtime::Opening::new(cfg).cleartext(stream),
        &app,
        info,
        resources.clone(),
    );
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(served).unwrap();
    assert!(output.ends_with(b"done"));
    assert_eq!(started(), 1);
}

/// A body has the workers it is given by whoever makes it. An app says no more than in which
/// runtime it runs, and whose it is.
#[test]
fn a_body_runs_on_the_workers_it_is_given() {
    let made = |tx: mpsc::Sender<Option<tokio::runtime::Id>>| {
        Reply::writer(FinalStatus::OK, None, move |out| {
            tx.send(seen().1).unwrap();
            out.write_all(b"x")
        })
    };
    let read = |reply: Reply| {
        let mut bytes = Vec::new();
        block_on(reply.into_reader()?.read_to_end(&mut bytes)).map(|_| bytes)
    };
    let full = |error: io::Error| {
        matches!(
            error.get_ref().unwrap().downcast_ref(),
            Some(NoWorker::Full)
        )
    };
    let (tx, ran) = mpsc::channel();
    let threads = Threads::new(straumr_base::time::Timeout::Off);
    let started = || threads.started();
    let (none, one) = (
        Workers::new(0, threads.clone()),
        Workers::new(1, threads.clone()),
    );
    assert!(full(
        read(made(tx.clone()).with_workers(&none)).unwrap_err()
    ));
    assert_eq!(started(), 0);
    // Also behind a filter, and with the ones that were given last.
    let reply = made(tx.clone()).with_workers(&none).with_workers(&one);
    #[cfg(feature = "compression")]
    let reply = reply.compress(&head().view());
    assert!(!read(reply).unwrap().is_empty());
    assert_eq!((started(), ran.recv().unwrap()), (1, None));
    // A clone is the same limit.
    let held = one.clone().permits.permit().unwrap();
    assert!(full(read(made(tx.clone()).with_workers(&one)).unwrap_err()));
    drop(held);
    // Without any it has those of the process.
    assert_eq!(read(made(tx.clone())).unwrap(), b"x");
    assert_eq!((started(), ran.recv().unwrap()), (1, None));

    // The app has no room, and the handler chooses for itself.
    let mut app = App::default();
    app.max_workers(0);
    let (given, own) = (one.clone(), tx.clone());
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::future(move |req| {
            let reply = made(own.clone());
            let chosen = req.head().header("x-own").is_some();
            let reply = if chosen {
                reply.with_workers(&given)
            } else {
                reply
            };
            async { reply }
        }),
    );
    let runtime = runtime();
    let ask = |own: bool| {
        let request = Request::build(Method::GET, "/").header("host", "a");
        let request = if own {
            request.header("x-own", "1")
        } else {
            request
        };
        let request = request
            .info(crate::streaming::ContextInfo {
                connection: crate::test_key(7, 0).info(crate::Peer::InProcess),
                ..Default::default()
            })
            .body("")
            .unwrap();
        runtime.block_on(app.call(request))
    };
    assert_eq!(read(ask(true)).unwrap(), b"x");
    assert_eq!(ran.recv().unwrap(), Some(runtime.handle().id()));
    // What has come out of an app stays as it is, and whose it is as well.
    let reply = ask(false).with_workers(&one);
    assert_eq!(claimed(&reply).whose.info.id, Some(crate::test_id(7)));
    assert!(full(read(reply).unwrap_err()));
    assert!(ran.try_recv().is_err());
}

/// A runtime may drive its tasks on a thread that once was allowed to
/// block, but no longer is.
#[test]
fn leave_to_block_ends_with_the_call_that_gave_it() {
    let (tx, rx) = mpsc::channel();
    let mut app = App::default();
    app.routes.layer(|req, next| async move {
        drop(tokio::spawn(next.run(req)));
        Response::new(FinalStatus::NO_CONTENT)
    });
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::blocking(move |_| {
            tx.send(seen().0).unwrap();
            Response::new(FinalStatus::OK)
        }),
    );
    let ran_on = runtime().block_on(async {
        app.call_blocking(Request::new(head(), Vec::new()).unwrap());
        loop {
            tokio::task::yield_now().await;
            if let Ok(thread) = rx.try_recv() {
                break thread;
            }
        }
    });
    assert_ne!(ran_on, std::thread::current().id());
}

/// Whether a layer passes on the request it got or another like it, the
/// limit is that of the app that is called.
#[test]
fn another_app_is_called_under_its_own_limit() {
    let mut inner = App::default();
    inner.max_workers(0);
    inner.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::blocking(|_| Response::new(FinalStatus::OK)),
    );
    inner.routes.add(
        Method::POST,
        "/",
        BodyLimit(0),
        crate::web::Handler::future(|_| async {
            Reply::writer(FinalStatus::OK, None, |_| panic!("no worker"))
        }),
    );
    let inner = Arc::new(inner);
    let mut outer = App::default();
    outer
        .routes
        .sync_layer(move |req, _| match req.head().header("x-lend") {
            Some(_) => inner.call_blocking(req),
            None => block_on(inner.call(req)),
        });
    let ask = |line: &str| {
        let wire = format!("{line} / HTTP/1.1\r\nHost: a\r\n");
        let ask = |more: &str| {
            let out = block_on(outer.exchange(
                format!("{wire}{more}\r\n").as_bytes(),
                crate::streaming::Config::default(),
            ));
            String::from_utf8(out.unwrap()).unwrap()
        };
        (ask(""), ask("X-Lend: 1\r\n"))
    };
    let (counted, lent) = ask("GET");
    assert!(counted.starts_with("HTTP/1.1 503"), "{counted}");
    assert!(lent.starts_with("HTTP/1.1 200"), "{lent}");
    // So is the body of a reply that is passed on.
    let (counted, lent) = ask("POST");
    assert!(counted.starts_with("HTTP/1.1 503"), "{counted}");
    assert!(lent.starts_with("HTTP/1.1 503"), "{lent}");
}

#[test]
fn a_route_slot_is_taken_when_the_handler_is_due() {
    let held = std::sync::atomic::AtomicBool::new(true);
    let mut app = App::default();
    app.routes.layer(move |req, next| {
        let hold = held.swap(false, std::sync::atomic::Ordering::Relaxed);
        async move {
            let rest = next.run(req);
            if hold {
                futures_lite::future::pending::<()>().await;
            }
            rest.await
        }
    });
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::limited(&Concurrency::new(1), |_| Response::new(FinalStatus::OK)),
    );
    let mut held = Box::pin(app.call(Request::new(head(), Vec::new()).unwrap()));
    assert!(block_on(futures_lite::future::poll_once(&mut held)).is_none());
    let reply = app.call_blocking(Request::new(head(), Vec::new()).unwrap());
    assert_eq!(reply.response().status(), 200);
}

#[cfg(feature = "compression")]
#[test]
fn compression_after_the_call_keeps_the_worker_limit() {
    let mut app = App::default();
    app.max_workers(0);
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::future(|_| async {
            Reply::writer(FinalStatus::OK, None, |_| panic!("no worker"))
        }),
    );
    let reply =
        block_on(app.call(Request::new(head(), Vec::new()).unwrap())).compress(&head().view());
    let error = reply.into_reader().err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
}

/// Where the synchronous body of a reply runs, which an app has said.
fn claimed(reply: &Reply) -> &Offload {
    use crate::streaming::reply::{Home, Source};
    match reply.source() {
        Some(source) => match source {
            Source::Work(_, Home::App(offload)) => offload,
            _ => panic!("no app has claimed it"),
        },
        _ => panic!("no stream"),
    }
}

#[test]
fn a_closed_worker_channel_is_not_source_eof() {
    let (sender, receiver) = async_channel::bounded(1);
    drop(sender);
    let mut reader = super::Checked::new(None, receiver);
    let error = block_on(reader.read(&mut [0])).unwrap_err();
    assert!(matches!(
        error.get_ref().and_then(|e| e.downcast_ref()),
        Some(NoWorker::NoResult)
    ));
}

#[test]
fn nested_blocking_scope_restores_the_owner_after_unwind() {
    scoped(|outer| {
        assert!(outer.holds());
        let caught = std::panic::catch_unwind(|| {
            scoped(|inner| {
                assert!(inner.holds());
                assert!(!outer.holds());
                panic!("inner scope");
            })
        });
        assert!(caught.is_err());
        assert!(outer.holds());
    });
    assert!(!Leave::here().holds());
}

#[test]
fn moved_handler_keeps_the_runtime_of_the_request() {
    let (a, b) = (runtime(), runtime());
    let other = b.handle().clone();
    let (tx, rx) = mpsc::channel();
    let mut app = App::default();
    app.routes.layer(move |req, next| {
        let other = other.clone();
        let mut task = Box::pin(next.run(req));
        std::future::poll_fn(move |cx| {
            let _entered = other.enter();
            task.as_mut().poll(cx)
        })
    });
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::blocking(move |_| {
            tx.send(seen().1).unwrap();
            Response::new(FinalStatus::OK)
        }),
    );
    a.block_on(app.call(Request::new(head(), Vec::new()).unwrap()));
    assert_eq!(rx.try_recv().unwrap(), Some(a.handle().id()));
}
