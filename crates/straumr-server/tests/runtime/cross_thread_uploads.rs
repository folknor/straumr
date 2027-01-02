use super::*;

/// An application on the blocking server that gives requests to a runtime of
/// its own. One thread runs that, so nothing may wait for the peer on it.
struct Moved {
    runtime: tokio::runtime::Handle,
    peer: Client,
    stop: straumr_server::blocking::ShutdownHandle,
    serving: std::thread::JoinHandle<io::Result<straumr_server::DrainReport>>,
    /// Keeps the runtime going.
    driven: oneshot::Sender<()>,
    driver: std::thread::JoinHandle<()>,
}
impl Moved {
    fn start(upload: Duration, app: impl FnOnce(tokio::runtime::Handle) -> App) -> Self {
        Self::with_clock(upload, None, app)
    }
    fn with_clock(
        upload: Duration,
        clock: Option<&std::sync::Arc<HandClock>>,
        app: impl FnOnce(tokio::runtime::Handle) -> App,
    ) -> Self {
        let own = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let runtime = own.handle().clone();
        let (driven, end) = oneshot::channel();
        let driver = std::thread::spawn(move || {
            own.block_on(async { drop(end.await) });
        });
        let listener = std::net::TcpListener::loopback();
        let peer = Client::connect(listener.local_addr().unwrap(), patience());
        let app = app(runtime.clone());
        let mut server = blocking::Server::new(app).tcp(listener);
        server.config.upload_timeout = straumr_base::time::Timeout::After(upload);
        server.config.transport.clocks.monotonic = clock.map(HandClock::handle);
        let stop = server.shutdown_handle();
        let serving = std::thread::spawn(move || server.serve());
        Self {
            runtime,
            peer,
            stop,
            serving,
            driven,
            driver,
        }
    }
    /// The runtime gets to its other tasks.
    fn runs(&self) {
        let (tx, rx) = std::sync::mpsc::channel();
        let probe = self.runtime.spawn(async move { tx.send(()) });
        rx.recv_timeout(patience()).expect("the runtime is held up");
        futures_lite::future::block_on(probe).unwrap().unwrap();
    }
    fn send(&mut self, bytes: &[u8]) {
        std::io::Write::write_all(&mut self.peer, bytes).unwrap();
    }
    /// The answer and nothing else. The connection stays, or it ends there.
    fn expect(&mut self, status: &str, body: &str) {
        let mut out = Vec::new();
        while !out.ends_with(format!("\r\n\r\n{body}").as_bytes()) {
            let mut byte = [0];
            if let Err(error) = std::io::Read::read_exact(&mut self.peer, &mut byte) {
                panic!("{error}: {}", String::from_utf8_lossy(&out));
            }
            out.push(byte[0]);
        }
        let out = String::from_utf8(out).unwrap();
        assert!(out.starts_with(&format!("HTTP/1.1 {status} ")), "{out}");
    }
    fn finish(self) {
        self.stop.shutdown();
        // The clock may stand still during linger on an unfinished upload.
        drop(self.peer);
        assert_eq!(
            straumr_test_wait::joined("server", patience(), self.serving)
                .unwrap()
                .survivors(),
            0
        );
        drop(self.driven);
        straumr_test_wait::joined("driver", patience(), self.driver);
    }
}
/// `task`, and word of it once it waits for something for the first time.
async fn waiting<T>(tx: std::sync::mpsc::Sender<()>, task: impl Future<Output = T>) -> T {
    let mut task = std::pin::pin!(task);
    let mut tx = Some(tx);
    std::future::poll_fn(|cx| {
        let polled = task.as_mut().poll(cx);
        if polled.is_pending()
            && let Some(tx) = tx.take()
        {
            let _heard = tx.send(());
        }
        polled
    })
    .await
}
const UPLOAD: &[u8] = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 6\r\n\r\n";

#[test]
fn a_request_moved_off_the_blocking_server_does_not_block_where_it_reads() {
    // An async layer moves it, or the route alone does.
    for layered in [true, false] {
        let (tx, reads) = std::sync::mpsc::channel();
        let mut moved = Moved::start(support::BEYOND, |handle| {
            let mut app = App::default();
            if layered {
                let handle = handle.clone();
                app.routes.layer(move |req, next| {
                    let task = handle.spawn(next.run(req));
                    async { task.await.unwrap() }
                });
            }
            app.routes.add(
                straumr_server::Method::POST,
                "/",
                BodyLimit(6),
                straumr_server::web::Handler::future(move |mut req| {
                    use futures_lite::AsyncReadExt;
                    let tx = tx.clone();
                    // It has to wait twice, for each half.
                    let task = handle.spawn(async move {
                        let mut body = [0; 6];
                        for half in body.chunks_mut(3) {
                            let read = waiting(tx.clone(), req.reader().read_exact(half));
                            read.await.unwrap();
                        }
                        assert_eq!(req.reader().read(&mut [0]).await.unwrap(), 0);
                        body.to_vec()
                    });
                    async {
                        let body = task.await.unwrap();
                        Response::new(straumr_server::FinalStatus::OK).body(body)
                    }
                }),
            );
            app
        });
        // Twice, since all of the body was read.
        for _ in 0..2 {
            moved.send(UPLOAD);
            reads.recv_timeout(patience()).expect("the read blocks");
            moved.runs();
            moved.send(b"abc");
            reads.recv_timeout(patience()).expect("it blocks once more");
            moved.runs();
            moved.send(b"def");
            moved.expect("200", "abcdef");
        }
        moved.finish();
    }
}

/// Whoever reads elsewhere must not need the connection's thread, which may
/// be the one that waits for it.
#[test]
fn a_synchronous_handler_can_wait_for_a_body_read_elsewhere() {
    let (tx, reads) = std::sync::mpsc::channel();
    let mut moved = Moved::start(support::BEYOND, |handle| {
        let mut app = App::default();
        app.routes.add(
            straumr_server::Method::POST,
            "/",
            BodyLimit(6),
            straumr_server::web::Handler::blocking(move |req| {
                let read = waiting(tx.clone(), req.body().collect(BodyLimit(6)));
                let body = futures_lite::future::block_on(handle.spawn(read)).unwrap()?;
                io::Result::Ok(Response::new(straumr_server::FinalStatus::OK).body(body))
            }),
        );
        app
    });
    moved.send(UPLOAD);
    reads.recv_timeout(patience()).expect("the read blocks");
    moved.runs();
    moved.send(b"abcdef");
    moved.expect("200", "abcdef");
    moved.finish();
}

/// Its silence is the peer's fault only while somebody wants the rest.
#[test]
fn a_body_given_up_elsewhere_is_no_longer_waited_for() {
    let clock = HandClock::new();
    let mut moved = Moved::with_clock(SHORT * 4, Some(&clock), |handle| {
        let clock = std::sync::Arc::clone(&clock);
        let mut app = App::default();
        app.routes.add(
            straumr_server::Method::POST,
            "/",
            BodyLimit(6),
            straumr_server::web::Handler::future(move |req| {
                let clock = std::sync::Arc::clone(&clock);
                let task = handle.spawn(async move {
                    let mut body = req.body();
                    let mut buf = [0; 6];
                    let read = futures_lite::AsyncReadExt::read(&mut body, &mut buf);
                    // By then a thread waits at the socket for it. The answer is the same if not.
                    // real-time: nothing tells when one does.
                    assert!(tokio::time::timeout(SHORT, read).await.is_err());
                    drop(body);
                    // The runtime can take any time to give up. Only now may
                    // the blocking driver's upload budget run out.
                    clock.advance(SHORT * 6);
                });
                async {
                    task.await.unwrap();
                    Response::text(straumr_server::FinalStatus::OK, "early")
                }
            }),
        );
        app
    });
    moved.send(UPLOAD);
    moved.expect("200", "early");
    moved.finish();
}

/// The thread that polls a body may have other things to look after, also
/// where nothing has been moved.
#[test]
fn a_body_read_can_race_something_else_on_the_blocking_server() {
    let (cancel, cancelled) = async_channel::bounded::<()>(1);
    let (tx, waits) = std::sync::mpsc::channel();
    let (given_up, gone_on) = std::sync::mpsc::channel();
    let mut moved = Moved::start(support::BEYOND, |_| {
        let mut app = App::default();
        app.routes.add(
            straumr_server::Method::POST,
            "/",
            BodyLimit(6),
            straumr_server::web::Handler::future(move |req| {
                let (cancelled, tx, given_up) = (cancelled.clone(), tx.clone(), given_up.clone());
                async move {
                    let (mut body, mut buf) = (req.body(), [0; 6]);
                    let read = futures_lite::AsyncReadExt::read(&mut body, &mut buf);
                    let first = futures_lite::future::or(async { read.await.ok() }, async {
                        cancelled.recv().await.ok();
                        None
                    });
                    let first = waiting(tx, first).await;
                    assert_eq!(first, None);
                    given_up.send(()).unwrap();
                    // The read goes on, for whoever asks next.
                    let rest = body.blocking().collect(BodyLimit(6));
                    Response::new(straumr_server::FinalStatus::OK).body(rest.unwrap())
                }
            }),
        );
        app
    });
    moved.send(UPLOAD);
    waits.recv_timeout(patience()).unwrap();
    cancel.send_blocking(()).unwrap();
    gone_on.recv_timeout(patience()).unwrap();
    // real-time: nothing tells that the second read waits. The answer is the same.
    std::thread::sleep(SHORT);
    moved.send(b"abcdef");
    moved.expect("200", "abcdef");
    moved.finish();
}

/// An app that is called by a layer ends the upload with its reply, whoever
/// still reads it, and before the exchange is over.
#[test]
fn an_upload_ends_with_the_app_it_was_given_to() {
    let mut moved = Moved::start(support::BEYOND, |handle| {
        let (tx, readers) = async_channel::bounded(1);
        let mut inner = App::default();
        inner.routes.add(
            straumr_server::Method::POST,
            "/",
            BodyLimit(6),
            straumr_server::web::Handler::future(move |req| {
                let (begun, reads) = std::sync::mpsc::channel();
                let read = handle.spawn(waiting(begun, req.body().collect(BodyLimit(6))));
                let tx = tx.clone();
                async move {
                    tx.send(read).await.unwrap();
                    reads.recv_timeout(patience()).expect("the read blocks");
                    Response::text(straumr_server::FinalStatus::OK, "early")
                }
            }),
        );
        let inner = std::sync::Arc::new(inner);
        let mut app = App::default();
        app.routes.add(
            straumr_server::Method::POST,
            "/",
            BodyLimit(6),
            straumr_server::web::Handler::future(move |req| {
                let (inner, readers) = (std::sync::Arc::clone(&inner), readers.clone());
                async move {
                    let reply = inner.call(req).await;
                    let read = readers.recv().await.unwrap().await.unwrap();
                    assert_eq!(read.unwrap_err().io_kind(), io::ErrorKind::UnexpectedEof);
                    reply
                }
            }),
        );
        app
    });
    moved.send(UPLOAD);
    moved.expect("200", "early");
    moved.finish();
}

/// The same on Tokio, where the read waits in a task and the peer has nothing
/// more to say.
#[tokio::test(flavor = "current_thread")]
async fn an_upload_ends_with_the_app_it_was_given_to_on_tokio() {
    use std::sync::Arc;
    let (tx, readers) = async_channel::bounded(1);
    let mut inner = App::default();
    inner.routes.add(
        straumr_server::Method::POST,
        "/",
        BodyLimit(6),
        straumr_server::web::Handler::future(move |req| {
            let tx = tx.clone();
            async move {
                let (begun, reads) = std::sync::mpsc::channel();
                let read = tokio::spawn(waiting(begun, req.body().collect(BodyLimit(6))));
                while reads.try_recv().is_err() {
                    tokio::task::yield_now().await;
                }
                tx.send(read).await.unwrap();
                Response::text(straumr_server::FinalStatus::OK, "early")
            }
        }),
    );
    let inner = Arc::new(inner);
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::POST,
        "/",
        BodyLimit(6),
        straumr_server::web::Handler::future(move |req| {
            let (inner, readers) = (Arc::clone(&inner), readers.clone());
            async move {
                let reply = inner.call(req).await;
                let read = readers.recv().await.unwrap().await.unwrap();
                assert_eq!(read.unwrap_err().io_kind(), io::ErrorKind::UnexpectedEof);
                reply
            }
        }),
    );
    let (stream, mut peer) = tokio::io::duplex(1024);
    peer.write_all(UPLOAD).await.unwrap();
    let config = Config {
        upload_timeout: straumr_base::time::Timeout::After(support::BEYOND),
        ..Config::default()
    };
    let serving = tokio::spawn(async move {
        let done = runtime::serve_connection(
            runtime::Opening::new(config).cleartext(stream),
            &app,
            ContextInfo::default(),
            Default::default(),
        )
        .await;
        done.map(drop)
    });
    let mut out = [0; 17];
    woken_within(patience(), peer.read_exact(&mut out))
        .await
        .expect("nobody wakes the reader")
        .unwrap();
    assert_eq!(&out, b"HTTP/1.1 200 OK\r\n");
    drop(peer);
    woken_within(patience(), serving)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

/// The read was given up, but the body is kept, and with it the wish for input
/// that the read left behind. Nobody can read the answer to that once the app
/// has replied, so the peer is not told to go on.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_demand_does_not_outlive_the_app_the_upload_was_given_to() {
    use std::sync::Arc;
    let (release, gate) = async_channel::bounded::<()>(1);
    let (kept, body) = async_channel::bounded(1);
    let mut inner = App::default();
    inner.routes.add(
        straumr_server::Method::POST,
        "/",
        BodyLimit(6),
        straumr_server::web::Handler::future(move |mut req| {
            let kept = kept.clone();
            async move {
                let mut buf = [0; 6];
                let read = futures_lite::AsyncReadExt::read(req.reader(), &mut buf);
                assert!(futures_lite::future::poll_once(read).await.is_none());
                kept.send(req.body()).await.unwrap();
                Response::text(straumr_server::FinalStatus::OK, "early")
            }
        }),
    );
    let inner = Arc::new(inner);
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::POST,
        "/",
        BodyLimit(6),
        straumr_server::web::Handler::future(move |req| {
            let (inner, gate, body) = (Arc::clone(&inner), gate.clone(), body.clone());
            async move {
                let reply = inner.call(req).await;
                gate.recv().await.unwrap();
                drop(body.recv().await.unwrap());
                reply
            }
        }),
    );
    let (stream, mut peer) = tokio::io::duplex(1024);
    peer.write_all(
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 6\r\nExpect: 100-continue\r\n\r\n",
    )
    .await
    .unwrap();
    let serving = tokio::spawn(async move {
        let info = ContextInfo::default();
        let done = runtime::serve_connection(
            runtime::Opening::new(Config::default()).cleartext(stream),
            &app,
            info,
            Default::default(),
        )
        .await;
        done.map(drop)
    });
    // The inner app has replied by then, and all wait for the gate.
    paused::settle().await;
    let early = futures_lite::future::poll_once(peer.read_u8()).await;
    assert!(early.is_none(), "{early:?}");
    let mut out = [0; 17];
    release.send(()).await.unwrap();
    let read = paused::within(patience(), peer.read_exact(&mut out)).await;
    read.unwrap().unwrap();
    assert_eq!(&out, b"HTTP/1.1 200 OK\r\n");
    drop(peer);
    paused::within(patience(), serving)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

/// It has polled the body already, so a thread waits for the peer when an app
/// without a route for the request takes the body away, or one whose route
/// takes less.
#[test]
fn a_refused_body_is_no_longer_waited_for() {
    a_refused_body_ends_the_wait(false);
    a_refused_body_ends_the_wait(true);
}
fn a_refused_body_ends_the_wait(routed: bool) {
    let clock = HandClock::new();
    let mut moved = Moved::with_clock(SHORT * 4, Some(&clock), |_| {
        let clock = std::sync::Arc::clone(&clock);
        let mut inner = App::default();
        if routed {
            inner.routes.add(
                straumr_server::Method::POST,
                "/",
                BodyLimit(5),
                straumr_server::web::Handler::future(|_| async { panic!("refused") as Response }),
            );
        }
        inner.routes.layer(move |mut req, _| {
            let clock = std::sync::Arc::clone(&clock);
            async move {
                // Refusal has taken the body away. Pass its entire upload budget.
                clock.advance(SHORT * 6);
                let read = futures_lite::AsyncReadExt::read(req.reader(), &mut [0; 6]).await;
                assert_eq!(read.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
                Response::text(straumr_server::FinalStatus::OK, "fallback")
            }
        });
        let inner = std::sync::Arc::new(inner);
        let mut app = App::default();
        app.routes.add(
            straumr_server::Method::POST,
            "/",
            BodyLimit(6),
            straumr_server::web::Handler::future(move |mut req| {
                let inner = std::sync::Arc::clone(&inner);
                async move {
                    let mut buf = [0; 6];
                    let read = futures_lite::AsyncReadExt::read(req.reader(), &mut buf);
                    let first = futures_lite::future::poll_once(read).await;
                    assert!(first.is_none());
                    inner.call(req).await
                }
            }),
        );
        app
    });
    moved.send(UPLOAD);
    moved.expect("200", "fallback");
    moved.finish();
}

/// What the read took from the socket may be lost, so the rest is not taken
/// for the body. The clock is the application's, and can panic.
#[test]
fn a_connection_does_not_outlive_a_panic_in_a_read() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static ARMED: AtomicBool = AtomicBool::new(false);
    let clock = straumr_test_host::AskedClock::new(|| {
        if straumr_test_host::current_thread_is(straumr_test_host::ThreadRole::Worker)
            && ARMED.swap(false, Ordering::SeqCst)
        {
            panic!("test clock panic");
        }
    });
    let (tx, reads) = std::sync::mpsc::channel();
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::POST,
        "/",
        BodyLimit(6),
        straumr_server::web::Handler::future(move |req| {
            let read = waiting(tx.clone(), req.body().collect(BodyLimit(6)));
            async {
                assert!(read.await.is_err());
                Response::new(straumr_server::FinalStatus::OK)
            }
        }),
    );
    let listener = std::net::TcpListener::loopback();
    let mut peer = Client::connect(listener.local_addr().unwrap(), patience());
    let (events, failures) = std::sync::mpsc::sync_channel(8);
    let mut server = blocking::Server::new(app).tcp(listener).with_events(events);
    server.config.transport.clocks.monotonic = Some(straumr_base::Shared::new(clock));
    let stop = server.shutdown_handle();
    let serving = std::thread::spawn(move || server.serve());
    std::io::Write::write_all(&mut peer, UPLOAD).unwrap();
    reads.recv_timeout(patience()).unwrap();
    // A worker that has yet to ask for the time before it reads panics as well.
    // real-time: nothing tells when it waits at the socket.
    std::thread::sleep(SHORT);
    ARMED.store(true, Ordering::SeqCst);
    std::io::Write::write_all(&mut peer, b"abc").unwrap();
    let mut out = Vec::new();
    // Closed or reset, with nothing said.
    if let Err(error) = std::io::Read::read_to_end(&mut peer, &mut out) {
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }
    assert_eq!(String::from_utf8_lossy(&out), "");
    let failure = support::next(&failures);
    assert!(
        matches!(
            &failure,
            straumr_server::ListenerEvent::Failure {
                phase: straumr_server::Phase::Body,
                error,
                ..
            } if error.kind() == io::ErrorKind::Other
        ),
        "{failure:?}"
    );
    assert!(!ARMED.load(Ordering::SeqCst));
    stop.shutdown();
    assert_eq!(
        straumr_test_wait::joined("server", patience(), serving)
            .unwrap()
            .survivors(),
        0
    );
}

/// A synchronous layer runs on a worker, which may block. An asynchronous one
/// behind it can move the request to a thread of the runtime, which may not.
#[tokio::test(flavor = "current_thread")]
async fn a_request_that_leaves_its_worker_takes_no_leave_to_block_along() {
    let app = |handle: tokio::runtime::Handle, sync: bool| {
        let (tx, rx) = std::sync::mpsc::channel();
        let mut app = App::default();
        if sync {
            app.routes.sync_layer(|req, next| next.run(req));
        }
        app.routes.layer(move |req, next| {
            let handle = handle.clone();
            async move { handle.spawn(next.run(req)).await.unwrap() }
        });
        app.routes.add(
            straumr_server::Method::GET,
            "/",
            BodyLimit(0),
            straumr_server::web::Handler::blocking(move |_| {
                tx.send(std::thread::current().id()).unwrap();
                Response::new(straumr_server::FinalStatus::NO_CONTENT)
            }),
        );
        (app, rx)
    };
    let (executor, handle) = (
        std::thread::current().id(),
        tokio::runtime::Handle::current(),
    );
    let (mut moved, ran_on) = app(handle.clone(), true);
    let out = moved.exchange(GET, Config::default()).await.unwrap();
    assert!(out.starts_with(b"HTTP/1.1 204"));
    assert_ne!(ran_on.try_recv().unwrap(), executor);
    // The layer waits on the only worker, so the handler has none.
    moved.max_workers(1);
    let out = moved.exchange(GET, Config::default()).await.unwrap();
    assert!(out.starts_with(b"HTTP/1.1 503"));
    assert!(ran_on.try_recv().is_err());

    // The thread of a connection may block as well.
    let (app, ran_on) = app(handle, false);
    let listener = std::net::TcpListener::loopback();
    let addr = listener.local_addr().unwrap();
    let server = blocking::Server::new(app).tcp(listener);
    let stop = server.shutdown_handle();
    let task = std::thread::spawn(move || server.serve());
    let mut peer = TcpStream::dial(addr).await.unwrap();
    peer.write_all(GET).await.unwrap();
    let mut status = [0; 12];
    peer.read_exact(&mut status).await.unwrap();
    assert_eq!(&status, b"HTTP/1.1 204");
    assert_ne!(ran_on.try_recv().unwrap(), executor);
    stop.shutdown();
    assert_eq!(
        straumr_test_wait::joined("task", patience(), task)
            .unwrap()
            .survivors(),
        0
    );
}
