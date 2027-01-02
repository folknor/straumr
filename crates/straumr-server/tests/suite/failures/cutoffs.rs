use super::*;
use crate::dial::Dial as _;
use straumr_base::time::Timeout;

/// What still goes on when the drain time ends is reported as cut off, and so
/// is all of it if somebody drops the server. A connection that waits for a
/// request has lost nothing.
#[test]
fn a_tokio_server_says_what_it_has_cut_off() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for dropped in [false, true] {
        let (entered, mut running) = tokio::sync::mpsc::unbounded_channel();
        let handling = entered.clone();
        let mut app = App::default();
        app.routes.add(
            Method::GET,
            "/ok",
            BodyLimit(0),
            straumr_server::web::Handler::future(|_| async { ok() }),
        );
        app.routes.add(
            Method::GET,
            "/wait",
            BodyLimit(0),
            straumr_server::web::Handler::future(move |_| {
                let handling = handling.clone();
                async move {
                    handling.send(()).unwrap();
                    std::future::pending::<Response>().await
                }
            }),
        );
        app.routes.add(
            Method::GET,
            "/up",
            BodyLimit(0),
            straumr_server::web::Handler::future(move |_| {
                let entered = entered.clone();
                async {
                    let head = Response::switching_protocols("demo");
                    Reply::takeover_tokio(head, |up| async move {
                        let _held = up;
                        entered.send(()).unwrap();
                        std::future::pending::<io::Result<()>>().await
                    })
                }
            }),
        );
        let (tx, events) = mpsc::sync_channel(8);
        let mut server = runtime::Server::new(app).with_events(tx);
        server.admission.drain_timeout = Timeout::After(SHORT);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let listener = tokio::net::TcpListener::loopback();
            let addr = listener.local_addr().unwrap();
            let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
            let serving = tokio::spawn(server.tcp(listener, async move { stopped.await.unwrap() }));
            let mut peers = Vec::new();
            for request in [
                "GET /ok HTTP/1.1\r\nHost: a\r\n\r\n",
                "GET /wait HTTP/1.1\r\nHost: a\r\n\r\n",
                "GET /up HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: demo\r\n\r\n",
            ] {
                let mut peer = tokio::net::TcpStream::dial(addr).await.unwrap();
                peer.write_all(request.as_bytes()).await.unwrap();
                if peers.is_empty() {
                    let mut status = [0; 12];
                    peer.read_exact(&mut status).await.unwrap();
                    assert_eq!(&status, b"HTTP/1.1 200");
                } else {
                    running.recv().await.unwrap();
                }
                peers.push(peer);
            }
            if dropped {
                serving.abort();
                assert!(serving.await.unwrap_err().is_cancelled());
            } else {
                stop.send(()).unwrap();
                serving.await.unwrap().unwrap();
            }
        });
        // It drops the tasks that nobody has waited for.
        drop(rt);
        let (failed, end) = split(events);
        let expected: &[End] = if dropped {
            &[End::Forced]
        } else {
            &[End::Stopping, End::Forced, End::Drained]
        };
        assert_eq!(end, expected);
        let failed = failures(failed);
        assert_eq!(failed.len(), 2, "{failed:?}");
        let reason = if dropped {
            Cancelled::Forced
        } else {
            Cancelled::DrainExpired
        };
        for phase in [Phase::Handler, Phase::Upgrade] {
            let (_, cause, error) = failed.iter().find(|(at, ..)| *at == phase).unwrap();
            assert_eq!(*cause, FailureCause::Cancelled(reason));
            assert_eq!(error.kind(), ErrorKind::ConnectionAborted);
        }
    }
}

#[test]
fn a_refused_handoff_says_why() {
    use straumr_server::HandoffRefused;
    const FIELDS: &str = "Host: a:1\r\nConnection: upgrade\r\nUpgrade: demo";
    for &driver in crate::drivers::WebListener::ALL {
        let tokio = driver == crate::drivers::WebListener::TokioServer;
        for (request, reason) in [
            (
                "CONNECT a:1 HTTP/1.1\r\nHost: a:1\r\n\r\n".to_owned(),
                HandoffRefused::Missing,
            ),
            (
                format!("GET /other HTTP/1.1\r\n{FIELDS}\r\n\r\n"),
                HandoffRefused::WrongDriver,
            ),
            (
                format!("POST /unread HTTP/1.1\r\n{FIELDS}\r\nContent-Length: 1\r\n\r\nx"),
                HandoffRefused::UnreadBody,
            ),
        ] {
            let mut app = App::default();
            // No route has a `CONNECT`.
            app.routes.layer(|req, next| async {
                if req.head().method() == Method::CONNECT {
                    return ok().into();
                }
                next.run(req).await
            });
            let demo = || Response::switching_protocols("demo");
            app.routes.add(
                Method::GET,
                "/other",
                BodyLimit(0),
                straumr_server::web::Handler::future(move |_| async move {
                    if tokio {
                        Reply::takeover(demo(), |_| panic!("wrong driver"))
                    } else {
                        Reply::takeover_tokio(demo(), |_| async { panic!("wrong driver") })
                    }
                }),
            );
            app.routes.add(
                Method::POST,
                "/unread",
                BodyLimit(1),
                straumr_server::web::Handler::future(move |_| async move {
                    if tokio {
                        Reply::takeover_tokio(demo(), |_| async { panic!("unread body") })
                    } else {
                        Reply::takeover(demo(), |_| panic!("unread body"))
                    }
                }),
            );
            let (out, events) = serve(
                tokio,
                app,
                |_| {},
                |addr| ask(addr, request.as_bytes(), true),
            );
            assert!(out.starts_with("HTTP/1.1 500 "), "{reason:?}: {out}");
            let failed = failures(events);
            let (phase, cause, error) = &failed[0];
            assert_eq!(
                (*phase, *cause),
                (Phase::Response, FailureCause::Application)
            );
            let said = error.get_ref().and_then(|e| e.downcast_ref());
            assert_eq!(said, Some(&reason), "tokio={tokio}: {error:?}");
        }
    }
}

/// A head that cannot be sent at all is refused for that, whoever there is to
/// take the connection over.
#[test]
fn a_bad_head_is_refused_before_its_handoff() {
    use straumr_server::UsageError;
    for &driver in crate::drivers::WebListener::ALL {
        let tokio = driver == crate::drivers::WebListener::TokioServer;
        for (request, expected) in [
            (
                "CONNECT a:1 HTTP/1.1\r\nHost: a:1\r\n\r\n",
                Some(UsageError::BodyNotAllowed),
            ),
            (
                "GET /other HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\n",
                Some(UsageError::UpgradeNotOffered),
            ),
            // The state that is wrong is the one of a request without an offer.
            ("GET /other HTTP/1.1\r\nHost: a\r\n\r\n", None),
        ] {
            let mut app = App::default();
            app.routes.layer(|req, next| async {
                if req.head().method() == Method::CONNECT {
                    return Response::text(FinalStatus::OK, "no tunnel").into();
                }
                next.run(req).await
            });
            let demo = || Response::switching_protocols("demo");
            app.routes.add(
                Method::GET,
                "/other",
                BodyLimit(0),
                straumr_server::web::Handler::future(move |_| async move {
                    if tokio {
                        Reply::takeover(demo(), |_| panic!("wrong driver"))
                    } else {
                        Reply::takeover_tokio(demo(), |_| async { panic!("wrong driver") })
                    }
                }),
            );
            let (out, events) = serve(
                tokio,
                app,
                |_| {},
                |addr| ask(addr, request.as_bytes(), true),
            );
            assert!(out.starts_with("HTTP/1.1 500 "), "{request}: {out}");
            let failed = failures(events);
            let (phase, cause, error) = &failed[0];
            assert_eq!(
                (*phase, *cause),
                (Phase::Response, FailureCause::Application)
            );
            let said: Option<&UsageError> = error.get_ref().and_then(|e| e.downcast_ref());
            match expected {
                Some(_) => assert_eq!(said, expected.as_ref(), "tokio={tokio}: {error:?}"),
                None => assert!(
                    matches!(said, Some(UsageError::InvalidState(_))),
                    "tokio={tokio}: {error:?}"
                ),
            }
        }
    }
}

/// Also one that drains already. It has not drained then, and does not say so.
#[test]
fn a_tokio_server_that_is_dropped_says_that_it_ends() {
    for draining in [false, true] {
        let (entered, mut running) = tokio::sync::mpsc::unbounded_channel();
        let mut app = App::default();
        app.routes.add(
            Method::GET,
            "/",
            BodyLimit(0),
            straumr_server::web::Handler::future(move |_| {
                entered.send(()).unwrap();
                std::future::pending::<Response>()
            }),
        );
        let (tx, events) = mpsc::sync_channel(8);
        let mut server = runtime::Server::new(app).with_events(tx);
        server.admission.drain_timeout = Timeout::After(BEYOND);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let first = rt.block_on(async {
            let listener = tokio::net::TcpListener::loopback();
            let mut peer = connect(listener.local_addr().unwrap());
            let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
            let stopped = async move { stopped.await.unwrap() };
            let serving = tokio::spawn(server.tcp(listener, stopped));
            peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
                .unwrap();
            running.recv().await.unwrap();
            let mut first = Vec::new();
            if draining {
                stop.send(()).unwrap();
                straumr_test_wait::eventually_async("word of the stop", async || {
                    first.extend(events.try_iter());
                    matches!(first.last(), Some(ListenerEvent::Stopping { .. }))
                })
                .await;
            }
            serving.abort();
            assert!(serving.await.unwrap_err().is_cancelled());
            first
        });
        drop(rt);
        let (rest, end) = split(first.into_iter().chain(events));
        let expected: &[End] = if draining {
            &[End::Stopping, End::Forced]
        } else {
            &[End::Forced]
        };
        assert_eq!(end, expected);
        assert_eq!(failures(rest).len(), 1);
    }
}

/// How far an upload has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mark {
    /// The request is there.
    Begun,
    /// The async handler has polled the body and still needs it.
    Pending,
    /// The server waits for more of the body, or is about to panic over it.
    Reads,
    /// It waits for the peer to take the interim response.
    Writes,
    /// The handler is where the test wants it.
    Handler,
}
/// Told by the stream and the handlers of one connection.
#[derive(Clone)]
struct Marks {
    seen: tokio::sync::mpsc::UnboundedSender<Mark>,
    begun: Arc<AtomicBool>,
    /// For a handler that goes on once the server waits for the body.
    reads: Arc<tokio::sync::Notify>,
}
impl Marks {
    fn new() -> (Self, tokio::sync::mpsc::UnboundedReceiver<Mark>) {
        let (seen, marks) = tokio::sync::mpsc::unbounded_channel();
        let marker = Self {
            seen,
            begun: Arc::default(),
            reads: Arc::default(),
        };
        (marker, marks)
    }
    fn mark(&self, mark: Mark) {
        // The test may have seen enough.
        let _enough = self.seen.send(mark);
        match mark {
            Mark::Begun => self.begun.store(true, Ordering::Relaxed),
            Mark::Reads => self.reads.notify_one(),
            Mark::Pending | Mark::Writes | Mark::Handler => {}
        }
    }
}

/// What the stream of a [`Marked`] does once the request is there.
#[derive(Clone, Copy, Debug)]
enum Fault {
    None,
    /// No write of it is ever done.
    Write,
    /// A read panics.
    Read,
}
struct Marked {
    socket: tokio::net::TcpStream,
    fault: Fault,
    marks: Marks,
}
impl tokio::io::AsyncRead for Marked {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let begun = self.marks.begun.load(Ordering::Relaxed);
        if begun && matches!(self.fault, Fault::Read) {
            self.marks.mark(Mark::Reads);
            panic!("test transport panic");
        }
        let read = Pin::new(&mut self.socket).poll_read(cx, buf);
        if begun && read.is_pending() {
            self.marks.mark(Mark::Reads);
        }
        read
    }
}
impl tokio::io::AsyncWrite for Marked {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if matches!(self.fault, Fault::Write) {
            self.marks.mark(Mark::Writes);
            return Poll::Pending;
        }
        Pin::new(&mut self.socket).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

/// Handlers that never get the 9 bytes they are promised.
fn waiting(marks: &Marks) -> App {
    use futures_lite::{AsyncReadExt, future};
    let mut app = App::default();
    let begun = marks.clone();
    app.routes.layer(move |req, next| {
        begun.mark(Mark::Begun);
        next.run(req)
    });
    let own = marks.clone();
    app.routes.add(
        Method::POST,
        "/async",
        BodyLimit(9),
        straumr_server::web::Handler::future(move |req| {
            let own = own.clone();
            async move {
                let mut read = std::pin::pin!(req.body().collect(BodyLimit(9)));
                assert!(future::poll_once(read.as_mut()).await.is_none());
                own.mark(Mark::Pending);
                read.await.map(|_| ok())
            }
        }),
    );
    app.routes.add(
        Method::POST,
        "/sync",
        BodyLimit(9),
        straumr_server::web::Handler::blocking(|req| {
            req.body().blocking().collect(BodyLimit(9)).map(|_| ok())
        }),
    );
    // It has got what it asked for, and asks for no more.
    let own = marks.clone();
    app.routes.add(
        Method::POST,
        "/work",
        BodyLimit(9),
        straumr_server::web::Handler::future(move |mut req| {
            let own = own.clone();
            async move {
                req.reader().read_exact(&mut [0; 4]).await.unwrap();
                own.mark(Mark::Handler);
                future::pending::<Response>().await
            }
        }),
    );
    // It lets go of the body while the server waits for what it asked for.
    let own = marks.clone();
    app.routes.add(
        Method::POST,
        "/drop",
        BodyLimit(9),
        straumr_server::web::Handler::future(move |mut req| {
            let own = own.clone();
            async move {
                assert!(
                    future::poll_once(req.reader().read(&mut [0; 9]))
                        .await
                        .is_none()
                );
                own.reads.notified().await;
                drop(req);
                own.mark(Mark::Handler);
                future::pending::<Response>().await
            }
        }),
    );
    let own = marks.clone();
    app.routes.add(
        Method::POST,
        "/panic",
        BodyLimit(9),
        straumr_server::web::Handler::future(move |req| {
            let own = own.clone();
            async move {
                let read = async {
                    drop(req.body().collect(BodyLimit(9)).await);
                    ok()
                };
                let panics = async {
                    own.reads.notified().await;
                    own.mark(Mark::Handler);
                    panic!("test handler panic")
                };
                future::or(read, panics).await
            }
        }),
    );
    app
}

/// Both servers name the wait that the drain time has cut off, and a Tokio
/// server that is dropped does as well.
#[test]
fn an_upload_that_is_cut_off_names_what_was_waited_for() {
    const EXPECT: &str = "Expect: 100-continue\r\n";
    let head = |path: &str, field: &str| {
        format!("POST {path} HTTP/1.1\r\nHost: a\r\n{field}Content-Length: 9\r\n\r\n")
    };
    // With a part of the body, that is sent once the server waits for it.
    let cases = [
        ("/async", "", "", Fault::None, Mark::Reads, Phase::Body),
        ("/async", EXPECT, "", Fault::None, Mark::Reads, Phase::Body),
        (
            "/async",
            EXPECT,
            "",
            Fault::Write,
            Mark::Writes,
            Phase::Continue,
        ),
        ("/sync", "", "", Fault::None, Mark::Reads, Phase::Body),
        (
            "/work",
            "",
            "abcd",
            Fault::None,
            Mark::Handler,
            Phase::Handler,
        ),
        ("/drop", "", "", Fault::None, Mark::Handler, Phase::Handler),
        ("/panic", "", "", Fault::None, Mark::Handler, Phase::Handler),
        ("/async", "", "", Fault::Read, Mark::Reads, Phase::Body),
    ];
    for (path, field, part, fault, last, expected) in cases {
        for dropped in [false, true] {
            let at = format!("{path} {field:?} {fault:?} dropped={dropped}");
            let (tx, events) = mpsc::sync_channel(8);
            let (marks, mut seen) = Marks::new();
            let mut server = runtime::Server::new(waiting(&marks)).with_events(tx);
            server.admission.drain_timeout = Timeout::After(SHORT);
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let listener = tokio::net::TcpListener::loopback();
                let mut peer = connect(listener.local_addr().unwrap());
                let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
                let accept = move |socket, opening: runtime::Opening| {
                    let marks = marks.clone();
                    async move {
                        Ok(opening.cleartext(Marked {
                            socket,
                            fault,
                            marks,
                        }))
                    }
                };
                let stopped = async move { stopped.await.unwrap() };
                let serving = tokio::spawn(server.tcp_with(listener, stopped, accept));
                let mut until = async |mark| {
                    let come = async { while seen.recv().await.unwrap() != mark {} };
                    let come = straumr_test_wait::woken_within(patience(), come).await;
                    come.unwrap_or_else(|_| panic!("{at}: no {mark:?}"));
                };
                peer.write_all(head(path, field).as_bytes()).unwrap();
                if !part.is_empty() {
                    until(Mark::Reads).await;
                    peer.write_all(part.as_bytes()).unwrap();
                }
                until(last).await;
                if dropped {
                    serving.abort();
                    assert!(serving.await.unwrap_err().is_cancelled());
                } else {
                    stop.send(()).unwrap();
                    serving.await.unwrap().unwrap();
                }
            });
            drop(rt);
            let (mut events, end) = split(events);
            assert_eq!(events.len(), 1, "{at}: {events:?}");
            let last = if dropped { End::Forced } else { End::Drained };
            assert_eq!(end.last(), Some(&last), "{at}");
            if let ListenerEvent::Panicked { phase, .. } = events[0] {
                assert!(path == "/panic" || matches!(fault, Fault::Read), "{at}");
                assert_eq!(phase, expected, "{at}");
                continue;
            }
            assert!(path != "/panic" && !matches!(fault, Fault::Read), "{at}");
            let (phase, cause, _) = failures(std::mem::take(&mut events)).remove(0);
            let reason = if dropped {
                Cancelled::Forced
            } else {
                Cancelled::DrainExpired
            };
            let expected = (expected, FailureCause::Cancelled(reason));
            assert_eq!((phase, cause), expected, "{at}");
        }
    }
    for path in ["/async", "/sync"] {
        let (tx, events) = mpsc::sync_channel(8);
        let (marks, mut seen) = Marks::new();
        let listener = TcpListener::loopback();
        let mut peer = connect(listener.local_addr().unwrap());
        let mut server = web::blocking::Server::new(waiting(&marks))
            .tcp(listener)
            .with_events(tx);
        server.admission.drain_timeout = Timeout::After(SHORT);
        let stop = server.shutdown_handle();
        let serving = thread::spawn(move || server.serve().unwrap());
        peer.write_all(head(path, "").as_bytes()).unwrap();
        // The blocking read runs inline. For the async one, let the handler
        // issue its demand. Its worker need not have started yet.
        assert_eq!(seen.blocking_recv(), Some(Mark::Begun));
        if path == "/async" {
            assert_eq!(seen.blocking_recv(), Some(Mark::Pending));
        }
        stop.shutdown();
        straumr_test_wait::joined("server", patience(), serving);
        let failed = failures(without_the_end(events));
        assert_eq!(failed.len(), 1, "{path}: {failed:?}");
        assert_eq!(failed[0].0, Phase::Body, "{path}");
        let expected = FailureCause::Cancelled(Cancelled::DrainExpired);
        assert_eq!(failed[0].1, expected, "{path}");
    }
}

/// How a blocking server comes to cut off what is left.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Cut {
    /// The drain time ends, and an abort comes after that.
    Expired,
    /// An abort comes while it drains.
    Aborted,
    /// The listener panics.
    Unwound,
}

/// The connection does not look before all that is over, so it cannot find the
/// end of the drain time by itself.
#[test]
fn a_blocking_server_says_why_it_has_cut_off_what_is_left() {
    std::thread_local! {
        static LISTENS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    static PANIC: AtomicBool = AtomicBool::new(false);
    let clock = HandClock::asked(|_| {
        if LISTENS.get() && PANIC.swap(false, Ordering::SeqCst) {
            panic!("test clock panic");
        }
    });
    for (cut, web) in [Cut::Expired, Cut::Aborted, Cut::Unwound]
        .into_iter()
        .flat_map(|cut| [(cut, false), (cut, true)])
    {
        let at = format!("{cut:?} web={web}");
        let (entered, running) = mpsc::channel();
        let (release, held) = mpsc::channel::<()>();
        let held = Arc::new(Mutex::new(held));
        let (tx, events) = mpsc::sync_channel(8);
        let listener = TcpListener::loopback();
        let mut peer = connect(listener.local_addr().unwrap());
        let drain = if cut == Cut::Expired { SHORT } else { BEYOND };
        let hold = move || {
            entered.send(()).unwrap();
            held.lock().unwrap().recv_timeout(patience()).unwrap();
        };
        let (stop, serving) = if web {
            let mut app = App::default();
            app.routes.add(
                Method::GET,
                "/",
                BodyLimit(0),
                straumr_server::web::Handler::blocking(move |_| {
                    let hold = hold.clone();
                    Reply::takeover(Response::switching_protocols("demo"), move |mut up| {
                        hold();
                        up.stream.read(&mut [0; 8]).map(drop)
                    })
                }),
            );
            let mut server = web::blocking::Server::new(app)
                .tcp(listener)
                .with_events(tx);
            server.admission.drain_timeout = Timeout::After(drain);
            server.config.transport.clocks.monotonic = Some(clock.handle());
            let stop = server.shutdown_handle();
            let serving = thread::spawn(move || {
                LISTENS.set(true);
                server.serve().unwrap()
            });
            (stop, serving)
        } else {
            let mut config = blocking::Config::default();
            config.admission.drain_timeout = Timeout::After(drain);
            config.transport.clocks.monotonic = Some(clock.handle());
            let server = blocking::Server::from_listener(listener, config).unwrap();
            let server = server.with_events(tx);
            let stop = server.shutdown_handle();
            let serving = thread::spawn(move || {
                LISTENS.set(true);
                let served = server.serve_with_context(
                    straumr_server::blocking::Monitoring::Off,
                    move |_, _| {
                        let hold = hold.clone();
                        Decision::ReadBody(move |_, context: &blocking::Context<'_>| {
                            hold();
                            context.check().map(|()| ok())
                        })
                    },
                );
                served.unwrap()
            });
            (stop, serving)
        };
        peer.write_all(
            b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: demo\r\n\r\n",
        )
        .unwrap();
        running.recv_timeout(patience()).expect(&at);
        PANIC.store(cut == Cut::Unwound, Ordering::SeqCst);
        stop.shutdown();
        if cut != Cut::Unwound {
            eventually("the wait for what is left", || {
                clock.waiting(straumr_test_support::Wait::One(drain))
            });
            assert!(!serving.is_finished(), "{at}");
            if cut == Cut::Aborted {
                stop.abort();
            } else {
                clock.advance(drain);
            }
        }
        match straumr_test_wait::end_of(serving, patience()).expect("server did not end") {
            Ok(left) => assert!(
                left.survivors() == 1 && cut != Cut::Unwound,
                "{at}: {left:?}"
            ),
            Err(panic) => {
                let said = panic.downcast_ref::<&str>();
                assert_eq!(said, Some(&"test clock panic"), "{at}");
            }
        }
        if cut == Cut::Expired {
            stop.abort();
        }
        release.send(()).unwrap();
        // The connection has the channel until it has ended as well.
        let (failed, end) = split(events);
        let expected: &[End] = if cut == Cut::Unwound {
            &[End::Stopping, End::Forced]
        } else {
            &[End::Stopping, End::Forced, End::Drained]
        };
        assert_eq!(end, expected, "{at}");
        let failed = failures(failed);
        assert_eq!(failed.len(), 1, "{at}: {failed:?}");
        let reason = if cut == Cut::Expired {
            Cancelled::DrainExpired
        } else {
            Cancelled::Forced
        };
        assert_eq!(failed[0].1, FailureCause::Cancelled(reason), "{at}");
        assert_eq!(stop.wait(Timeout::After(patience())), 0, "{at}");
    }
}
