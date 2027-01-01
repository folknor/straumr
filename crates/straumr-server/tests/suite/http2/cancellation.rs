use super::*;

/// Add a `/hold` that reads four bytes of its body on a thread of its own, and
/// then waits for more. With the count of those that do, and what each was told
/// in the end, which the handler passes on as well.
fn hold(app: &mut App) -> (Arc<AtomicUsize>, mpsc::Receiver<BodyError>) {
    let (tx, told) = mpsc::channel();
    let begun = Arc::<AtomicUsize>::default();
    let count = Arc::clone(&begun);
    app.routes.add(
        Method::POST,
        "/hold",
        BodyLimit(100),
        straumr_server::web::Handler::blocking(move |req| {
            let mut body = req.body().blocking();
            body.read_exact(&mut [0; 4])?;
            count.fetch_add(1, Ordering::SeqCst);
            let error = body.read(&mut [0; 4]).unwrap_err();
            // It stays that way.
            let again = body.read(&mut [0; 4]).unwrap_err();
            assert_eq!(format!("{again:?}"), format!("{error:?}"));
            tx.send(BodyError::of(&error).unwrap().clone()).unwrap();
            Err::<Response, _>(error)
        }),
    );
    (begun, told)
}
fn holding() -> (App, Arc<AtomicUsize>, mpsc::Receiver<BodyError>) {
    let mut app = app();
    let (begun, told) = hold(&mut app);
    (app, begun, told)
}
fn socket_failure(error: &io::Error) -> bool {
    #[cfg(feature = "tls")]
    {
        use std::error::Error as _;
        // A reply writer may receive a shared copy of the TLS stream error.
        let original = error
            .source()
            .and_then(|e| e.downcast_ref::<io::Error>())
            .unwrap_or(error);
        if let Some(socket) = straumr_tls::transport_error(original) {
            return socket.raw_os_error().is_some();
        }
    }
    error.raw_os_error().is_some()
}

fn payload<E: std::error::Error + Copy + 'static>(error: &io::Error) -> Option<E> {
    error.get_ref()?.downcast_ref().copied()
}
/// What the reader of a body was told of the end of its connection.
fn lost(told: &mpsc::Receiver<BodyError>) -> straumr_base::Shared<io::Error> {
    match told
        .recv_timeout(patience())
        .expect("the reader still waits")
    {
        BodyError::Receive(straumr_server::ReceiveError::Io(error)) => error,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_cancelled_request_ends_alone() {
    everywhere(|at| {
        let (mut app, begun, dropped) = endless();
        let (held, told) = hold(&mut app);
        let server = start(at, app);
        let mut client = server.client();
        let call = client.post("/echo");
        client.send(call, b"one", false);
        for (n, code) in [ErrorCode::CANCEL, ErrorCode::INTERNAL_ERROR]
            .into_iter()
            .enumerate()
        {
            let gone = client.get("/forever");
            let hold = client.post("/hold");
            client.send(hold, b"part", false);
            reaches(&begun, n + 1);
            reaches(&held, n + 1);
            for stream in [gone, hold] {
                client.conn.reset(stream, code);
                client.flush().unwrap();
                let event = server.event();
                let ListenerEvent::Failure {
                    phase: Phase::Handler,
                    cause: FailureCause::Cancelled(cause),
                    error,
                    ..
                } = event
                else {
                    panic!("{event:?}");
                };
                assert_eq!(cause, Cancelled::PeerReset(code));
                assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
                assert_eq!(payload(&error), Some(ResetCause::Peer(code)));
            }
            reaches(&dropped, n + 1);
            assert_eq!(payload(&lost(&told)), Some(ResetCause::Peer(code)));
        }
        client.send(call, b"two", true);
        assert_eq!(client.wait(call).body, b"onetwo");
        assert!(client.on(call).trailers.is_some());
        // The same for a client that is gone altogether.
        client.get("/forever");
        reaches(&begun, 3);
        drop(client);
        reaches(&dropped, 3);
        let events = server.finish();
        let [
            (
                Phase::Handler,
                FailureCause::Cancelled(
                    Cancelled::InputEnded
                    | Cancelled::PeerDisconnected(_)
                    | Cancelled::PeerReset(_),
                ),
            ),
        ] = failures(&events)[..]
        else {
            panic!("{events:?}");
        };
    });
}

/// A client that does nothing wrong has cancelled more than the server puts up with.
/// It needs a new connection for the next request, and loses none by that.
#[test]
fn a_client_that_cancels_too_much_loses_no_other_request() {
    everywhere(|at| {
        for (burst, others) in [(3, true), (0, false)] {
            let (app, begun, _) = endless();
            let server = start_with(at, app, |setup| {
                let http2 = setup.config.http2.as_mut().unwrap();
                *http2 = http2.reset_budget(straumr_server::h2::conn::ResetBudget {
                    burst,
                    per_response: 4,
                });
            });
            let mut client = server.client();
            let call = others.then(|| {
                let call = client.post("/echo");
                client.send(call, b"one", false);
                call
            });
            let cancels = usize::try_from(burst).unwrap() + 1;
            for n in 0..cancels {
                let gone = client.get("/forever");
                reaches(&begun, n + 1);
                client.conn.reset(gone, ErrorCode::CANCEL);
                client.flush().unwrap();
            }
            // Under way before the client can know. It hears that nobody has seen it,
            // also if there never was a reply that the server would wait for.
            let late = client.get("/");
            let Some(ResetCause::GoAway { code, last_stream }) = client.wait(late).reset else {
                panic!("{:?}", client.on(late));
            };
            assert_eq!(code, ErrorCode::NO_ERROR);
            assert!(last_stream < Some(late));
            if let Some(call) = call {
                client.send(call, b"two", true);
                assert_eq!(client.wait(call).body, b"onetwo");
                assert!(client.on(call).trailers.is_some());
            }
            client.dismissed();
            let mut next = server.client();
            let get = next.get("/");
            assert_eq!(next.wait(get).status, 200);
            server.stop();
            next.dismissed();
            let told = failures(&server.finish());
            let spent = FailureCause::Http2(Http2Error::ResetsSpent);
            let of_them = told.iter().filter(|(_, cause)| *cause == spent);
            assert_eq!(of_them.count(), 1, "{told:?}");
            assert_eq!(told.len(), cancels + 1, "{told:?}");
        }
    });
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Ends {
    /// The client breaks a rule.
    Broken,
    Left,
    /// The client takes nothing.
    Slow,
    /// `connection_timeout`.
    Time,
    /// `drain_timeout`.
    Drain,
}
/// The time of a connection goes by `clock`, which the test moves once the server has got far
/// enough.
fn ending(end: Ends, clock: &Arc<HandClock>) -> impl Fn(&mut Setup) {
    let clock = clock.handle();
    move |setup| match end {
        Ends::Broken | Ends::Left => {}
        Ends::Slow => {
            setup.config.transport.write_timeout = straumr_base::time::Timeout::After(MOMENT);
        }
        Ends::Time => {
            setup.config.transport.connection_timeout = straumr_base::time::Timeout::After(MOMENT);
            setup.config.transport.clocks.monotonic = Some(clock.clone());
        }
        Ends::Drain => setup.expire_after(MOMENT),
    }
}

/// It gets the error that the listener reports, or a copy, and not that the
/// client has left if it has not.
#[test]
fn whoever_reads_a_body_hears_what_has_ended_the_connection() {
    everywhere(|at| {
        for (end, policy) in [
            (Ends::Broken, OnDisconnect::EndRequest),
            (Ends::Broken, OnDisconnect::Ignore),
            (Ends::Left, OnDisconnect::EndRequest),
            (Ends::Slow, OnDisconnect::EndRequest),
            (Ends::Slow, OnDisconnect::Ignore),
            (Ends::Time, OnDisconnect::EndRequest),
            (Ends::Drain, OnDisconnect::EndRequest),
        ] {
            let (app, begun, told) = holding();
            let clock = HandClock::new();
            let server = start_with(at, app, |setup| {
                ending(end, &clock)(setup);
                setup.config.on_disconnect = policy;
            });
            let wide = conn::Config::default()
                .try_stream_window(1 << 30)
                .unwrap()
                .try_connection_window(1 << 30)
                .unwrap();
            let mut client = slow_client(&server, wide);
            let hold = client.post("/hold");
            client.send(hold, b"part", false);
            reaches(&begun, 1);
            match end {
                // DATA on stream zero.
                Ends::Broken => {
                    let frame = [0, 0, 1, 0, 0, 0, 0, 0, 0, 9];
                    client.io.write_all(&frame).unwrap();
                    client.io.flush().unwrap();
                }
                Ends::Slow => {
                    for _ in 0..32 {
                        client.get("/large");
                    }
                }
                Ends::Drain => server.stop(),
                Ends::Time => clock.advance(MOMENT),
                Ends::Left => {}
            }
            let kept = (end != Ends::Left).then_some(client);
            let error = lost(&told);
            // Or the goodbye would fail as well.
            if let Some(mut client) = kept {
                let mut buf = vec![0; 1 << 16];
                while client.io.read(&mut buf).is_ok_and(|n| n > 0) {}
            }
            let events = server.finish();
            let causes = failures(&events);
            let [(_, cause)] = causes[..] else {
                panic!("{at:?} {end:?} {policy:?}: {events:?}");
            };
            let same = match end {
                Ends::Broken => {
                    payload(&error).is_some_and(|fault| cause == FailureCause::Http2(fault))
                }
                Ends::Slow => {
                    error.kind() == io::ErrorKind::TimedOut && cause == FailureCause::Timeout
                }
                Ends::Left | Ends::Time | Ends::Drain => {
                    let reason = payload::<Cancelled>(&error).unwrap();
                    let expected = match end {
                        Ends::Time => reason == Cancelled::ConnectionDeadline,
                        Ends::Drain => reason == Cancelled::DrainExpired,
                        _ => matches!(
                            reason,
                            Cancelled::InputEnded | Cancelled::PeerDisconnected(_)
                        ),
                    };
                    expected && cause == FailureCause::Cancelled(reason)
                }
            };
            assert!(same, "{at:?} {end:?} {policy:?}: {error:?} {events:?}");
        }
    });
}

/// With `OnDisconnect::Ignore` a handler has all that its client has sent, whether
/// it comes to read that before or after the stream has ended.
#[test]
fn a_whole_upload_outlives_its_stream() {
    const SIZE: usize = 200_000;
    // How many of those there is room for.
    const KEPT: usize = 5;
    everywhere(|at| {
        for (policy, breaks) in [
            (OnDisconnect::Ignore, false),
            (OnDisconnect::Ignore, true),
            (OnDisconnect::EndRequest, false),
        ] {
            let begun = Arc::<AtomicUsize>::default();
            let (tx, read) = mpsc::channel();
            let (go, gate) = tokio::sync::watch::channel(false);
            let mut app = app();
            let begins = Arc::clone(&begun);
            let gone = Arc::<AtomicUsize>::default();
            let ends = Arc::clone(&gone);
            app.routes.add(
                Method::POST,
                "/later",
                BodyLimit(1 << 20),
                straumr_server::web::Handler::future(move |req| {
                    let (tx, mut gate) = (tx.clone(), gate.clone());
                    begins.fetch_add(1, Ordering::SeqCst);
                    let guard = Guard(Arc::clone(&ends));
                    async move {
                        let _guard = guard;
                        gate.wait_for(|go| *go).await.unwrap();
                        let body = req.body().collect(BodyLimit(1 << 20)).await;
                        let same = body.as_ref().map(|body| *body == [7; SIZE]);
                        tx.send(same.map_err(Clone::clone)).unwrap();
                        body.map(|_| ok())
                    }
                }),
            );
            let server = start_with(at, app, |setup| setup.config.on_disconnect = policy);
            let mut client = server.client();
            let uploads = if breaks { KEPT } else { KEPT + 2 };
            let posts: Vec<_> = (1..=uploads)
                .map(|n| {
                    let post = client.post("/later");
                    client.send(post, &[7; SIZE], true);
                    // The server has all of it once it answers what follows.
                    let get = client.get("/");
                    assert_eq!(client.wait(get).status, 200);
                    reaches(&begun, n);
                    if !breaks {
                        client.conn.reset(post, ErrorCode::CANCEL);
                        client.flush().unwrap();
                        let [(Phase::Handler, FailureCause::Cancelled(_))] =
                            failures(&[server.event()])[..]
                        else {
                            panic!("{at:?}");
                        };
                    }
                    post
                })
                .collect();
            if breaks {
                // DATA on stream zero.
                let frame = [0, 0, 1, 0, 0, 0, 0, 0, 0, 9];
                client.io.write_all(&frame).unwrap();
                client.io.flush().unwrap();
                let [(_, FailureCause::Http2(_))] = failures(&[server.event()])[..] else {
                    panic!("{at:?}");
                };
                // Or the goodbye would fail as well.
                let mut buf = vec![0; 1 << 16];
                while client.io.read(&mut buf).is_ok_and(|n| n > 0) {}
                client.io = Box::new(io::Cursor::new(Vec::new()));
            }
            if policy == OnDisconnect::EndRequest {
                // Before the gate opens, or the server stops, which would end them too.
                reaches(&gone, uploads);
            }
            go.send_replace(true);
            if policy == OnDisconnect::Ignore {
                let mut whole = 0;
                for _ in &posts {
                    match read.recv_timeout(patience()).unwrap() {
                        Ok(same) => {
                            assert!(same);
                            whole += 1;
                        }
                        Err(BodyError::Receive(straumr_server::ReceiveError::Io(error))) => {
                            let cause = payload(&error);
                            assert_eq!(cause, Some(ResetCause::Peer(ErrorCode::CANCEL)));
                        }
                        Err(other) => panic!("{other:?}"),
                    }
                }
                assert_eq!(whole, KEPT, "{at:?} {breaks}");
            }
            if !breaks {
                server.stop();
                client.dismissed();
            }
            // What the handlers make of that is not told again.
            let events = server.finish();
            assert!(events.is_empty(), "{at:?} {events:?}");
            // Nobody has read any more than that.
            assert!(read.try_recv().is_err());
        }
    });
}

/// It is the client that has been silent, whoever has stopped waiting for it.
#[test]
fn a_read_that_was_given_up_leaves_the_time_running() {
    everywhere(|at| {
        for http2 in [false, true] {
            let (tx, read) = mpsc::channel();
            let (go, gate) = tokio::sync::watch::channel(false);
            let begun = Arc::<AtomicUsize>::default();
            let count = Arc::clone(&begun);
            let mut app = App::default();
            app.routes.add(
                Method::POST,
                "/",
                BodyLimit(100),
                straumr_server::web::Handler::future(move |mut req| {
                    let (tx, mut gate) = (tx.clone(), gate.clone());
                    let count = Arc::clone(&count);
                    async move {
                        let mut buf = [0; 4];
                        let read = futures_lite::AsyncReadExt::read(req.reader(), &mut buf);
                        let first = futures_lite::future::poll_once(read).await;
                        assert!(first.is_none());
                        count.fetch_add(1, Ordering::SeqCst);
                        gate.wait_for(|go| *go).await.unwrap();
                        let read = futures_lite::AsyncReadExt::read(req.reader(), &mut buf);
                        let error = read.await.unwrap_err();
                        tx.send(BodyError::of(&error).unwrap().clone()).unwrap();
                        ok()
                    }
                }),
            );
            let server = start_with(at, app, |setup| {
                setup.config.upload_timeout = straumr_base::time::Timeout::After(MOMENT);
            });
            let kept: Box<dyn std::any::Any> = if http2 {
                let mut client = server.client();
                client.post("/");
                Box::new(client)
            } else {
                let mut stream = server.stream(&[b"http/1.1"]);
                stream
                    .write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\n")
                    .unwrap();
                stream.flush().unwrap();
                Box::new(stream)
            };
            reaches(&begun, 1);
            // Past the time for the upload, while nobody reads it.
            // real-time: nothing tells that the server has found that out.
            thread::sleep(MOMENT * 2);
            go.send_replace(true);
            let error = read.recv_timeout(patience()).unwrap();
            assert!(
                matches!(
                    error,
                    BodyError::Receive(straumr_server::ReceiveError::Timeout(
                        UploadLimit::Progress
                    ))
                ),
                "{at:?} {http2} {error:?}"
            );
            drop(kept);
            server.finish();
        }
    });
}

/// The same over HTTP/1.1, whose driver may be dropped as well. Keep
/// this control beside the HTTP/2 case so it uses exactly the same
/// dual-protocol listeners, body holders and deadlines.
#[test]
fn whoever_reads_a_body_over_http1_hears_that_the_time_is_up() {
    everywhere(|at| {
        for (end, reason, kind) in [
            (
                Ends::Time,
                Cancelled::ConnectionDeadline,
                io::ErrorKind::TimedOut,
            ),
            (
                Ends::Drain,
                Cancelled::DrainExpired,
                io::ErrorKind::ConnectionAborted,
            ),
        ] {
            let (app, begun, told) = holding();
            let clock = HandClock::new();
            let server = start_with(at, app, ending(end, &clock));
            let mut stream = server.stream(&[b"http/1.1"]);
            stream
                .write_all(b"POST /hold HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\npart")
                .unwrap();
            stream.flush().unwrap();
            reaches(&begun, 1);
            if end == Ends::Drain {
                server.stop();
            } else {
                clock.advance(MOMENT);
            }
            let error = lost(&told);
            assert_eq!(error.kind(), kind, "{at:?} {end:?} {error:?}");
            assert_eq!(payload(&error), Some(reason), "{at:?} {end:?} {error:?}");
            let events = server.finish();
            assert!(
                !events
                    .iter()
                    .any(|e| matches!(e, ListenerEvent::Panicked { .. })),
                "{at:?} {end:?} {events:?}"
            );
            let causes: Vec<_> = failures(&events).into_iter().map(|(_, c)| c).collect();
            assert_eq!(causes, [FailureCause::Cancelled(reason)], "{at:?} {end:?}");
        }
    });
}

/// Nobody has set a reason then.
#[test]
fn whoever_reads_a_body_hears_of_an_abort() {
    let forced = Some(Cancelled::Forced);
    let hold = |addr, begun: &AtomicUsize| {
        let socket = Box::new(Peer::loopback(addr));
        let mut client = Client::new(socket, conn::Config::default());
        let hold = client.post("/hold");
        client.send(hold, b"part", false);
        reaches(begun, 1);
        client
    };

    let (app, begun, told) = holding();
    let listener = TcpListener::loopback();
    let addr = listener.local_addr().unwrap();
    let mut server = blocking::Server::new(app).tcp(listener);
    server.config.http2.as_mut().unwrap().prior_knowledge = true;
    let stop = server.shutdown_handle();
    let serving = thread::spawn(move || server.serve().unwrap());
    let client = hold(addr, &begun);
    stop.abort();
    straumr_test_wait::joined("server", patience(), serving);
    assert_eq!(payload(&lost(&told)), forced);
    drop(client);

    let (app, begun, told) = holding();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let mut server = runtime::Server::new(app);
    server.config.http2.as_mut().unwrap().prior_knowledge = true;
    let listener = runtime.block_on(async { tokio::net::TcpListener::loopback() });
    let addr = listener.local_addr().unwrap();
    let serving = runtime.spawn(server.tcp(listener, std::future::pending()));
    let client = hold(addr, &begun);
    serving.abort();
    assert_eq!(payload(&lost(&told)), forced);
    drop(client);
}

/// A producer on a worker, or on the connection's own thread, gets the error that
/// has ended its connection or its stream, and not that the client has left if it
/// has not.
#[test]
fn whoever_writes_a_reply_hears_what_has_ended_it() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Way {
        /// Declared empty, so it runs ahead of the head.
        Empty,
        Written,
        /// Read and passed on by a layer.
        Layer,
    }
    everywhere(|at| {
        for (end, http2, way) in [Ends::Left, Ends::Slow, Ends::Time, Ends::Drain]
            .into_iter()
            .flat_map(|end| [(end, false), (end, true)])
            .flat_map(|(end, http2)| {
                [Way::Empty, Way::Written, Way::Layer].map(|way| (end, http2, way))
            })
        {
            // It writes nothing that a client could fail to take.
            if end == Ends::Slow && way == Way::Empty {
                continue;
            }
            let begun = Arc::<AtomicUsize>::default();
            let (tx, told) = mpsc::channel();
            let mut app = app();
            if way == Way::Layer {
                app.routes.layer(|req, next| async move {
                    match next.run(req).await.into_forwarded_reader() {
                        Ok(reader) => Reply::stream(FinalStatus::OK, None, reader),
                        Err(error) => error.into(),
                    }
                });
            }
            let begins = Arc::clone(&begun);
            app.routes.add(
                Method::GET,
                "/write",
                BodyLimit(0),
                straumr_server::web::Handler::future(move |_| {
                    let (tx, begins) = (tx.clone(), Arc::clone(&begins));
                    let length = (way == Way::Empty).then_some(0);
                    let reply = Reply::writer(FinalStatus::OK, length, move |out| {
                        begins.fetch_add(1, Ordering::SeqCst);
                        let block = vec![7; if end == Ends::Slow { 1 << 16 } else { 1 }];
                        let error = loop {
                            let wrote = if way == Way::Empty {
                                Ok(())
                            } else {
                                out.write_all(&block)
                            };
                            if let Err(error) = wrote.and_then(|()| out.flush()) {
                                break error;
                            }
                            if end != Ends::Slow {
                                // real-time: its pace, or the client would never see the end of it.
                                thread::sleep(Duration::from_millis(5));
                            }
                        };
                        tx.send(error).unwrap();
                        // Whatever it makes of that.
                        Err(io::Error::other("the producer's own"))
                    });
                    async { reply }
                }),
            );
            let clock = HandClock::new();
            let server = start_with(at, app, ending(end, &clock));
            let mut stream = None;
            let mut client = None;
            if http2 {
                client = Some(server.client_with(conn::Config::default().auto_release(false)));
                let client = client.as_mut().unwrap();
                let get = client.get("/write");
                reaches(&begun, 1);
                if end == Ends::Left {
                    client.conn.reset(get, ErrorCode::CANCEL);
                    client.flush().unwrap();
                }
            } else {
                let mut one = server.stream(&[b"http/1.1"]);
                one.write_all(b"GET /write HTTP/1.1\r\nHost: a\r\n\r\n")
                    .unwrap();
                one.flush().unwrap();
                reaches(&begun, 1);
                stream = (end != Ends::Left).then_some(one);
            }
            // On its own thread and ahead of the head it cannot find out.
            let blind = at.0 == Kind::WebServer && !http2 && way == Way::Empty && end == Ends::Left;
            if end == Ends::Drain || blind {
                server.stop();
            }
            if end == Ends::Time {
                clock.advance(MOMENT);
            }
            let at = format!("{at:?} {end:?} http2={http2} {way:?}");
            if blind {
                continue;
            }
            let error = told.recv_timeout(patience()).expect(&at);
            let reason = payload::<Cancelled>(&error);
            let same = match end {
                Ends::Time => reason == Some(Cancelled::ConnectionDeadline),
                Ends::Drain => reason == Some(Cancelled::DrainExpired),
                Ends::Slow => error.kind() == io::ErrorKind::TimedOut && reason.is_none(),
                Ends::Left if http2 => payload(&error) == Some(ResetCause::Peer(ErrorCode::CANCEL)),
                // By a look at the client, or by a write.
                _ => {
                    matches!(
                        reason,
                        Some(Cancelled::InputEnded | Cancelled::PeerDisconnected(_))
                    ) || socket_failure(&error)
                }
            };
            assert!(same, "{at}: {error:?}");
            drop((stream, client));
            let events = server.finish();
            let mut causes = failures(&events);
            // The client has gone without a goodbye.
            causes.retain(|(phase, _)| *phase != Phase::Head);
            let [(_, cause)] = causes[..] else {
                panic!("{at}: {events:?}");
            };
            let same = match end {
                Ends::Time | Ends::Drain => Some(cause) == reason.map(FailureCause::Cancelled),
                Ends::Slow => cause == FailureCause::Timeout,
                _ => matches!(
                    cause,
                    FailureCause::Transport
                        | FailureCause::Cancelled(
                            Cancelled::InputEnded
                                | Cancelled::PeerDisconnected(_)
                                | Cancelled::PeerReset(_)
                        )
                ),
            };
            assert!(same, "{at}: {events:?}");
        }
    });
}

/// Nobody has waited for longer than `silence`, and the rest of an HTTP/2
/// connection goes on.
#[test]
fn a_producer_that_was_silent_for_too_long_hears_that() {
    everywhere(|at| {
        for http2 in [false, true] {
            // There it has the thread of the connection, and may take its time.
            if at.0 == Kind::WebServer && !http2 {
                continue;
            }
            let clock = HandClock::new();
            let (tx, told) = mpsc::channel();
            let (flushed, taken) = mpsc::channel();
            let (cut_off, silent) = mpsc::channel::<()>();
            let silent = Arc::new(Mutex::new(silent));
            let mut app = app();
            app.routes.add(
                Method::GET,
                "/quiet",
                BodyLimit(0),
                straumr_server::web::Handler::future(move |_| {
                    let (tx, silent) = (tx.clone(), Arc::clone(&silent));
                    let flushed = flushed.clone();
                    let reply = Reply::writer(FinalStatus::OK, None, move |out| {
                        out.write_all(b"x")?;
                        out.flush()?;
                        flushed.send(()).unwrap();
                        // Until the client knows that nobody has waited for longer.
                        silent.lock().unwrap().recv_timeout(patience()).unwrap();
                        let error = out.write_all(b"y").and_then(|()| out.flush());
                        tx.send(error.unwrap_err()).unwrap();
                        Ok(())
                    });
                    async { reply }
                }),
            );
            let server = start_with(at, app, |setup| {
                setup.config.silence = straumr_base::time::Timeout::After(MOMENT);
                setup.config.transport.clocks.monotonic = Some(clock.handle());
            });
            let error = thread::scope(|scope| {
                scope.spawn(|| {
                    if http2 {
                        let mut client = server.client();
                        let get = client.get("/quiet");
                        assert!(client.wait(get).reset.is_some());
                    } else {
                        let mut stream = server.stream(&[b"http/1.1"]);
                        stream
                            .write_all(b"GET /quiet HTTP/1.1\r\nHost: a\r\n\r\n")
                            .unwrap();
                        stream.flush().unwrap();
                        let _end = stream.read_to_end(&mut Vec::new());
                    }
                    cut_off.send(()).unwrap();
                });
                taken.recv_timeout(patience()).unwrap();
                let mut error = None;
                eventually("the end of a silent reply", || {
                    // The wait for the first byte may still be there, so once is not always enough.
                    if clock.waiting(straumr_test_support::Wait::One(MOMENT)) {
                        clock.advance(MOMENT);
                    }
                    error = told.try_recv().ok();
                    error.is_some()
                });
                error.unwrap()
            });
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert!(error.get_ref().is_some(), "{at:?} {error:?}");
            let mut causes = failures(&server.finish());
            // The client has gone without a goodbye.
            causes.retain(|(phase, _)| *phase != Phase::Head);
            let silent = (Phase::Response, FailureCause::Application);
            assert_eq!(causes, [silent], "{at:?} {http2}");
        }
    });
}

/// The upload has failed before that, and is told of first.
#[test]
fn a_failed_upload_is_told_if_its_handler_does_not_come_back() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Fate {
        Panics,
        Dropped,
        /// It outlives its stream, and nobody waits for it.
        Goes,
        Time,
    }
    everywhere(|at| {
        for (fate, http2, late) in [Fate::Panics, Fate::Dropped, Fate::Goes, Fate::Time]
            .into_iter()
            .flat_map(|fate| [(fate, false), (fate, true)])
            .flat_map(|(fate, http2)| [(fate, http2, false), (fate, http2, true)])
        {
            if fate == Fate::Goes && !http2 {
                continue;
            }
            let clock = HandClock::new();
            let begun = Arc::<AtomicUsize>::default();
            let count = Arc::clone(&begun);
            let dropped = Arc::<AtomicUsize>::default();
            let drops = Arc::clone(&dropped);
            let mut app = app();
            let entered = Arc::<AtomicUsize>::default();
            let enters = Arc::clone(&entered);
            app.routes.add(
                Method::POST,
                "/lose",
                BodyLimit(4),
                straumr_server::web::Handler::future(move |req| {
                    let count = Arc::clone(&count);
                    let guard = Guard(Arc::clone(&drops));
                    enters.fetch_add(1, Ordering::SeqCst);
                    async move {
                        let _guard = guard;
                        assert!(req.body().collect(BodyLimit(4)).await.is_err());
                        count.fetch_add(1, Ordering::SeqCst);
                        assert!(fate != Fate::Panics, "on purpose");
                        std::future::pending::<Response>().await
                    }
                }),
            );
            let server = start_with(at, app, |setup| {
                if late {
                    setup.config.upload_timeout = straumr_base::time::Timeout::After(MOMENT);
                }
                if fate == Fate::Time {
                    setup.config.transport.connection_timeout =
                        straumr_base::time::Timeout::After(BEYOND);
                    setup.config.transport.clocks.monotonic = Some(clock.handle());
                }
                if fate == Fate::Goes {
                    setup.config.on_disconnect = OnDisconnect::Ignore;
                    setup.expire_after(MOMENT);
                }
            });
            // Until the upload has failed. The time for one that is late begins with it.
            let failed = || {
                reaches(&entered, 1);
                eventually("the end of the upload", || {
                    if late {
                        clock.advance(MOMENT / 4);
                    }
                    begun.load(Ordering::SeqCst) > 0
                });
            };
            let part: &[u8] = if late { b"par" } else { b"parts" };
            let mut kept: Option<Box<dyn std::any::Any>>;
            if http2 {
                let mut client = server.client();
                let post = client.post("/lose");
                client.send(post, part, false);
                failed();
                if matches!(fate, Fate::Dropped | Fate::Goes) {
                    client.conn.reset(post, ErrorCode::CANCEL);
                    client.flush().unwrap();
                }
                if fate == Fate::Panics {
                    // The handler reports its panic before the driver writes
                    // the reset. Closing then can fail that write.
                    let reset = client.wait(post).reset;
                    assert!(
                        matches!(reset, Some(ResetCause::Peer(ErrorCode::INTERNAL_ERROR))),
                        "{at:?} late={late}: {reset:?}"
                    );
                }
                kept = Some(Box::new(client));
            } else {
                let mut stream = server.stream(&[b"http/1.1"]);
                let head = "POST /lose HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n";
                stream.write_all(head.as_bytes()).unwrap();
                write!(stream, "{}\r\n", part.len()).unwrap();
                stream.write_all(part).unwrap();
                stream.flush().unwrap();
                failed();
                kept = (fate != Fate::Dropped).then(|| Box::new(stream) as _);
            }
            let at = format!("{at:?} {fate:?} http2={http2} late={late}");
            // Both are told at the end.
            if fate == Fate::Time {
                clock.advance(BEYOND);
            }
            let first = server.event();
            let cause = if late {
                FailureCause::Timeout
            } else {
                FailureCause::Limit
            };
            assert_eq!(failures(&[first]), [(Phase::Body, cause)], "{at}");
            let second = server.event();
            let left = matches!(
                second,
                ListenerEvent::Failure {
                    cause: FailureCause::Cancelled(
                        Cancelled::InputEnded
                            | Cancelled::PeerDisconnected(_)
                            | Cancelled::PeerReset(_)
                    ),
                    ..
                }
            );
            let same = match fate {
                Fate::Panics => matches!(second, ListenerEvent::Panicked { .. }),
                Fate::Dropped | Fate::Goes => left,
                Fate::Time => {
                    let over = FailureCause::Cancelled(Cancelled::ConnectionDeadline);
                    failures(std::slice::from_ref(&second)) == [(Phase::Connection, over)]
                }
            };
            assert!(same, "{at}: {second:?}");
            kept.take();
            if fate == Fate::Goes {
                assert_eq!(dropped.load(Ordering::SeqCst), 0, "{at}");
            }
            let mut events = failures(&server.finish());
            if fate == Fate::Goes {
                dropped_exactly(&dropped, 1);
            }
            // The client has gone without a goodbye.
            events.retain(|(phase, _)| *phase != Phase::Head);
            assert!(events.is_empty(), "{at}: {events:?}");
        }
    });
}

/// The client takes none of the reply, while the body is still read beside it.
#[test]
fn whoever_reads_a_body_hears_that_its_reply_was_given_up() {
    everywhere(|at| {
        let mut app = app();
        let (tx, told) = mpsc::channel();
        app.routes.add(
            Method::POST,
            "/both",
            BodyLimit(100),
            straumr_server::web::Handler::future(move |req| {
                let mut body = req.body().blocking();
                let reader = thread::spawn(move || {
                    let error = body.read(&mut [0; 4]).unwrap_err();
                    BodyError::of(&error).unwrap().clone()
                });
                tx.send(reader).unwrap();
                async { ok().body(vec![7; LARGE]) }
            }),
        );
        let server = start_with(at, app, |setup| {
            setup.config.transport.write_timeout = straumr_base::time::Timeout::After(MOMENT);
        });
        let config = conn::Config::default()
            .try_stream_window(100_000)
            .unwrap()
            .try_connection_window(300_000)
            .unwrap()
            .auto_release(false);
        let mut client = server.client_with(config);
        let both = client.post("/both");
        let cause = client.wait(both).reset.unwrap();
        assert!(matches!(cause, ResetCause::Peer(ErrorCode::CANCEL)));
        let reader = told.recv_timeout(patience()).unwrap();
        let error = straumr_test_wait::joined("body reader", patience(), reader);
        let BodyError::Receive(straumr_server::ReceiveError::Io(error)) = error else {
            panic!("{error:?}")
        };
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let get = client.get("/");
        assert_eq!(client.wait(get).status, 200);
        server.stop();
        client.dismissed();
        let causes = failures(&server.finish());
        let given_up = (Phase::Response, FailureCause::Timeout);
        assert_eq!(causes, [given_up], "{at:?}");
    });
}

/// The connection says why the body has failed. The handler that passes this on
/// has nothing to add.
#[test]
fn an_upload_that_is_cancelled_is_told_once() {
    everywhere(|at| {
        let (failed, app) = {
            let failed = Arc::new(AtomicUsize::new(0));
            let count = Arc::clone(&failed);
            let mut app = app();
            app.routes.add(
                Method::POST,
                "/pass",
                BodyLimit(100),
                straumr_server::web::Handler::future(move |req| {
                    let count = Arc::clone(&count);
                    async move {
                        let read = req.body().collect(BodyLimit(100)).await;
                        count.fetch_add(1, Ordering::SeqCst);
                        read.map(|_| ok())
                    }
                }),
            );
            (failed, app)
        };
        let server = start_with(at, app, |setup| {
            setup.config.on_disconnect = OnDisconnect::Ignore;
        });
        let mut client = server.client();
        let post = client.post("/pass");
        client.send(post, b"part", false);
        let get = client.get("/");
        client.wait(get);
        client.conn.reset(post, ErrorCode::CANCEL);
        client.flush().unwrap();
        reaches(&failed, 1);
        let get = client.get("/");
        client.wait(get);
        server.stop();
        client.dismissed();
        let events = server.finish();
        let [(_, FailureCause::Cancelled(Cancelled::PeerReset(ErrorCode::CANCEL)))] =
            failures(&events)[..]
        else {
            panic!("{at:?} {events:?}");
        };
    });
}
