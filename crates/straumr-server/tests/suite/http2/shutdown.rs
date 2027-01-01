use super::*;

/// A request already sent can arrive after drain starts. Hold the PING
/// acknowledgement behind it, as it would be on the wire in that race.
#[test]
fn a_stop_refuses_a_late_request_while_an_earlier_one_finishes() {
    everywhere(|at| {
        let server = start(at, app());
        let mut client = server.client();
        let call = client.post("/echo");
        client.send(call, b"before", false);
        client.until(|client| client.on(call).body.len() == 6);
        let parts = RequestParts {
            target: straumr_http_core::h2::conn::RequestTarget::origin(
                Method::GET,
                client.scheme,
                Authority::parse("localhost").unwrap(),
                OriginForm::parse("/large").unwrap(),
            )
            .unwrap(),
            fields: &[],
            marks: RequestMarks::default(),
        };
        let late = client
            .conn
            .send_request(&parts, straumr_http_core::h2::conn::AfterHeaders::End)
            .unwrap();
        client.got.insert(late.value(), Got::default());
        let head = client.conn.output().to_vec();
        client.conn.consume_output(head.len()).unwrap();
        server.stop();
        while client.goaway.is_none() {
            client.read_events().unwrap();
        }
        client.io.write_all(&head).unwrap();
        client.flush().unwrap();
        let got = client.wait(late);
        assert_eq!(got.status, 0);
        assert!(got.body.is_empty());
        assert!(matches!(
            got.reset,
            Some(ResetCause::Peer(ErrorCode::REFUSED_STREAM))
        ));
        client.send(call, b" after", true);
        assert_eq!(client.wait(call).body, b"before after");
        client.dismissed();
        assert!(server.finish().is_empty());
    });
}

#[test]
fn a_stop_lets_the_requests_finish_and_takes_no_more() {
    everywhere(|at| {
        let server = start(at, app());
        let mut idle = server.client();
        let first = idle.get("/");
        idle.wait(first);
        // Not a request yet, and a client that has asked for nothing.
        let mut fresh = server.client();
        fresh.flush().unwrap();
        fresh.until(|client| client.conn.settings_acked());
        let mut client = server.client();
        let call = client.post("/echo");
        client.send(call, b"before", false);
        client.until(|client| client.on(call).body.len() == 6);
        server.stop();
        idle.dismissed();
        fresh.dismissed();
        client.until(|client| client.goaway.is_some());
        assert!(!client.conn.can_open());
        client.send(call, b" after", true);
        let got = client.wait(call);
        assert_eq!(got.body, b"before after");
        assert!(got.trailers.is_some());
        client.dismissed();
        let events = server.finish();
        assert!(events.is_empty(), "{events:?}");
    });
}

#[test]
fn the_drain_time_and_that_of_the_connection_end_it_all() {
    everywhere(|at| {
        for stops in [true, false] {
            let (app, begun, dropped) = endless();
            let clock = HandClock::new();
            let server = start_with(at, app, |setup| {
                if stops {
                    setup.expire_after(MOMENT);
                } else {
                    setup.config.transport.connection_timeout =
                        straumr_base::time::Timeout::After(MOMENT);
                    setup.config.transport.clocks.monotonic = Some(clock.handle());
                }
            });
            let mut client = server.client();
            client.get("/forever");
            reaches(&begun, 1);
            if stops {
                server.stop();
            } else {
                clock.advance(MOMENT);
            }
            client.over();
            reaches(&dropped, 1);
            let events = server.finish();
            let reason = if stops {
                Cancelled::DrainExpired
            } else {
                Cancelled::ConnectionDeadline
            };
            let told: Vec<_> = failures(&events).into_iter().map(|(_, c)| c).collect();
            assert_eq!(told, [FailureCause::Cancelled(reason)], "{at:?} {events:?}");
        }
    });
}

/// The handler was done long before, and it is the reply that is cut off.
#[test]
fn a_reply_that_the_drain_time_cuts_off_is_told_as_one() {
    everywhere(|at| {
        let server = start_with(at, app(), |setup| {
            setup.expire_after(MOMENT);
        });
        let config = conn::Config::default()
            .try_stream_window(WINDOW)
            .unwrap()
            .auto_release(false);
        let mut client = server.client_with(config);
        let stuck = client.get("/large");
        client.until(|client| client.on(stuck).body.len() == WINDOW as usize);
        server.stop();
        client.over();
        let events = server.finish();
        let cut = FailureCause::Cancelled(Cancelled::DrainExpired);
        assert_eq!(failures(&events), [(Phase::Response, cut)], "{at:?}");
    });
}

#[test]
fn an_idle_connection_makes_room_and_says_so() {
    everywhere(|at| {
        let clock = HandClock::new();
        let server = start_with(at, app(), |setup| {
            setup.admission.max_connections = 1;
            setup.admission.admission_timeout = straumr_base::time::Timeout::After(BEYOND);
            setup.config.transport.clocks.monotonic = Some(clock.handle());
        });
        let mut old = server.client();
        let first = old.get("/");
        assert_eq!(old.wait(first).status, 200);
        let next = Peer::loopback(server.addr);
        old.dismissed();
        drop(old);
        let next = server.stream_on(next, &[b"h2", b"http/1.1"]);
        let mut new = server.client_on(next, conn::Config::default().auto_release(true));
        let second = new.get("/");
        assert_eq!(new.wait(second).status, 200);
        // One with a request does not.
        let call = new.post("/echo");
        new.send(call, b"a", false);
        new.until(|client| client.on(call).body.len() == 1);
        // The one that waited before did so at another moment.
        clock.advance(MOMENT);
        let next = Peer::loopback(server.addr);
        // For its own time alone, and not until the other one could go.
        eventually("the next one to wait", || {
            clock.waiting(straumr_test_support::Wait::One(BEYOND))
        });
        new.send(call, b"b", true);
        assert_eq!(new.wait(call).body, b"ab");
        new.dismissed();
        drop(new);
        let next = server.stream_on(next, &[b"h2", b"http/1.1"]);
        let mut last = server.client_on(next, conn::Config::default().auto_release(true));
        let third = last.get("/");
        assert_eq!(last.wait(third).status, 200);
        drop(last);
        server.finish();
    });
}

#[test]
fn a_quiet_client_is_dismissed_in_time() {
    everywhere(|at| {
        for asks in [false, true] {
            let clock = HandClock::new();
            let server = start_with(at, app(), |setup| {
                let timeouts = &mut setup.config.exchange.head_timeouts;
                timeouts.idle = Some(if asks {
                    straumr_base::time::Timeout::After(MOMENT)
                } else {
                    straumr_base::time::Timeout::After(BEYOND)
                });
                timeouts.head = if asks {
                    straumr_base::time::Timeout::After(BEYOND)
                } else {
                    straumr_base::time::Timeout::After(MOMENT)
                };
                setup.config.transport.clocks.monotonic = Some(clock.handle());
            });
            let mut client = server.client();
            client.flush().unwrap();
            // It speaks HTTP/2 by then, and has gone on to wait for a request.
            client.until(|client| client.conn.settings_acked());
            if asks {
                let first = client.get("/");
                client.wait(first);
                support::until_open(&server.stats, 1, 1);
            }
            eventually("the wait for a request", || {
                clock.waiting(straumr_test_support::Wait::One(MOMENT))
            });
            clock.advance(MOMENT);
            client.dismissed();
            // It was idle, which is nobody's failure.
            assert_eq!(failures(&server.finish()), [], "{at:?} {asks}");
        }
    });
}

/// How often the clock of [`a_connection_that_waits_does_nothing`] was asked.
static ASKED: AtomicUsize = AtomicUsize::new(0);

/// Whatever it waits for, it is left alone until that comes.
#[test]
fn a_connection_that_waits_does_nothing() {
    let clock = AskedClock::new(|| {
        ASKED.fetch_add(1, Ordering::Relaxed);
    });
    for at in [
        (Kind::Threads, false),
        (Kind::Threads, true),
        (Kind::Tokio, false),
        (Kind::Tokio, true),
    ] {
        let (app, begun, dropped) = endless();
        let server = start_with(at, app, |setup| {
            setup.config.transport.clocks.monotonic = Some(clock.handle());
            setup.config.on_disconnect = OnDisconnect::Ignore;
            setup.expire_after(MOMENT * 3);
        });
        let quiet = |what: &str| {
            // real-time: what it does while time passes and nothing happens is the question.
            thread::sleep(MOMENT / 3);
            let before = ASKED.load(Ordering::Relaxed);
            // real-time: as above.
            thread::sleep(MOMENT);
            let asked = ASKED.load(Ordering::Relaxed) - before;
            assert!(asked < 200, "{at:?} {what}: {asked}");
        };
        let config = conn::Config::default()
            .try_stream_window(WINDOW)
            .unwrap()
            .auto_release(false);
        let mut client = server.client_with(config);
        let first = client.get("/");
        client.wait(first);
        quiet("idle");
        client.get("/forever");
        reaches(&begun, 1);
        quiet("a handler");
        let stuck = client.get("/large");
        client.until(|client| client.on(stuck).body.len() == WINDOW as usize);
        quiet("a full window");
        let post = client.post("/collect");
        client.send(post, b"part", false);
        quiet("an upload");
        client.conn.reset(stuck, ErrorCode::CANCEL);
        client.send(post, b"", true);
        client.wait(post);
        drop(client);
        quiet("nobody there");
        assert_eq!(dropped.load(Ordering::SeqCst), 0);
        server.stop();
        quiet("a stop");
        server.finish();
        dropped_exactly(&dropped, 1);
    }
}

/// A stop finds it on its way out already, with a request that goes on.
#[test]
fn a_stop_leaves_a_connection_alone_that_takes_no_more() {
    static ASKED: AtomicUsize = AtomicUsize::new(0);
    let clock = AskedClock::new(|| {
        ASKED.fetch_add(1, Ordering::Relaxed);
    });
    for at in [(Kind::Threads, false), (Kind::Tokio, false)] {
        let (app, begun, dropped) = endless();
        let server = start_with(at, app, |setup| {
            setup.config.transport.clocks.monotonic = Some(clock.handle());
            setup.config.exchange.keep_alive = false;
            setup.expire_after(MOMENT * 4);
        });
        let mut client = server.client();
        client.get("/forever");
        reaches(&begun, 1);
        assert_eq!(dropped.load(Ordering::SeqCst), 0, "{at:?}");
        server.stop();
        // real-time: as in the test above.
        thread::sleep(MOMENT / 3);
        let before = ASKED.load(Ordering::Relaxed);
        // real-time: as above.
        thread::sleep(MOMENT);
        let asked = ASKED.load(Ordering::Relaxed) - before;
        assert!(asked < 200, "{at:?}: {asked}");
        server.finish();
        dropped_exactly(&dropped, 1);
    }
}

/// It is not kept until the work is done that the connection leaves behind, and
/// neither is the client.
#[test]
fn the_end_of_a_connection_waits_for_no_work() {
    everywhere(|at| {
        for breaks in [true, false] {
            let (app, begun, dropped) = endless();
            let server = start_with(at, app, |setup| {
                setup.config.on_disconnect = OnDisconnect::Ignore;
                setup.config.transport.write_timeout = straumr_base::time::Timeout::After(MOMENT);
                setup.expire_after(MOMENT);
            });
            // Only the socket holds anything up.
            let wide = conn::Config::default()
                .try_stream_window(1 << 30)
                .unwrap()
                .try_connection_window(1 << 30)
                .unwrap();
            let mut client = slow_client(&server, wide);
            client.get("/forever");
            reaches(&begun, 1);
            if breaks {
                // DATA on stream zero.
                client
                    .io
                    .write_all(&[0, 0, 1, 0, 0, 0, 0, 0, 0, 9])
                    .unwrap();
                client.io.flush().unwrap();
            } else {
                for _ in 0..32 {
                    client.get("/large");
                }
            }
            let told = failures(&[server.event()]);
            match told[..] {
                [(_, FailureCause::Http2(Http2Error::Connection(_)))] if breaks => {}
                [(_, FailureCause::Timeout)] if !breaks => {}
                _ => panic!("{at:?} {told:?}"),
            }
            let _rest = until_over(&mut *client.io);
            assert_eq!(dropped.load(Ordering::SeqCst), 0, "{at:?}");
            // Nor is it told again.
            let events = server.finish();
            dropped_exactly(&dropped, 1);
            assert!(events.is_empty(), "{at:?} {breaks} {events:?}");
        }
    });
}

/// Nothing is lost with a connection that waits for a request.
#[test]
fn an_abort_is_told_of_those_with_a_request_alone() {
    let (app, begun, _) = endless();
    let (tx, events) = mpsc::sync_channel(16);
    let mut server = blocking::Server::new(app).with_events(tx);
    server.config.http2.as_mut().unwrap().prior_knowledge = true;
    let server = Running::start(server);
    let connect = || Client::new(Box::new(server.connect()), conn::Config::default());
    let (mut idle, mut busy) = (connect(), connect());
    let first = idle.get("/");
    assert_eq!(idle.wait(first).status, 200);
    busy.get("/forever");
    reaches(&begun, 1);
    server.stop.abort();
    server.ended();
    let told = failures(&events.iter().collect::<Vec<_>>());
    let forced = FailureCause::Cancelled(Cancelled::Forced);
    assert_eq!(told, [(Phase::Handler, forced)]);
}

/// Neither a goodbye that takes too long is a failure, nor that a client has no other request.
#[test]
fn the_time_of_a_connection_hides_no_goodbye() {
    everywhere(|at| {
        for says_so in [true, false] {
            let clock = HandClock::new();
            let server = start_with(at, app(), |setup| {
                setup.config.exchange.head_timeouts.idle =
                    Some(straumr_base::time::Timeout::After(MOMENT / 3));
                setup.config.transport.linger_timeout = straumr_base::time::Timeout::After(BEYOND);
                setup.config.transport.connection_timeout =
                    straumr_base::time::Timeout::After(MOMENT * 3);
                setup.config.transport.clocks.monotonic = Some(clock.handle());
            });
            let mut client = server.client();
            let get = client.get("/");
            client.wait(get);
            support::until_open(&server.stats, 1, 1);
            if says_so {
                client.conn.shutdown();
                client.probed();
            }
            clock.advance(MOMENT / 3);
            if !says_so {
                client.probed();
            }
            // It does not answer the PING.
            clock.advance(MOMENT * 3);
            let _rest = until_over(&mut *client.io);
            let told = failures(&server.finish());
            assert_eq!(told, [], "{at:?}");
        }
    });
}

/// It ends like one whose idle time is up, on either version. One whose next head has begun has
/// failed.
#[test]
fn the_time_of_a_connection_is_up_while_nothing_is_asked() {
    const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    everywhere(|at| {
        for (http2, asked, begun) in [
            (false, false, false),
            (false, true, false),
            (false, true, true),
            (true, false, false),
            (true, true, false),
            (true, true, true),
        ] {
            // Nothing tells when such a client has shaken hands.
            if at.1 && !http2 && !asked {
                continue;
            }
            let clock = HandClock::new();
            let server = start_with(at, app(), |setup| {
                setup.config.exchange.head_timeouts = straumr_server::HeadTimeouts {
                    head: straumr_base::time::Timeout::Off,
                    idle: None,
                };
                setup.config.transport.connection_timeout =
                    straumr_base::time::Timeout::After(MOMENT);
                setup.config.transport.clocks.monotonic = Some(clock.handle());
            });
            let mut stream = if http2 {
                let mut client = server.client();
                client.flush().unwrap();
                client.until(|client| client.conn.settings_acked());
                if asked {
                    let first = client.get("/");
                    client.wait(first);
                }
                if begun {
                    support::until_open(&server.stats, 1, 1);
                    let next = client.head_without_end("/").0;
                    client.io.write_all(&next).unwrap();
                    client.io.flush().unwrap();
                }
                client.io
            } else {
                let mut stream = server.stream(&[b"http/1.1"]);
                if asked {
                    stream.write_all(GET).unwrap();
                    let mut got = Vec::new();
                    while !got.ends_with(b"localhost") {
                        let mut byte = [0];
                        stream.read_exact(&mut byte).unwrap();
                        got.push(byte[0]);
                    }
                }
                if begun {
                    support::until_open(&server.stats, 1, 1);
                    stream.write_all(b"GET / HT").unwrap();
                    stream.flush().unwrap();
                }
                stream
            };
            if asked {
                support::until_open(&server.stats, 1, u32::from(!begun));
            } else {
                eventually("the wait for a request", || {
                    clock.waiting(straumr_test_support::Wait::Each(MOMENT))
                });
            }
            clock.advance(MOMENT);
            let _rest = until_over(&mut *stream);
            server.emptied();
            let told = failures(&server.finish());
            let over = FailureCause::Cancelled(Cancelled::ConnectionDeadline);
            let expected = begun.then_some((Phase::Connection, over));
            assert_eq!(told, Vec::from_iter(expected), "{at:?} {http2} {asked}");
        }
    });
}

/// What the client did wrong is told, and that it does not leave after that is no second failure.
#[test]
fn a_connection_that_has_failed_does_not_fail_again_as_it_closes() {
    everywhere(|at| {
        let server = start_with(at, app(), |setup| {
            setup.config.transport.linger_timeout = straumr_base::time::Timeout::After(MOMENT);
        });
        let mut client = server.client();
        let get = client.get("/");
        client.wait(get);
        // DATA on stream zero.
        let wrong = [0, 0, 1, 0, 0, 0, 0, 0, 0, 9];
        client.io.write_all(&wrong).unwrap();
        client.io.flush().unwrap();
        let _rest = until_over(&mut *client.io);
        // The server waits for the client to go for so long, and gives up.
        server.emptied();
        let told = failures(&server.finish());
        let [(Phase::Head, FailureCause::Http2(Http2Error::Connection(_)))] = &told[..] else {
            panic!("{at:?} {told:?}");
        };
        drop(client);
    });
}

/// Nor does it hide what the client did wrong, which is told before the client has taken any
/// goodbye.
#[test]
fn the_time_of_a_connection_hides_no_broken_rule() {
    everywhere(|at| {
        let clock = HandClock::new();
        let server = start_with(at, app(), |setup| {
            setup.config.transport.write_timeout = straumr_base::time::Timeout::After(BEYOND);
            setup.config.transport.connection_timeout =
                straumr_base::time::Timeout::After(MOMENT * 3);
            setup.config.transport.clocks.monotonic = Some(clock.handle());
        });
        let wide = conn::Config::default()
            .try_stream_window(1 << 30)
            .unwrap()
            .try_connection_window(1 << 30)
            .unwrap();
        let mut client = slow_client(&server, wide);
        for _ in 0..32 {
            client.get("/large");
        }
        // DATA on stream zero, and it reads nothing.
        client
            .io
            .write_all(&[0, 0, 1, 0, 0, 0, 0, 0, 0, 9])
            .unwrap();
        client.io.flush().unwrap();
        let told = failures(&[server.event()]);
        let [(_, FailureCause::Http2(Http2Error::Connection(_)))] = told[..] else {
            panic!("{at:?} {told:?}");
        };
        clock.advance(MOMENT * 3);
        server.emptied();
        let more = server.finish();
        assert!(more.is_empty(), "{at:?} {more:?}");
    });
}

/// The time of the connection runs out over work that it has left behind. Its
/// driver is still told what has ended it.
#[test]
fn whoever_drives_a_stream_hears_why_it_ended() {
    let (app, begun, dropped) = endless();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut config = Config::default();
    let clock = HandClock::new();
    config.http2.as_mut().unwrap().prior_knowledge = true;
    config.transport.connection_timeout = straumr_base::time::Timeout::After(MOMENT * 2);
    config.transport.clocks.monotonic = Some(clock.handle());
    config.transport.linger_timeout = straumr_base::time::Timeout::After(Duration::ZERO);
    let listener = TcpListener::loopback();
    let addr = listener.local_addr().unwrap();
    let client = thread::spawn(move || {
        let socket = Box::new(Peer::loopback(addr));
        let mut client = Client::new(socket, conn::Config::default());
        client.get("/forever");
        reaches(&begun, 1);
        client
            .io
            .write_all(&[0, 0, 1, 0, 0, 0, 0, 0, 0, 9])
            .unwrap();
        client.over();
        // Only the work is left by now.
        clock.advance(MOMENT * 2);
        client.goaway
    });
    let (stream, _) = listener.accept().unwrap();
    stream.set_nonblocking(true).unwrap();
    let ended = runtime.block_on(async {
        let stream = tokio::net::TcpStream::from_std(stream).unwrap();
        let info = straumr_server::web::ContextInfo::default();
        let events = straumr_server::EventSink::default();
        runtime::serve_connection(
            runtime::Opening::new(config).cleartext(stream),
            &app,
            info,
            events.into(),
        )
        .await
    });
    let ended = ended.err().unwrap();
    assert_eq!(ended.phase, Phase::Handler);
    let FailureCause::Http2(Http2Error::Connection(error)) = ended.cause else {
        panic!("{ended:?}");
    };
    assert_eq!(error.code(), ErrorCode::PROTOCOL_ERROR);
    assert_eq!(
        straumr_test_support::joined("client", straumr_test_support::patience(), client),
        Some(ErrorCode::PROTOCOL_ERROR)
    );
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
}

/// It has said that it leaves, so it is not late with a request.
#[test]
fn a_client_that_says_goodbye_is_not_late() {
    everywhere(|at| {
        let clock = HandClock::new();
        let server = start_with(at, app(), |setup| {
            setup.config.exchange.head_timeouts.idle =
                Some(straumr_base::time::Timeout::After(MOMENT / 3));
            setup.config.transport.linger_timeout = straumr_base::time::Timeout::After(MOMENT);
            setup.config.transport.write_timeout = straumr_base::time::Timeout::After(MOMENT * 2);
            setup.config.transport.clocks.monotonic = Some(clock.handle());
        });
        let mut client = server.client();
        let get = client.get("/");
        client.wait(get);
        support::until_open(&server.stats, 1, 1);
        client.conn.shutdown();
        client.probed();
        // It does not answer the PING, and the server leaves without that. Its time for it may
        // begin a little later.
        eventually("the server to leave", || {
            clock.advance(MOMENT);
            server.stats.connections().open == 0
        });
        let mut buf = [0; 1024];
        while client.io.read(&mut buf).unwrap() > 0 {}
        let events = server.finish();
        assert!(events.is_empty(), "{at:?} {events:?}");
    });
}

/// A client that has had its reply and answers nothing is waited for at a stop until it has had
/// `linger_timeout` from then, and `write_timeout` from the end of the reply.
#[test]
fn a_stop_waits_only_so_long_for_a_client_that_does_not_answer() {
    everywhere(|at| {
        // The moments from the reply to the stop, and from there to the end. The server can keep a
        // timer that is too early for its end. That of a write, of the reply or of the goodbye,
        // is over by the stop here, or no earlier than the end.
        for (stops, linger, write, left) in [(2, 1, 5, 3), (5, 4, 4, 4)] {
            let clock = HandClock::new();
            let server = start_with(at, app(), |setup| {
                setup.config.exchange.head_timeouts.idle =
                    Some(straumr_base::time::Timeout::After(BEYOND));
                setup.config.transport.linger_timeout =
                    straumr_base::time::Timeout::After(MOMENT * linger);
                setup.config.transport.write_timeout =
                    straumr_base::time::Timeout::After(MOMENT * write);
                setup.config.transport.clocks.monotonic = Some(clock.handle());
            });
            let mut client = server.client();
            let get = client.get("/");
            client.wait(get);
            // Its idle time has begun by then.
            support::until_open(&server.stats, 1, 1);
            clock.advance(MOMENT * stops);
            server.stop();
            client.probed();
            eventually("the wait for the answer", || {
                clock.waiting(straumr_test_support::Wait::One(MOMENT * left))
            });
            clock.advance(MOMENT * left);
            let _rest = until_over(&mut *client.io);
            let events = server.finish();
            assert!(events.is_empty(), "{at:?} {events:?}");
        }
    });
}

/// Whoever waits for the server can take away what the handlers use.
#[test]
fn a_tokio_server_that_is_done_has_no_handler_left() {
    struct Slow(Arc<AtomicUsize>);
    impl Drop for Slow {
        fn drop(&mut self) {
            // real-time: a drop that takes its time, which the end of the server has to wait for.
            thread::sleep(MOMENT);
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let (begun, dropped): (Arc<AtomicUsize>, Arc<AtomicUsize>) = Default::default();
    let mut app = app();
    let counts = (Arc::clone(&begun), Arc::clone(&dropped));
    app.routes.add(
        Method::GET,
        "/slow",
        BodyLimit(0),
        straumr_server::web::Handler::future(move |_| {
            let slow = Slow(Arc::clone(&counts.1));
            counts.0.fetch_add(1, Ordering::SeqCst);
            async move {
                let _slow = slow;
                std::future::pending::<Response>().await
            }
        }),
    );
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(3)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let listener = tokio::net::TcpListener::loopback();
        let addr = listener.local_addr().unwrap();
        let mut server = runtime::Server::new(app);
        server.config.http2.as_mut().unwrap().prior_knowledge = true;
        server.admission.drain_timeout = straumr_base::time::Timeout::After(MOMENT);
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let serving = tokio::spawn(server.tcp(listener, async { drop(stopped.await) }));
        let client = tokio::task::spawn_blocking(move || {
            let mut client = Client::new(Box::new(Peer::loopback(addr)), conn::Config::default());
            client.get("/slow");
            client
        });
        let client = client.await.unwrap();
        tokio::task::spawn_blocking(move || reaches(&begun, 1))
            .await
            .unwrap();
        stop.send(()).unwrap();
        serving.await.unwrap().unwrap();
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        drop(client);
    });
}

/// A reset on the first quiet stream proves the server has seen EOF before
/// either of the other handlers is released.
#[test]
fn a_half_close_under_end_reply_leaves_each_handler_its_answer() {
    for kind in [Kind::Threads, Kind::Tokio] {
        let (release, gate) = tokio::sync::watch::channel(false);
        let mut app = App::default();
        for path in ["/early", "/late", "/answer"] {
            let gate = gate.clone();
            app.routes.add(
                Method::GET,
                path,
                BodyLimit(0),
                straumr_server::web::Handler::future(move |_| {
                    let mut gate = gate.clone();
                    async move {
                        if path != "/early" {
                            gate.wait_for(|open| *open).await.unwrap();
                        }
                        if path == "/answer" {
                            return Reply::from(Response::text(FinalStatus::OK, "done"));
                        }
                        let quiet = futures_lite::stream::pending::<io::Result<Vec<u8>>>();
                        Reply::chunks(FinalStatus::OK, None, quiet)
                    }
                }),
            );
        }
        let server = start_with((kind, false), app, |setup| {
            setup.config.on_disconnect = OnDisconnect::EndReply;
            setup.config.silence = straumr_base::time::Timeout::Off;
        });
        let socket = Peer::loopback(server.addr);
        let peer = Box::new(socket.try_clone().unwrap());
        let mut client = Client::new(peer, conn::Config::default());
        let early = client.get("/early");
        let late = client.get("/late");
        let answer = client.get("/answer");
        client.until(|client| client.on(early).status == 200);
        socket.shutdown(std::net::Shutdown::Write).unwrap();
        let reset = Some(ResetCause::Peer(ErrorCode::CANCEL));
        assert_eq!(client.wait(early).reset, reset);
        release.send_replace(true);
        assert_eq!(client.wait(answer).body, b"done");
        assert!(client.on(answer).ended);
        assert_eq!(client.wait(late).reset, reset);
        client.over();
        server.emptied();
        let failed = (
            Phase::Response,
            FailureCause::Cancelled(Cancelled::InputEnded),
        );
        assert_eq!(failures(&server.finish()), [failed, failed]);
    }
}
