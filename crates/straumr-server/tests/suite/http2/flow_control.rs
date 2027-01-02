use super::*;

/// What a client does not take is held up alone, for as long as the connection
/// has room for the rest.
#[test]
fn a_stream_that_is_not_read_holds_up_no_other() {
    everywhere(|at| {
        let clock = HandClock::new();
        let budget = MOMENT * 2;
        let server = start_with(at, app(), |setup| {
            setup.config.transport.clocks.monotonic = Some(clock.handle());
            setup.config.transport.write_timeout = straumr_base::time::Timeout::After(budget);
        });
        let mut client = server.client_with(
            conn::Config::default()
                .try_stream_window(100_000)
                .unwrap()
                .try_connection_window(300_000)
                .unwrap()
                .auto_release(false),
        );
        let stuck = client.get("/large");
        client.until(|client| client.on(stuck).body.len() == 100_000);
        for _ in 0..100 {
            let other = client.get("/");
            let n = client.wait(other).body.len();
            client.conn.release(other, n);
        }
        // It is given up in the end, and only that one.
        assert!(!client.on(stuck).over());
        clock.advance(budget);
        let cause = client.wait(stuck).reset.unwrap();
        assert!(matches!(cause, ResetCause::Peer(ErrorCode::CANCEL)));
        assert_eq!(client.on(stuck).body.len(), 100_000);
        assert_eq!(
            failures(&[server.event()]),
            [(Phase::Response, FailureCause::Timeout)]
        );
        let next = client.get("/");
        assert_eq!(client.wait(next).status, 200);
        server.stop();
        client.dismissed();
        let events = server.finish();
        assert!(events.is_empty(), "{events:?}");
    });
}

/// Keep both TCP buffers small so even the shorter run of replies leaves
/// the server waiting for room while the HTTP/2 windows are still open.
fn small_buffers(at: At, set: impl Fn(&mut Setup)) -> (Served, Box<dyn Stream>) {
    let server = start_with(at, app(), |setup| {
        setup.send_buffer = Some(1 << 16);
        set(setup);
    });
    let socket = Peer::connect_with_buffer(server.addr, 1 << 14, patience());
    let stream = server.stream_on(socket, &[b"h2", b"http/1.1"]);
    (server, stream)
}

/// It reads nothing at all, not even with its system.
#[test]
fn a_client_that_takes_nothing_is_cut_off() {
    everywhere(|at| {
        let (server, stream) = small_buffers(at, |setup| {
            setup.config.transport.write_timeout = straumr_base::time::Timeout::After(MOMENT);
        });
        let mut client = server.client_on(
            stream,
            conn::Config::default()
                .try_stream_window(1 << 30)
                .unwrap()
                .try_connection_window(1 << 30)
                .unwrap(),
        );
        for _ in 0..32 {
            client.get("/large");
        }
        assert_eq!(
            failures(&[server.event()]),
            [(Phase::Response, FailureCause::Timeout)]
        );
        let events = server.finish();
        assert!(events.is_empty(), "{events:?}");
    });
}

/// It takes some of it at a time, on the last of the buffers in between, while
/// it has something to say itself.
#[test]
fn a_slow_client_gets_all_of_it() {
    everywhere(|at| {
        let (server, stream) = small_buffers(at, |_| {});
        let config = conn::Config::default()
            .try_stream_window(1 << 30)
            .unwrap()
            .try_connection_window(1 << 30)
            .unwrap()
            .auto_release(true);
        let mut client = server.client_on(stream, config);
        let large: Vec<_> = (0..8).map(|_| client.get("/large")).collect();
        // The client takes nothing for a while.
        // real-time: the system runs out of room, and nothing tells when.
        thread::sleep(MOMENT);
        let post = client.post("/collect");
        client.send(post, &vec![0; 1 << 20], true);
        for stream in large {
            assert_eq!(client.wait(stream).body, vec![7; LARGE]);
        }
        assert_eq!(client.wait(post).body, (1 << 20).to_string().as_bytes());
        drop(client);
        server.finish();
    });
}

/// What the system still has of a reply is lost if the server closes its socket
/// and the client goes on talking, as it does with every window it opens.
fn read_slowly(client: &mut Client, streams: &[StreamId]) {
    for &stream in streams {
        while !client.on(stream).over() {
            let _probe = client.conn.ping();
            client.receive().unwrap();
            // real-time: how slowly it reads.
            thread::sleep(Duration::from_micros(200));
        }
        assert_eq!(client.on(stream).body, vec![7; LARGE]);
    }
}

#[test]
fn a_slow_client_gets_all_of_it_from_a_server_that_stops() {
    everywhere(|at| {
        for keep_alive in [true, false] {
            let server = start_with(at, app(), |setup| {
                setup.config.exchange.keep_alive = keep_alive;
            });
            let mut client = slow_client(&server, conn::Config::default());
            let mut large = vec![client.get("/large")];
            if keep_alive {
                large.extend((0..3).map(|_| client.get("/large")));
            }
            // A stop may refuse what the server has not read yet, so it has
            // to have answered every request first.
            client.until(|client| {
                !client.on(large[0]).body.is_empty()
                    && large.iter().all(|&stream| client.on(stream).status != 0)
            });
            server.stop();
            read_slowly(&mut client, &large);
            client.dismissed();
            let events = server.finish();
            assert!(events.is_empty(), "{at:?} {events:?}");
        }
    });
}

#[test]
fn a_slow_client_gets_all_of_it_before_it_makes_room() {
    everywhere(|at| {
        let server = start_with(at, app(), |setup| {
            setup.admission.max_connections = 1;
            setup.admission.admission_timeout = straumr_base::time::Timeout::After(BEYOND);
        });
        let mut old = slow_client(&server, conn::Config::default());
        let large = [old.get("/large")];
        old.until(|client| !client.on(large[0]).body.is_empty());
        let addr = server.addr;
        let next = thread::spawn(move || {
            let mut socket = Peer::loopback(addr);
            let _sent = socket.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
            let _end = socket.read_to_end(&mut Vec::new());
        });
        read_slowly(&mut old, &large);
        old.dismissed();
        straumr_test_wait::joined("next", patience(), next);
        server.finish();
    });
}

/// It asks for no more, and still wants what it has asked for.
#[test]
fn a_slow_client_that_says_goodbye_gets_all_of_it() {
    everywhere(|at| {
        let server = start(at, app());
        let mut client = slow_client(&server, conn::Config::default());
        let large = [client.get("/large"), client.get("/large")];
        client.until(|client| !client.on(large[0]).body.is_empty());
        client.conn.shutdown();
        client.flush().unwrap();
        read_slowly(&mut client, &large);
        client.until(|client| client.eof);
        let events = server.finish();
        assert!(events.is_empty(), "{at:?} {events:?}");
    });
}

/// With both windows exhausted no reply can progress. A stream timeout
/// applies only while the connection still has room.
#[test]
fn a_shared_window_stall_belongs_to_the_connection() {
    everywhere(|at| {
        let server = start_with(at, app(), |setup| {
            setup.config.transport.write_timeout = straumr_base::time::Timeout::After(MOMENT);
        });
        let mut client = server.client_with(
            conn::Config::default()
                .try_stream_window(65_535)
                .unwrap()
                .try_connection_window(65_535)
                .unwrap()
                .auto_release(false),
        );
        let stream = client.get("/large");
        client.until(|client| client.on(stream).body.len() == 65_535);
        // A write timeout cuts off the socket without a TLS close alert.
        while !client.eof && !client.on(stream).over() {
            if let Err(error) = client.receive() {
                assert!(at.1);
                assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
                break;
            }
        }
        assert!(!client.on(stream).over());
        assert_eq!(
            failures(&[server.event()]),
            [(Phase::Response, FailureCause::Timeout)]
        );
        assert!(server.finish().is_empty());
    });
}

/// The bytes of those that wait for a place are in the window that all requests
/// of the connection share, and the one that has the place needs that too.
#[test]
fn uploads_that_wait_for_a_place_leave_room_for_the_one_that_has_it() {
    use straumr_server::web::Concurrency;
    const WAITING: usize = 8;
    const UPLOAD: usize = 300 * 1024;
    everywhere(|at| {
        let limit = Concurrency::new(1).queue(WAITING, straumr_base::time::Timeout::Off);
        let (entered, seen) = mpsc::channel();
        let mut app = app();
        app.routes.add(
            Method::POST,
            "/one",
            BodyLimit(1 << 20),
            straumr_server::web::Handler::limited(&limit, move |req| {
                entered.send(()).unwrap();
                match req.body().blocking().collect(BodyLimit(1 << 20)) {
                    Ok(body) => Reply::from(ok().body(body.len().to_string().into_bytes())),
                    Err(error) => error.into(),
                }
            }),
        );
        let server = start(at, app);
        let mut client = server.client();
        let first = client.post("/one");
        seen.recv_timeout(patience()).unwrap();
        // The windows of the server are known by then.
        let get = client.get("/");
        client.wait(get);
        let waiting: Vec<_> = (0..WAITING).map(|_| client.post("/one")).collect();
        let body = vec![1; UPLOAD];
        let mut sent = BTreeMap::new();
        for stream in &waiting {
            let n = client
                .conn
                .send_data(*stream, straumr_http_core::h2::conn::DataOffer::More(&body))
                .map(straumr_http_core::h2::conn::SendProgress::accepted)
                .unwrap();
            client.flush().unwrap();
            sent.insert(stream.value(), n);
        }
        client.send(first, &body, true);
        let want = UPLOAD.to_string();
        assert_eq!(client.wait(first).body, want.as_bytes());
        // They get the places one after another, and each the rest of its own.
        let mut left = waiting.clone();
        while !left.is_empty() {
            left.retain(|stream| {
                let at = sent.get_mut(&stream.value()).unwrap();
                if *at < UPLOAD {
                    let rest = &body[*at..];
                    *at += client
                        .conn
                        .send_data(*stream, straumr_http_core::h2::conn::DataOffer::End(rest))
                        .map(straumr_http_core::h2::conn::SendProgress::accepted)
                        .unwrap();
                }
                !client.on(*stream).over()
            });
            client.flush().unwrap();
            if !left.is_empty() {
                client.receive().unwrap();
            }
        }
        for stream in waiting {
            assert_eq!(client.on(stream).body, want.as_bytes());
        }
        server.stop();
        client.dismissed();
        let events = server.finish();
        assert!(events.is_empty(), "{events:?}");
    });
}

/// All that they hold in memory is bounded by the limit: those that there is no
/// room for are refused at their heads, however many come together.
#[test]
fn uploads_beyond_the_queue_are_refused_before_they_are_sent() {
    use straumr_server::web::{Concurrency, NoPlace};
    const ROOM: usize = 1 + 2;
    everywhere(|at| {
        let limit = Concurrency::new(1).queue(ROOM - 1, straumr_base::time::Timeout::Off);
        let mut app = app();
        app.routes.add(
            Method::POST,
            "/",
            BodyLimit(1 << 20),
            straumr_server::web::Handler::collected_bytes(&limit, |_, body| {
                ok().body(body.len().to_string().into_bytes())
            }),
        );
        let server = start(at, app);
        let mut client = server.client();
        let mut uploads: Vec<_> = (0..ROOM).map(|_| client.post("/")).collect();
        for upload in &uploads {
            client.send(*upload, b"some", false);
        }
        // Their calls have begun once this one is answered.
        let get = client.get("/");
        client.wait(get);
        uploads.extend((ROOM..8).map(|_| client.post("/")));
        for upload in &uploads[ROOM..] {
            assert_eq!(client.wait(*upload).status, 503);
        }
        let mut turned_away = 8 - ROOM;
        for upload in &uploads[..ROOM] {
            assert!(!client.on(*upload).over());
            client.send(*upload, b" and more", true);
        }
        for upload in &uploads[..ROOM] {
            assert_eq!(client.wait(*upload).body, b"13");
        }
        // One that is given up leaves its room to others.
        let begun: Vec<_> = (0..ROOM).map(|_| client.post("/")).collect();
        let refused = client.post("/");
        assert_eq!(client.wait(refused).status, 503);
        turned_away += 1;
        client.conn.reset(begun[0], ErrorCode::CANCEL);
        client.flush().unwrap();
        let start = Instant::now();
        loop {
            let next = client.post("/");
            client.send(next, b"next", false);
            let get = client.get("/");
            client.wait(get);
            if !client.on(next).over() {
                client.send(next, b"", true);
                assert_eq!(client.wait(next).body, b"4");
                break;
            }
            turned_away += 1;
            assert!(start.elapsed() < patience(), "its room is not given back");
        }
        drop(client);
        // One for each stream, whatever else goes on beside it.
        let events = server.finish();
        let told = events.iter().filter(|event| {
            matches!(
                event,
                ListenerEvent::Refused {
                    refusal: Refusal::Place(NoPlace::Full),
                    ..
                }
            )
        });
        assert_eq!(told.count(), turned_away, "{events:?}");
    });
}
