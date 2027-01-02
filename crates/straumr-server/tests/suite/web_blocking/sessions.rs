use super::*;

fn session(up: Upgraded<Stream>, connection: Connection) -> io::Result<()> {
    let mut ws = WebSocket::from_upgraded(up.stream, &up.leftover, connection);
    loop {
        match ws.read() {
            Ok(message) if message.is_data() => ws.send(&message).map_err(io::Error::other)?,
            Ok(_) => {}
            Err(e) if e.is_timeout() && up.info.stop.stopping() => {
                ws.close(CloseCode::GOING_AWAY).map_err(io::Error::other)?;
                ws.finish().map_err(io::Error::other)?;
                return ws.get_mut().close();
            }
            Err(straumr_ws::Error::Closed) => return ws.get_mut().close(),
            Err(e) => return Err(io::Error::other(e)),
        }
    }
}
fn sockets() -> App {
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/ws",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(|req| {
            let (head, connection) = match AcceptPolicy::new()
                .with_endpoint(Endpoint::Known(Transport::Plain))
                .upgrade(&req.http1().unwrap(), req.info().connection.id)
            {
                Ok(upgrade) => upgrade.into_parts(),
                Err(refused) => return refused.response().into(),
            };
            Reply::takeover(head, move |up| session(up, connection))
        }),
    );
    app.routes.add(
        straumr_server::Method::GET,
        "/tokio",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(|_| {
            Reply::upgrade(Response::switching_protocols("websocket"), ())
        }),
    );
    app
}

#[test]
fn websocket_refusals_preserve_policy_and_version() {
    let app = sockets();
    let request = |origin: &str, version: &str| {
        let head = format!(
            "GET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: {version}\r\n\
             Origin: {origin}\r\n\r\n"
        );
        let out = futures_lite::future::block_on(app.exchange(head.as_bytes(), Default::default()));
        String::from_utf8(out.unwrap())
            .unwrap()
            .to_ascii_lowercase()
    };
    let foreign = request("http://evil.example", "13");
    assert!(foreign.starts_with("http/1.1 403 "), "{foreign}");
    assert!(!foreign.contains("sec-websocket-accept"));
    let old = request("http://a", "8");
    assert!(old.starts_with("http/1.1 426 "), "{old}");
    // RFC 9110 section 15.5.22: a 426 names the protocol that is required.
    for field in [
        "sec-websocket-version: 13",
        "upgrade: websocket",
        "connection: upgrade",
        "connection: close",
    ] {
        assert!(old.contains(&format!("\r\n{field}\r\n")), "{field}: {old}");
    }
}

#[test]
fn websocket_sessions_drain() {
    let server = crate::start(Server::new(sockets()));
    // A frame in the same packet as the handshake.
    let mut peer = server.connect();
    peer.write_all(b"GET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n\x81\x81\x01\x02\x03\x04Y").unwrap();
    assert!(read_head(&mut peer).starts_with("HTTP/1.1 101"));
    let mut frame = [0; 3];
    peer.read_exact(&mut frame).unwrap();
    assert_eq!(&frame, b"\x81\x01X");
    drop(peer);

    let mut ws = straumr_ws::blocking::connect(
        server.connect().into_timed(),
        straumr_ws::Destination::new("a", "/ws").unwrap(),
    )
    .unwrap();
    ws.send_text("hello").unwrap();
    assert_eq!(ws.read().unwrap().as_text(), Some("hello"));
    server.stop.shutdown();
    let Message::Close(Some(frame)) = ws.read().unwrap() else {
        panic!("no goodbye");
    };
    assert_eq!(frame.code(), CloseCode::GOING_AWAY);
    assert_eq!(server.ended(), 0);
}

#[test]
fn foreign_upgrades_and_abort() {
    let request = |path: &str| {
        format!(
            "GET {path} HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
    };
    let memory = futures_lite::future::block_on(
        sockets().exchange(request("/ws").as_bytes(), Default::default()),
    );
    assert!(memory.unwrap().starts_with(b"HTTP/1.1 500"));
    let server = crate::start(Server::new(sockets()));
    let refused = server.ask(request("/tokio").as_bytes());
    assert!(refused.starts_with("HTTP/1.1 500"), "{refused}");
    let mut ws = straumr_ws::blocking::connect(
        server.connect().into_timed(),
        straumr_ws::Destination::new("a", "/ws").unwrap(),
    )
    .unwrap();
    server.stop.abort();
    assert!(ws.read().is_err());
    let stop = server.stop.clone();
    server.ended();
    assert_eq!(stop.wait(straumr_base::time::Timeout::After(patience())), 0);
}

fn parked(subscribers: std::sync::Arc<std::sync::Mutex<Vec<Notify>>>) -> App {
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/ws",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |req| {
            let subscribers = std::sync::Arc::<_>::clone(&subscribers);
            let (head, connection) = match AcceptPolicy::new()
                .with_endpoint(Endpoint::Known(Transport::Plain))
                .upgrade(&req.http1().unwrap(), req.info().connection.id)
            {
                Ok(upgrade) => upgrade.into_parts(),
                Err(refused) => return refused.response().into(),
            };
            Reply::session(head, move |up, notify| {
                subscribers.lock().unwrap().push(notify);
                let mut ws = WebSocket::from_upgraded(up.stream, &up.leftover, connection);
                Ok(move |event: Event| {
                    let failed = io::Error::other;
                    match event {
                        Event::Notified => ws.send_text("news").map_err(failed)?,
                        Event::Stopping => {
                            ws.close(CloseCode::GOING_AWAY).map_err(failed)?;
                        }
                        Event::Readable => {}
                    }
                    loop {
                        match ws.read() {
                            Ok(message) if message.is_data() => {
                                ws.send(&message).map_err(failed)?;
                            }
                            Ok(_) => {}
                            Err(e) if e.is_timeout() => return Ok(Next::Wait),
                            Err(straumr_ws::Error::Closed) => {
                                ws.get_mut().close()?;
                                return Ok(Next::Close);
                            }
                            Err(e) => return Err(failed(e)),
                        }
                    }
                })
            })
        }),
    );
    app
}

#[test]
fn parked_sessions_echo_hear_news_and_drain() {
    let subscribers = std::sync::Arc::default();
    let server = crate::start(Server::new(parked(std::sync::Arc::clone(&subscribers))));
    // A frame in the same packet as the handshake.
    let mut peer = server.connect();
    peer.write_all(b"GET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n\x81\x81\x01\x02\x03\x04Y").unwrap();
    assert!(read_head(&mut peer).starts_with("HTTP/1.1 101"));
    let mut frame = [0; 3];
    peer.read_exact(&mut frame).unwrap();
    assert_eq!(&frame, b"\x81\x01X");
    // Half a frame, then the rest: the session waits in between.
    peer.write_all(b"\x81\x82\x01\x02").unwrap();
    // real-time: nothing tells that it does. The answer is the same.
    thread::sleep(Duration::from_millis(20));
    peer.write_all(b"\x03\x04ok").unwrap();
    peer.read_exact(&mut [0; 4]).unwrap();
    drop(peer);

    let mut clients: Vec<_> = (0..20)
        .map(|_| {
            straumr_ws::blocking::connect(
                server.connect().into_timed(),
                straumr_ws::Destination::new("a", "/ws").unwrap(),
            )
            .unwrap()
        })
        .collect();
    for (i, ws) in clients.iter_mut().enumerate() {
        ws.send_text(&format!("hello {i}")).unwrap();
        assert_eq!(ws.read().unwrap().as_text(), Some(&*format!("hello {i}")));
    }
    for notify in subscribers.lock().unwrap().iter() {
        notify.notify();
        notify.notify();
    }
    for ws in &mut clients {
        assert_eq!(ws.read().unwrap().as_text(), Some("news"));
    }
    server.stop.shutdown();
    for ws in &mut clients {
        // A second ring may have come apart from the first.
        let message = match ws.read().unwrap() {
            news if news.as_text() == Some("news") => ws.read().unwrap(),
            message => message,
        };
        let Message::Close(Some(frame)) = message else {
            panic!("no goodbye: {message:?}");
        };
        assert_eq!(frame.code(), CloseCode::GOING_AWAY);
        assert!(matches!(ws.read(), Err(straumr_ws::Error::Closed)));
    }
    assert_eq!(server.ended(), 0);
}

/// Fits in the default session queue and exceeds the buffers set at both ends.
const FLOOD: usize = 16 << 20;

/// Bound the send buffer inherited by accepted sockets as well as the
/// receive window of each client. A small window alone still lets the
/// server hand the entire reply to its own system.
fn small_buffers(server: Server) -> Running {
    let (listener, addr) = support::loopback();
    #[expect(clippy::disallowed_methods, reason = "there is no peer yet")]
    socket2::SockRef::from(&listener)
        .set_send_buffer_size(1 << 16)
        .unwrap();
    crate::serving(addr, server.tcp(listener))
}

/// A server of parked sessions, and connections that have switched to one.
fn demo<S: straumr_server::web::blocking::Session>(
    configure: impl FnOnce(&mut Server),
    open: impl Fn(Upgraded<Stream>, Notify) -> io::Result<S> + Clone + Send + Sync + 'static,
) -> (Running, impl Fn(&Running) -> Client) {
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |_| {
            Reply::session(Response::switching_protocols("demo"), open.clone())
        }),
    );
    let mut server = Server::new(app);
    configure(&mut server);
    let connect = |server: &Running| {
        let mut peer = Client::connect_with_buffer(server.addr, 1 << 16, patience());
        peer.write_all(
            b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: demo\r\n\r\n",
        )
        .unwrap();
        assert!(read_head(&mut peer).starts_with("HTTP/1.1 101"));
        peer
    };
    (small_buffers(server), connect)
}

#[test]
fn a_parked_session_holds_no_thread_for_a_peer_that_takes_nothing() {
    let (tx, ended) = mpsc::channel();
    let (server, connect) = demo(
        // The only end of a write that waits for its peer.
        |server| server.config.transport.write_timeout = straumr_base::time::Timeout::After(BEYOND),
        move |up, _| {
            let (tx, mut stream) = (tx.clone(), up.stream);
            let mut first = true;
            Ok(move |_: Event| {
                if std::mem::take(&mut first) {
                    let result = stream.write_all(&vec![7; FLOOD]);
                    tx.send(result.is_ok()).unwrap();
                }
                match stream.read(&mut [0; 8]) {
                    Ok(0) => Ok(Next::Close),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(Next::Wait),
                    other => panic!("{other:?}"),
                }
            })
        },
    );
    let peers: Vec<_> = (0..4).map(|_| connect(&server)).collect();
    for _ in &peers {
        assert!(ended.recv_timeout(patience()).unwrap());
    }
    // Together: each has only so long until it has to take something.
    thread::scope(|scope| {
        for mut peer in peers {
            scope.spawn(move || {
                peer.shutdown(Shutdown::Write).unwrap();
                let mut got = Vec::new();
                peer.read_to_end(&mut got).unwrap();
                assert!(got.len() == FLOOD && got.iter().all(|b| *b == 7));
            });
        }
    });
    server.finish();
}

/// The time is up before the write begins. Whatever the session makes of that,
/// it is not called again.
#[test]
fn a_parked_session_ends_with_a_write_that_has_no_time_left() {
    use straumr_server::FailureCause;
    let spend = |stream: &mut Stream, how: &str| {
        stream
            .try_set_write_timeout(straumr_base::time::Timeout::After(Duration::ZERO))
            .unwrap();
        let error = match how {
            "write" => stream.write(b"x").unwrap_err(),
            "flush" => stream.flush().unwrap_err(),
            _ => stream.close().unwrap_err(),
        };
        assert_eq!(error.kind(), ErrorKind::ConnectionAborted);
    };
    for how in ["write", "flush", "close", "opening", "elsewhere"] {
        let (tx, calls) = mpsc::channel();
        let (failed, events) = mpsc::sync_channel(4);
        let (lend, lent) = mpsc::channel();
        let (server, connect) = demo(
            |server| {
                *server =
                    std::mem::replace(server, Server::new(App::default())).with_events(failed);
            },
            move |up, _| {
                let tx = tx.clone();
                let mut stream = Some(up.stream);
                if how == "opening" {
                    spend(stream.as_mut().unwrap(), "write");
                } else if how == "elsewhere" {
                    lend.send(stream.take().unwrap()).unwrap();
                }
                Ok(move |_: Event| {
                    tx.send(()).unwrap();
                    if let Some(stream) = &mut stream {
                        spend(stream, how);
                    }
                    Ok(Next::Wait)
                })
            },
        );
        let mut peer = connect(&server);
        // Whoever holds it keeps its place, but not the peer waiting.
        let held = (how == "elsewhere").then(|| {
            let mut stream = lent.recv_timeout(patience()).unwrap();
            calls.recv_timeout(patience()).unwrap();
            // real-time: it is most likely parked by then, and ends the same if not.
            thread::sleep(SHORT / 4);
            spend(&mut stream, "write");
            stream
        });
        assert_eq!(peer.read(&mut [0]).unwrap(), 0, "{how}");
        match support::next(&events) {
            ListenerEvent::Failure { phase, cause, .. } => {
                assert_eq!(
                    (phase, cause),
                    (Phase::Upgrade, FailureCause::Timeout),
                    "{how}"
                );
            }
            other => panic!("{other:?}"),
        }
        drop(held);
        server.finish();
        let called = usize::from(!matches!(how, "opening" | "elsewhere"));
        assert_eq!(calls.try_iter().count(), called, "{how}");
        assert!(support::without_the_end(events).is_empty(), "{how}");
    }
}

/// A session that fails and tries to say so is not to have its reason replaced
/// by what became of that.
#[test]
fn a_parked_session_keeps_the_reason_it_had_before_its_output_failed() {
    use straumr_server::FailureCause;
    for passed_on in [true, false] {
        let (failed, events) = mpsc::sync_channel(4);
        let (server, connect) = demo(
            |server| {
                *server =
                    std::mem::replace(server, Server::new(App::default())).with_events(failed);
            },
            move |up, _| {
                let mut stream = up.stream;
                Ok(move |_: Event| -> io::Result<Next> {
                    let own = io::Error::other("out of news");
                    stream
                        .try_set_write_timeout(straumr_base::time::Timeout::After(Duration::ZERO))
                        .unwrap();
                    let output = stream.write(b"no more").unwrap_err();
                    Err(if passed_on {
                        io::Error::other(output)
                    } else {
                        own
                    })
                })
            },
        );
        let _peer = connect(&server);
        match support::next(&events) {
            ListenerEvent::Failure {
                phase,
                cause,
                error,
                ..
            } => {
                assert_eq!(phase, Phase::Upgrade);
                let expected = if passed_on {
                    FailureCause::Timeout
                } else {
                    FailureCause::Application
                };
                assert_eq!(cause, expected, "{error:?}");
                assert_eq!(error.to_string() == "out of news", !passed_on);
            }
            other => panic!("{other:?}"),
        }
        server.finish();
        assert!(support::without_the_end(events).is_empty());
    }
}

/// It is not called while its output waits, whatever happens, and hears of it
/// all then. The goodbye comes after what was sent before.
#[test]
fn a_parked_session_hears_of_a_ring_and_a_stop_once_its_output_is_out() {
    let (tx, events) = mpsc::channel();
    let (go, gate) = mpsc::channel::<()>();
    let gate = std::sync::Arc::new(std::sync::Mutex::new(gate));
    let (server, connect) = demo(
        |_| {},
        move |up, notify| {
            let (tx, mut stream) = (tx.clone(), up.stream);
            let mut gate = Some(std::sync::Arc::clone(&gate));
            Ok(move |event: Event| {
                // By then the peer has sent two bytes. Each is answered at
                // length, so the second is refused until that is out.
                if let Some(gate) = gate.take() {
                    gate.lock().unwrap().recv().unwrap();
                }
                let mut seen = Vec::new();
                let mut byte = [0];
                loop {
                    match stream.read(&mut byte) {
                        Ok(n) => {
                            assert_eq!(n, 1);
                            seen.push(byte[0]);
                            stream.write_all(&vec![7; FLOOD])?;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) => return Err(e),
                    }
                }
                let next = if event == Event::Stopping {
                    stream.write_all(b"bye")?;
                    stream.close()?;
                    let late = stream.write(b"x").unwrap_err();
                    assert_eq!(late.kind(), ErrorKind::BrokenPipe);
                    Next::Close
                } else {
                    Next::Wait
                };
                tx.send((event, seen, notify.clone())).unwrap();
                Ok(next)
            })
        },
    );
    let mut peer = connect(&server);
    peer.write_all(b"ab").unwrap();
    // Nobody is to look before the bytes are there.
    // real-time: the peer's own system hands them over, and nothing tells when.
    thread::sleep(SHORT / 4);
    go.send(()).unwrap();
    let hear = || events.recv_timeout(patience()).unwrap();
    let (event, seen, notify) = hear();
    assert_eq!((event, &seen[..]), (Event::Readable, &b"a"[..]));
    for _ in 0..1000 {
        notify.notify();
    }
    // real-time: nothing tells that it is not called.
    let called = events.recv_timeout(SHORT / 2);
    assert_eq!(called.err(), Some(mpsc::RecvTimeoutError::Timeout));
    let mut got = vec![0; FLOOD];
    peer.read_exact(&mut got).unwrap();
    // The read comes first, whatever else there is.
    let (event, seen, _) = hear();
    assert_eq!((event, &seen[..]), (Event::Readable, &b"b"[..]));
    server.stop.shutdown();
    // real-time: as above.
    let called = events.recv_timeout(SHORT / 2);
    assert_eq!(called.err(), Some(mpsc::RecvTimeoutError::Timeout));
    got.clear();
    peer.read_to_end(&mut got).unwrap();
    assert!(got.len() == FLOOD + 3 && got.ends_with(b"\x07bye"));
    assert_eq!(hear().0, Event::Stopping);
    assert!(events.try_recv().is_err());
    assert_eq!(server.ended(), 0);
}

/// A ring that comes while output waits is not lost.
#[test]
fn a_parked_session_goes_on_with_more_when_it_rings_itself() {
    const PARTS: usize = 4;
    let (tx, calls) = mpsc::channel();
    let (server, connect) = demo(
        |server| server.session_output = FLOOD,
        move |up, notify| {
            let (tx, mut stream) = (tx.clone(), up.stream);
            let mut parts = 0;
            Ok(move |event: Event| {
                assert_eq!(event == Event::Readable, parts == 0);
                stream.write_all(&vec![7; FLOOD])?;
                parts += 1;
                tx.send(()).unwrap();
                if parts == PARTS {
                    return Ok(Next::Close);
                }
                notify.notify();
                Ok(Next::Wait)
            })
        },
    );
    let mut peer = connect(&server);
    let mut part = vec![0; FLOOD];
    for _ in 0..PARTS {
        calls.recv_timeout(patience()).unwrap();
        peer.read_exact(&mut part).unwrap();
    }
    assert_eq!(peer.read(&mut part).unwrap(), 0);
    server.finish();
}

/// Also what it sent before it was there, or on its way out.
#[test]
fn a_session_that_is_done_with_has_sent_everything() {
    struct Last(Option<Stream>, Option<io::Result<Next>>, mpsc::Sender<()>);
    impl straumr_server::web::blocking::Session for Last {
        fn on(&mut self, _: Event) -> io::Result<Next> {
            self.0.as_mut().unwrap().write_all(&vec![7; FLOOD])?;
            self.1.take().unwrap()
        }
    }
    impl Drop for Last {
        fn drop(&mut self) {
            if let Some(stream) = &mut self.0 {
                stream.write_all(b"last").unwrap();
                self.2.send(()).unwrap();
            }
        }
    }
    for how in ["close", "error", "opening"] {
        let (gone, left) = mpsc::channel();
        let (tx, events) = mpsc::sync_channel(4);
        let (server, connect) = demo(
            |server| {
                *server = std::mem::replace(server, Server::new(App::default())).with_events(tx);
            },
            move |mut up, _| {
                let end = || io::Error::new(ErrorKind::InvalidData, "done");
                if how == "opening" {
                    up.stream.write_all(&vec![7; FLOOD])?;
                    up.stream.write_all(b"last")?;
                    gone.send(()).unwrap();
                    return Err(end());
                }
                let next = if how == "close" {
                    Ok(Next::Close)
                } else {
                    Err(end())
                };
                Ok(Last(Some(up.stream), Some(next), gone.clone()))
            },
        );
        let mut peer = connect(&server);
        // Before the peer has read any of it.
        left.recv_timeout(patience()).unwrap();
        let mut got = Vec::new();
        peer.read_to_end(&mut got).unwrap();
        assert!(
            got.len() == FLOOD + 4 && got.ends_with(b"\x07last"),
            "{how}"
        );
        if how != "close" {
            match support::next(&events) {
                ListenerEvent::Failure { error, .. } => {
                    assert_eq!(error.kind(), ErrorKind::InvalidData);
                }
                other => panic!("{other:?}"),
            }
        }
        server.finish();
        assert!(support::without_the_end(events).is_empty(), "{how}");
    }
}

#[test]
fn a_parked_session_ends_when_its_peer_takes_nothing_for_the_write_timeout() {
    use straumr_server::{Cancelled, FailureCause};
    for total in [
        straumr_base::time::Timeout::Off,
        straumr_base::time::Timeout::After(SHORT),
    ] {
        let clock = HandClock::new();
        let (sent, queued) = mpsc::channel();
        let (tx, events) = mpsc::sync_channel(4);
        let (server, connect) = demo(
            |server| {
                server.config.transport.write_timeout = if total == straumr_base::time::Timeout::Off
                {
                    straumr_base::time::Timeout::After(SHORT)
                } else {
                    straumr_base::time::Timeout::Off
                };
                server.config.transport.connection_timeout = total;
                server.config.transport.clocks.monotonic = Some(clock.handle());
                server.admission.max_connections = 1;
                *server = std::mem::replace(server, Server::new(App::default())).with_events(tx);
            },
            move |mut up, _| {
                let sent = sent.clone();
                Ok(move |_: Event| {
                    up.stream.write_all(&vec![7; FLOOD])?;
                    let _told = sent.send(());
                    Ok(Next::Wait)
                })
            },
        );
        let peer = connect(&server);
        queued.recv_timeout(patience()).unwrap();
        // The pump may still have room for a few blocks before it stalls.
        eventually("the session to run out of time", || {
            clock.advance(SHORT);
            server.stop.stats().connections().open == 0
        });
        let ListenerEvent::Failure { phase, cause, .. } = support::next(&events) else {
            panic!("another event");
        };
        let expected = if total == straumr_base::time::Timeout::Off {
            (Phase::Upgrade, FailureCause::Timeout)
        } else {
            (
                Phase::Connection,
                FailureCause::Cancelled(Cancelled::ConnectionDeadline),
            )
        };
        assert_eq!((phase, cause), expected);
        // The slot is free although the peer is still there.
        drop(connect(&server));
        drop(peer);
        server.stop.abort();
        server.ended();
    }
}

/// The peer reads none of it until it has sent all. The small messages may
/// come with the end of the big one or be refused until that is answered.
#[test]
fn a_parked_websocket_answers_a_peer_that_sends_first() {
    let server = small_buffers(Server::new(parked(std::sync::Arc::default())));
    let socket = Client::connect_with_buffer(server.addr, 1 << 16, patience());
    let mut peer = straumr_ws::blocking::connect(
        socket.into_timed(),
        straumr_ws::Destination::new("a", "/ws").unwrap(),
    )
    .unwrap();
    let big = vec![7; FLOOD / 2];
    for round in 0..3 {
        peer.send_binary(&big).unwrap();
        for small in 0..10 {
            peer.send_text(&format!("{round}.{small}")).unwrap();
        }
        // The peer takes nothing for a while, so that the server is left with output.
        // real-time: the system runs out of room, and nothing tells when.
        thread::sleep(SHORT / 4);
        assert!(matches!(peer.read().unwrap(), Message::Binary(got) if got == big));
        for small in 0..10 {
            let expected = format!("{round}.{small}");
            assert_eq!(peer.read().unwrap().as_text(), Some(&*expected));
        }
    }
    server.stop.shutdown();
    assert!(matches!(peer.read().unwrap(), Message::Close(_)));
    assert!(matches!(peer.read(), Err(straumr_ws::Error::Closed)));
    assert_eq!(server.ended(), 0);
}

/// It has a queue that is too small, so it waits, but not for ever.
#[test]
fn a_session_that_sends_more_than_it_may_leave_waits_for_its_peer() {
    let (tx, sent) = mpsc::channel();
    let (server, connect) = demo(
        |server| server.session_output = 0,
        move |mut up, _| {
            let tx = tx.clone();
            Ok(move |_: Event| {
                // Before the peer hears of it, or it could have slept for long by then.
                let start = Instant::now();
                tx.send(Duration::ZERO).unwrap();
                up.stream.write_all(&vec![7; FLOOD])?;
                up.stream.close()?;
                tx.send(start.elapsed()).unwrap();
                Ok(Next::Close)
            })
        },
    );
    let mut peer = connect(&server);
    sent.recv_timeout(patience()).unwrap();
    // real-time: the write has to wait at the socket for about that long, which it measures.
    thread::sleep(SHORT);
    let mut got = Vec::new();
    peer.read_to_end(&mut got).unwrap();
    assert_eq!(got.len(), FLOOD);
    assert!(sent.recv_timeout(patience()).unwrap() >= SHORT / 2);
    server.finish();
}

/// Its stream has told it so, and whatever it makes of that is not the application's failure.
#[test]
fn the_time_of_a_connection_can_end_in_a_call_of_its_session() {
    use straumr_server::{Cancelled, FailureCause};
    let clock = std::sync::Arc::new(HandClock::new());
    let (tx, events) = mpsc::sync_channel(8);
    let hand = std::sync::Arc::clone(&clock);
    let (server, connect) = demo(
        |server| {
            server.config.transport.connection_timeout = straumr_base::time::Timeout::After(SHORT);
            server.config.transport.clocks.monotonic = Some(clock.handle());
            *server = std::mem::replace(server, Server::new(App::default())).with_events(tx);
        },
        move |mut up, _| {
            let hand = std::sync::Arc::clone(&hand);
            Ok(move |_: Event| {
                hand.advance(SHORT);
                let read = up.stream.read(&mut [0; 8]);
                Err::<Next, _>(io::Error::other(read.unwrap_err()))
            })
        },
    );
    let _peer = connect(&server);
    let ListenerEvent::Failure {
        phase,
        cause,
        error,
        ..
    } = support::next(&events)
    else {
        panic!("another event");
    };
    let over = FailureCause::Cancelled(Cancelled::ConnectionDeadline);
    assert_eq!((phase, cause), (Phase::Connection, over), "{error:?}");
    server.finish();
}

#[test]
fn connection_timeout_ends_the_waits_of_a_silent_peer() {
    use straumr_server::{Cancelled, FailureCause};
    let (tx, events) = mpsc::sync_channel(8);
    let opened = std::sync::Arc::default();
    let mut server = Server::new(parked(std::sync::Arc::clone(&opened))).with_events(tx);
    let clock = HandClock::new();
    server.config.transport.connection_timeout = straumr_base::time::Timeout::After(SHORT);
    server.config.transport.clocks.monotonic = Some(clock.handle());
    server.admission.max_connections = 1;
    server.admission.max_pending = 1;
    server.admission.admission_timeout =
        straumr_base::time::Timeout::After(Duration::from_secs(3600));
    let server = crate::start(server);
    let mut session = straumr_ws::blocking::connect(
        server.connect().into_timed(),
        straumr_ws::Destination::new("a", "/ws").unwrap(),
    )
    .unwrap();
    // The peer can hear of the switch before the session is there.
    eventually("the session", || !opened.lock().unwrap().is_empty());
    // It never uses its stream again.
    clock.advance(SHORT);
    let error = session.read().unwrap_err();
    assert!(!error.is_timeout(), "the session outlived its time");
    let ListenerEvent::Failure {
        phase,
        cause,
        error,
        ..
    } = support::next(&events)
    else {
        panic!("another event");
    };
    let over = FailureCause::Cancelled(Cancelled::ConnectionDeadline);
    assert_eq!((phase, cause), (Phase::Connection, over), "{error:?}");
    // Its slot is free again.
    drop(
        straumr_ws::blocking::connect(
            server.connect().into_timed(),
            straumr_ws::Destination::new("a", "/ws").unwrap(),
        )
        .unwrap(),
    );
    server.finish();
}

/// It tries again after every timeout, as sessions do, so the end of the
/// connection must not look like one.
#[test]
fn a_session_that_took_over_hears_that_its_time_is_up() {
    use straumr_server::{Cancelled, FailureCause};
    let (heard, end) = mpsc::channel();
    let (tries, tried) = mpsc::channel();
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/ws",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |req| {
            let (heard, goes_on) = (heard.clone(), tries.clone());
            let upgrade = AcceptPolicy::new()
                .with_endpoint(Endpoint::Known(Transport::Plain))
                .upgrade(&req.http1().unwrap(), req.info().connection.id)
                .unwrap();
            let (head, connection) = upgrade.into_parts();
            Reply::takeover(head, move |mut up| {
                up.stream
                    .set_read_timeout(straumr_base::time::Timeout::After(SHORT / 8));
                let mut ws = WebSocket::from_upgraded(up.stream, &up.leftover, connection);
                let mut timeouts = 0;
                let error = loop {
                    match ws.read() {
                        Err(error) if error.is_timeout() => {
                            timeouts += 1;
                            let _told = goes_on.send(());
                        }
                        result => break result.unwrap_err(),
                    }
                };
                heard.send(timeouts).unwrap();
                Err(io::Error::new(
                    ErrorKind::ConnectionAborted,
                    match error {
                        straumr_ws::Error::Io(error) => {
                            assert_eq!(error.kind(), ErrorKind::ConnectionAborted);
                            *error
                                .get_ref()
                                .unwrap()
                                .downcast_ref::<Cancelled>()
                                .unwrap()
                        }
                        error => panic!("{error:?}"),
                    },
                ))
            })
        }),
    );
    let (tx, events) = mpsc::sync_channel(8);
    let mut server = Server::new(app).with_events(tx);
    let clock = HandClock::new();
    server.config.transport.connection_timeout = straumr_base::time::Timeout::After(BEYOND);
    server.config.transport.clocks.monotonic = Some(clock.handle());
    let server = crate::start(server);
    let _session = straumr_ws::blocking::connect(
        server.connect().into_timed(),
        straumr_ws::Destination::new("a", "/ws").unwrap(),
    )
    .unwrap();
    eventually("a read that ran out of time", || {
        clock.advance(SHORT / 8);
        tried.try_recv().is_ok()
    });
    clock.advance(BEYOND);
    let timeouts = end.recv_timeout(patience()).expect("the session goes on");
    assert!((1..100).contains(&timeouts), "{timeouts}");
    assert!(matches!(
        support::next(&events),
        ListenerEvent::Failure {
            cause: FailureCause::Cancelled(Cancelled::ConnectionDeadline),
            ..
        }
    ));
    server.finish();
}

/// Its own server has shut the socket, which reads as the end of the peer.
#[test]
fn a_session_that_took_over_hears_that_it_is_cut_off() {
    use straumr_server::Cancelled;
    let (heard, end) = mpsc::channel();
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |_| {
            let heard = heard.clone();
            let head = Response::switching_protocols("demo");
            Reply::takeover(head, move |mut up| {
                heard.send(None).unwrap();
                let error = up.stream.read(&mut [0; 8]).unwrap_err();
                let cause = error.get_ref().and_then(|e| e.downcast_ref::<Cancelled>());
                heard.send(Some((error.kind(), cause.copied()))).unwrap();
                Ok(())
            })
        }),
    );
    let server = crate::start(Server::new(app));
    let mut peer = server.connect();
    peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: demo\r\n\r\n")
        .unwrap();
    assert_eq!(end.recv_timeout(patience()).unwrap(), None);
    // real-time: it is most likely in its read by then, and hears the same if not.
    thread::sleep(Duration::from_millis(50));
    server.stop.abort();
    assert_eq!(
        end.recv_timeout(patience()).unwrap(),
        Some((ErrorKind::ConnectionAborted, Some(Cancelled::Forced)))
    );
    server.ended();
}
