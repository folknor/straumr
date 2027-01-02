use super::*;
use straumr_test_host::read_head;

/// The socket is a peer of the tests, which has timeouts of its own.
fn websocket<S: Read + Write>(
    stream: S,
    path: &str,
) -> straumr_ws::blocking::WebSocket<straumr_ws::blocking::Untimed<S>> {
    let handshake = straumr_ws::ClientHandshake::template();
    let end = straumr_base::time::Cutoff::after(
        straumr_host::SystemClock::shared().clone(),
        straumr_base::time::Timeout::Off,
    );
    straumr_ws::blocking::connect_until(
        straumr_ws::blocking::Untimed(stream),
        straumr_ws::Destination::new("localhost", path).unwrap(),
        &handshake,
        &end,
    )
    .unwrap()
    .0
}

#[test]
fn websocket_over_the_threaded_listener() {
    // Also a message that arrives after the stop is still answered.
    for stopping in [false, true] {
        let id = identity();
        let server = start(
            Kind::WebServer,
            Acceptor::new(id.clone()).unwrap(),
            BEYOND,
            8,
        );
        let stream = connect(server.addr, trust(&id)).unwrap();
        let mut ws = websocket(stream, "/wss");
        if stopping {
            server.stop();
            // A session that has yet to hear of the stop answers the same.
            // real-time: nothing tells when it has, and waits again.
            thread::sleep(Duration::from_millis(200));
        }
        ws.send_text("hello").unwrap();
        assert_eq!(ws.read().unwrap().as_text(), Some("echo hello"));
        ws.finish().unwrap();
        assert_eq!(ws.get_mut().read(&mut [0; 8]).unwrap(), 0);
        assert!(ws.get_ref().connection().received_close_notify());
        server.finish();
    }
}

/// A peer that takes nothing holds no thread, not even with a key update that
/// has to be answered, and finds every record whole when it goes on.
#[test]
fn a_parked_session_over_tls_leaves_its_output_to_the_server() {
    use straumr_server::web::blocking::{Event, Next};
    const FLOOD: usize = 16 << 20;
    let id = identity();
    let (tx, calls) = mpsc::channel();
    let (go, gate) = mpsc::channel::<()>();
    let gate = std::sync::Arc::new(std::sync::Mutex::new(gate));
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |_| {
            let tx = tx.clone();
            let mut gate = Some(std::sync::Arc::clone(&gate));
            let head = Response::switching_protocols("demo");
            Reply::session(head, move |up, _| {
                let mut stream = up.stream;
                Ok(move |_: Event| {
                    // The peer has sent by then. The first read is let through and
                    // has a key update to answer, with no room for that.
                    let first = gate.take();
                    if let Some(gate) = &first {
                        gate.lock().unwrap().recv().unwrap();
                        stream.write_all(&vec![7; FLOOD])?;
                    }
                    let next = loop {
                        let mut buf = [0; 1];
                        match stream.read(&mut buf) {
                            Ok(0) => {
                                stream.close()?;
                                break Next::Close;
                            }
                            Ok(_) => stream.write_all(&buf)?,
                            Err(e) if e.kind() == ErrorKind::WouldBlock => break Next::Wait,
                            Err(e) => return Err(e),
                        }
                    };
                    if first.is_some() {
                        tx.send(()).unwrap();
                    }
                    Ok(next)
                })
            })
        }),
    );
    // Bound the inherited send buffer as well as the client's receive
    // window so the records cannot all leave the session at once.
    let (listener, addr) = support::loopback();
    #[expect(clippy::disallowed_methods, reason = "there is no peer yet")]
    socket2::SockRef::from(&listener)
        .set_send_buffer_size(1 << 16)
        .unwrap();
    let server = web::blocking::Server::new(app).tls(listener, Acceptor::new(id.clone()).unwrap());
    let stop = server.shutdown_handle();
    let join = thread::spawn(move || server.serve());
    for version in [TLSv1_2, TLSv1_3] {
        let socket = Peer::connect_with_buffer(addr, 1 << 16, patience());
        let config = support::trusting(only(version), &id).build().unwrap();
        let mut peer = TlsStream::new(socket, Connection::client(&config).unwrap()).unwrap();
        peer.write_all(
            b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: demo\r\n\r\n",
        )
        .unwrap();
        assert!(read_head(&mut peer).starts_with("HTTP/1.1 101"));
        if version == TLSv1_3 {
            peer.request_key_update().unwrap();
        }
        // One record, whose rest is owed once the output is out. Nothing else
        // comes to remind anybody of it.
        peer.write_all(b"abc").unwrap();
        // real-time: nothing tells that the record is there. It is owed the same if it comes later.
        thread::sleep(Duration::from_millis(50));
        go.send(()).unwrap();
        // Before the peer has taken any.
        calls.recv_timeout(patience()).unwrap();
        let mut got = vec![0; FLOOD + 3];
        peer.read_exact(&mut got).unwrap();
        assert!(got.ends_with(b"\x07abc"), "{version:?}");
        let updates = u64::from(version == TLSv1_3);
        assert_eq!(peer.connection().peer_key_updates(), updates);
        peer.close().unwrap();
        assert_eq!(peer.read(&mut [0; 8]).unwrap(), 0);
        assert!(peer.connection().received_close_notify());
    }
    stop.shutdown();
    assert_eq!(
        straumr_test_wait::joined("server", patience(), join)
            .unwrap()
            .survivors(),
        0
    );
}

/// TLS has taken the plaintext by then, so the write itself succeeds. Nobody
/// asks the stream again, and the connection must not wait for that.
#[test]
fn a_record_that_is_not_sent_in_time_ends_a_parked_session() {
    use straumr_server::web::blocking::{Event, Next};
    let budget = Duration::from_millis(300);
    let id = identity();
    let (lend, lent) = mpsc::channel();
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |_| {
            let lend = lend.clone();
            Reply::session(Response::switching_protocols("demo"), move |up, _| {
                lend.send(up.stream).unwrap();
                Ok(|_: Event| Ok(Next::Wait))
            })
        }),
    );
    let (tx, events) = mpsc::sync_channel(4);
    let listener = TcpListener::loopback();
    let addr = listener.local_addr().unwrap();
    let server = web::blocking::Server::new(app)
        .tls(listener, Acceptor::new(id.clone()).unwrap())
        .with_events(tx);
    let stop = server.shutdown_handle();
    let join = thread::spawn(move || server.serve());
    let mut peer = connect(addr, trust(&id)).unwrap();
    peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: demo\r\n\r\n")
        .unwrap();
    let mut stream = lent.recv_timeout(patience()).unwrap();
    stream
        .try_set_write_timeout(straumr_base::time::Timeout::After(budget))
        .unwrap();
    // real-time: it is parked by then, most likely, and ends the same if not.
    thread::sleep(Duration::from_millis(50));
    let limit = Instant::now() + patience() * 2;
    let first = events.recv_timeout(patience());
    assert!(matches!(first, Ok(ListenerEvent::Listening { .. })));
    let event = loop {
        let start = Instant::now();
        assert!(start < limit, "nothing is reported");
        let taken = stream.write(&[7; 1 << 16]);
        assert!(taken.expect("the plaintext was taken") > 0);
        // One that took so long has failed, unless this thread was held up.
        if start.elapsed() >= budget
            && let Ok(event) = events.recv_timeout(patience())
        {
            break event;
        }
    };
    match event {
        ListenerEvent::Failure { phase, cause, .. } => {
            assert_eq!(phase, Phase::Upgrade);
            assert_eq!(cause, straumr_server::FailureCause::Timeout);
        }
        other => panic!("{other:?}"),
    }
    drop(stream);
    stop.shutdown();
    assert_eq!(
        straumr_test_wait::joined("server", patience(), join)
            .unwrap()
            .survivors(),
        0
    );
}

/// The failure of the output comes back to the session through TLS, and is known
/// there as what it is.
#[test]
fn a_parked_session_over_tls_passes_on_why_its_output_failed() {
    use straumr_server::web::blocking::{Event, Next};
    let id = identity();
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |_| {
            Reply::session(Response::switching_protocols("demo"), |up, _| {
                let mut stream = up.stream;
                stream
                    .try_set_write_timeout(straumr_base::time::Timeout::After(
                        Duration::from_millis(100),
                    ))
                    .unwrap();
                Ok(move |_: Event| -> io::Result<Next> {
                    let block = vec![7; 1 << 16];
                    let write = loop {
                        if let Err(error) = stream.write_all(&block) {
                            break error;
                        }
                    };
                    assert_eq!(write.kind(), ErrorKind::ConnectionAborted);
                    // Waiting for room may have spent the entire write budget.
                    // Let flush reach TLS even then. The outbox has already
                    // failed and must still tell TLS why.
                    stream
                        .try_set_write_timeout(straumr_base::time::Timeout::Off)
                        .unwrap();
                    let error = stream.flush().unwrap_err();
                    assert_eq!(error.kind(), ErrorKind::ConnectionAborted);
                    let said = straumr_tls::transport_error(&error);
                    assert_eq!(said.unwrap().kind(), ErrorKind::TimedOut);
                    Err(io::Error::other(error))
                })
            })
        }),
    );
    let (tx, events) = mpsc::sync_channel(4);
    let listener = TcpListener::loopback();
    let addr = listener.local_addr().unwrap();
    let server = web::blocking::Server::new(app)
        .tls(listener, Acceptor::new(id.clone()).unwrap())
        .with_events(tx);
    let stop = server.shutdown_handle();
    let join = thread::spawn(move || server.serve());
    let mut peer = connect(addr, trust(&id)).unwrap();
    peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: demo\r\n\r\n")
        .unwrap();
    match support::next(&events) {
        ListenerEvent::Failure { phase, cause, .. } => {
            assert_eq!(phase, Phase::Upgrade);
            assert_eq!(cause, straumr_server::FailureCause::Timeout);
        }
        other => panic!("{other:?}"),
    }
    stop.shutdown();
    assert_eq!(
        straumr_test_wait::joined("server", patience(), join)
            .unwrap()
            .survivors(),
        0
    );
    assert!(support::without_the_end(events).is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn websocket_over_the_tokio_listener() {
    let id = identity();
    let server = start(
        Kind::TokioServer,
        Acceptor::new(id.clone()).unwrap(),
        BEYOND,
        8,
    );
    let socket = tokio::net::TcpStream::dial(server.addr).await.unwrap();
    let client = Connection::client(&trust(&id).build().unwrap()).unwrap();
    let stream = TlsStream::new_async(socket, client).await.unwrap();
    let mut ws = straumr_ws::tokio::connect(
        stream,
        straumr_ws::Destination::new("localhost", "/wss").unwrap(),
    )
    .await
    .unwrap();
    ws.send("hello").await.unwrap();
    let reply = ws.recv().await.unwrap().unwrap();
    assert_eq!(reply.as_text(), Some("echo hello"));
    ws.finish().await.unwrap();
    assert!(ws.get_ref().connection().received_close_notify());
    server.finish();
}

#[test]
fn websocket_over_a_blocking_stream() {
    let id = identity();
    let acceptor = Acceptor::new(id.clone()).unwrap();
    let listener = TcpListener::loopback();
    let addr = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let stream = acceptor
            .accept(listener.accept().unwrap().0, patience())
            .unwrap();
        let (up, _) = web::serve_connection(
            stream,
            &app(),
            web::Config::default(),
            ContextInfo::default(),
            Default::default(),
        )
        .unwrap()
        .unwrap();
        let info = up.info.tls.as_ref().unwrap();
        assert_eq!(info.server_name.as_deref(), Some("localhost"));
        let mut stream = up.stream;
        stream.set_read_timeout(straumr_base::time::Timeout::After(patience()));
        let mut ws = straumr_ws::blocking::WebSocket::from_upgraded(
            stream,
            &up.leftover,
            straumr_ws::Connection::server(),
        );
        let text = ws.read().unwrap();
        ws.send_text(&format!("echo {}", text.as_text().unwrap()))
            .unwrap();
        assert!(matches!(ws.read().unwrap(), straumr_ws::Message::Close(_)));
        ws.finish().unwrap();
        ws.get_mut().close().unwrap();
    });
    let stream = connect(addr, trust(&id)).unwrap();
    let mut ws = websocket(stream, "/ws");
    ws.send_text("hello").unwrap();
    assert_eq!(ws.read().unwrap().as_text(), Some("echo hello"));
    ws.close(straumr_ws::CloseCode::NORMAL).unwrap();
    assert!(matches!(ws.read().unwrap(), straumr_ws::Message::Close(_)));
    straumr_test_wait::joined("peer", patience(), peer);
    assert_eq!(ws.get_mut().read(&mut [0; 8]).unwrap(), 0);
}
