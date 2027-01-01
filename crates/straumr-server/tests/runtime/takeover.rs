use super::*;

#[tokio::test(flavor = "current_thread")]
async fn rejects_undeliverable_handoffs_before_switching() {
    const SWITCH: &[u8] =
        b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n";
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| async {
            Reply::upgrade(Response::switching_protocols("websocket"), ())
        }),
    );
    let listener = TcpListener::loopback();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = oneshot::channel();
    let task = tokio::spawn(Server::new(app).tcp(listener, async { rx.await.unwrap() }));
    let mut peer = TcpStream::dial(addr).await.unwrap();
    peer.write_all(SWITCH).await.unwrap();
    let mut out = Vec::new();
    woken_within(support::PROMPT, peer.read_to_end(&mut out))
        .await
        .unwrap()
        .unwrap();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
    assert!(out.starts_with(b"HTTP/1.1 500"));

    // Direct callers can take state, but run no session.
    use straumr_server::UpgradeKind;
    for kind in [UpgradeKind::Takeover, UpgradeKind::Tokio] {
        let mut app = App::default();
        app.routes.add(
            straumr_server::Method::GET,
            "/",
            BodyLimit(0),
            straumr_server::web::Handler::future(move |_| async move {
                let head = Response::switching_protocols("websocket");
                if kind == UpgradeKind::Tokio {
                    Reply::takeover_tokio(head, |_| async { panic!("wrong driver") })
                } else {
                    Reply::takeover(head, |_| panic!("wrong driver"))
                }
            }),
        );
        let (s, mut peer) = tokio::io::duplex(1024);
        peer.write_all(SWITCH).await.unwrap();
        let up = runtime::serve_connection(
            runtime::Opening::new(Config::default()).cleartext(s),
            &app,
            ContextInfo::default(),
            Default::default(),
        )
        .await
        .unwrap();
        assert!(up.is_none());
        out.clear();
        peer.read_to_end(&mut out).await.unwrap();
        assert!(out.starts_with(b"HTTP/1.1 500"));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn early_websocket_frame() {
    let (mut peer, s) = tokio::io::duplex(1024);
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(|r| async move {
            let h = r.head();
            let req =
                straumr_ws::ServerHandshake::from_request(&h.method(), h.target(), h.headers())
                    .unwrap();
            Reply::upgrade(
                Response::switching_protocols("websocket")
                    .header("sec-websocket-accept", req.accept_key().as_bytes()),
                (),
            )
        }),
    );
    peer.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n\x81\x81\x01\x02\x03\x04Y").await.unwrap();
    let (up, ()) = runtime::serve_connection(
        runtime::Opening::new(Config::default()).cleartext(s),
        &app,
        ContextInfo::default(),
        Default::default(),
    )
    .await
    .unwrap()
    .map(|(up, state)| (up, *state.downcast().unwrap()))
    .unwrap();
    assert_eq!(up.leftover.len(), 7);
    let mut ws = straumr_ws::tokio::WebSocket::from_upgraded(
        up.stream,
        &up.leftover,
        straumr_ws::Connection::server(),
    )
    .unwrap();
    assert_eq!(ws.recv().await.unwrap().unwrap().as_text(), Some("X"));
}

/// A permit, as a gateway has one for each connection that is to say who it is.
struct Permit(std::sync::mpsc::Sender<&'static str>);
impl Drop for Permit {
    fn drop(&mut self) {
        let _told = self.0.send("dropped");
    }
}

/// Every listener has it, and each route a session of its own. What came behind the
/// request is there, and the stream is what it was.
#[tokio::test(flavor = "current_thread")]
async fn a_route_says_who_takes_its_connection_on_every_listener() {
    use straumr_server::Method;
    use tokio::io::AsyncWrite;
    #[cfg(unix)]
    use tokio::net::UnixStream;
    fn app(kind: usize) -> App {
        let mut app = App::default();
        for name in ["one", "two"] {
            let path = format!("/{name}");
            app.routes.add(
                Method::GET,
                &path,
                BodyLimit(0),
                straumr_server::web::Handler::future(move |_| async move {
                    Reply::takeover_tokio(demo(), move |up| async move {
                        // How much of it came with the request is up to the system.
                        let (mut stream, mut early) = (up.stream, up.leftover);
                        while early.len() < 2 {
                            early.push(stream.read_u8().await?);
                        }
                        assert_eq!(early, b"ab");
                        if kind <= 1 {
                            stream = stream.downcast::<TcpStream>().unwrap_err();
                        }
                        stream.try_set_write_timeout(straumr_base::time::Timeout::Off)?;
                        let Err(stream) = stream.downcast::<tokio::io::DuplexStream>() else {
                            panic!("nobody has that")
                        };
                        let mut stream: Box<dyn AsyncWrite + Unpin + Send> = match kind {
                            0 | 1 => stream.downcast::<TcpStream>().unwrap(),
                            2 => stream.downcast::<Hooked>().unwrap(),
                            #[cfg(unix)]
                            _ => stream.downcast::<runtime::UnixStream>().unwrap(),
                            #[cfg(not(unix))]
                            _ => unreachable!("no such listener"),
                        };
                        stream.write_all(name.as_bytes()).await?;
                        stream.shutdown().await
                    })
                }),
            );
        }
        app
    }
    struct Hooked(TcpStream);
    impl tokio::io::AsyncRead for Hooked {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for Hooked {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            data: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::pin::Pin::new(&mut self.0).poll_write(cx, data)
        }
        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }
    async fn talk(mut peer: impl tokio::io::AsyncRead + AsyncWrite + Unpin, name: &str) {
        let wire = format!("{}\r\nab", UPGRADE.replace("/up", &format!("/{name}")));
        peer.write_all(wire.as_bytes()).await.unwrap();
        let mut out = String::new();
        let read = woken_within(patience(), peer.read_to_string(&mut out)).await;
        read.unwrap().unwrap();
        assert!(out.starts_with("HTTP/1.1 101 "), "{out}");
        assert!(out.ends_with(&format!("\r\n\r\n{name}")), "{out}");
    }
    #[cfg(unix)]
    let kinds = 0..5;
    #[cfg(not(unix))]
    let kinds = 0..3;
    #[cfg(unix)]
    let scratch = straumr_test_support::Scratch::new("takeover");
    for kind in kinds {
        let server = Server::new(app(kind));
        let listener = TcpListener::loopback();
        let addr = listener.local_addr().unwrap();
        #[cfg(unix)]
        let path = scratch.path().join(format!("{kind}.sock"));
        let clients = async {
            for name in ["one", "two"] {
                if kind < 3 {
                    talk(TcpStream::dial(addr).await.unwrap(), name).await;
                } else {
                    #[cfg(unix)]
                    talk(UnixStream::connect(&path).await.unwrap(), name).await;
                }
            }
        };
        let served = match kind {
            0 => server.tcp(listener, clients).await,
            1 => {
                let listeners = [runtime::Listener::Tcp(listener)];
                server.serve(listeners, clients).await
            }
            2 => {
                let hook = |socket, opening: runtime::Opening| async {
                    Ok(opening.cleartext(Hooked(socket)))
                };
                server.tcp_with(listener, clients, hook).await
            }
            #[cfg(unix)]
            3 => {
                let listener = tokio::net::UnixListener::bind(&path).unwrap();
                server.unix(listener, clients).await
            }
            #[cfg(unix)]
            _ => {
                let local = runtime::Local::bind(&path).await.unwrap();
                local.serve(server, clients).await
            }
            #[cfg(not(unix))]
            _ => unreachable!("no such listener"),
        };
        served.unwrap();
    }
}

/// Whatever keeps the connection from being handed over, the closure goes with what
/// it holds, and without a call. Once it is called the session decides.
#[tokio::test(flavor = "current_thread")]
async fn what_a_takeover_holds_is_dropped_if_it_never_comes_about() {
    use straumr_server::Method;
    let (tx, told) = std::sync::mpsc::channel();
    let app = |tx: &std::sync::mpsc::Sender<_>| {
        let mut app = App::default();
        for method in [Method::GET, Method::POST] {
            let tx = tx.clone();
            app.routes.add(
                method,
                "/up",
                BodyLimit(9),
                straumr_server::web::Handler::future(move |_| {
                    let permit = Permit(tx.clone());
                    async {
                        Reply::takeover_tokio(demo(), |up| async move {
                            permit.0.send("called").unwrap();
                            let _held = (up, permit);
                            std::future::pending().await
                        })
                    }
                }),
            );
        }
        app
    };
    // Nobody is there who could.
    let request = Request::build(Method::GET, "/up").header("host", "a");
    let reply = app(&tx).call(request.body("").unwrap()).await;
    assert_eq!(reply.response().status(), 101);
    assert!(told.try_recv().is_err(), "the reply still has it");
    drop(reply);
    assert_eq!(told.try_iter().collect::<Vec<_>>(), ["dropped"]);
    let wire = format!("{UPGRADE}\r\n");
    let out = app(&tx).exchange(wire.as_bytes(), Config::default()).await;
    assert!(out.unwrap().starts_with(b"HTTP/1.1 500 "));
    assert_eq!(told.try_iter().collect::<Vec<_>>(), ["dropped"]);

    let upload = format!("{UPGRADE}Content-Length: 1\r\n\r\nx").replace("GET", "POST");
    for (case, wire, status) in [
        ("another reply", &wire, "HTTP/1.1 403"),
        ("a body that was not read", &upload, "HTTP/1.1 500"),
        ("cut off", &wire, "HTTP/1.1 101"),
    ] {
        let mut app = app(&tx);
        if case == "another reply" {
            app.routes.layer(|req, next| async move {
                drop(next.run(req).await);
                straumr_server::FinalStatus::FORBIDDEN
            });
        }
        let mut server = Server::new(app);
        server.admission.drain_timeout = straumr_base::time::Timeout::After(SHORT);
        let listener = TcpListener::loopback();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let serving = tokio::spawn(server.tcp(listener, async { drop(stopped.await) }));
        let mut peer = TcpStream::dial(addr).await.unwrap();
        peer.write_all(wire.as_bytes()).await.unwrap();
        let mut head = [0; 12];
        let read = woken_within(patience(), peer.read_exact(&mut head)).await;
        read.unwrap().unwrap();
        assert_eq!(head, status.as_bytes(), "{case}");
        if case == "cut off" {
            woken_within(patience(), async {
                while told.try_recv() != Ok("called") {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        }
        stop.send(()).unwrap();
        woken_within(patience(), serving)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(told.try_iter().collect::<Vec<_>>(), ["dropped"], "{case}");
    }

    // The client has left before the answer, which cannot go out.
    let (stream, peer) = tokio::io::duplex(1024);
    let mut peer = peer;
    peer.write_all(format!("{UPGRADE}\r\n").as_bytes())
        .await
        .unwrap();
    drop(peer);
    let mut app = App::default();
    let state = tx.clone();
    app.routes.add(
        Method::GET,
        "/up",
        BodyLimit(0),
        straumr_server::web::Handler::future(move |_| {
            let permit = Permit(state.clone());
            async { Reply::upgrade(demo(), permit) }
        }),
    );
    let info = ContextInfo::default();
    let served = runtime::serve_connection(
        runtime::Opening::new(Config::default()).cleartext(stream),
        &app,
        info,
        Default::default(),
    );
    assert!(served.await.is_err());
    assert_eq!(told.try_iter().collect::<Vec<_>>(), ["dropped"]);
}

/// The end of the drain cuts off what still goes on. A session that has returned by then has not
/// failed, although the clock says that the drain is over by the time that anybody asks.
#[tokio::test(flavor = "current_thread")]
async fn a_session_that_ends_well_as_the_drain_does_has_not_failed() {
    let clock = straumr_test_support::HandClock::new();
    for well in [true, false] {
        let (called, mut begun) = tokio::sync::mpsc::unbounded_channel::<()>();
        let time = std::sync::Arc::clone(&clock);
        let mut app = App::default();
        app.routes.add(
            straumr_server::Method::GET,
            "/up",
            BodyLimit(0),
            straumr_server::web::Handler::future(move |_| {
                let (called, time) = (called.clone(), std::sync::Arc::clone(&time));
                async move {
                    Reply::takeover_tokio(demo(), move |up| async move {
                        called.send(()).unwrap();
                        up.info.stop.stopped().await;
                        time.advance(SHORT);
                        if well {
                            Ok(())
                        } else {
                            Err(io::Error::other("its own"))
                        }
                    })
                }
            }),
        );
        let (tx, events) = std::sync::mpsc::sync_channel(8);
        let mut server = Server::new(app).with_events(tx);
        server.admission.drain_timeout = straumr_base::time::Timeout::After(SHORT);
        server.config.transport.clocks.monotonic = Some(clock.handle());
        let listener = TcpListener::loopback();
        let addr = listener.local_addr().unwrap();
        let mut peer = TcpStream::dial(addr).await.unwrap();
        let wire = format!("{UPGRADE}\r\n");
        peer.write_all(wire.as_bytes()).await.unwrap();
        let stop = async { begun.recv().await.unwrap() };
        woken_within(patience(), server.tcp(listener, stop))
            .await
            .unwrap()
            .unwrap();
        let failures: Vec<_> = events
            .try_iter()
            .filter_map(|event| match event {
                straumr_server::ListenerEvent::Failure { phase, cause, .. } => Some((phase, cause)),
                _ => None,
            })
            .collect();
        let own = (
            straumr_server::Phase::Upgrade,
            straumr_server::FailureCause::Application,
        );
        assert_eq!(failures, if well { vec![] } else { vec![own] });
    }
}
