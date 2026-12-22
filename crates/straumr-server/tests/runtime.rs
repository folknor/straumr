#![cfg(all(feature = "web", feature = "tokio"))]
use std::{io, time::Duration};
use straumr_server::{
    BodyLimit, Response,
    web::{
        runtime::{self, Server},
        *,
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::{sleep, timeout},
};
const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
const SHORT: Duration = Duration::from_millis(75);

#[tokio::test(flavor = "current_thread")]
async fn slow_reader_silence_and_truncation() {
    for kind in 0..4 {
        let (s, mut peer) = tokio::io::duplex(512);
        let mut app = App::default();
        app.route(
            straumr_server::Method::GET,
            "/",
            BodyLimit(0),
            move |_| async move {
                match kind {
                    0 => Reply::tokio(
                        Response::new(straumr_server::FinalStatus::OK),
                        None,
                        tokio::io::repeat(7),
                    ),
                    1 => {
                        let (tx, reply) = runtime::sse();
                        tokio::spawn(async move {
                            sleep(Duration::from_secs(1)).await;
                            drop(tx);
                        });
                        reply
                    }
                    2 => Reply::tokio(
                        Response::new(straumr_server::FinalStatus::OK),
                        Some(100),
                        &b"short"[..],
                    ),
                    _ => Reply::tokio(
                        Response::new(straumr_server::FinalStatus::OK),
                        Some(2),
                        &b"excess"[..],
                    ),
                }
            },
        );
        peer.write_all(GET).await.unwrap();
        let cfg = Config {
            transport: straumr_server::TransportConfig {
                write_timeout: SHORT,
                ..Default::default()
            },
            silence: SHORT,
            ..Config::default()
        };
        let result = timeout(
            Duration::from_secs(2),
            runtime::serve_connection(s, &app, cfg, ContextInfo::default()),
        )
        .await
        .unwrap();
        let error = result.err().unwrap();
        if kind <= 1 {
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        }
        let mut out = vec![];
        peer.read_to_end(&mut out).await.unwrap();
        assert!(!out.ends_with(b"\r\n0\r\n\r\n"));
        if kind == 2 {
            assert!(out.ends_with(b"short"));
        }
    }
}
#[tokio::test(flavor = "current_thread")]
async fn rejects_undeliverable_handoffs_before_switching() {
    const SWITCH: &[u8] =
        b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n";
    let mut app = App::default();
    app.route(straumr_server::Method::GET, "/", BodyLimit(0), |_| async {
        Reply::upgrade(Response::switching_protocols("websocket"), ())
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = oneshot::channel();
    let task = tokio::spawn(Server::new(app).tcp(listener, async { rx.await.unwrap() }));
    let mut peer = TcpStream::connect(addr).await.unwrap();
    peer.write_all(SWITCH).await.unwrap();
    let mut out = Vec::new();
    timeout(Duration::from_secs(1), peer.read_to_end(&mut out))
        .await
        .unwrap()
        .unwrap();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
    assert!(out.starts_with(b"HTTP/1.1 500"));

    // Direct callers can take state, but cannot run a blocking takeover.
    let mut app = App::default();
    app.route(straumr_server::Method::GET, "/", BodyLimit(0), |_| async {
        Reply::takeover(Response::switching_protocols("websocket"), |_| {
            panic!("wrong driver")
        })
    });
    let (s, mut peer) = tokio::io::duplex(1024);
    peer.write_all(SWITCH).await.unwrap();
    let up = runtime::serve_connection(s, &app, Config::default(), ContextInfo::default())
        .await
        .unwrap();
    assert!(up.is_none());
    out.clear();
    peer.read_to_end(&mut out).await.unwrap();
    assert!(out.starts_with(b"HTTP/1.1 500"));
}

#[tokio::test(flavor = "current_thread")]
async fn shutdown_during_upload_and_upgrade() {
    for ws in [false, true] {
        let mut app = App::default();
        app.route(straumr_server::Method::GET, "/", BodyLimit(0), |_| async {
            Reply::upgrade(Response::switching_protocols("websocket"), 17usize)
        });
        app.route(
            straumr_server::Method::POST,
            "/",
            BodyLimit(10),
            |r| async move {
                drop(r.body.collect(BodyLimit(10)).await);
                Response::new(straumr_server::FinalStatus::OK).into()
            },
        );
        let mut server = Server::new(app);
        server.admission.drain_timeout = SHORT;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, rx) = oneshot::channel();
        let task = tokio::spawn(server.tcp_with(
            listener,
            async { rx.await.unwrap() },
            |s| async { Ok(s) },
            |up| async move {
                assert_eq!(*up.state.downcast::<usize>().unwrap(), 17);
                std::future::pending().await
            },
        ));
        let mut peer = TcpStream::connect(addr).await.unwrap();
        if ws {
            peer.write_all(
                b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
            )
            .await
            .unwrap();
        } else {
            peer.write_all(
                b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\nExpect: 100-continue\r\n\r\n",
            )
            .await
            .unwrap();
        }
        let mut prefix = [0; 12];
        peer.read_exact(&mut prefix).await.unwrap();
        assert_eq!(&prefix, if ws { b"HTTP/1.1 101" } else { b"HTTP/1.1 100" });
        stop.send(()).unwrap();
        timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        peer.read_to_end(&mut vec![]).await.unwrap();
    }
}
#[tokio::test(flavor = "current_thread")]
async fn idle_and_handshake_do_not_block_drain() {
    let mut app = App::default();
    app.route(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        |r| async move {
            let mut rx = r.info.shutdown.unwrap();
            let (mut tx, reply) = runtime::sse();
            tokio::spawn(async move {
                rx.wait_for(|v| *v).await.unwrap();
                tx.write_all(sse::event(None, None, "bye").unwrap().as_bytes())
                    .await
                    .unwrap();
            });
            reply
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = oneshot::channel();
    let task = tokio::spawn(Server::new(app).tcp_with(
        listener,
        async { rx.await.unwrap() },
        |mut s| async move {
            s.read_u8().await?;
            Ok(s)
        },
        |_| async { Ok(()) },
    ));
    let mut silent = TcpStream::connect(addr).await.unwrap();
    let mut partial = TcpStream::connect(addr).await.unwrap();
    partial.write_all(b".GET ").await.unwrap();
    let mut peer = TcpStream::connect(addr).await.unwrap();
    peer.write_all(b".").await.unwrap();
    peer.write_all(GET).await.unwrap();
    let mut prefix = [0; 12];
    peer.read_exact(&mut prefix).await.unwrap();
    assert_eq!(&prefix, b"HTTP/1.1 200");
    stop.send(()).unwrap();
    timeout(Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let mut rest = String::new();
    peer.read_to_string(&mut rest).await.unwrap();
    assert!(rest.ends_with("data: bye\n\n\r\n0\r\n\r\n"), "{rest}");
    assert_eq!(silent.read(&mut [0; 1]).await.unwrap(), 0);
}
/// An accept hook that is out of time is not even called, whatever it would do
/// before its first await.
#[tokio::test(flavor = "current_thread")]
async fn the_accept_hook_spends_the_handshake_budget() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    for (budget, calls) in [(Duration::ZERO, 0), (Duration::from_secs(5), 1)] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut server = Server::new(App::default());
        server.admission.handshake_timeout = budget;
        let called = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&called);
        let serving = server.tcp_with(
            listener,
            async {
                let mut peer = TcpStream::connect(addr).await.unwrap();
                // Reset or closed, with nothing said.
                assert_eq!(peer.read(&mut [0; 1]).await.unwrap_or(0), 0);
            },
            move |_| {
                count.fetch_add(1, Ordering::SeqCst);
                std::future::ready(Err::<TcpStream, _>(std::io::ErrorKind::Other.into()))
            },
            |_| async { Ok(()) },
        );
        timeout(Duration::from_secs(5), serving)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(called.load(Ordering::SeqCst), calls);
    }
}
#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn unix_listener() {
    let scratch = straumr_test_support::Scratch::new("portal");
    let path = scratch.path().join("s.sock");
    // A crashed predecessor leaves its socket file; the restart must not fail.
    drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
    let local = runtime::Local::bind(&path).unwrap();
    // A second bind while this one listens is refused and keeps the path.
    assert_eq!(
        runtime::Local::bind(&path).err().unwrap().kind(),
        std::io::ErrorKind::AddrInUse
    );
    let mut app = App::default();
    app.route(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        |r| async move {
            assert!(matches!(r.info.peer, Peer::Unix));
            assert_eq!(r.info.listener, 7);
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
                .close()
                .into()
        },
    );
    let (tx, rx) = oneshot::channel();
    let mut server = Server::new(app);
    server.listener = 7;
    let task = tokio::spawn(local.serve(server, async { rx.await.unwrap() }));
    let mut s = tokio::net::UnixStream::connect(&path).await.unwrap();
    s.write_all(GET).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 204"));
    tx.send(()).unwrap();
    task.await.unwrap().unwrap();
    assert!(!std::path::Path::new(&path).exists());
}

#[tokio::test(flavor = "current_thread")]
async fn cancelled_demand_and_error_latch() {
    for test in 0..3 {
        let (mut peer, s) = tokio::io::duplex(2048);
        let mut app = App::default();
        app.permissive_cors();
        app.layer(move |r, next| async move {
            use straumr_server::blocking::FailureCause;
            let reply = next.run(r).await;
            match test {
                0 => assert_eq!(reply.request_failure(), None),
                1 => assert_eq!(
                    reply.request_failure(),
                    Some(RequestFailure::Upload(FailureCause::Timeout))
                ),
                _ => assert!(matches!(
                    reply.request_failure(),
                    Some(RequestFailure::Upload(FailureCause::Malformed(_)))
                )),
            }
            reply
        });
        app.route(
            straumr_server::Method::POST,
            "/",
            BodyLimit(4096),
            move |mut r| async move {
                use futures_lite::AsyncReadExt;
                if test == 0 {
                    assert!(
                        timeout(Duration::from_millis(5), r.body.read(&mut [0; 1]))
                            .await
                            .is_err()
                    );
                    drop(r.body);
                    sleep(Duration::from_millis(100)).await;
                    return Response::new(straumr_server::FinalStatus::FORBIDDEN).into();
                }
                assert!(r.body.read(&mut [0; 1]).await.is_err());
                assert!(r.body.read(&mut [0; 1]).await.is_err());
                if test == 1 {
                    return Response::new(straumr_server::FinalStatus::OK).into();
                }
                Response::text(
                    straumr_server::FinalStatus::BAD_REQUEST,
                    "application rejected framing",
                )
                .into()
            },
        );
        peer.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n")
            .await
            .unwrap();
        if test == 2 {
            peer.write_all(b"nothex\r\n").await.unwrap();
        }
        let cfg = Config {
            transport: straumr_server::TransportConfig {
                linger_timeout: SHORT,
                ..Default::default()
            },
            upload_timeout: SHORT,
            ..Config::default()
        };
        timeout(
            Duration::from_secs(2),
            runtime::serve_connection(s, &app, cfg, ContextInfo::default()),
        )
        .await
        .unwrap()
        .unwrap();
        let mut out = String::new();
        peer.read_to_string(&mut out).await.unwrap();
        assert!(
            out.starts_with(&format!("HTTP/1.1 {}", [403, 408, 400][test])),
            "{out}"
        );
        assert!(out.contains("access-control-allow-origin: *"));
        if test == 2 {
            assert!(out.ends_with("application rejected framing"));
        }
    }
}
#[tokio::test(flavor = "current_thread")]
async fn separate_idle_timer() {
    let (mut peer, s) = tokio::io::duplex(512);
    let mut app = App::default();
    app.route(straumr_server::Method::GET, "/", BodyLimit(0), |_| async {
        Response::new(straumr_server::FinalStatus::NO_CONTENT).into()
    });
    let cfg = Config {
        exchange: straumr_server::ExchangeConfig {
            head_timeouts: straumr_server::HeadTimeouts {
                head: SHORT,
                idle: Some(Duration::from_millis(500)),
            },
            ..straumr_server::ExchangeConfig::streaming()
        },
        ..Config::default()
    };
    let task = tokio::spawn(async move {
        runtime::serve_connection(s, &app, cfg, ContextInfo::default())
            .await
            .unwrap()
    });
    peer.write_all(GET).await.unwrap();
    let mut out = [0; 128];
    let n = peer.read(&mut out).await.unwrap();
    assert!(out[..n].starts_with(b"HTTP/1.1 204"));
    sleep(Duration::from_millis(120)).await;
    peer.write_all(GET).await.unwrap();
    peer.shutdown().await.unwrap();
    let mut response = String::new();
    peer.read_to_string(&mut response).await.unwrap();
    assert!(response.contains("HTTP/1.1 204"));
    task.await.unwrap();
}
#[tokio::test(flavor = "current_thread")]
async fn early_websocket_frame() {
    let (mut peer, s) = tokio::io::duplex(1024);
    let mut app = App::default();
    app.route(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        |r| async move {
            let h = r.head.view();
            let req =
                straumr_ws::ServerHandshake::from_request(&h.method(), h.target(), h.headers())
                    .unwrap();
            Reply::upgrade(
                Response::switching_protocols("websocket")
                    .header("sec-websocket-accept", req.accept_key().as_bytes()),
                (),
            )
        },
    );
    peer.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n\x81\x81\x01\x02\x03\x04Y").await.unwrap();
    let up = runtime::serve_connection(s, &app, Config::default(), ContextInfo::default())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(up.leftover.len(), 7);
    let mut ws = straumr_ws::tokio::WebSocket::from_upgraded(
        up.stream,
        &up.leftover,
        straumr_ws::Connection::server(),
    );
    assert_eq!(ws.recv().await.unwrap().unwrap().as_text(), Some("X"));
}

#[tokio::test(flavor = "current_thread")]
async fn stalled_upload_never_fakes_eof() {
    let mut app = App::default();
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    app.route(
        straumr_server::Method::POST,
        "/",
        BodyLimit(100),
        move |r| {
            let tx = tx.clone();
            async move {
                tokio::spawn(async move {
                    tx.send(r.body.collect(BodyLimit(100)).await).await.unwrap();
                });
                std::future::pending().await
            }
        },
    );
    let (mut peer, s) = tokio::io::duplex(1024);
    let task = tokio::spawn(async move {
        runtime::serve_connection(s, &app, Config::default(), ContextInfo::default()).await
    });
    peer.write_all(
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\nExpect: 100-continue\r\n\r\n",
    )
    .await
    .unwrap();
    let mut prefix = [0; 12];
    peer.read_exact(&mut prefix).await.unwrap();
    assert_eq!(&prefix, b"HTTP/1.1 100");
    task.abort();
    assert!(task.await.is_err());
    assert!(rx.recv().await.unwrap().is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn request_budget_covers_upload_and_handler_but_not_subscription() {
    let mut app = App::default();
    app.layer(|r, next| async move {
        let reply = next.run(r).await;
        if reply.response().status() == 503 {
            assert_eq!(
                reply.request_failure(),
                Some(RequestFailure::RequestTimeout)
            );
        }
        reply.header("x-observed", "yes")
    });
    app.request_timeout(SHORT);
    app.route(
        straumr_server::Method::POST,
        "/",
        BodyLimit(1024),
        |r| async move {
            r.body.collect(BodyLimit(1024)).await.unwrap();
            Response::new(straumr_server::FinalStatus::NO_CONTENT).into()
        },
    );
    app.route(straumr_server::Method::GET, "/", BodyLimit(0), |_| {
        std::future::pending()
    });
    app.route(
        straumr_server::Method::GET,
        "/alerts/json",
        BodyLimit(0),
        |_| async {
            let (mut tx, rx) = tokio::io::duplex(64);
            tokio::spawn(async move {
                sleep(SHORT * 2).await;
                tx.write_all(b"{}\n").await.unwrap();
            });
            Reply::tokio(
                Response::new(straumr_server::FinalStatus::OK).close(),
                None,
                rx,
            )
        },
    );
    for (request, status) in [
        ("GET / HTTP/1.1\r\nHost: a\r\n\r\n", 503),
        (
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\n",
            503,
        ),
        ("GET /alerts/json HTTP/1.1\r\nHost: a\r\n\r\n", 200),
    ] {
        let (mut peer, s) = tokio::io::duplex(1024);
        peer.write_all(request.as_bytes()).await.unwrap();
        let cfg = Config {
            transport: straumr_server::TransportConfig {
                linger_timeout: Duration::ZERO,
                ..Default::default()
            },
            ..Config::default()
        };
        timeout(
            Duration::from_secs(2),
            runtime::serve_connection(s, &app, cfg, ContextInfo::default()),
        )
        .await
        .unwrap()
        .unwrap();
        let mut out = String::new();
        peer.read_to_string(&mut out).await.unwrap();
        assert!(out.starts_with(&format!("HTTP/1.1 {status}")), "{out}");
        assert!(out.contains("x-observed: yes"));
        if status == 200 {
            assert!(out.ends_with("{}\n\r\n0\r\n\r\n"));
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn admission_waiters_expire_together_and_idle_slots_are_reused() {
    let mut app = App::default();
    let release = std::sync::Arc::new(tokio::sync::Notify::new());
    let ready = std::sync::Arc::<_>::clone(&release);
    app.route(straumr_server::Method::GET, "/", BodyLimit(0), move |req| {
        let ready = std::sync::Arc::<_>::clone(&ready);
        async move {
            if req.info.id == 1 {
                let (mut tx, reply) = runtime::sse();
                tokio::spawn(async move {
                    ready.notified().await;
                    tx.shutdown().await.unwrap();
                });
                reply
            } else {
                Response::new(straumr_server::FinalStatus::NO_CONTENT)
                    .close()
                    .into()
            }
        }
    });
    let mut server = Server::new(app);
    let stats = server.admission_stats();
    server.admission.max_connections = 1;
    server.admission.max_pending = 4;
    server.admission.admission_timeout = Duration::from_millis(200);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = oneshot::channel();
    let task = tokio::spawn(server.tcp(listener, async { rx.await.unwrap() }));
    let mut active = TcpStream::connect(addr).await.unwrap();
    active.write_all(GET).await.unwrap();
    let mut prefix = [0; 12];
    active.read_exact(&mut prefix).await.unwrap();
    assert_eq!(&prefix, b"HTTP/1.1 200");
    let mut waiting = Vec::new();
    for _ in 0..4 {
        waiting.push(TcpStream::connect(addr).await.unwrap());
    }
    let mut overflow = TcpStream::connect(addr).await.unwrap();
    assert_eq!(
        timeout(SHORT, overflow.read(&mut prefix))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    timeout(Duration::from_millis(600), async {
        for mut s in waiting {
            assert_eq!(s.read(&mut prefix).await.unwrap(), 0);
        }
    })
    .await
    .unwrap();
    assert_eq!(stats.rejected(), 5);
    let mut next = TcpStream::connect(addr).await.unwrap();
    next.write_all(GET).await.unwrap();
    release.notify_one();
    timeout(Duration::from_secs(1), next.read_exact(&mut prefix))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&prefix, b"HTTP/1.1 204");
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn erroring_download_never_commits_the_final_block() {
    use std::io::Read;
    struct Failed;
    impl Read for Failed {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("fixture stream interrupted"))
        }
    }
    for (len, method) in [
        (Some(0), "GET"),
        (Some(3), "GET"),
        (None, "GET"),
        (Some(0), "HEAD"),
    ] {
        let mut app = App::default();
        app.route(
            straumr_server::Method::GET,
            "/",
            BodyLimit(0),
            move |_| async move {
                let bytes: &[u8] = if len == Some(0) { b"" } else { b"abc" };
                Reply::reader(
                    Response::new(straumr_server::FinalStatus::OK).close(),
                    len,
                    Read::chain(bytes, Failed),
                )
            },
        );
        let (mut peer, s) = tokio::io::duplex(1024);
        peer.write_all(format!("{method} / HTTP/1.1\r\nHost: a\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let result =
            runtime::serve_connection(s, &app, Config::default(), ContextInfo::default()).await;
        let mut out = String::new();
        peer.read_to_string(&mut out).await.unwrap();
        let (headers, body) = out.split_once("\r\n\r\n").unwrap();
        if method == "HEAD" {
            result.unwrap();
            assert!(headers.starts_with("HTTP/1.1 200"));
        } else if len == Some(0) {
            result.unwrap();
            assert!(headers.starts_with("HTTP/1.1 500"));
        } else {
            assert!(result.is_err());
            assert!(headers.starts_with("HTTP/1.1 200"));
            if len.is_some() {
                assert!(body.len() < 3);
            } else {
                assert_eq!(body, "3\r\nabc\r\n");
            }
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn zero_linger_still_finishes_the_response() {
    let (stream, mut client) = tokio::io::duplex(1024);
    client
        .write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n")
        .await
        .unwrap();
    let mut app = App::default();
    app.route(
        straumr_server::Method::POST,
        "/",
        BodyLimit(10),
        |_| async { Response::new(straumr_server::FinalStatus::FORBIDDEN).into() },
    );
    let config = Config {
        transport: straumr_server::TransportConfig {
            linger_timeout: Duration::ZERO,
            ..Default::default()
        },
        ..Config::default()
    };
    timeout(
        Duration::from_secs(1),
        runtime::serve_connection(stream, &app, config, ContextInfo::default()),
    )
    .await
    .expect("the driver must not wait for the unread body")
    .unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert!(response.starts_with(b"HTTP/1.1 403 "));
}

#[tokio::test(flavor = "current_thread")]
async fn handler_panic_reports_connection_identity() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use straumr_diagnostics::{Event, ServerPhase};

    const LISTENER: usize = 453;
    static PANICKED: AtomicU64 = AtomicU64::new(0);
    straumr_diagnostics::set_observer(|event| {
        if let Event::ServerPanicked {
            id,
            listener: LISTENER,
            phase: ServerPhase::Handler,
        } = event
        {
            PANICKED.store(id, Ordering::Relaxed);
        }
    })
    .expect("test observer is the only observer in this binary");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut app = App::default();
    app.route(straumr_server::Method::GET, "/", BodyLimit(0), |_| async {
        panic!("test handler panic")
    });
    let mut server = Server::new(app);
    server.listener = LISTENER;
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(server.tcp(listener, async { drop(stopped.await) }));
    let mut conn = TcpStream::connect(addr).await.unwrap();
    conn.write_all(GET).await.unwrap();
    let mut response = Vec::new();
    timeout(Duration::from_secs(2), conn.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
    assert_eq!(PANICKED.load(Ordering::Relaxed), 1);
}

#[tokio::test(flavor = "current_thread")]
async fn partial_head_timeout_uses_configured_presentation() {
    use straumr_server::{HeadErrors, HeadTimeouts};
    let mut app = App::default();
    app.permissive_cors();
    for head_errors in [HeadErrors::Detailed, HeadErrors::Empty] {
        let cfg = Config {
            exchange: straumr_server::ExchangeConfig {
                head_errors,
                head_timeouts: HeadTimeouts {
                    head: SHORT,
                    idle: None,
                },
                ..straumr_server::ExchangeConfig::streaming()
            },
            ..Config::default()
        };
        let (s, mut peer) = tokio::io::duplex(512);
        peer.write_all(b"GET /").await.unwrap();
        assert!(
            runtime::serve_connection(s, &app, cfg, ContextInfo::default())
                .await
                .unwrap()
                .is_none()
        );
        let mut out = String::new();
        peer.read_to_string(&mut out).await.unwrap();
        match head_errors {
            HeadErrors::Detailed => {
                assert!(out.starts_with("HTTP/1.1 408"));
                assert!(out.contains("connection: close"));
                assert!(out.contains("access-control-allow-origin: *"));
            }
            HeadErrors::Empty => assert!(out.is_empty()),
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn listeners_share_admission_ids_and_idle_eviction() {
    let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = first.local_addr().unwrap();
    let b = second.local_addr().unwrap();
    let mut app = App::default();
    app.route(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        |r| async move {
            Response::text(
                straumr_server::FinalStatus::OK,
                &format!("{}-{}", r.info.listener, r.info.id),
            )
            .into()
        },
    );
    let mut server = Server::new(app);
    server.listener = 8;
    server.admission.max_connections = 1;
    server.admission.max_pending = 1;
    let (stop, rx) = oneshot::channel();
    let task = tokio::spawn(server.tcp([first, second], async { rx.await.unwrap() }));
    let mut idle = TcpStream::connect(a).await.unwrap();
    idle.write_all(GET).await.unwrap();
    let mut response = Vec::new();
    while !response.ends_with(b"\r\n\r\n8-1") {
        assert_ne!(
            timeout(SHORT, idle.read_buf(&mut response))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(response.len() < 512);
    }
    let mut next = TcpStream::connect(b).await.unwrap();
    next.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    timeout(Duration::from_secs(1), next.read_to_string(&mut out))
        .await
        .unwrap()
        .unwrap();
    assert!(out.ends_with("\r\n\r\n9-2"), "{out}");
    assert_eq!(
        timeout(SHORT, idle.read(&mut [0])).await.unwrap().unwrap(),
        0
    );
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn mixed_listeners_share_slots_and_shutdown() {
    let scratch = straumr_test_support::Scratch::new("mixed");
    let path = scratch.path().join("s.sock");
    let local = runtime::Local::bind(&path).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut app = App::default();
    app.route(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        |r| async move {
            assert!(matches!(r.info.peer, Peer::Unix));
            assert_eq!(r.info.listener, 1);
            Response::new(straumr_server::FinalStatus::NO_CONTENT).into()
        },
    );
    let mut server = Server::new(app);
    server.admission.max_connections = 1;
    server.admission.max_pending = 0;
    let stats = server.admission_stats();
    let (stop, rx) = oneshot::channel();
    let task = tokio::spawn(server.serve(
        [
            runtime::Listener::Tcp(listener),
            runtime::Listener::Local(local),
        ],
        async { rx.await.unwrap() },
    ));
    let mut active = tokio::net::UnixStream::connect(&path).await.unwrap();
    active.write_all(GET).await.unwrap();
    let mut prefix = [0; 12];
    active.read_exact(&mut prefix).await.unwrap();
    assert_eq!(&prefix, b"HTTP/1.1 204");
    let mut rejected = TcpStream::connect(addr).await.unwrap();
    assert_eq!(
        timeout(SHORT, rejected.read(&mut prefix))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert_eq!(stats.rejected(), 1);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
    assert!(!path.exists());
}

#[tokio::test(flavor = "current_thread")]
async fn invalid_listener_ranges_fail_before_serving() {
    let error = Server::new(App::default())
        .tcp([], std::future::pending())
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    let mut server = Server::new(App::default());
    server.listener = usize::MAX;
    let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let error = server
        .tcp(vec![a, b], std::future::pending())
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

#[tokio::test(flavor = "current_thread")]
async fn total_deadline_preempts_the_first_read() {
    let (s, _peer) = tokio::io::duplex(256);
    let mut cfg = Config::default();
    cfg.transport.connection_timeout = Some(Duration::ZERO);
    let result = timeout(
        SHORT,
        runtime::serve_connection(s, &App::default(), cfg, ContextInfo::default()),
    )
    .await
    .unwrap();
    assert!(matches!(result,Err(e) if e.kind()==io::ErrorKind::TimedOut));
}

/// A synchronous layer runs on a worker, which may block. An asynchronous one
/// behind it can move the request to a thread of the runtime, which may not.
#[tokio::test(flavor = "current_thread")]
async fn a_request_that_leaves_its_worker_takes_no_leave_to_block_along() {
    let app = |handle: tokio::runtime::Handle, sync: bool| {
        let (tx, rx) = std::sync::mpsc::channel();
        let mut app = App::default();
        if sync {
            app.sync_layer(|req, next| next.run(req));
        }
        app.layer(move |req, next| {
            let handle = handle.clone();
            async move { handle.spawn(next.run(req)).await.unwrap() }
        });
        app.blocking_route(straumr_server::Method::GET, "/", BodyLimit(0), move |_| {
            tx.send(std::thread::current().id()).unwrap();
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
        });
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
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = blocking::Server::new(app).tcp(listener);
    let stop = server.shutdown_handle();
    let task = std::thread::spawn(move || server.serve());
    let mut peer = TcpStream::connect(addr).await.unwrap();
    peer.write_all(GET).await.unwrap();
    let mut status = [0; 12];
    peer.read_exact(&mut status).await.unwrap();
    assert_eq!(&status, b"HTTP/1.1 204");
    assert_ne!(ran_on.try_recv().unwrap(), executor);
    stop.shutdown();
    assert_eq!(task.join().unwrap().unwrap(), 0);
}

/// A goodbye the evicted peer does not take, with no limit to writing.
#[tokio::test]
async fn an_evicted_peer_makes_room_whether_or_not_it_takes_the_goodbye() {
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
    static GOODBYES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    struct Stuck(tokio::net::TcpStream);
    impl AsyncRead for Stuck {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for Stuck {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, data)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            GOODBYES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Poll::Pending
        }
    }
    let mut app = App::default();
    app.route(straumr_server::Method::GET, "/", BodyLimit(0), |_| async {
        Response::new(straumr_server::FinalStatus::NO_CONTENT).into()
    });
    let mut server = Server::new(app);
    server.admission.max_connections = 1;
    server.admission.max_pending = 1;
    server.admission.drain_timeout = Duration::ZERO;
    server.config.transport.write_timeout = Duration::MAX;
    server.config.transport.linger_timeout = Duration::ZERO;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let peers = async {
        let mut open = Vec::new();
        for _ in 0..3 {
            let mut peer = tokio::net::TcpStream::connect(addr).await.unwrap();
            peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
                .await
                .unwrap();
            let mut status = [0; 12];
            tokio::time::timeout(Duration::from_secs(3), peer.read_exact(&mut status))
                .await
                .expect("the place is taken")
                .unwrap();
            assert_eq!(&status, b"HTTP/1.1 204");
            open.push(peer);
        }
        // One for each of those that had to go.
        assert_eq!(GOODBYES.load(std::sync::atomic::Ordering::SeqCst), 2);
    };
    server
        .tcp_with(
            listener,
            peers,
            |socket| async { Ok(Stuck(socket)) },
            |_| async { Ok(()) },
        )
        .await
        .unwrap();
}
