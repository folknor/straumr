#![cfg(all(feature = "web", feature = "tokio"))]
mod lifecycle;
use std::{io, time::Duration};
use straumr_server::{
    BodyLimit, EventSink, InvalidSetting, Response,
    web::{
        runtime::{self, Server},
        *,
    },
};
use straumr_test_support::Peer as Client;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::{sleep, timeout},
};
fn fails() -> Response {
    panic!("test handler panic")
}
const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
const SHORT: Duration = Duration::from_millis(75);
const LONG: Duration = Duration::from_secs(5);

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
            heartbeat: straumr_server::NonZeroDuration::new(Duration::MAX).unwrap(),
            ..Config::default()
        };
        let result = timeout(
            Duration::from_secs(2),
            runtime::serve_connection(s, &app, cfg, ContextInfo::default(), EventSink::default()),
        )
        .await
        .unwrap();
        let error = result.err().unwrap();
        if kind <= 1 {
            assert_eq!(error.error.kind(), io::ErrorKind::TimedOut);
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

    // Direct callers can take state, but run no session.
    for tokio in [false, true] {
        let mut app = App::default();
        app.route(
            straumr_server::Method::GET,
            "/",
            BodyLimit(0),
            move |_| async move {
                let head = Response::switching_protocols("websocket");
                if tokio {
                    Reply::takeover_tokio(head, |_| async { panic!("wrong driver") })
                } else {
                    Reply::takeover(head, |_| panic!("wrong driver"))
                }
            },
        );
        let (s, mut peer) = tokio::io::duplex(1024);
        peer.write_all(SWITCH).await.unwrap();
        let up = runtime::serve_connection(
            s,
            &app,
            Config::default(),
            ContextInfo::default(),
            EventSink::default(),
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
async fn shutdown_during_upload_and_upgrade() {
    for ws in [false, true] {
        let (entered, mut running) = tokio::sync::mpsc::unbounded_channel();
        let mut app = App::default();
        app.route(straumr_server::Method::GET, "/", BodyLimit(0), move |_| {
            let entered = entered.clone();
            async {
                let head = Response::switching_protocols("websocket");
                Reply::takeover_tokio(head, |up| async move {
                    let _held = up;
                    entered.send(()).unwrap();
                    std::future::pending().await
                })
            }
        });
        app.route(
            straumr_server::Method::POST,
            "/",
            BodyLimit(10),
            |r| async move {
                drop(r.body.collect(BodyLimit(10)).await);
                Response::new(straumr_server::FinalStatus::OK)
            },
        );
        let mut server = Server::new(app);
        server.admission.drain_timeout = SHORT;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, rx) = oneshot::channel();
        let task = tokio::spawn(server.tcp(listener, async { rx.await.unwrap() }));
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
        if ws {
            timeout(LONG, running.recv()).await.unwrap().unwrap();
        }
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
/// A peer that comes during the drain is refused and does not wait for a server
/// that will not answer, and a successor can have the address.
#[tokio::test(flavor = "current_thread")]
async fn a_stopped_server_closes_its_listeners_before_it_drains() {
    use std::sync::Arc;
    use tokio::sync::Notify;
    let (entered, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let mut app = App::default();
    let (seen, gate) = (Arc::clone(&entered), Arc::clone(&release));
    app.route(straumr_server::Method::GET, "/", BodyLimit(0), move |_| {
        let (seen, gate) = (Arc::clone(&seen), Arc::clone(&gate));
        async move {
            seen.notify_one();
            gate.notified().await;
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = oneshot::channel();
    let task = tokio::spawn(Server::new(app).tcp(listener, async { rx.await.unwrap() }));
    let mut busy = TcpStream::connect(addr).await.unwrap();
    busy.write_all(GET).await.unwrap();
    timeout(LONG, entered.notified()).await.unwrap();
    stop.send(()).unwrap();
    timeout(LONG, async {
        while TcpStream::connect(addr).await.is_ok() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("it still listens");
    assert!(!task.is_finished());
    release.notify_one();
    let mut out = String::new();
    timeout(LONG, busy.read_to_string(&mut out))
        .await
        .unwrap()
        .unwrap();
    assert!(out.starts_with("HTTP/1.1 204"), "{out}");
    task.await.unwrap().unwrap();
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
            Response::new(straumr_server::FinalStatus::NO_CONTENT).close()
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
            use straumr_server::{BodyError, UploadLimit};
            let reply = next.run(r).await;
            match test {
                0 => assert!(reply.upload_failure().is_none()),
                1 => assert!(matches!(
                    reply.upload_failure(),
                    Some(BodyError::Timeout(UploadLimit::Progress))
                )),
                _ => assert!(matches!(
                    reply.upload_failure(),
                    Some(BodyError::Malformed(_))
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
                    return Response::new(straumr_server::FinalStatus::FORBIDDEN);
                }
                assert!(r.body.read(&mut [0; 1]).await.is_err());
                assert!(r.body.read(&mut [0; 1]).await.is_err());
                if test == 1 {
                    return Response::new(straumr_server::FinalStatus::OK);
                }
                Response::text(
                    straumr_server::FinalStatus::BAD_REQUEST,
                    "application rejected framing",
                )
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
            runtime::serve_connection(s, &app, cfg, ContextInfo::default(), EventSink::default()),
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
        Response::new(straumr_server::FinalStatus::NO_CONTENT)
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
        runtime::serve_connection(s, &app, cfg, ContextInfo::default(), EventSink::default())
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
    let (up, ()) = runtime::serve_connection(
        s,
        &app,
        Config::default(),
        ContextInfo::default(),
        EventSink::default(),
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
                std::future::pending::<Response>().await
            }
        },
    );
    let (mut peer, s) = tokio::io::duplex(1024);
    let task = tokio::spawn(async move {
        runtime::serve_connection(
            s,
            &app,
            Config::default(),
            ContextInfo::default(),
            EventSink::default(),
        )
        .await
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
        assert_eq!(reply.timed_out(), reply.response().status() == 503);
        reply.header("x-observed", "yes")
    });
    app.request_timeout(SHORT);
    app.route(
        straumr_server::Method::POST,
        "/",
        BodyLimit(1024),
        |r| async move {
            r.body.collect(BodyLimit(1024)).await.unwrap();
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
        },
    );
    app.route(straumr_server::Method::GET, "/", BodyLimit(0), |_| {
        std::future::pending::<Response>()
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
            runtime::serve_connection(s, &app, cfg, ContextInfo::default(), EventSink::default()),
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
    let asked = std::sync::atomic::AtomicBool::new(false);
    app.route(straumr_server::Method::GET, "/", BodyLimit(0), move |_| {
        let ready = std::sync::Arc::<_>::clone(&ready);
        let first = !asked.swap(true, std::sync::atomic::Ordering::Relaxed);
        async move {
            if first {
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
        let result = runtime::serve_connection(
            s,
            &app,
            Config::default(),
            ContextInfo::default(),
            EventSink::default(),
        )
        .await;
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
        |_| async { Response::new(straumr_server::FinalStatus::FORBIDDEN) },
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
        runtime::serve_connection(
            stream,
            &app,
            config,
            ContextInfo::default(),
            EventSink::default(),
        ),
    )
    .await
    .expect("the driver must not wait for the unread body")
    .unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert!(response.starts_with(b"HTTP/1.1 403 "));
}

/// The tasks of connections that ended with a panic themselves. One test here has any.
static TASKS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The connections that panicked, by the listener number of each test. Call it
/// before the panic as well, so that somebody listens.
fn panics(listener: usize) -> Vec<(u64, straumr_diagnostics::ServerPhase)> {
    use std::sync::{Mutex, Once};
    use straumr_diagnostics::{Event, ServerPhase};
    static SEEN: Mutex<Vec<(usize, u64, ServerPhase)>> = Mutex::new(Vec::new());
    static INSTALLED: Once = Once::new();
    INSTALLED.call_once(|| {
        straumr_diagnostics::set_observer(|event| {
            if let Event::ServerPanicked { connection, phase } = event {
                let seen = (connection.listener, connection.id, phase);
                SEEN.lock().unwrap().push(seen);
            }
            if let Event::ServerTaskPanicked { connection } = event {
                assert!(connection.server != 0 && connection.id != 0);
                assert_eq!(connection.listener, 0);
                TASKS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        })
        .expect("test observer is the only observer in this binary");
    });
    let seen = SEEN.lock().unwrap();
    let ours = seen.iter().filter(|(at, ..)| *at == listener);
    ours.map(|&(_, id, phase)| (id, phase)).collect()
}

/// A call of its own, not a server's, whose waker says when it was woken.
fn polled(
    call: impl Future<Output = Reply>,
) -> (
    std::pin::Pin<Box<impl Future<Output = Reply>>>,
    std::sync::mpsc::Receiver<()>,
) {
    use std::sync::{Arc, mpsc};
    struct Rung(mpsc::Sender<()>);
    impl std::task::Wake for Rung {
        fn wake(self: Arc<Self>) {
            let _heard = self.0.send(());
        }
    }
    let (tx, rung) = mpsc::channel();
    let waker = Arc::new(Rung(tx)).into();
    let mut call = Box::pin(call);
    let first = call
        .as_mut()
        .poll(&mut std::task::Context::from_waker(&waker));
    assert!(first.is_pending());
    (call, rung)
}
fn request(id: u64, listener: usize) -> Request {
    let mut conn = straumr_http_core::ServerConn::new();
    assert_eq!(conn.feed(GET), GET.len());
    let straumr_http_core::ServerEvent::Request(head) = conn.poll().unwrap() else {
        panic!("request")
    };
    let mut request = Request::new(head.to_owned(), Vec::new());
    (request.info.id, request.info.listener) = (id, listener);
    request
}

#[test]
fn a_panic_is_reported_once_whenever_its_waiter_leaves() {
    use std::sync::{Mutex, mpsc};
    use straumr_diagnostics::ServerPhase;
    const LISTENER: usize = 454;
    static BOMB: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    /// Dropped with the panic nobody took.
    struct Bomb;
    impl Drop for Bomb {
        fn drop(&mut self) {
            panic!("test payload panic");
        }
    }
    assert_eq!(panics(LISTENER), []);
    let (release, gate) = mpsc::channel::<()>();
    let gate = Mutex::new(gate);
    let (entered, running) = mpsc::channel();
    let mut app = App::default();
    app.blocking_route(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        move |_| -> Response {
            entered.send(()).unwrap();
            gate.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .recv()
                .unwrap();
            if BOMB.load(std::sync::atomic::Ordering::SeqCst) {
                std::panic::panic_any(Bomb);
            }
            panic!("test handler panic")
        },
    );
    // A layer that makes a request of its own does not hide the connection.
    app.layer(|req, next| {
        let id = req.info.id;
        BOMB.store(id == 2, std::sync::atomic::Ordering::SeqCst);
        next.run(request(0, 0))
    });
    let mut expected = Vec::new();
    for id in 0..3 {
        let (call, rung) = polled(app.call(request(id, LISTENER)));
        // Before that, nobody would run it for a waiter that has left.
        running.recv_timeout(LONG).unwrap();
        if id == 0 {
            // It is told of the panic, and leaves before it looks.
            release.send(()).unwrap();
            rung.recv_timeout(LONG).unwrap();
            drop(call);
        } else {
            drop(call);
            release.send(()).unwrap();
        }
        expected.push((id, ServerPhase::Handler));
        let start = std::time::Instant::now();
        while panics(LISTENER).len() < expected.len() {
            assert!(start.elapsed() < LONG, "nobody reports {id}");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(panics(LISTENER), expected);
    }
}

/// What something panicked with panics as well when it is dropped, and is not heard of outside
/// of the connection: a handler, and an error that a session returned and that nobody listens
/// for, which goes in the connection's task when all else is done.
#[tokio::test(flavor = "current_thread")]
async fn a_panic_whose_payload_panics_ends_only_its_connection() {
    use std::sync::atomic::Ordering::SeqCst;
    const LISTENER: usize = 0;
    const SWITCH: &[u8] =
        b"GET /up HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: demo\r\n\r\n";
    struct Bomb;
    impl Drop for Bomb {
        fn drop(&mut self) {
            panic!("test payload panic");
        }
    }
    #[derive(Debug)]
    struct Failed;
    impl std::fmt::Display for Failed {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("test session")
        }
    }
    impl std::error::Error for Failed {}
    impl Drop for Failed {
        fn drop(&mut self) {
            std::panic::panic_any(Bomb);
        }
    }
    let mut app = App::default();
    app.route(straumr_server::Method::GET, "/", BodyLimit(0), |_| async {
        std::panic::panic_any(Bomb) as Response
    });
    app.route(
        straumr_server::Method::GET,
        "/up",
        BodyLimit(0),
        |_| async {
            Reply::takeover_tokio(Response::switching_protocols("demo"), |_| async {
                Err(io::Error::other(Failed))
            })
        },
    );
    let before = panics(LISTENER).len();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = oneshot::channel();
    let task = tokio::spawn(Server::new(app).tcp(listener, async { rx.await.unwrap() }));
    for (request, tasks) in [(GET, 0), (SWITCH, 1), (GET, 1)] {
        let mut peer = TcpStream::connect(addr).await.unwrap();
        peer.write_all(request).await.unwrap();
        let mut out = Vec::new();
        // Closed with nothing said, or reset.
        let read = timeout(LONG, peer.read_to_end(&mut out)).await.unwrap();
        assert!(read.is_err() || out.is_empty() || request == SWITCH);
        timeout(LONG, async {
            while TASKS.load(SeqCst) < tasks {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the task of the connection is told of");
        assert_eq!(TASKS.load(SeqCst), tasks);
    }
    assert!(panics(LISTENER).len() >= before + 2);
    stop.send(()).unwrap();
    timeout(LONG, task).await.unwrap().unwrap().unwrap();
}

/// The connection ends while a worker runs a body, one that should be empty or
/// one that has begun. The report names it, whatever request the reply was made
/// for.
#[tokio::test(flavor = "current_thread")]
async fn a_late_panic_of_a_body_is_reported_for_its_connection() {
    for (listener, len) in [(455, Some(0)), (456, None)] {
        late_panic(listener, len).await;
    }
}
async fn late_panic(listener: usize, len: Option<u64>) {
    assert_eq!(panics(listener), []);
    let (release, gate) = std::sync::mpsc::channel::<()>();
    let gate = std::sync::Arc::new(std::sync::Mutex::new(gate));
    let (entered, running) = async_channel::bounded(1);
    let mut inner = App::default();
    inner.route(straumr_server::Method::GET, "/", BodyLimit(0), move |_| {
        let (entered, gate) = (entered.clone(), std::sync::Arc::clone(&gate));
        async move {
            let head = Response::new(straumr_server::FinalStatus::OK);
            Reply::writer(head, len, move |_| {
                entered.send_blocking(()).unwrap();
                gate.lock().unwrap().recv().unwrap();
                panic!("test producer panic")
            })
        }
    });
    let inner = std::sync::Arc::new(inner);
    let mut app = App::default();
    app.route(straumr_server::Method::GET, "/", BodyLimit(0), move |_| {
        let inner = std::sync::Arc::clone(&inner);
        async move { inner.call(request(0, 0)).await }
    });
    let (stream, mut peer) = tokio::io::duplex(1024);
    peer.write_all(GET).await.unwrap();
    let mut info = ContextInfo::default();
    (info.id, info.listener) = (7, listener);
    let serving = tokio::spawn(async move {
        let done =
            runtime::serve_connection(stream, &app, Config::default(), info, EventSink::default())
                .await;
        done.map(drop)
    });
    timeout(LONG, running.recv()).await.unwrap().unwrap();
    serving.abort();
    assert!(serving.await.unwrap_err().is_cancelled());
    assert_eq!(panics(listener), []);
    release.send(()).unwrap();
    timeout(LONG, async {
        while panics(listener).is_empty() {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("nobody reports it");
    let response = straumr_diagnostics::ServerPhase::Response;
    assert_eq!(panics(listener), [(7, response)]);
}

/// An application on the blocking server that gives requests to a runtime of
/// its own. One thread runs that, so nothing may wait for the peer on it.
struct Moved {
    runtime: tokio::runtime::Handle,
    peer: Client,
    stop: straumr_server::blocking::ShutdownHandle,
    serving: std::thread::JoinHandle<io::Result<usize>>,
    /// Keeps the runtime going.
    driven: oneshot::Sender<()>,
    driver: std::thread::JoinHandle<()>,
}
impl Moved {
    fn start(patience: Duration, app: impl FnOnce(tokio::runtime::Handle) -> App) -> Self {
        let own = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let runtime = own.handle().clone();
        let (driven, end) = oneshot::channel();
        let driver = std::thread::spawn(move || {
            own.block_on(async { drop(end.await) });
        });
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = Client::connect(listener.local_addr().unwrap(), LONG);
        let app = app(runtime.clone());
        let mut server = blocking::Server::new(app).tcp(listener);
        server.config.upload_timeout = patience;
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
        self.runtime.spawn(async move { tx.send(()) });
        rx.recv_timeout(LONG).expect("the runtime is held up");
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
        assert_eq!(self.serving.join().unwrap().unwrap(), 0);
        drop(self.driven);
        self.driver.join().unwrap();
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
        let mut moved = Moved::start(LONG * 2, |handle| {
            let mut app = App::default();
            if layered {
                let handle = handle.clone();
                app.layer(move |req, next| {
                    let task = handle.spawn(next.run(req));
                    async { task.await.unwrap() }
                });
            }
            app.route(
                straumr_server::Method::POST,
                "/",
                BodyLimit(6),
                move |req| {
                    let read = waiting(tx.clone(), req.body.collect(BodyLimit(6)));
                    let task = handle.spawn(read);
                    async {
                        let body = task.await.unwrap().unwrap();
                        Response::new(straumr_server::FinalStatus::OK).body(body)
                    }
                },
            );
            app
        });
        // Twice, since all of the body was read.
        for _ in 0..2 {
            moved.send(UPLOAD);
            reads.recv_timeout(LONG).expect("the read blocks");
            moved.runs();
            moved.send(b"abc");
            std::thread::sleep(SHORT);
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
    let mut moved = Moved::start(LONG * 2, |handle| {
        let mut app = App::default();
        app.blocking_route(
            straumr_server::Method::POST,
            "/",
            BodyLimit(6),
            move |req| {
                let read = waiting(tx.clone(), req.body.collect(BodyLimit(6)));
                let body = futures_lite::future::block_on(handle.spawn(read)).unwrap()?;
                io::Result::Ok(Response::new(straumr_server::FinalStatus::OK).body(body))
            },
        );
        app
    });
    moved.send(UPLOAD);
    reads.recv_timeout(LONG).expect("the read blocks");
    moved.runs();
    moved.send(b"abcdef");
    moved.expect("200", "abcdef");
    moved.finish();
}

/// Its silence is the peer's fault only while somebody wants the rest.
#[test]
fn a_body_given_up_elsewhere_is_no_longer_waited_for() {
    let mut moved = Moved::start(SHORT * 4, |handle| {
        let mut app = App::default();
        app.route(
            straumr_server::Method::POST,
            "/",
            BodyLimit(6),
            move |req| {
                let task = handle.spawn(async move {
                    let mut body = req.body;
                    let mut buf = [0; 6];
                    let read = futures_lite::AsyncReadExt::read(&mut body, &mut buf);
                    assert!(timeout(SHORT, read).await.is_err());
                    drop(body);
                    sleep(SHORT * 6).await;
                });
                async {
                    task.await.unwrap();
                    Response::text(straumr_server::FinalStatus::OK, "early")
                }
            },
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
    let mut moved = Moved::start(LONG * 2, |_| {
        let mut app = App::default();
        app.route(
            straumr_server::Method::POST,
            "/",
            BodyLimit(6),
            move |req| {
                let cancelled = cancelled.clone();
                async move {
                    let (mut body, mut buf) = (req.body, [0; 6]);
                    let read = futures_lite::AsyncReadExt::read(&mut body, &mut buf);
                    let first = futures_lite::future::or(async { read.await.ok() }, async {
                        cancelled.recv().await.ok();
                        None
                    });
                    let first = first.await;
                    assert_eq!(first, None);
                    // The read goes on, for whoever asks next.
                    let rest = body.blocking().collect(BodyLimit(6));
                    Response::new(straumr_server::FinalStatus::OK).body(rest.unwrap())
                }
            },
        );
        app
    });
    moved.send(UPLOAD);
    std::thread::sleep(SHORT);
    cancel.send_blocking(()).unwrap();
    std::thread::sleep(SHORT);
    moved.send(b"abcdef");
    moved.expect("200", "abcdef");
    moved.finish();
}

/// An app that is called by a layer ends the upload with its reply, whoever
/// still reads it, and before the exchange is over.
#[test]
fn an_upload_ends_with_the_app_it_was_given_to() {
    let mut moved = Moved::start(LONG * 2, |handle| {
        let (tx, readers) = async_channel::bounded(1);
        let mut inner = App::default();
        inner.route(
            straumr_server::Method::POST,
            "/",
            BodyLimit(6),
            move |req| {
                let (begun, reads) = std::sync::mpsc::channel();
                let read = handle.spawn(waiting(begun, req.body.collect(BodyLimit(6))));
                let tx = tx.clone();
                async move {
                    tx.send(read).await.unwrap();
                    reads.recv_timeout(LONG).expect("the read blocks");
                    Response::text(straumr_server::FinalStatus::OK, "early")
                }
            },
        );
        let inner = std::sync::Arc::new(inner);
        let mut app = App::default();
        app.route(
            straumr_server::Method::POST,
            "/",
            BodyLimit(6),
            move |req| {
                let (inner, readers) = (std::sync::Arc::clone(&inner), readers.clone());
                async move {
                    let reply = inner.call(req).await;
                    let read = readers.recv().await.unwrap().await.unwrap();
                    assert_eq!(read.unwrap_err().io_kind(), io::ErrorKind::UnexpectedEof);
                    reply
                }
            },
        );
        app
    });
    let start = std::time::Instant::now();
    moved.send(UPLOAD);
    moved.expect("200", "early");
    assert!(start.elapsed() < LONG);
    moved.finish();
}

/// The same on Tokio, where the read waits in a task and the peer has nothing
/// more to say.
#[tokio::test(flavor = "current_thread")]
async fn an_upload_ends_with_the_app_it_was_given_to_on_tokio() {
    use std::sync::Arc;
    let (tx, readers) = async_channel::bounded(1);
    let mut inner = App::default();
    inner.route(
        straumr_server::Method::POST,
        "/",
        BodyLimit(6),
        move |req| {
            let tx = tx.clone();
            async move {
                let (begun, reads) = std::sync::mpsc::channel();
                let read = tokio::spawn(waiting(begun, req.body.collect(BodyLimit(6))));
                while reads.try_recv().is_err() {
                    tokio::task::yield_now().await;
                }
                tx.send(read).await.unwrap();
                Response::text(straumr_server::FinalStatus::OK, "early")
            }
        },
    );
    let inner = Arc::new(inner);
    let mut app = App::default();
    app.route(
        straumr_server::Method::POST,
        "/",
        BodyLimit(6),
        move |req| {
            let (inner, readers) = (Arc::clone(&inner), readers.clone());
            async move {
                let reply = inner.call(req).await;
                let read = readers.recv().await.unwrap().await.unwrap();
                assert_eq!(read.unwrap_err().io_kind(), io::ErrorKind::UnexpectedEof);
                reply
            }
        },
    );
    let (stream, mut peer) = tokio::io::duplex(1024);
    peer.write_all(UPLOAD).await.unwrap();
    let config = Config {
        upload_timeout: LONG * 2,
        ..Config::default()
    };
    let serving = tokio::spawn(async move {
        let done = runtime::serve_connection(
            stream,
            &app,
            config,
            ContextInfo::default(),
            EventSink::default(),
        )
        .await;
        done.map(drop)
    });
    let mut out = [0; 17];
    timeout(LONG, peer.read_exact(&mut out))
        .await
        .expect("nobody wakes the reader")
        .unwrap();
    assert_eq!(&out, b"HTTP/1.1 200 OK\r\n");
    drop(peer);
    timeout(LONG, serving).await.unwrap().unwrap().unwrap();
}

/// The read was given up, but the body is kept, and with it the wish for input
/// that the read left behind. Nobody can read the answer to that once the app
/// has replied, so the peer is not told to go on.
#[tokio::test(flavor = "current_thread")]
async fn a_demand_does_not_outlive_the_app_the_upload_was_given_to() {
    use std::sync::Arc;
    let (release, gate) = async_channel::bounded::<()>(1);
    let (kept, body) = async_channel::bounded(1);
    let mut inner = App::default();
    inner.route(
        straumr_server::Method::POST,
        "/",
        BodyLimit(6),
        move |mut req| {
            let kept = kept.clone();
            async move {
                let mut buf = [0; 6];
                let read = futures_lite::AsyncReadExt::read(&mut req.body, &mut buf);
                assert!(futures_lite::future::poll_once(read).await.is_none());
                kept.send(req.body).await.unwrap();
                Response::text(straumr_server::FinalStatus::OK, "early")
            }
        },
    );
    let inner = Arc::new(inner);
    let mut app = App::default();
    app.route(
        straumr_server::Method::POST,
        "/",
        BodyLimit(6),
        move |req| {
            let (inner, gate, body) = (Arc::clone(&inner), gate.clone(), body.clone());
            async move {
                let reply = inner.call(req).await;
                gate.recv().await.unwrap();
                drop(body.recv().await.unwrap());
                reply
            }
        },
    );
    let (stream, mut peer) = tokio::io::duplex(1024);
    peer.write_all(
        b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 6\r\nExpect: 100-continue\r\n\r\n",
    )
    .await
    .unwrap();
    let serving = tokio::spawn(async move {
        let info = ContextInfo::default();
        let done =
            runtime::serve_connection(stream, &app, Config::default(), info, EventSink::default())
                .await;
        done.map(drop)
    });
    let mut out = [0; 17];
    let early = timeout(SHORT, peer.read_exact(&mut out)).await;
    assert!(early.is_err(), "{}", String::from_utf8_lossy(&out));
    release.send(()).await.unwrap();
    let read = timeout(LONG, peer.read_exact(&mut out)).await;
    read.unwrap().unwrap();
    assert_eq!(&out, b"HTTP/1.1 200 OK\r\n");
    drop(peer);
    timeout(LONG, serving).await.unwrap().unwrap().unwrap();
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
    let mut moved = Moved::start(SHORT * 4, move |_| {
        let mut inner = App::default();
        if routed {
            inner.route(straumr_server::Method::POST, "/", BodyLimit(5), |_| async {
                panic!("refused") as Response
            });
        }
        inner.layer(|mut req, _| async move {
            std::thread::sleep(SHORT * 6);
            let read = futures_lite::AsyncReadExt::read(&mut req.body, &mut [0; 6]).await;
            assert_eq!(read.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
            Response::text(straumr_server::FinalStatus::OK, "fallback")
        });
        let inner = std::sync::Arc::new(inner);
        let mut app = App::default();
        app.route(
            straumr_server::Method::POST,
            "/",
            BodyLimit(6),
            move |mut req| {
                let inner = std::sync::Arc::clone(&inner);
                async move {
                    let mut buf = [0; 6];
                    let read = futures_lite::AsyncReadExt::read(&mut req.body, &mut buf);
                    let first = futures_lite::future::poll_once(read).await;
                    assert!(first.is_none());
                    inner.call(req).await
                }
            },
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
    let clock = straumr_test_support::AskedClock::new(|| {
        if std::thread::current().name() == Some("straumr-worker")
            && ARMED.swap(false, Ordering::SeqCst)
        {
            panic!("test clock panic");
        }
    });
    let (tx, reads) = std::sync::mpsc::channel();
    let mut app = App::default();
    app.route(
        straumr_server::Method::POST,
        "/",
        BodyLimit(6),
        move |req| {
            let read = waiting(tx.clone(), req.body.collect(BodyLimit(6)));
            async {
                assert!(read.await.is_err());
                Response::new(straumr_server::FinalStatus::OK)
            }
        },
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut peer = Client::connect(listener.local_addr().unwrap(), LONG);
    let (events, failures) = std::sync::mpsc::sync_channel(8);
    let mut server = blocking::Server::new(app).tcp(listener).with_events(events);
    server.config.transport.clocks.monotonic = Some(clock);
    let stop = server.shutdown_handle();
    let serving = std::thread::spawn(move || server.serve());
    std::io::Write::write_all(&mut peer, UPLOAD).unwrap();
    reads.recv_timeout(LONG).unwrap();
    std::thread::sleep(SHORT);
    ARMED.store(true, Ordering::SeqCst);
    std::io::Write::write_all(&mut peer, b"abc").unwrap();
    let mut out = Vec::new();
    // Closed or reset, with nothing said.
    if let Err(error) = std::io::Read::read_to_end(&mut peer, &mut out) {
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }
    assert_eq!(String::from_utf8_lossy(&out), "");
    let failure = lifecycle::next(&failures, LONG);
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
    assert_eq!(serving.join().unwrap().unwrap(), 0);
}

#[tokio::test(flavor = "current_thread")]
async fn handler_panic_reports_connection_identity() {
    const LISTENER: usize = 453;
    assert_eq!(panics(LISTENER), []);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut app = App::default();
    app.route(straumr_server::Method::GET, "/", BodyLimit(0), |_| async {
        fails()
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
    let handler = straumr_diagnostics::ServerPhase::Handler;
    let told = panics(LISTENER);
    assert!(
        matches!(told[..], [(1.., phase)] if phase == handler),
        "{told:?}"
    );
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
            runtime::serve_connection(s, &app, cfg, ContextInfo::default(), EventSink::default())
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
                &format!("{}-{};", r.info.listener, r.info.id),
            )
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
    while !response.ends_with(b";") {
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
    let id = |out: &str, listener: &str| {
        let body = out.rsplit("\r\n").next().unwrap();
        let id = body.strip_prefix(listener).expect(out);
        id.trim_end_matches(';').parse::<u64>().unwrap()
    };
    let before = id(&String::from_utf8(response).unwrap(), "8-");
    assert!(before != 0 && before < id(&out, "9-"), "{out}");
    assert_eq!(
        timeout(SHORT, idle.read(&mut [0])).await.unwrap().unwrap(),
        0
    );
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// Whoever has been idle for longest makes room, and an empty line does not
/// make a peer any less idle.
#[test]
fn an_empty_line_does_not_save_an_idle_peer_from_eviction() {
    use std::io::{Read, Write};
    fn talk(addr: std::net::SocketAddr) {
        let ask = || {
            let mut peer = Client::connect(addr, LONG);
            peer.write_all(GET).unwrap();
            let mut out = Vec::new();
            while !out.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                peer.read_exact(&mut byte).unwrap();
                out.push(byte[0]);
            }
            std::thread::sleep(SHORT);
            peer
        };
        let (mut old, mut young) = (ask(), ask());
        old.write_all(b"\r\n").unwrap();
        std::thread::sleep(SHORT);
        let _third = ask();
        assert_eq!(old.read(&mut [0]).unwrap(), 0);
        young.set_read_timeout(Some(SHORT));
        assert!(young.read(&mut [0]).is_err());
    }
    let app = || {
        let mut app = App::default();
        app.route(straumr_server::Method::GET, "/", BodyLimit(0), |_| async {
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
        });
        app
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut server = blocking::Server::new(app()).tcp(listener);
    server.admission.max_connections = 2;
    let stop = server.shutdown_handle();
    let serving = std::thread::spawn(move || server.serve());
    talk(addr);
    stop.shutdown();
    assert_eq!(serving.join().unwrap().unwrap(), 0);

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let mut server = Server::new(app());
            server.admission.max_connections = 2;
            let client = tokio::task::spawn_blocking(move || talk(addr));
            server
                .tcp(listener, async { client.await.unwrap() })
                .await
                .unwrap();
        });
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
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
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
    let refused = InvalidSetting::of(&error);
    assert_eq!(refused, Some(InvalidSetting::NoListener));
    let mut server = Server::new(App::default());
    server.listener = usize::MAX;
    let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let error = server
        .tcp(vec![a, b], std::future::pending())
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    let refused = InvalidSetting::of(&error);
    assert_eq!(refused, Some(InvalidSetting::ListenerNumbers));
}

#[tokio::test(flavor = "current_thread")]
async fn total_deadline_preempts_the_first_read() {
    let (s, _peer) = tokio::io::duplex(256);
    let mut cfg = Config::default();
    cfg.transport.connection_timeout = Some(Duration::ZERO);
    let result = timeout(
        SHORT,
        runtime::serve_connection(
            s,
            &App::default(),
            cfg,
            ContextInfo::default(),
            EventSink::default(),
        ),
    )
    .await
    .unwrap();
    assert!(matches!(result,Err(e) if e.error.kind()==io::ErrorKind::TimedOut));
}

/// Nobody else moves the time of a paused runtime, so an hour on it is over at once, and one of
/// the system's never within this test.
#[test]
fn both_entries_go_by_the_clock_of_their_runtime() {
    const HOUR: Duration = Duration::from_secs(3600);
    let config = || {
        let mut config = Config::default();
        config.transport.connection_timeout = Some(HOUR);
        config.exchange.head_timeouts = straumr_server::HeadTimeouts {
            head: Duration::MAX,
            idle: None,
        };
        config
    };
    for listens in [false, true] {
        straumr_test_support::watched(straumr_test_support::patience(), move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .start_paused(true)
                .build()
                .unwrap();
            runtime.block_on(async {
                let start = tokio::time::Instant::now();
                if listens {
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let mut peer = TcpStream::connect(listener.local_addr().unwrap())
                        .await
                        .unwrap();
                    let mut server = Server::new(App::default());
                    server.config = config();
                    let (stop, stopped) = oneshot::channel::<()>();
                    let serving = tokio::spawn(server.tcp(listener, async {
                        let _stopped = stopped.await;
                    }));
                    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
                    stop.send(()).unwrap();
                    serving.await.unwrap().unwrap();
                } else {
                    let (stream, _peer) = tokio::io::duplex(256);
                    let app = App::default();
                    let served = runtime::serve_connection(
                        stream,
                        &app,
                        config(),
                        ContextInfo::default(),
                        EventSink::default(),
                    );
                    let error = served.await.err().unwrap();
                    assert_eq!(error.error.kind(), io::ErrorKind::TimedOut);
                }
                assert!(start.elapsed() >= HOUR, "listens={listens}");
            });
        });
    }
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
        Response::new(straumr_server::FinalStatus::NO_CONTENT)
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
        .tcp_with(listener, peers, |socket| async { Ok(Stuck(socket)) })
        .await
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn cancelling_the_listener_reports_queued_rejections() {
    use straumr_server::ListenerEvent;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, events) = std::sync::mpsc::sync_channel(4);
    let mut server = Server::new(App::default()).with_events(tx);
    server.admission.max_connections = 1;
    server.admission.max_pending = 1;
    server.admission.head_grace = Duration::MAX;
    server.admission.admission_timeout = Duration::MAX;
    let stats = server.admission_stats();
    let serving = tokio::spawn(server.tcp(listener, std::future::pending()));
    let _busy = TcpStream::connect(addr).await.unwrap();
    let _queued = TcpStream::connect(addr).await.unwrap();
    let _overflow = TcpStream::connect(addr).await.unwrap();
    // The overflow rejection proves that the queue is full.
    timeout(LONG, async {
        while stats.rejected() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    serving.abort();
    assert!(serving.await.unwrap_err().is_cancelled());
    assert_eq!(stats.rejected(), 2);
    // Whoever found no room, and then whoever had waited.
    let mut before = u64::MAX;
    for total in [1, 2] {
        let event = lifecycle::next(&events, Duration::ZERO);
        let ListenerEvent::Rejected {
            id, total: count, ..
        } = event
        else {
            panic!("{event:?}")
        };
        assert!(count == total && id < before);
        before = id;
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn local_listener_removes_its_path_before_drain() {
    let scratch = straumr_test_support::Scratch::new("drain");
    let path = scratch.path().join("s.sock");
    let local = runtime::Local::bind(&path).unwrap();
    let mut app = App::default();
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    app.route(straumr_server::Method::GET, "/", BodyLimit(0), move |req| {
        tx.try_send(req.info.shutdown.unwrap()).unwrap();
        std::future::pending::<Response>()
    });
    let (stop, shutdown) = oneshot::channel();
    let task = tokio::spawn(local.serve(Server::new(app), async { shutdown.await.unwrap() }));
    let mut peer = tokio::net::UnixStream::connect(&path).await.unwrap();
    peer.write_all(GET).await.unwrap();
    let mut signal = timeout(LONG, rx.recv()).await.unwrap().unwrap();
    stop.send(()).unwrap();
    timeout(LONG, signal.wait_for(|v| *v))
        .await
        .unwrap()
        .unwrap();
    assert!(!task.is_finished());
    assert!(!path.try_exists().unwrap());
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
}

/// Linux tells nobody who waits for room in a Unix socket that the peer has shut down
/// reading, and no limit ends the wait here.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "current_thread")]
async fn a_unix_client_that_reads_no_more_is_found_without_any_timeout() {
    use straumr_server::{FailureCause, FinalStatus, ListenerEvent, Method, Phase};
    const PLAIN: &[u8] = b"GET /large HTTP/1.1\r\nHost: a\r\n\r\n";
    // With windows that never fill: of a stream by the settings, then of the connection.
    const HTTP2: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\
        \0\0\x06\x04\0\0\0\0\0\0\x04\x7f\xff\xff\xff\
        \0\0\x04\x08\0\0\0\0\0\x7f\xff\0\0\
        \0\0\x0d\x01\x05\0\0\0\x01\x82\x86\x04\x06/large\x41\x01a";
    const LARGE: usize = 1 << 23;
    let scratch = straumr_test_support::Scratch::new("no-room");
    let upgrade = format!("{UPGRADE}\r\n");
    for (request, phase, cause) in [
        (PLAIN, Phase::Response, FailureCause::Transport),
        (HTTP2, Phase::Response, FailureCause::Transport),
        (
            upgrade.as_bytes(),
            Phase::Upgrade,
            FailureCause::Application,
        ),
    ] {
        for local in [false, true] {
            let mut app = App::default();
            app.route(Method::GET, "/large", BodyLimit(0), |_| async {
                Response::new(FinalStatus::OK).body(vec![0; LARGE])
            });
            app.route(Method::GET, "/up", BodyLimit(0), |_| async {
                Reply::takeover_tokio(demo(), |mut up| async move {
                    up.stream.write_all(&vec![0; LARGE]).await
                })
            });
            let (tx, events) = std::sync::mpsc::sync_channel(8);
            let mut server = Server::new(app).with_events(tx);
            server.config.http2.as_mut().unwrap().prior_knowledge = true;
            server.config.transport.write_timeout = Duration::MAX;
            server.config.transport.connection_timeout = None;
            let path = scratch.path().join("s.sock");
            let client = async {
                let mut peer = tokio::net::UnixStream::connect(&path).await.unwrap();
                peer.write_all(request).await.unwrap();
                peer.read_exact(&mut [0; 9]).await.unwrap();
                // By then the server waits for room.
                sleep(SHORT).await;
                socket2::SockRef::from(&peer)
                    .shutdown(std::net::Shutdown::Read)
                    .unwrap();
                timeout(LONG, async {
                    loop {
                        if let Ok(event) = events.try_recv()
                            && !matches!(event, ListenerEvent::Listening { .. })
                        {
                            return event;
                        }
                        sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .expect("the server finds out")
            };
            let mut told = None;
            let clients = async { told = Some(client.await) };
            let served = if local {
                let local = runtime::Local::bind(&path).unwrap();
                local.serve(server, clients).await
            } else {
                let listener = tokio::net::UnixListener::bind(&path).unwrap();
                let served = server.unix(listener, clients).await;
                std::fs::remove_file(&path).unwrap();
                served
            };
            served.unwrap();
            let Some(ListenerEvent::Failure {
                phase: at,
                cause: why,
                error,
                ..
            }) = told
            else {
                panic!("{told:?}")
            };
            assert_eq!((at, why), (phase, cause));
            assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        }
    }
}

/// A permit, as a gateway has one for each connection that is to say who it is.
struct Permit(std::sync::mpsc::Sender<&'static str>);
impl Drop for Permit {
    fn drop(&mut self) {
        let _told = self.0.send("dropped");
    }
}
const UPGRADE: &str = "GET /up HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: demo\r\n";
fn demo() -> Response {
    Response::switching_protocols("demo")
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
            app.route(Method::GET, &path, BodyLimit(0), move |_| async move {
                Reply::takeover_tokio(demo(), move |up| async move {
                    // How much of it came with the request is up to the system.
                    let (mut stream, mut early) = (up.stream, up.leftover);
                    while early.len() < 2 {
                        early.push(stream.read_u8().await?);
                    }
                    assert_eq!(early, b"ab");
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
            });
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
        let read = timeout(LONG, peer.read_to_string(&mut out)).await;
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
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        #[cfg(unix)]
        let path = scratch.path().join(format!("{kind}.sock"));
        let clients = async {
            for name in ["one", "two"] {
                if kind < 3 {
                    talk(TcpStream::connect(addr).await.unwrap(), name).await;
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
                let hook = |socket| async { Ok(Hooked(socket)) };
                server.tcp_with(listener, clients, hook).await
            }
            #[cfg(unix)]
            3 => {
                let listener = tokio::net::UnixListener::bind(&path).unwrap();
                server.unix(listener, clients).await
            }
            #[cfg(unix)]
            _ => {
                let local = runtime::Local::bind(&path).unwrap();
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
            app.route(method, "/up", BodyLimit(9), move |_| {
                let permit = Permit(tx.clone());
                async {
                    Reply::takeover_tokio(demo(), |up| async move {
                        permit.0.send("called").unwrap();
                        let _held = (up, permit);
                        std::future::pending().await
                    })
                }
            });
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
            app.layer(|req, next| async move {
                drop(next.run(req).await);
                straumr_server::FinalStatus::FORBIDDEN
            });
        }
        let mut server = Server::new(app);
        server.admission.drain_timeout = SHORT;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        let serving = tokio::spawn(server.tcp(listener, async { drop(stopped.await) }));
        let mut peer = TcpStream::connect(addr).await.unwrap();
        peer.write_all(wire.as_bytes()).await.unwrap();
        let mut head = [0; 12];
        let read = timeout(LONG, peer.read_exact(&mut head)).await;
        read.unwrap().unwrap();
        assert_eq!(head, status.as_bytes(), "{case}");
        if case == "cut off" {
            timeout(LONG, async {
                while told.try_recv() != Ok("called") {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        }
        stop.send(()).unwrap();
        timeout(LONG, serving).await.unwrap().unwrap().unwrap();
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
    app.route(Method::GET, "/up", BodyLimit(0), move |_| {
        let permit = Permit(state.clone());
        async { Reply::upgrade(demo(), permit) }
    });
    let info = ContextInfo::default();
    let served =
        runtime::serve_connection(stream, &app, Config::default(), info, EventSink::default());
    assert!(served.await.is_err());
    assert_eq!(told.try_iter().collect::<Vec<_>>(), ["dropped"]);
}
