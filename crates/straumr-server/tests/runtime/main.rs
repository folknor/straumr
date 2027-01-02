use crate::bind::Loopback as _;
use crate::dial::Dial as _;
use straumr_test_server as support;
use straumr_test_server::bind;
use straumr_test_server::dial;

mod cross_thread_uploads;
mod panics;
mod takeover;

use std::{io, time::Duration};
use straumr_server::{
    BodyLimit, InvalidSetting, Response,
    web::{
        runtime::{self, Server},
        *,
    },
};
use straumr_test_host::{Peer as Client, read_head};
use straumr_test_support::HandClock;
use straumr_test_wait::{eventually_async, patience, paused, woken_within};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
};
fn fails() -> Response {
    panic!("test handler panic")
}
const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
const SHORT: Duration = Duration::from_millis(75);

const UPGRADE: &str = "GET /up HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: demo\r\n";
fn demo() -> Response<straumr_server::Handoff> {
    Response::switching_protocols("demo")
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn slow_reader_silence_and_truncation() {
    straumr_test_wait::with_peers(async |peers| {
        for kind in 0..4 {
            let (s, mut peer) = tokio::io::duplex(512);
            let mut app = App::default();
            let peers = peers.clone();
            app.routes.add(
                straumr_server::Method::GET,
                "/",
                BodyLimit(0),
                straumr_server::web::Handler::future(move |_| {
                    let peers = peers.clone();
                    async move {
                        match kind {
                            0 => Reply::tokio(
                                straumr_server::FinalStatus::OK,
                                None,
                                tokio::io::repeat(7),
                            ),
                            1 => {
                                let (tx, reply) = runtime::sse();
                                peers.start(async move {
                                    // Far longer than it may be silent. It would end well after that.
                                    paused::pass(Duration::from_secs(1)).await;
                                    drop(tx);
                                });
                                reply
                            }
                            2 => Reply::tokio(
                                straumr_server::FinalStatus::OK,
                                Some(100),
                                &b"short"[..],
                            ),
                            _ => Reply::tokio(
                                straumr_server::FinalStatus::OK,
                                Some(2),
                                &b"excess"[..],
                            ),
                        }
                    }
                }),
            );
            peer.write_all(GET).await.unwrap();
            let cfg = Config {
                transport: straumr_server::TransportConfig {
                    write_timeout: straumr_base::time::Timeout::After(SHORT),
                    ..Default::default()
                },
                silence: straumr_base::time::Timeout::After(SHORT),
                heartbeat: straumr_base::time::Timeout::Off,
                ..Config::default()
            };
            let result = paused::within(
                support::PROMPT,
                runtime::serve_connection(
                    runtime::Opening::new(cfg).cleartext(s),
                    &app,
                    ContextInfo::default(),
                    Default::default(),
                ),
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
    })
    .await;
}
#[tokio::test(flavor = "current_thread")]
async fn shutdown_during_upload_and_upgrade() {
    for ws in [false, true] {
        let (entered, mut running) = tokio::sync::mpsc::unbounded_channel();
        let mut app = App::default();
        app.routes.add(
            straumr_server::Method::GET,
            "/",
            BodyLimit(0),
            straumr_server::web::Handler::future(move |_| {
                let entered = entered.clone();
                async {
                    let head = Response::switching_protocols("websocket");
                    Reply::takeover_tokio(head, |up| async move {
                        let _held = up;
                        entered.send(()).unwrap();
                        std::future::pending().await
                    })
                }
            }),
        );
        app.routes.add(
            straumr_server::Method::POST,
            "/",
            BodyLimit(10),
            straumr_server::web::Handler::future(|r| async move {
                drop(r.body().collect(BodyLimit(10)).await);
                Response::new(straumr_server::FinalStatus::OK)
            }),
        );
        let mut server = Server::new(app);
        server.admission.drain_timeout = straumr_base::time::Timeout::After(SHORT);
        let listener = TcpListener::loopback();
        let addr = listener.local_addr().unwrap();
        let (stop, rx) = oneshot::channel();
        let task = tokio::spawn(server.tcp(listener, async { rx.await.unwrap() }));
        let mut peer = TcpStream::dial(addr).await.unwrap();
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
            woken_within(patience(), running.recv())
                .await
                .unwrap()
                .unwrap();
        }
        stop.send(()).unwrap();
        woken_within(support::PROMPT, task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        peer.read_to_end(&mut vec![]).await.unwrap();
    }
}
#[tokio::test(flavor = "current_thread")]
async fn idle_and_handshake_do_not_block_drain() {
    straumr_test_wait::with_peers(async |peers| {
        let mut app = App::default();
        app.routes.add(
            straumr_server::Method::GET,
            "/",
            BodyLimit(0),
            straumr_server::web::Handler::future(move |r| {
                let peers = peers.clone();
                async move {
                    let stop = r.info().stop.clone();
                    let (mut tx, reply) = runtime::sse();
                    peers.start(async move {
                        stop.stopped().await;
                        tx.write_all(sse::Event::new("bye").encode().as_bytes())
                            .await
                            .unwrap();
                    });
                    reply
                }
            }),
        );
        let listener = TcpListener::loopback();
        let addr = listener.local_addr().unwrap();
        let (stop, rx) = oneshot::channel();
        let task = tokio::spawn(Server::new(app).tcp_with(
            listener,
            async { rx.await.unwrap() },
            |mut s, opening: runtime::Opening| async move {
                s.read_u8().await?;
                Ok(opening.cleartext(s))
            },
        ));
        let mut silent = TcpStream::dial(addr).await.unwrap();
        let mut partial = TcpStream::dial(addr).await.unwrap();
        partial.write_all(b".GET ").await.unwrap();
        let mut peer = TcpStream::dial(addr).await.unwrap();
        peer.write_all(b".").await.unwrap();
        peer.write_all(GET).await.unwrap();
        let mut prefix = [0; 12];
        peer.read_exact(&mut prefix).await.unwrap();
        assert_eq!(&prefix, b"HTTP/1.1 200");
        stop.send(()).unwrap();
        woken_within(support::PROMPT, task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let mut rest = String::new();
        peer.read_to_string(&mut rest).await.unwrap();
        assert!(rest.ends_with("data: bye\n\n\r\n0\r\n\r\n"), "{rest}");
        assert_eq!(silent.read(&mut [0; 1]).await.unwrap(), 0);
    })
    .await;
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
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(move |_| {
            let (seen, gate) = (Arc::clone(&seen), Arc::clone(&gate));
            async move {
                seen.notify_one();
                gate.notified().await;
                Response::new(straumr_server::FinalStatus::NO_CONTENT)
            }
        }),
    );
    let listener = TcpListener::loopback();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = oneshot::channel();
    let task = tokio::spawn(Server::new(app).tcp(listener, async { rx.await.unwrap() }));
    let mut busy = TcpStream::dial(addr).await.unwrap();
    busy.write_all(GET).await.unwrap();
    woken_within(patience(), entered.notified()).await.unwrap();
    stop.send(()).unwrap();
    woken_within(patience(), async {
        while TcpStream::dial(addr).await.is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("it still listens");
    assert!(!task.is_finished());
    release.notify_one();
    let mut out = String::new();
    woken_within(patience(), busy.read_to_string(&mut out))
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
    for (budget, calls) in [(Duration::ZERO, 0), (support::BEYOND, 1)] {
        let listener = TcpListener::loopback();
        let addr = listener.local_addr().unwrap();
        let mut server = Server::new(App::default());
        server.admission.handshake_timeout = straumr_base::time::Timeout::After(budget);
        let called = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&called);
        let serving = server.tcp_with(
            listener,
            async {
                let mut peer = TcpStream::dial(addr).await.unwrap();
                // Reset or closed, with nothing said.
                assert_eq!(peer.read(&mut [0; 1]).await.unwrap_or(0), 0);
            },
            move |_, _| {
                count.fetch_add(1, Ordering::SeqCst);
                std::future::ready(Err::<runtime::Opened<TcpStream>, _>(
                    std::io::ErrorKind::Other.into(),
                ))
            },
        );
        woken_within(patience(), serving).await.unwrap().unwrap();
        assert_eq!(called.load(Ordering::SeqCst), calls);
    }
}
#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn unix_listener() {
    let scratch = straumr_test_base::Scratch::new("portal");
    let path = scratch.path().join("s.sock");
    // A crashed predecessor leaves its socket file; the restart must not fail.
    drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
    let local = runtime::Local::bind(&path).await.unwrap();
    // A second bind while this one listens is refused and keeps the path.
    assert_eq!(
        runtime::Local::bind(&path).await.err().unwrap().kind(),
        std::io::ErrorKind::AddrInUse
    );
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(|r| async move {
            assert!(matches!(r.info().connection.peer, Peer::Unix));
            assert_eq!(r.info().connection.listener.0, 7);
            Response::new(straumr_server::FinalStatus::NO_CONTENT).close()
        }),
    );
    let (tx, rx) = oneshot::channel();
    let mut server = Server::new(app);
    server.listener = straumr_server::ListenerId(7);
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

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn cancelled_demand_and_error_latch() {
    for test in 0..3 {
        let (mut peer, s) = tokio::io::duplex(2048);
        let mut app = App::default();
        app.permissive_cors();
        app.routes.layer(move |r, next| async move {
            use straumr_server::{BodyError, UploadLimit};
            let reply = next.run(r).await;
            match test {
                0 => assert!(reply.outcome().upload.is_none()),
                1 => assert!(matches!(
                    reply.outcome().upload,
                    Some(BodyError::Receive(straumr_server::ReceiveError::Timeout(UploadLimit::Progress)))
                )),
                _ => assert!(matches!(
                    reply.outcome().upload,
                    Some(BodyError::Receive(straumr_server::ReceiveError::Peer(peer))) if !matches!(peer, straumr_server::HttpRule::OverLimit(_))
                )),
            }
            reply
        });
        app.routes.add(
            straumr_server::Method::POST,
            "/",
            BodyLimit(4096),
            straumr_server::web::Handler::future(move |mut r| async move {
                use futures_lite::AsyncReadExt;
                if test == 0 {
                    let mut byte = [0; 1];
                    let read = r.reader().read(&mut byte);
                    let read = paused::within(Duration::from_millis(5), read).await;
                    assert!(read.is_err());
                    drop(r.body());
                    paused::pass(SHORT * 2).await;
                    return Response::new(straumr_server::FinalStatus::FORBIDDEN);
                }
                assert!(r.reader().read(&mut [0; 1]).await.is_err());
                assert!(r.reader().read(&mut [0; 1]).await.is_err());
                if test == 1 {
                    return Response::new(straumr_server::FinalStatus::OK);
                }
                Response::text(
                    straumr_server::FinalStatus::BAD_REQUEST,
                    "application rejected framing",
                )
            }),
        );
        peer.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n")
            .await
            .unwrap();
        if test == 2 {
            peer.write_all(b"nothex\r\n").await.unwrap();
        }
        let cfg = Config {
            transport: straumr_server::TransportConfig {
                linger_timeout: straumr_base::time::Timeout::After(SHORT),
                ..Default::default()
            },
            upload_timeout: straumr_base::time::Timeout::After(SHORT),
            ..Config::default()
        };
        paused::within(
            support::PROMPT,
            runtime::serve_connection(
                runtime::Opening::new(cfg).cleartext(s),
                &app,
                ContextInfo::default(),
                Default::default(),
            ),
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
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn separate_idle_timer() {
    let (mut peer, s) = tokio::io::duplex(512);
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| async {
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
        }),
    );
    let cfg = Config {
        exchange: straumr_server::ExchangeConfig {
            head_timeouts: straumr_server::HeadTimeouts {
                head: straumr_base::time::Timeout::After(SHORT),
                idle: Some(straumr_base::time::Timeout::After(Duration::from_millis(
                    500,
                ))),
            },
            ..straumr_server::ExchangeConfig::streaming()
        },
        ..Config::default()
    };
    let task = tokio::spawn(async move {
        runtime::serve_connection(
            runtime::Opening::new(cfg).cleartext(s),
            &app,
            ContextInfo::default(),
            Default::default(),
        )
        .await
        .unwrap()
    });
    peer.write_all(GET).await.unwrap();
    let mut out = [0; 128];
    let n = peer.read(&mut out).await.unwrap();
    assert!(out[..n].starts_with(b"HTTP/1.1 204"));
    // It waits for the next request from here on, and for longer than a head may take.
    paused::settle().await;
    paused::pass(SHORT * 2).await;
    peer.write_all(GET).await.unwrap();
    peer.shutdown().await.unwrap();
    let mut response = String::new();
    peer.read_to_string(&mut response).await.unwrap();
    assert!(response.contains("HTTP/1.1 204"));
    task.await.unwrap();
}
#[tokio::test(flavor = "current_thread")]
async fn stalled_upload_never_fakes_eof() {
    straumr_test_wait::with_peers(async |peers| {
        let mut app = App::default();
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        app.routes.add(
            straumr_server::Method::POST,
            "/",
            BodyLimit(100),
            straumr_server::web::Handler::future(move |r| {
                let peers = peers.clone();
                let tx = tx.clone();
                async move {
                    peers.start(async move {
                        tx.send(r.body().collect(BodyLimit(100)).await)
                            .await
                            .unwrap();
                    });
                    std::future::pending::<Response>().await
                }
            }),
        );
        let (mut peer, s) = tokio::io::duplex(1024);
        let task = tokio::spawn(async move {
            runtime::serve_connection(
                runtime::Opening::new(Config::default()).cleartext(s),
                &app,
                ContextInfo::default(),
                Default::default(),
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
        assert!(task.await.err().unwrap().is_cancelled());
        assert!(rx.recv().await.unwrap().is_err());
    })
    .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn request_budget_covers_upload_and_handler_but_not_subscription() {
    straumr_test_wait::with_peers(async |peers| {
        let mut app = App::default();
        app.routes.layer(|r, next| async move {
            let reply = next.run(r).await;
            assert_eq!(
                reply.outcome().timed_out(),
                reply.response().status() == 503
            );
            reply.header("x-observed", "yes")
        });
        app.request_timeout(straumr_base::time::Timeout::After(SHORT));
        app.routes.add(
            straumr_server::Method::POST,
            "/",
            BodyLimit(1024),
            straumr_server::web::Handler::future(|r| async move {
                r.body().collect(BodyLimit(1024)).await.unwrap();
                Response::new(straumr_server::FinalStatus::NO_CONTENT)
            }),
        );
        app.routes.add(
            straumr_server::Method::GET,
            "/",
            BodyLimit(0),
            straumr_server::web::Handler::future(|_| std::future::pending::<Response>()),
        );
        app.routes.add(
            straumr_server::Method::GET,
            "/alerts/json",
            BodyLimit(0),
            straumr_server::web::Handler::future(move |_| {
                let (mut tx, rx) = tokio::io::duplex(64);
                peers.start(async move {
                    paused::pass(SHORT * 2).await;
                    tx.write_all(b"{}\n").await.unwrap();
                });
                async move {
                    Reply::tokio(
                        straumr_server::Head::new(straumr_server::FinalStatus::OK).close(),
                        None,
                        rx,
                    )
                }
            }),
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
                    linger_timeout: straumr_base::time::Timeout::After(Duration::ZERO),
                    ..Default::default()
                },
                ..Config::default()
            };
            paused::within(
                support::PROMPT,
                runtime::serve_connection(
                    runtime::Opening::new(cfg).cleartext(s),
                    &app,
                    ContextInfo::default(),
                    Default::default(),
                ),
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
    })
    .await;
}

#[tokio::test(flavor = "current_thread")]
async fn admission_waiters_expire_together_and_idle_slots_are_reused() {
    straumr_test_wait::with_peers(async |peers| {
        // How long somebody waits for a place. Nothing else here takes as long.
        const QUEUE: Duration = Duration::from_secs(1000);
        let clock = HandClock::new();
        let mut app = App::default();
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let ready = std::sync::Arc::<_>::clone(&release);
        let asked = std::sync::atomic::AtomicBool::new(false);
        app.routes.add(
            straumr_server::Method::GET,
            "/",
            BodyLimit(0),
            straumr_server::web::Handler::future(move |_| {
                let peers = peers.clone();
                let ready = std::sync::Arc::<_>::clone(&ready);
                let first = !asked.swap(true, std::sync::atomic::Ordering::Relaxed);
                async move {
                    if first {
                        let (mut tx, reply) = runtime::sse();
                        peers.start(async move {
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
            }),
        );
        let mut server = Server::new(app);
        let stats = server.stats();
        server.config.transport.clocks.monotonic = Some(clock.handle());
        server.config.transport.write_timeout = straumr_base::time::Timeout::After(support::BEYOND);
        server.config.silence = straumr_base::time::Timeout::After(support::BEYOND);
        server.admission.max_connections = 1;
        server.admission.max_pending = 4;
        server.admission.admission_timeout = straumr_base::time::Timeout::After(QUEUE);
        let listener = TcpListener::loopback();
        let addr = listener.local_addr().unwrap();
        let (stop, rx) = oneshot::channel();
        let task = tokio::spawn(server.tcp(listener, async { rx.await.unwrap() }));
        let mut active = TcpStream::dial(addr).await.unwrap();
        active.write_all(GET).await.unwrap();
        let mut prefix = [0; 12];
        active.read_exact(&mut prefix).await.unwrap();
        assert_eq!(&prefix, b"HTTP/1.1 200");
        let mut waiting = Vec::new();
        for _ in 0..4 {
            waiting.push(TcpStream::dial(addr).await.unwrap());
        }
        // For this one there is no room to wait, and nobody's time is up.
        let mut overflow = TcpStream::dial(addr).await.unwrap();
        let over = woken_within(patience(), overflow.read(&mut prefix)).await;
        assert_eq!(over.unwrap().unwrap(), 0);
        assert_eq!(stats.rejected(), 1);
        clock.advance(QUEUE);
        for mut s in waiting {
            let over = woken_within(patience(), s.read(&mut prefix)).await;
            assert_eq!(over.unwrap().unwrap(), 0);
        }
        assert_eq!(stats.rejected(), 5);
        let mut next = TcpStream::dial(addr).await.unwrap();
        next.write_all(GET).await.unwrap();
        // The first has the place still, and is idle once its reply has ended.
        eventually_async("the next to wait", async || {
            clock.waiting(straumr_test_support::Wait::One(QUEUE))
        })
        .await;
        release.notify_one();
        woken_within(patience(), next.read_exact(&mut prefix))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&prefix, b"HTTP/1.1 204");
        stop.send(()).unwrap();
        task.await.unwrap().unwrap();
    })
    .await;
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
        app.routes.add(
            straumr_server::Method::GET,
            "/",
            BodyLimit(0),
            straumr_server::web::Handler::future(move |_| async move {
                let bytes: &[u8] = if len == Some(0) { b"" } else { b"abc" };
                Reply::reader(
                    straumr_server::Head::new(straumr_server::FinalStatus::OK).close(),
                    len,
                    Read::chain(bytes, Failed),
                )
            }),
        );
        let (mut peer, s) = tokio::io::duplex(1024);
        peer.write_all(format!("{method} / HTTP/1.1\r\nHost: a\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let result = runtime::serve_connection(
            runtime::Opening::new(Config::default()).cleartext(s),
            &app,
            ContextInfo::default(),
            Default::default(),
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
    app.routes.add(
        straumr_server::Method::POST,
        "/",
        BodyLimit(10),
        straumr_server::web::Handler::future(|_| async {
            Response::new(straumr_server::FinalStatus::FORBIDDEN)
        }),
    );
    let config = Config {
        transport: straumr_server::TransportConfig {
            linger_timeout: straumr_base::time::Timeout::After(Duration::ZERO),
            ..Default::default()
        },
        ..Config::default()
    };
    woken_within(
        support::PROMPT,
        runtime::serve_connection(
            runtime::Opening::new(config).cleartext(stream),
            &app,
            ContextInfo::default(),
            Default::default(),
        ),
    )
    .await
    .expect("the driver must not wait for the unread body")
    .unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert!(response.starts_with(b"HTTP/1.1 403 "));
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn partial_head_timeout_uses_configured_presentation() {
    use straumr_server::{HeadErrors, HeadTimeouts};
    let mut app = App::default();
    app.permissive_cors();
    for head_errors in [HeadErrors::Detailed, HeadErrors::Empty] {
        let cfg = Config {
            exchange: straumr_server::ExchangeConfig {
                head_errors,
                head_timeouts: HeadTimeouts {
                    head: straumr_base::time::Timeout::After(SHORT),
                    idle: None,
                },
                ..straumr_server::ExchangeConfig::streaming()
            },
            ..Config::default()
        };
        let (s, mut peer) = tokio::io::duplex(512);
        peer.write_all(b"GET /").await.unwrap();
        assert!(
            runtime::serve_connection(
                runtime::Opening::new(cfg).cleartext(s),
                &app,
                ContextInfo::default(),
                Default::default()
            )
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
    let first = TcpListener::loopback();
    let second = TcpListener::loopback();
    let a = first.local_addr().unwrap();
    let b = second.local_addr().unwrap();
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(|r| async move {
            Response::text(
                straumr_server::FinalStatus::OK,
                &format!(
                    "{}-{};",
                    r.info().connection.listener.0,
                    r.info().connection.id.unwrap()
                ),
            )
        }),
    );
    let mut server = Server::new(app);
    server.listener = straumr_server::ListenerId(8);
    server.admission.max_connections = 1;
    server.admission.max_pending = 1;
    let (stop, rx) = oneshot::channel();
    let task = tokio::spawn(server.tcp([first, second], async { rx.await.unwrap() }));
    let mut idle = TcpStream::dial(a).await.unwrap();
    idle.write_all(GET).await.unwrap();
    let mut response = Vec::new();
    while !response.ends_with(b";") {
        assert_ne!(
            woken_within(patience(), idle.read_buf(&mut response))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(response.len() < 512);
    }
    let mut next = TcpStream::dial(b).await.unwrap();
    next.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    woken_within(patience(), next.read_to_string(&mut out))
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
    let over = woken_within(patience(), idle.read(&mut [0])).await;
    assert_eq!(over.unwrap().unwrap(), 0);
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

/// Whoever has been idle for longest makes room, and an empty line does not
/// make a peer any less idle.
#[test]
fn an_empty_line_does_not_save_an_idle_peer_from_eviction() {
    use std::io::{Read, Write};
    fn talk(addr: std::net::SocketAddr, stats: &straumr_server::ServerStats, clock: &HandClock) {
        let ask = || {
            let mut peer = Client::connect(addr, patience());
            peer.write_all(GET).unwrap();
            read_head(&mut peer);
            peer
        };
        // Each is idle for longer than the one after it, and an empty line comes later still.
        let mut old = ask();
        support::until_open(stats, 1, 1);
        clock.advance(SHORT);
        let mut young = ask();
        support::until_open(stats, 2, 2);
        clock.advance(SHORT);
        old.write_all(b"\r\n").unwrap();
        // real-time: until the server has read that. It changes nothing, so nothing tells.
        std::thread::sleep(SHORT);
        let _third = ask();
        assert_eq!(old.read(&mut [0]).unwrap(), 0);
        young.write_all(GET).unwrap();
        assert!(read_head(&mut young).starts_with("HTTP/1.1 204"));
    }
    let app = || {
        let mut app = App::default();
        app.routes.add(
            straumr_server::Method::GET,
            "/",
            BodyLimit(0),
            straumr_server::web::Handler::future(|_| async {
                Response::new(straumr_server::FinalStatus::NO_CONTENT)
            }),
        );
        app
    };
    let listener = std::net::TcpListener::loopback();
    let addr = listener.local_addr().unwrap();
    let mut server = blocking::Server::new(app()).tcp(listener);
    server.admission.max_connections = 2;
    let clock = HandClock::new();
    server.config.transport.clocks.monotonic = Some(clock.handle());
    let stop = server.shutdown_handle();
    let serving = std::thread::spawn(move || server.serve());
    talk(addr, &stop.stats(), &clock);
    stop.shutdown();
    assert_eq!(
        straumr_test_wait::joined("server", patience(), serving)
            .unwrap()
            .survivors(),
        0
    );

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let listener = TcpListener::loopback();
            let addr = listener.local_addr().unwrap();
            let mut server = Server::new(app());
            server.admission.max_connections = 2;
            let clock = HandClock::new();
            server.config.transport.clocks.monotonic = Some(clock.handle());
            let stats = server.stats();
            let client = tokio::task::spawn_blocking(move || talk(addr, &stats, &clock));
            server
                .tcp(listener, async { client.await.unwrap() })
                .await
                .unwrap();
        });
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn mixed_listeners_share_slots_and_shutdown() {
    let scratch = straumr_test_base::Scratch::new("mixed");
    let path = scratch.path().join("s.sock");
    let local = runtime::Local::bind(&path).await.unwrap();
    let listener = TcpListener::loopback();
    let addr = listener.local_addr().unwrap();
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(|r| async move {
            assert!(matches!(r.info().connection.peer, Peer::Unix));
            assert_eq!(r.info().connection.listener.0, 1);
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
        }),
    );
    let mut server = Server::new(app);
    server.admission.max_connections = 1;
    server.admission.max_pending = 0;
    let stats = server.stats();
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
    let mut rejected = TcpStream::dial(addr).await.unwrap();
    let over = woken_within(patience(), rejected.read(&mut prefix)).await;
    assert_eq!(over.unwrap().unwrap(), 0);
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
    server.listener = straumr_server::ListenerId(usize::MAX);
    let a = TcpListener::loopback();
    let b = TcpListener::loopback();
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
    cfg.transport.connection_timeout = straumr_base::time::Timeout::After(Duration::ZERO);
    let result = woken_within(
        support::PROMPT,
        runtime::serve_connection(
            runtime::Opening::new(cfg).cleartext(s),
            &App::default(),
            ContextInfo::default(),
            Default::default(),
        ),
    )
    .await
    .unwrap();
    // It was idle, and has not failed.
    assert!(matches!(result, Ok(None)));
}

/// Nobody else moves the time of a paused runtime, so an hour on it is over at once, and one of
/// the system's never within this test.
#[test]
fn both_entries_go_by_the_clock_of_their_runtime() {
    const HOUR: Duration = Duration::from_secs(3600);
    let config = || {
        let mut config = Config::default();
        config.transport.connection_timeout = straumr_base::time::Timeout::After(HOUR);
        config.exchange.head_timeouts = straumr_server::HeadTimeouts {
            head: straumr_base::time::Timeout::Off,
            idle: None,
        };
        config
    };
    for listens in [false, true] {
        straumr_test_wait::watched(patience(), move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                // Dial has a timer of its own. A paused runtime can spend all of it
                // while the OS is still reporting that the socket is ready.
                let connected = if listens {
                    let listener = TcpListener::loopback();
                    let peer = TcpStream::dial(listener.local_addr().unwrap())
                        .await
                        .unwrap();
                    Some((listener, peer))
                } else {
                    None
                };
                tokio::time::pause();
                let start = tokio::time::Instant::now();
                if let Some((listener, mut peer)) = connected {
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
                        runtime::Opening::new(config()).cleartext(stream),
                        &app,
                        ContextInfo::default(),
                        Default::default(),
                    );
                    assert!(matches!(served.await, Ok(None)));
                }
                assert!(start.elapsed() >= HOUR, "listens={listens}");
            });
        });
    }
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
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| async {
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
        }),
    );
    let mut server = Server::new(app);
    server.admission.max_connections = 1;
    server.admission.max_pending = 1;
    server.admission.drain_timeout = straumr_base::time::Timeout::After(Duration::ZERO);
    server.config.transport.write_timeout = straumr_base::time::Timeout::Off;
    server.config.transport.linger_timeout = straumr_base::time::Timeout::After(Duration::ZERO);
    let listener = tokio::net::TcpListener::loopback();
    let addr = listener.local_addr().unwrap();
    let peers = async {
        let mut open = Vec::new();
        for _ in 0..3 {
            let mut peer = tokio::net::TcpStream::dial(addr).await.unwrap();
            peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
                .await
                .unwrap();
            let mut status = [0; 12];
            woken_within(support::PROMPT, peer.read_exact(&mut status))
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
        .tcp_with(listener, peers, |socket, opening: runtime::Opening| async {
            Ok(opening.cleartext(Stuck(socket)))
        })
        .await
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn cancelling_the_listener_reports_queued_rejections() {
    use straumr_server::ListenerEvent;
    let listener = TcpListener::loopback();
    let addr = listener.local_addr().unwrap();
    let (tx, events) = std::sync::mpsc::sync_channel(4);
    let mut server = Server::new(App::default()).with_events(tx);
    server.admission.max_connections = 1;
    server.admission.max_pending = 1;
    server.admission.head_grace = straumr_base::time::Timeout::Off;
    server.admission.admission_timeout = straumr_base::time::Timeout::Off;
    let stats = server.stats();
    let serving = tokio::spawn(server.tcp(listener, std::future::pending()));
    let _busy = TcpStream::dial(addr).await.unwrap();
    let _queued = TcpStream::dial(addr).await.unwrap();
    let _overflow = TcpStream::dial(addr).await.unwrap();
    // The overflow rejection proves that the queue is full.
    woken_within(patience(), async {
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
    let mut before = None;
    for total in [1, 2] {
        let event = support::next(&events);
        let ListenerEvent::Rejected {
            info: straumr_server::ConnectionInfo { id: Some(id), .. },
            total: count,
            ..
        } = event
        else {
            panic!("{event:?}")
        };
        assert!(count == total && before.is_none_or(|old| id < old));
        before = Some(id);
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn local_listener_removes_its_path_while_it_drains() {
    let scratch = straumr_test_base::Scratch::new("drain");
    let path = scratch.path().join("s.sock");
    let local = runtime::Local::bind(&path).await.unwrap();
    let mut app = App::default();
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(move |req| {
            tx.try_send(req.info().stop.clone()).unwrap();
            std::future::pending::<Response>()
        }),
    );
    let (stop, shutdown) = oneshot::channel();
    let task = tokio::spawn(local.serve(Server::new(app), async { shutdown.await.unwrap() }));
    let mut peer = tokio::net::UnixStream::connect(&path).await.unwrap();
    peer.write_all(GET).await.unwrap();
    let signal = woken_within(patience(), rx.recv()).await.unwrap().unwrap();
    stop.send(()).unwrap();
    woken_within(patience(), signal.stopped()).await.unwrap();
    // The stop does not wait for the path, whose lock another process can have.
    straumr_test_wait::eventually_async("the end of the path", async || {
        !path.try_exists().unwrap()
    })
    .await;
    assert!(!task.is_finished());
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
    #[cfg(feature = "h2")]
    const HTTP2: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\
        \0\0\x06\x04\0\0\0\0\0\0\x04\x7f\xff\xff\xff\
        \0\0\x04\x08\0\0\0\0\0\x7f\xff\0\0\
        \0\0\x0d\x01\x05\0\0\0\x01\x82\x86\x04\x06/large\x41\x01a";
    const LARGE: usize = 1 << 23;
    let scratch = straumr_test_base::Scratch::new("no-room");
    let upgrade = format!("{UPGRADE}\r\n");
    for (request, phase, cause) in [
        (PLAIN, Phase::Response, FailureCause::Transport),
        #[cfg(feature = "h2")]
        (HTTP2, Phase::Response, FailureCause::Transport),
        (
            upgrade.as_bytes(),
            Phase::Upgrade,
            FailureCause::Application,
        ),
    ] {
        for local in [false, true] {
            let mut app = App::default();
            app.routes.add(
                Method::GET,
                "/large",
                BodyLimit(0),
                straumr_server::web::Handler::future(|_| async {
                    Response::new(FinalStatus::OK).body(vec![0; LARGE])
                }),
            );
            app.routes.add(
                Method::GET,
                "/up",
                BodyLimit(0),
                straumr_server::web::Handler::future(|_| async {
                    Reply::takeover_tokio(demo(), |mut up| async move {
                        up.stream.write_all(&vec![0; LARGE]).await
                    })
                }),
            );
            let (tx, events) = std::sync::mpsc::sync_channel(8);
            let mut server = Server::new(app).with_events(tx);
            #[cfg(feature = "h2")]
            {
                server.config.http2.as_mut().unwrap().prior_knowledge = true;
            }
            server.config.transport.write_timeout = straumr_base::time::Timeout::Off;
            server.config.transport.connection_timeout = straumr_base::time::Timeout::Off;
            let path = scratch.path().join("s.sock");
            let client = async {
                let mut peer = tokio::net::UnixStream::connect(&path).await.unwrap();
                peer.write_all(request).await.unwrap();
                peer.read_exact(&mut [0; 9]).await.unwrap();
                // By then the server waits for room.
                // real-time: it is the system that has none, and nothing tells when.
                tokio::time::sleep(SHORT).await;
                socket2::SockRef::from(&peer)
                    .shutdown(std::net::Shutdown::Read)
                    .unwrap();
                let mut told = None;
                eventually_async("the server to find out", async || {
                    told = events.try_recv().ok();
                    matches!(&told, Some(event) if !matches!(event, ListenerEvent::Listening { .. }))
                })
                .await;
                told.unwrap()
            };
            let mut told = None;
            let clients = async { told = Some(client.await) };
            let served = if local {
                let local = runtime::Local::bind(&path).await.unwrap();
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

#[cfg(panic = "unwind")]
#[test]
fn both_entries_require_a_timer_only_for_the_default_clock() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .unwrap();
    runtime.block_on(async {
        for configured in [false, true] {
            let mut server = Server::new(App::default());
            if configured {
                server.config.transport.clocks.monotonic = Some(HandClock::new().handle());
            }
            let (stream, peer) = tokio::io::duplex(256);
            drop(peer);
            let served = runtime::serve_connection(
                runtime::Opening::new(server.config.clone()).cleartext(stream),
                &App::default(),
                ContextInfo::default(),
                Default::default(),
            )
            .await;
            let listener = server.tcp(TcpListener::loopback(), async {}).await;
            if configured {
                assert!(matches!(served, Ok(None)));
                listener.unwrap();
            } else {
                let Err(error) = served else {
                    panic!("connection started without a timer")
                };
                assert_eq!(error.phase, straumr_server::Phase::Setup);
                assert_eq!(error.cause, straumr_server::FailureCause::Internal);
                for error in [error.into_inner(), listener.unwrap_err()] {
                    assert!(error.get_ref().is_some_and(
                        <dyn std::error::Error + Send + Sync>::is::<straumr_host::TokioUnavailable>
                    ));
                }
            }
        }
    });
}
