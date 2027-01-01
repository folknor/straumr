use super::*;
use straumr_server::{ConnectionId, ListenerId};

use straumr_test_support::process_events;

fn task_panics() -> usize {
    process_events::snapshot()
        .iter()
        .filter_map(straumr_diagnostics::Event::get::<straumr_server::telemetry::Event>)
        .filter(|event| {
            if let straumr_server::telemetry::Event::ServerTaskPanicked { connection } = event {
                assert!(connection.server.is_some() && connection.id.is_some());
                assert_eq!(connection.listener.0, 0);
                true
            } else {
                false
            }
        })
        .count()
}

fn panics(listener: usize) -> Vec<(Option<ConnectionId>, straumr_server::model::ServerPhase)> {
    process_events::snapshot()
        .iter()
        .filter_map(straumr_diagnostics::Event::get::<straumr_server::telemetry::Event>)
        .filter_map(|event| match event {
            straumr_server::telemetry::Event::ServerPanicked {
                connection, phase, ..
            } if connection.listener.0 == listener => Some((connection.id, phase)),
            _ => None,
        })
        .collect()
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
fn request(id: Option<ConnectionId>, listener: usize) -> Request {
    let mut conn = straumr_http_core::h1::ServerConn::new();
    assert_eq!(conn.feed(GET), GET.len());
    let straumr_http_core::h1::ServerEvent::Request(head) = conn.poll().unwrap() else {
        panic!("request")
    };
    Request::with_info(
        head.to_owned(),
        Vec::new(),
        straumr_server::web::ContextInfo {
            connection: straumr_server::ConnectionInfo {
                id,
                listener: ListenerId(listener),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .unwrap()
}

straumr_test_support::isolated_test!(
    a_panic_is_reported_once_whenever_its_waiter_leaves,
    run_a_panic_is_reported_once_whenever_its_waiter_leaves
);

fn run_a_panic_is_reported_once_whenever_its_waiter_leaves() {
    let _capture = process_events::listen();
    use std::sync::{Mutex, mpsc};
    use straumr_server::model::ServerPhase;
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
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |_| -> Response {
            entered.send(()).unwrap();
            gate.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .recv()
                .unwrap();
            if BOMB.load(std::sync::atomic::Ordering::SeqCst) {
                std::panic::panic_any(Bomb);
            }
            panic!("test handler panic")
        }),
    );
    // A layer that makes a request of its own does not hide the connection.
    let bomb_id = ConnectionId::next();
    app.routes.layer(move |req, next| {
        let id = req.info().connection.id;
        BOMB.store(id == Some(bomb_id), std::sync::atomic::Ordering::SeqCst);
        next.run(request(None, 0))
    });
    let mut expected = Vec::new();
    for id in [None, Some(ConnectionId::next()), Some(bomb_id)] {
        let (call, rung) = polled(app.call(request(id, LISTENER)));
        // Before that, nobody would run it for a waiter that has left.
        running.recv_timeout(patience()).unwrap();
        if id.is_none() {
            // It is told of the panic, and leaves before it looks.
            release.send(()).unwrap();
            rung.recv_timeout(patience()).unwrap();
            drop(call);
        } else {
            drop(call);
            release.send(()).unwrap();
        }
        expected.push((id, ServerPhase::Handler));
        straumr_test_support::eventually(&format!("the report of {id:?}"), || {
            panics(LISTENER).len() >= expected.len()
        });
        assert_eq!(panics(LISTENER), expected);
    }
}

// What something panicked with panics as well when it is dropped, and is not heard of outside
// of the connection: a handler, and an error that a session returned and that nobody listens
// for, which goes in the connection's task when all else is done.
straumr_test_support::isolated_test!(
    a_panic_whose_payload_panics_ends_only_its_connection,
    run_a_panic_whose_payload_panics_ends_only_its_connection
);

#[tokio::main(flavor = "current_thread")]
async fn run_a_panic_whose_payload_panics_ends_only_its_connection() {
    let _capture = process_events::listen();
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
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| async { std::panic::panic_any(Bomb) as Response }),
    );
    app.routes.add(
        straumr_server::Method::GET,
        "/up",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| async {
            Reply::takeover_tokio(Response::switching_protocols("demo"), |_| async {
                Err(io::Error::other(Failed))
            })
        }),
    );
    let before = panics(LISTENER).len();
    let listener = TcpListener::loopback();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = oneshot::channel();
    let task = tokio::spawn(Server::new(app).tcp(listener, async { rx.await.unwrap() }));
    for (request, tasks) in [(GET, 0), (SWITCH, 1), (GET, 1)] {
        let mut peer = TcpStream::dial(addr).await.unwrap();
        peer.write_all(request).await.unwrap();
        let mut out = Vec::new();
        // Closed with nothing said, or reset.
        let read = woken_within(patience(), peer.read_to_end(&mut out))
            .await
            .unwrap();
        assert!(read.is_err() || out.is_empty() || request == SWITCH);
        woken_within(patience(), async {
            while task_panics() < tasks {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the task of the connection is told of");
        assert_eq!(task_panics(), tasks);
    }
    assert!(panics(LISTENER).len() >= before + 2);
    stop.send(()).unwrap();
    woken_within(patience(), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

// The connection ends while a worker runs a body, one that should be empty or
// one that has begun. The report names it, whatever request the reply was made
// for.
straumr_test_support::isolated_test!(
    a_late_panic_of_a_body_is_reported_for_its_connection,
    run_a_late_panic_of_a_body_is_reported_for_its_connection
);

#[tokio::main(flavor = "current_thread")]
async fn run_a_late_panic_of_a_body_is_reported_for_its_connection() {
    let _capture = process_events::listen();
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
    inner.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(move |_| {
            let (entered, gate) = (entered.clone(), std::sync::Arc::clone(&gate));
            async move {
                let head = straumr_server::Head::new(straumr_server::FinalStatus::OK);
                Reply::writer(head, len, move |_| {
                    entered.send_blocking(()).unwrap();
                    gate.lock().unwrap().recv().unwrap();
                    panic!("test producer panic")
                })
            }
        }),
    );
    let inner = std::sync::Arc::new(inner);
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(move |_| {
            let inner = std::sync::Arc::clone(&inner);
            async move { inner.call(request(None, 0)).await }
        }),
    );
    let (stream, mut peer) = tokio::io::duplex(1024);
    peer.write_all(GET).await.unwrap();
    let mut info = ContextInfo::default();
    let id = Some(ConnectionId::next());
    info.connection.id = id;
    info.connection.listener = ListenerId(listener);
    let serving = tokio::spawn(async move {
        let done = runtime::serve_connection(
            runtime::Opening::new(Config::default()).cleartext(stream),
            &app,
            info,
            Default::default(),
        )
        .await;
        done.map(drop)
    });
    woken_within(patience(), running.recv())
        .await
        .unwrap()
        .unwrap();
    serving.abort();
    assert!(serving.await.unwrap_err().is_cancelled());
    assert_eq!(panics(listener), []);
    release.send(()).unwrap();
    eventually_async("the report", async || !panics(listener).is_empty()).await;
    let response = straumr_server::model::ServerPhase::Response;
    assert_eq!(panics(listener), [(id, response)]);
}

straumr_test_support::isolated_test!(
    handler_panic_reports_connection_identity,
    run_handler_panic_reports_connection_identity
);

#[tokio::main(flavor = "current_thread")]
async fn run_handler_panic_reports_connection_identity() {
    let _capture = process_events::listen();
    const LISTENER: usize = 453;
    assert_eq!(panics(LISTENER), []);
    let listener = TcpListener::loopback();
    let addr = listener.local_addr().unwrap();
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| async { fails() }),
    );
    let mut server = Server::new(app);
    server.listener = straumr_server::ListenerId(LISTENER);
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(server.tcp(listener, async { drop(stopped.await) }));
    let mut conn = TcpStream::dial(addr).await.unwrap();
    conn.write_all(GET).await.unwrap();
    let mut response = Vec::new();
    woken_within(support::PROMPT, conn.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
    let handler = straumr_server::model::ServerPhase::Handler;
    let told = panics(LISTENER);
    assert!(
        matches!(told[..], [(Some(_), phase)] if phase == handler),
        "{told:?}"
    );
}
