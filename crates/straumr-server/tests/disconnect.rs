//! A client that leaves while the application still works on its request.
#![cfg(all(feature = "web", feature = "tokio"))]
use futures_lite::AsyncReadExt as _;
use std::{
    io::{self, ErrorKind, Read, Write},
    net::{Shutdown, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex, mpsc as std_mpsc},
    task::{Context, Poll},
    time::Duration,
};
use straumr_server::{
    BodyLimit, Cancelled, EventSink, FailureCause, FinalStatus, ListenerEvent, Method, Phase,
    Response,
    web::{self, App, Config, ContextInfo, OnDisconnect, Reply, Request, runtime},
};
use straumr_test_support::Peer;
use tokio::sync::{mpsc, oneshot};

const LONG: Duration = Duration::from_secs(10);
const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
const NEXT: &[u8] = b"GET /next HTTP/1.1\r\nHost: a\r\n\r\n";
/// More than is kept.
const FLOOD: usize = 40_000;

/// Says when it is dropped.
struct Guard(mpsc::UnboundedSender<()>);
impl Drop for Guard {
    fn drop(&mut self) {
        let _heard = self.0.send(());
    }
}
/// A source that has nothing until it is told to end.
struct Quiet(#[allow(dead_code)] Option<Guard>, oneshot::Receiver<()>);
impl futures_lite::AsyncRead for Quiet {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        std::future::Future::poll(Pin::new(&mut self.1), cx).map(|_| Ok(0))
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum End {
    Fin,
    Reset,
    /// Behind more input than is kept.
    BufferedFin,
}
const ENDS: [End; 3] = [End::Fin, End::Reset, End::BufferedFin];
impl End {
    /// A client that will [meet](Self::meet) this end.
    fn connect(self, addr: SocketAddr) -> Peer {
        match self {
            Self::Reset => Peer::connect_to_reset(addr, LONG),
            Self::Fin | Self::BufferedFin => Peer::connect(addr, LONG),
        }
    }
    /// The same, whether or not somebody else can still connect.
    fn leave(self, peer: Peer, driver: Driver) -> Option<Peer> {
        if self == Self::Reset && driver == Driver::Stream {
            drop(peer);
            return None;
        }
        Some(self.meet(peer))
    }
    /// The connection may be over before all of it is out.
    fn meet(self, mut peer: Peer) -> Peer {
        match self {
            Self::Fin => peer.shutdown(Shutdown::Write).unwrap(),
            Self::Reset => {
                let other = Peer::connect(peer.peer_addr().unwrap(), LONG);
                drop(peer);
                return other;
            }
            Self::BufferedFin => {
                peer.write_all(&vec![b'x'; FLOOD]).unwrap();
                peer.shutdown(Shutdown::Write).unwrap();
            }
        }
        peer
    }
}

fn config(on_disconnect: OnDisconnect) -> Config {
    let mut config = Config {
        on_disconnect,
        ..Config::default()
    };
    config.transport.linger_timeout = Duration::from_millis(200);
    config
}

/// What serves the connections.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Driver {
    Tokio,
    /// The blocking server, whose poller watches a connection that waits.
    Threads,
    /// `web::serve_connection` over one blocking stream, for one connection.
    Stream,
}
const DRIVERS: [Driver; 3] = [Driver::Tokio, Driver::Threads, Driver::Stream];
impl Driver {
    fn start(self, app: App, config: Config) -> Running {
        match self {
            Self::Tokio => Running::start(app, config),
            Self::Threads => Running::threads(app, config),
            Self::Stream => Running::stream(app, config),
        }
    }
}

struct Running {
    addr: SocketAddr,
    stop: Option<Box<dyn FnOnce()>>,
    events: std_mpsc::Receiver<ListenerEvent>,
    thread: Option<std::thread::JoinHandle<io::Result<()>>>,
}
impl Running {
    fn threads(app: App, config: Config) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, events) = std_mpsc::sync_channel(8);
        let mut server = web::blocking::Server::new(app)
            .tcp(listener)
            .with_events(tx);
        server.config = config;
        server.admission.drain_timeout = Duration::from_millis(100);
        let stop = server.shutdown_handle();
        Self {
            addr,
            stop: Some(Box::new(move || stop.shutdown())),
            events,
            thread: Some(std::thread::spawn(move || server.serve().map(drop))),
        }
    }
    /// What ended the connection is told as a listener would.
    fn stream(app: App, config: Config) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, events) = std_mpsc::sync_channel(8);
        let thread = std::thread::spawn(move || {
            let stream = straumr_server::blocking::Socket::new(listener.accept()?.0)?;
            // Whoever connects next is to be refused, not left waiting.
            drop(listener);
            let (info, sink) = (ContextInfo::default(), EventSink::default());
            let (peer, id, listener) = (info.peer, info.id, info.listener);
            if let Err(ended) = web::serve_connection(stream, &app, config, info, sink) {
                let _told = tx.send(ListenerEvent::Failure {
                    id,
                    peer,
                    listener,
                    phase: ended.phase,
                    cause: ended.cause,
                    error: ended.error,
                });
            }
            Ok(())
        });
        Self {
            addr,
            stop: Some(Box::new(|| {})),
            events,
            thread: Some(thread),
        }
    }
    /// On a runtime of its own, so that the peer can be a plain socket.
    fn start(app: App, config: Config) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, events) = std_mpsc::sync_channel(8);
        let mut server = runtime::Server::new(app).with_events(tx);
        server.config = config;
        server.admission.drain_timeout = Duration::from_millis(100);
        let (stop, stopped) = oneshot::channel();
        let thread = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let stop = async { stopped.await.unwrap() };
                server.tcp(listener, stop).await
            })
        });
        Self {
            addr,
            stop: Some(Box::new(move || stop.send(()).unwrap_or_default())),
            events,
            thread: Some(thread),
        }
    }
    fn connect(&self) -> Peer {
        Peer::connect(self.addr, LONG)
    }
    /// The one failure so far is that the client has left.
    fn left(&self, phase: Phase, end: End) {
        has_left(&self.events.recv_timeout(LONG).unwrap(), phase, end);
    }
}
fn has_left(event: &ListenerEvent, phase: Phase, end: End) {
    let ListenerEvent::Failure {
        phase: seen, cause, ..
    } = event
    else {
        panic!("no failure");
    };
    let kind = match end {
        End::Reset => ErrorKind::ConnectionReset,
        _ => ErrorKind::ConnectionAborted,
    };
    let left = FailureCause::Cancelled(Cancelled::PeerDisconnected(kind));
    assert_eq!((*seen, *cause), (phase, left), "{end:?}");
}
impl Drop for Running {
    fn drop(&mut self) {
        self.stop.take().unwrap()();
        let done = self.thread.take().unwrap().join();
        if !std::thread::panicking() {
            done.unwrap().unwrap();
        }
    }
}

fn head(peer: &mut Peer) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        peer.read_exact(&mut byte).unwrap();
        head.extend(byte);
    }
    String::from_utf8(head).unwrap()
}
fn rest(peer: &mut Peer) -> String {
    let mut out = Vec::new();
    peer.read_to_end(&mut out).unwrap();
    String::from_utf8(out).unwrap()
}
fn wait(dropped: &mut mpsc::UnboundedReceiver<()>, what: &str) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    runtime
        .block_on(async { tokio::time::timeout(LONG, dropped.recv()).await })
        .unwrap_or_else(|_| panic!("{what}: it is still there"));
}

/// An app whose reply says nothing before `finish` is told, and that says when
/// the source is dropped. The routes work once.
fn quiet(length: Option<u64>) -> (App, oneshot::Sender<()>, mpsc::UnboundedReceiver<()>) {
    let (finish, told) = oneshot::channel();
    let (tx, dropped) = mpsc::unbounded_channel();
    let source = Mutex::new(Some(Quiet(Some(Guard(tx)), told)));
    let mut app = App::default();
    app.route(Method::GET, "/", BodyLimit(0), move |_| {
        let source = source.lock().unwrap().take().unwrap();
        async move { Reply::stream(Response::new(FinalStatus::OK), length, source) }
    });
    app.route(Method::GET, "/next", BodyLimit(0), |_| async {
        Response::text(FinalStatus::OK, "next")
    });
    (app, finish, dropped)
}

#[test]
fn a_quiet_source_is_dropped_when_the_client_leaves() {
    for mode in [OnDisconnect::EndReply, OnDisconnect::EndRequest] {
        for end in ENDS {
            let (app, _finish, mut dropped) = quiet(None);
            let mut config = config(mode);
            config.silence = Duration::MAX;
            let server = Running::start(app, config);
            let mut peer = end.connect(server.addr);
            peer.write_all(GET).unwrap();
            assert!(head(&mut peer).starts_with("HTTP/1.1 200"));
            let _peer = end.meet(peer);
            wait(&mut dropped, &format!("{mode:?} {end:?}"));
            server.left(Phase::Response, end);
        }
    }
}

/// Half a close is none unless the application says so.
#[test]
fn a_client_that_only_stops_sending_still_gets_its_reply() {
    let (app, finish, mut dropped) = quiet(None);
    let server = Running::start(app, config(OnDisconnect::Ignore));
    let mut peer = server.connect();
    peer.write_all(GET).unwrap();
    head(&mut peer);
    peer.shutdown(Shutdown::Write).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    assert!(dropped.try_recv().is_err());
    finish.send(()).unwrap();
    assert_eq!(rest(&mut peer), "0\r\n\r\n");
}

#[test]
fn what_is_ready_goes_out_even_so() {
    let mut app = App::default();
    app.route(Method::GET, "/", BodyLimit(0), |_| async {
        Reply::stream(Response::new(FinalStatus::OK), None, &b"at once"[..])
    });
    let server = Running::start(app, config(OnDisconnect::EndRequest));
    let mut peer = server.connect();
    peer.write_all(GET).unwrap();
    peer.shutdown(Shutdown::Write).unwrap();
    assert!(rest(&mut peer).ends_with("7\r\nat once\r\n0\r\n\r\n"));
}

/// What a pending handler does with its request.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Does {
    Nothing,
    /// It keeps the body without reading it.
    Holds,
    /// It has read the one byte there is, and keeps the body.
    Reads,
    /// The same on another task, once more has arrived than is kept.
    ReadsElsewhere,
    /// There the body turns out to be too long.
    FailsElsewhere,
    DropsBody,
    /// Its other work uses up the task's budget with every poll.
    Spins,
    /// Also with a read of the body given up, for which the driver waits on.
    SpinsAfterRead,
}

/// Give the body to `read`, elsewhere and a little later. It is kept there.
fn elsewhere<F: Future<Output = ()> + Send + 'static>(
    driver: Driver,
    body: web::Body,
    read: impl FnOnce(web::Body) -> F + Send + 'static,
) {
    let after = Duration::from_millis(200);
    if driver == Driver::Tokio {
        tokio::spawn(async move {
            tokio::time::sleep(after).await;
            read(body).await;
        });
    } else {
        std::thread::spawn(move || {
            std::thread::sleep(after);
            futures_lite::future::block_on(read(body));
        });
    }
}

async fn work(driver: Driver, does: Does, mut req: Request) {
    let mut byte = [0];
    match does {
        Does::Nothing | Does::Holds | Does::Spins => {}
        Does::DropsBody => drop(std::mem::replace(&mut req.body, Vec::new().into())),
        Does::Reads => assert_eq!(req.body.read(&mut byte).await.unwrap(), 1),
        Does::ReadsElsewhere => {
            let body = std::mem::replace(&mut req.body, Vec::new().into());
            elsewhere(driver, body, |mut body| async move {
                // Unless the client has left before that.
                if let Ok(n) = body.read(&mut [0]).await {
                    assert_eq!(n, 1);
                }
                std::future::pending::<()>().await;
            });
        }
        Does::FailsElsewhere => {
            let body = std::mem::replace(&mut req.body, Vec::new().into());
            elsewhere(driver, body, |mut body| async move {
                if let Ok(n) = body.read(&mut [0; 20]).await {
                    assert_eq!(n, 10);
                }
                body.read(&mut [0]).await.unwrap_err();
                std::future::pending::<()>().await;
            });
        }
        Does::SpinsAfterRead => {
            let read = req.body.read(&mut byte);
            assert!(futures_lite::future::poll_once(read).await.is_none());
        }
    }
    if matches!(does, Does::Spins | Does::SpinsAfterRead) {
        loop {
            if driver == Driver::Tokio {
                tokio::task::consume_budget().await;
            } else {
                futures_lite::future::yield_now().await;
            }
        }
    }
    std::future::pending::<()>().await;
}

#[test]
fn a_pending_handler_is_dropped_when_the_client_leaves() {
    const POST: &[u8] = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\nx";
    const CHUNKED: &[u8] =
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n";
    const LONGER: &[u8] =
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nb\r\n0123456789a\r\n";
    const HALF: &[u8] = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\n";
    let cases = [
        (Does::Nothing, GET),
        (Does::Spins, GET),
        (Does::Holds, POST),
        (Does::Reads, POST),
        (Does::ReadsElsewhere, POST),
        (Does::FailsElsewhere, LONGER),
        (Does::DropsBody, POST),
        (Does::DropsBody, HALF),
        (Does::DropsBody, CHUNKED),
        (Does::SpinsAfterRead, HALF),
    ];
    for (driver, (does, request)) in DRIVERS
        .into_iter()
        .flat_map(|driver| cases.map(|case| (driver, case)))
    {
        for end in ENDS {
            if does == Does::SpinsAfterRead && end == End::BufferedFin {
                // That would be the body.
                continue;
            }
            let (tx, mut dropped) = mpsc::unbounded_channel();
            let (enter, entered) = std_mpsc::channel();
            let mut app = App::default();
            for method in [Method::GET, Method::POST] {
                let (tx, enter) = (tx.clone(), enter.clone());
                app.route(method, "/", BodyLimit(10), move |req| {
                    let guard = Guard(tx.clone());
                    enter.send(()).unwrap();
                    async move {
                        let _guard = guard;
                        work(driver, does, req).await;
                        Response::new(FinalStatus::OK)
                    }
                });
            }
            let server = driver.start(app, config(OnDisconnect::EndRequest));
            let mut peer = end.connect(server.addr);
            peer.write_all(request).unwrap();
            entered.recv_timeout(LONG).unwrap();
            let _peer = end.leave(peer, driver);
            wait(&mut dropped, &format!("{driver:?} {does:?} {end:?}"));
            if does == Does::SpinsAfterRead {
                continue;
            }
            let mut event = server.events.recv_timeout(LONG).unwrap();
            // That it was too long is another matter than the client's leaving, if
            // somebody has found out before that.
            if does == Does::FailsElsewhere
                && let ListenerEvent::Failure {
                    phase: Phase::Body,
                    cause: FailureCause::Limit,
                    ..
                } = event
            {
                event = server.events.recv_timeout(LONG).unwrap();
            }
            has_left(&event, Phase::Handler, end);
        }
    }
}

/// Only its reply is given up under the other choice.
#[test]
fn a_handler_goes_on_unless_it_is_to_end_as_well() {
    for driver in DRIVERS {
        let (tx, mut dropped) = mpsc::unbounded_channel();
        let (release, gate) = oneshot::channel();
        let gate = Mutex::new(Some((gate, Guard(tx))));
        let mut app = App::default();
        app.route(Method::GET, "/", BodyLimit(0), move |_| {
            let (gate, guard) = gate.lock().unwrap().take().unwrap();
            async move {
                let _guard = guard;
                gate.await.unwrap();
                Response::text(FinalStatus::OK, "done")
            }
        });
        let server = driver.start(app, config(OnDisconnect::EndReply));
        let mut peer = server.connect();
        peer.write_all(GET).unwrap();
        peer.shutdown(Shutdown::Write).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        assert!(dropped.try_recv().is_err());
        release.send(()).unwrap();
        assert!(rest(&mut peer).ends_with("done"));
    }
}

/// Its upload has failed and it still has the body. Nobody wants the rest of it,
/// so the driver does not read on, and does not find out that the client has left.
#[test]
fn a_handler_that_keeps_a_failed_body_goes_on_without_its_client() {
    const LONGER: &[u8] =
        b"POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nb\r\n0123456789a\r\n";
    for driver in DRIVERS {
        let (failed, seen) = std_mpsc::channel();
        let (finish, told) = oneshot::channel::<()>();
        let (done, finished) = std_mpsc::channel();
        let (tx, mut dropped) = mpsc::unbounded_channel();
        let once = Mutex::new(Some((Guard(tx), told)));
        let mut app = App::default();
        app.route(Method::POST, "/", BodyLimit(10), move |mut req| {
            let (guard, told) = once.lock().unwrap().take().unwrap();
            let (failed, done) = (failed.clone(), done.clone());
            async move {
                assert_eq!(req.body.read(&mut [0; 20]).await.unwrap(), 10);
                let error = req.body.read(&mut [0]).await.unwrap_err();
                failed.send(error.to_string()).unwrap();
                told.await.unwrap();
                done.send(()).unwrap();
                drop(guard);
                Response::text(FinalStatus::OK, "done")
            }
        });
        let server = driver.start(app, config(OnDisconnect::Ignore));
        let mut peer = End::Reset.connect(server.addr);
        peer.write_all(LONGER).unwrap();
        seen.recv_timeout(LONG).unwrap();
        let _other = End::Reset.leave(peer, driver);
        std::thread::sleep(Duration::from_millis(100));
        assert!(dropped.try_recv().is_err(), "{driver:?}: it was dropped");
        finish.send(()).unwrap();
        finished.recv_timeout(LONG).unwrap();
    }
}

/// What came while nobody asked for it is the rest of the body, in order, and the
/// request behind it.
#[test]
fn a_handler_that_waits_finds_its_body_and_the_next_request_after_it() {
    const LEN: usize = 100_000;
    for (driver, waits) in DRIVERS.into_iter().flat_map(|d| [(d, false), (d, true)]) {
        let (release, gate) = oneshot::channel();
        let gate = Mutex::new(Some(gate));
        let mut app = App::default();
        app.route(
            Method::POST,
            "/",
            BodyLimit(LEN as u64),
            move |mut req: Request| {
                let gate = gate.lock().unwrap().take().unwrap();
                async move {
                    if waits {
                        // Somebody waits for the client meanwhile.
                        let read = req.body.read(&mut [0; 0]);
                        assert!(read.await.is_ok());
                    }
                    let mut first = [0; 3];
                    req.body.read_exact(&mut first).await.unwrap();
                    gate.await.unwrap();
                    let mut body = first.to_vec();
                    req.body.read_to_end(&mut body).await.unwrap();
                    Response::new(FinalStatus::OK).body(body)
                }
            },
        );
        app.route(Method::GET, "/next", BodyLimit(0), |_| async {
            Response::text(FinalStatus::OK, "next")
        });
        let server = driver.start(app, config(OnDisconnect::EndRequest));
        let mut peer = server.connect();
        let body: Vec<u8> = (b'a'..b'x').cycle().take(LEN).collect();
        let post = format!("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: {LEN}\r\n\r\n");
        peer.write_all(post.as_bytes()).unwrap();
        let mut writer = peer.try_clone().unwrap();
        let sent = body.clone();
        let sending = std::thread::spawn(move || {
            for part in sent.chunks(7001) {
                writer.write_all(part).unwrap();
                std::thread::sleep(Duration::from_millis(2));
            }
            writer.write_all(NEXT).unwrap();
        });
        std::thread::sleep(Duration::from_millis(100));
        release.send(()).unwrap();
        assert!(head(&mut peer).starts_with("HTTP/1.1 200"), "{driver:?}");
        let mut back = vec![0; LEN];
        peer.read_exact(&mut back).unwrap();
        assert!(back == body, "{driver:?}: another body");
        sending.join().unwrap();
        assert!(head(&mut peer).starts_with("HTTP/1.1 200"), "{driver:?}");
        let mut next = [0; 4];
        peer.read_exact(&mut next).unwrap();
        assert_eq!(&next, b"next");
    }
}

/// The end of the client comes with the end of the body. What the handler makes
/// of that is ready at once, so it goes out.
#[test]
fn a_handler_that_gets_its_body_answers_before_the_client_has_left() {
    let mut app = App::default();
    app.route(Method::POST, "/", BodyLimit(9), |req: Request| async move {
        match req.body.collect(BodyLimit(9)).await {
            Ok(body) => Response::new(FinalStatus::OK).body(body),
            Err(_) => Response::new(FinalStatus::BAD_REQUEST),
        }
    });
    let server = Running::threads(app, config(OnDisconnect::EndRequest));
    for turn in 0..300 {
        // Cut short, it is an answer as well.
        let short = turn % 3 == 0;
        let mut peer = server.connect();
        peer.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\na")
            .unwrap();
        if turn % 2 == 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
        peer.write_all(if short { b"b" } else { b"bcd" }).unwrap();
        peer.shutdown(Shutdown::Write).unwrap();
        let out = rest(&mut peer);
        if short {
            assert!(out.starts_with("HTTP/1.1 400"), "{turn}: {out}");
        } else {
            assert!(out.ends_with("\r\n\r\nabcd"), "{turn}: {out}");
        }
    }
}

/// The new protocol begins with what was read of it while the handler waited.
#[test]
fn a_takeover_has_what_was_read_ahead() {
    let (release, gate) = oneshot::channel::<()>();
    let gate = Mutex::new(Some(gate));
    let (tx, seen) = std_mpsc::channel();
    let mut app = App::default();
    app.route(Method::GET, "/", BodyLimit(0), move |_| {
        let (gate, tx) = (gate.lock().unwrap().take().unwrap(), tx.clone());
        async move {
            gate.await.unwrap();
            Reply::takeover(Response::switching_protocols("demo"), move |mut up| {
                // The last of it may have come too late to be read ahead.
                let mut all = up.leftover;
                let have = all.len();
                all.resize(4, 0);
                up.stream.read_exact(&mut all[have..])?;
                tx.send(all).unwrap();
                Ok(())
            })
        }
    });
    let server = Running::threads(app, config(OnDisconnect::EndRequest));
    let mut peer = server.connect();
    peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: demo\r\n\r\n")
        .unwrap();
    for part in [b"ab", b"cd"] {
        std::thread::sleep(Duration::from_millis(30));
        peer.write_all(part).unwrap();
    }
    std::thread::sleep(Duration::from_millis(30));
    release.send(()).unwrap();
    assert_eq!(seen.recv_timeout(LONG).unwrap(), b"abcd");
}

/// A handler on a stream of the caller's ends with the time of the connection,
/// whatever is to become of clients that leave.
#[test]
fn a_handler_on_a_blocking_stream_ends_with_the_connection() {
    for mode in [OnDisconnect::Ignore, OnDisconnect::EndRequest] {
        for request in [
            GET,
            &b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\nx"[..],
        ] {
            let (tx, mut dropped) = mpsc::unbounded_channel();
            let mut app = App::default();
            for method in [Method::GET, Method::POST] {
                let tx = tx.clone();
                app.route(method, "/", BodyLimit(9), move |_| {
                    let guard = Guard(tx.clone());
                    async move {
                        let _guard = guard;
                        std::future::pending::<Response>().await
                    }
                });
            }
            let mut config = config(mode);
            config.transport.connection_timeout = Some(Duration::from_millis(100));
            let server = Running::stream(app, config);
            let mut peer = server.connect();
            peer.write_all(request).unwrap();
            wait(&mut dropped, &format!("{mode:?}"));
            let event = server.events.recv_timeout(LONG).unwrap();
            let ListenerEvent::Failure { phase, cause, .. } = event else {
                panic!("no failure");
            };
            let over = FailureCause::Cancelled(Cancelled::ConnectionDeadline);
            assert_eq!((phase, cause), (Phase::Connection, over));
        }
    }
}

/// Input that comes during a reply is served after it as if nobody had looked,
/// also if there is no time to be idle.
#[test]
fn a_pipelined_request_is_kept() {
    let (app, finish, _dropped) = quiet(None);
    let mut config = config(OnDisconnect::EndRequest);
    config.exchange.head_timeouts.idle = Some(Duration::ZERO);
    let server = Running::start(app, config);
    let mut peer = server.connect();
    peer.write_all(GET).unwrap();
    head(&mut peer);
    peer.write_all(b"\r\n").unwrap();
    for part in NEXT.chunks(10) {
        peer.write_all(part).unwrap();
        std::thread::sleep(Duration::from_millis(20));
    }
    finish.send(()).unwrap();
    let out = rest(&mut peer);
    assert!(out.starts_with("0\r\n\r\nHTTP/1.1 200"), "{out}");
    assert!(out.ends_with("next"), "{out}");
}

/// Nothing is served that comes after a gap, and the client hears that the
/// connection closes if there is still a head to say so.
#[test]
fn input_that_was_dropped_ends_the_connection_after_the_reply() {
    // The head of the empty one waits for its source.
    for (length, version, out) in [
        (None, "1.1", "0\r\n\r\n"),
        (Some(0), "1.0", ""),
        (Some(0), "1.1", ""),
    ] {
        let (app, finish, _dropped) = quiet(length);
        let server = Running::start(app, config(OnDisconnect::EndReply));
        let mut peer = server.connect();
        let get = format!("GET / HTTP/{version}\r\nHost: a\r\nConnection: keep-alive\r\n\r\n");
        peer.write_all(get.as_bytes()).unwrap();
        let early = length.is_none().then(|| head(&mut peer));
        peer.write_all(&NEXT.repeat(FLOOD / NEXT.len())).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        finish.send(()).unwrap();
        let head = early.unwrap_or_else(|| {
            let head = head(&mut peer);
            assert!(head.contains("connection: close\r\n"), "{head}");
            head
        });
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert_eq!(rest(&mut peer), out);
    }
}

/// What a client sends early is the first of the new protocol, whoever read it.
#[tokio::test(flavor = "current_thread")]
async fn an_upgrade_has_what_was_read_ahead() {
    use tokio::io::AsyncWriteExt;
    let (go, gate) = oneshot::channel::<()>();
    let gate = Mutex::new(Some(gate));
    let mut app = App::default();
    app.route(Method::GET, "/", BodyLimit(0), move |_| {
        let gate = gate.lock().unwrap().take().unwrap();
        async move {
            gate.await.unwrap();
            Reply::upgrade(Response::switching_protocols("demo"), ())
        }
    });
    let (stream, mut peer) = tokio::io::duplex(1024);
    let config = config(OnDisconnect::EndRequest);
    let info = ContextInfo::default();
    let served = runtime::serve_connection(stream, &app, config, info, EventSink::default());
    let client = async {
        peer.write_all(
            b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: demo\r\n\r\nab",
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        peer.write_all(b"cd").await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        go.send(()).unwrap();
    };
    let (served, ()) = tokio::join!(served, client);
    let (up, _) = served.unwrap().unwrap();
    assert_eq!(up.leftover, b"abcd");
}

/// The blocking drivers read such a source on the connection's thread.
#[test]
fn the_blocking_drivers_drop_a_quiet_source_as_well() {
    for listener in [false, true] {
        for end in ENDS {
            let (app, _finish, mut dropped) = quiet(None);
            let mut config = config(OnDisconnect::EndReply);
            config.silence = Duration::MAX;
            let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = socket.local_addr().unwrap();
            let mut peer = end.connect(addr);
            let (stop, serving) = if listener {
                let mut server = web::blocking::Server::new(app).tcp(socket);
                server.config = config;
                let stop = server.shutdown_handle();
                (Some(stop), std::thread::spawn(move || drop(server.serve())))
            } else {
                let serving = std::thread::spawn(move || {
                    let stream = socket.accept().unwrap().0;
                    let stream = straumr_server::blocking::Socket::new(stream).unwrap();
                    let info = ContextInfo::default();
                    let events = EventSink::default();
                    let served = web::serve_connection(stream, &app, config, info, events);
                    let cause = served.err().unwrap().cause;
                    let FailureCause::Cancelled(Cancelled::PeerDisconnected(_)) = cause else {
                        panic!("{cause:?}");
                    };
                });
                (None, serving)
            };
            peer.write_all(GET).unwrap();
            assert!(head(&mut peer).starts_with("HTTP/1.1 200"));
            let _peer = end.meet(peer);
            wait(&mut dropped, &format!("{listener} {end:?}"));
            if let Some(stop) = stop {
                stop.shutdown();
            }
            serving.join().unwrap();
        }
    }
}

#[test]
fn the_blocking_server_keeps_a_pipelined_upload() {
    let (mut app, finish, _dropped) = quiet(None);
    app.blocking_route(Method::POST, "/", BodyLimit(9), |req: Request| {
        let body = req.body.blocking().collect(BodyLimit(9))?;
        Ok::<_, straumr_server::BodyError>(Response::new(FinalStatus::OK).body(body))
    });
    let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut peer = Peer::connect(socket.local_addr().unwrap(), LONG);
    let mut server = web::blocking::Server::new(app).tcp(socket);
    server.config = config(OnDisconnect::EndReply);
    let stop = server.shutdown_handle();
    let serving = std::thread::spawn(move || server.serve().unwrap());
    peer.write_all(GET).unwrap();
    head(&mut peer);
    peer.write_all(
        b"POST / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nContent-Length: 4\r\n\r\nab",
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(250));
    finish.send(()).unwrap();
    peer.write_all(b"cd").unwrap();
    assert!(rest(&mut peer).ends_with("\r\n\r\nabcd"));
    stop.shutdown();
    serving.join().unwrap();
}

/// What the server has seen once it does not ask for again: the stream may not
/// say it twice. Here it shows in a read for a body that is let go of meanwhile,
/// so that no parser hears of it.
#[test]
fn an_end_that_was_read_is_not_read_again() {
    type Kept = Arc<Mutex<Option<(web::Body, oneshot::Sender<()>)>>>;
    struct Once(io::Cursor<Vec<u8>>, bool, Kept);
    impl straumr_server::blocking::Stream for Once {
        #[expect(
            clippy::unwrap_in_result,
            reason = "A broken fixture must not look like a broken stream"
        )]
        fn read_within(&mut self, buf: &mut [u8], _: Duration, _: Duration) -> io::Result<usize> {
            assert!(!self.1, "read past the end");
            let n = self.0.read(buf)?;
            self.1 = n == 0;
            if self.1 {
                let (body, read) = self.2.lock().unwrap().take().expect("the body");
                drop(body);
                read.send(()).unwrap();
            }
            Ok(n)
        }
        fn write_within(&mut self, data: &[u8], _: Duration) -> io::Result<usize> {
            Ok(data.len())
        }
        fn flush_within(&mut self, _: Duration) -> io::Result<()> {
            Ok(())
        }
        fn finish_writing(&mut self, _: Duration) -> io::Result<()> {
            Ok(())
        }
    }
    let (tx, mut dropped) = mpsc::unbounded_channel();
    let (_never, told) = oneshot::channel();
    let source = Mutex::new(Some(Quiet(Some(Guard(tx)), told)));
    let body = Kept::default();
    let keep = Arc::clone(&body);
    let mut app = App::default();
    app.route(Method::POST, "/", BodyLimit(9), move |mut req: Request| {
        let kept = Arc::clone(&keep);
        let source = source.lock().unwrap().take().unwrap();
        async move {
            let read = futures_lite::future::poll_once(req.body.read(&mut [0])).await;
            assert!(read.is_none());
            let (tx, ended) = oneshot::channel();
            *kept.lock().unwrap() = Some((req.body, tx));
            ended.await.unwrap();
            Reply::stream(Response::new(FinalStatus::OK), None, source)
        }
    });
    let request = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\n".to_vec();
    let stream = Once(io::Cursor::new(request), false, body);
    let mut config = config(OnDisconnect::EndReply);
    config.silence = LONG;
    let (info, events) = (ContextInfo::default(), EventSink::default());
    let ended = web::serve_connection(stream, &app, config, info, events);
    let left = Cancelled::PeerDisconnected(ErrorKind::ConnectionAborted);
    assert_eq!(ended.err().unwrap().cause, FailureCause::Cancelled(left));
    wait(&mut dropped, "the source");
}

/// A TLS 1.2 client says goodbye and takes nothing any more, not even the answer, with its
/// connection still open.
#[cfg(feature = "tls")]
#[tokio::test]
async fn a_client_that_leaves_tls_and_reads_no_answer_has_left() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use straumr_server::tls::{Acceptor, Identity};
    use straumr_tls::{
        TlsStream,
        tls::{ClientConfig, ClientPolicy, Connection, ProtocolVersion, RootCertStore, Trust},
    };
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream, ReadBuf};
    struct Gate(DuplexStream, Arc<AtomicBool>);
    impl tokio::io::AsyncRead for Gate {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }
    impl tokio::io::AsyncWrite for Gate {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.1.load(Ordering::Relaxed) {
                return Poll::Pending;
            }
            Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }
    let identity = Identity::self_signed(&["localhost"]).unwrap();
    let mut roots = RootCertStore::new();
    roots.add_pem(&identity.certificate_pem()).unwrap();
    let policy = ClientPolicy::public().versions(&[ProtocolVersion::TLSv1_2]);
    let client = ClientConfig::builder(policy, Trust::roots(roots).unwrap())
        .server_name("localhost")
        .build()
        .unwrap();
    let acceptor = Acceptor::new(identity).unwrap();
    let (app, _finish, mut dropped) = quiet(None);
    let mut config = config(OnDisconnect::EndReply);
    config.silence = Duration::MAX;
    let full = Arc::new(AtomicBool::new(false));
    let (near, far) = tokio::io::duplex(1 << 16);
    let near = Gate(near, Arc::clone(&full));
    let serving = async {
        let (mut stream, _) = acceptor.accept_async(near).await.unwrap();
        stream.end_before_answer();
        let (info, events) = (ContextInfo::default(), EventSink::default());
        runtime::serve_connection(stream, &app, config, info, events).await
    };
    let leaving = async {
        let client = Connection::client(&client).unwrap();
        let mut peer = TlsStream::new_async(far, client).await.unwrap();
        peer.write_all(GET).await.unwrap();
        let mut head = [0; 12];
        peer.read_exact(&mut head).await.unwrap();
        // The rest of the head is out as well then.
        tokio::time::sleep(Duration::from_millis(50)).await;
        full.store(true, Ordering::Relaxed);
        peer.shutdown().await.unwrap();
        peer
    };
    let both = async { tokio::join!(serving, leaving) };
    let (served, _peer) = tokio::time::timeout(LONG, both)
        .await
        .expect("it is not heard");
    let left = Cancelled::PeerDisconnected(ErrorKind::ConnectionAborted);
    assert_eq!(served.err().unwrap().cause, FailureCause::Cancelled(left));
    dropped.recv().await.unwrap();
}

/// The end of TLS counts, with its socket still open, and so does that of the
/// socket under it. For a handler that waits as well, also if a read of the body
/// has taken it.
#[cfg(feature = "tls")]
#[test]
fn a_client_that_leaves_tls_ends_its_request() {
    use straumr_server::tls::{Acceptor, Identity};
    use straumr_tls::{
        TlsStream,
        tls::{ClientConfig, ClientPolicy, Connection, ProtocolVersion, RootCertStore, Trust},
    };
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Body {
        No,
        /// Read by nobody.
        Held,
        /// Read on another thread, which waits for more of it.
        Read,
    }
    for version in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
        for body in [Body::No, Body::Held, Body::Read] {
            let identity = Identity::self_signed(&["localhost"]).unwrap();
            let mut roots = RootCertStore::new();
            roots.add_pem(&identity.certificate_pem()).unwrap();
            let client = ClientConfig::builder(
                ClientPolicy::public().versions(&[version]),
                Trust::roots(roots).unwrap(),
            )
            .server_name("localhost")
            .build()
            .unwrap();
            let (tx, mut dropped) = mpsc::unbounded_channel();
            let (enter, entered) = std_mpsc::channel();
            let mut app = App::default();
            for method in [Method::GET, Method::POST] {
                let (tx, enter) = (tx.clone(), enter.clone());
                app.route(method, "/", BodyLimit(9), move |mut req: Request| {
                    let guard = Guard(tx.clone());
                    let enter = enter.clone();
                    if body == Body::Read {
                        let body = std::mem::replace(&mut req.body, Vec::new().into());
                        std::thread::spawn(move || {
                            let mut body = body.blocking();
                            assert!(matches!(body.read(&mut [0; 9]), Ok(1..)));
                            enter.send(()).unwrap();
                            while matches!(body.read(&mut [0; 9]), Ok(1..)) {}
                        });
                    } else {
                        enter.send(()).unwrap();
                    }
                    async move {
                        let (_guard, _req) = (guard, req);
                        std::future::pending::<Response>().await
                    }
                });
            }
            let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = socket.local_addr().unwrap();
            let (tx, events) = std_mpsc::sync_channel(8);
            let mut server = web::blocking::Server::new(app)
                .tls(socket, Acceptor::new(identity).unwrap())
                .with_events(tx);
            server.config = config(OnDisconnect::EndRequest);
            let stop = server.shutdown_handle();
            let serving = std::thread::spawn(move || server.serve().unwrap());
            let tcp = Peer::connect(addr, LONG);
            let mut peer = TlsStream::new(tcp, Connection::client(&client).unwrap()).unwrap();
            if body == Body::No {
                peer.write_all(GET).unwrap();
                peer.write_all(NEXT).unwrap();
            } else {
                peer.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\nab")
                    .unwrap();
            }
            entered.recv_timeout(LONG).unwrap();
            std::thread::sleep(Duration::from_millis(50));
            peer.close().unwrap();
            wait(&mut dropped, &format!("{version:?} {body:?}"));
            let ListenerEvent::Failure { phase, cause, .. } = events.recv_timeout(LONG).unwrap()
            else {
                panic!("no failure");
            };
            let left = Cancelled::PeerDisconnected(ErrorKind::ConnectionAborted);
            assert_eq!(
                (phase, cause),
                (Phase::Handler, FailureCause::Cancelled(left)),
                "{version:?} {body:?}"
            );
            stop.shutdown();
            serving.join().unwrap();
        }
    }
}

/// The end of TLS counts, with its socket still open, and so does that of the
/// socket under it.
#[cfg(feature = "tls")]
#[test]
fn a_client_that_leaves_tls_has_left() {
    use straumr_server::tls::{Acceptor, Identity};
    use straumr_tls::{
        TlsStream,
        tls::{ClientConfig, ClientPolicy, Connection, RootCertStore, Trust},
    };
    for (blocking, clean) in [(false, false), (false, true), (true, false), (true, true)] {
        let identity = Identity::self_signed(&["localhost"]).unwrap();
        let mut roots = RootCertStore::new();
        roots.add_pem(&identity.certificate_pem()).unwrap();
        let client = ClientConfig::builder(ClientPolicy::public(), Trust::roots(roots).unwrap())
            .server_name("localhost")
            .build()
            .unwrap();
        let acceptor = Acceptor::new(identity).unwrap();
        let (app, _finish, mut dropped) = quiet(None);
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        let (tx, events) = std_mpsc::sync_channel(8);
        let (stop, stopped) = oneshot::channel();
        let serving = if blocking {
            let mut server = web::blocking::Server::new(app)
                .tls(socket, acceptor)
                .with_events(tx);
            server.config = config(OnDisconnect::EndReply);
            let handle = server.shutdown_handle();
            std::thread::spawn(move || {
                stopped.blocking_recv().unwrap();
                handle.shutdown();
            });
            std::thread::spawn(move || assert_eq!(server.serve().unwrap(), 0))
        } else {
            socket.set_nonblocking(true).unwrap();
            let mut server = runtime::Server::new(app).with_events(tx);
            server.config = config(OnDisconnect::EndReply);
            std::thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(async {
                    let socket = tokio::net::TcpListener::from_std(socket).unwrap();
                    let stop = async { stopped.await.unwrap() };
                    server.tls(socket, acceptor, stop).await.unwrap();
                });
            })
        };
        let tcp = Peer::connect(addr, LONG);
        let below = tcp.try_clone().unwrap();
        let mut peer = TlsStream::new(tcp, Connection::client(&client).unwrap()).unwrap();
        peer.write_all(GET).unwrap();
        let mut head = [0; 12];
        peer.read_exact(&mut head).unwrap();
        assert_eq!(&head, b"HTTP/1.1 200");
        // Some more to keep first.
        peer.write_all(NEXT).unwrap();
        if clean {
            peer.close().unwrap();
        } else {
            below.shutdown(Shutdown::Write).unwrap();
        }
        wait(&mut dropped, &format!("{blocking} {clean}"));
        let ListenerEvent::Failure { phase, cause, .. } = events.recv_timeout(LONG).unwrap() else {
            panic!("no failure");
        };
        let left = Cancelled::PeerDisconnected(ErrorKind::ConnectionAborted);
        assert_eq!(
            (phase, cause),
            (Phase::Response, FailureCause::Cancelled(left))
        );
        stop.send(()).unwrap();
        serving.join().unwrap();
    }
}
