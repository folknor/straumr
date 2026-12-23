//! A client that leaves while the application still works on its request.
#![cfg(all(feature = "web", feature = "tokio"))]
use futures_lite::AsyncReadExt as _;
use std::{
    io::{self, ErrorKind, Read, Write},
    net::{Shutdown, TcpStream},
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
    /// The connection may be over before all of it is out.
    fn meet(self, mut peer: TcpStream) -> TcpStream {
        match self {
            Self::Fin => peer.shutdown(Shutdown::Write).unwrap(),
            Self::Reset => {
                // Without lingering, a close resets the connection.
                let socket = socket2::SockRef::from(&peer);
                socket.set_linger(Some(Duration::ZERO)).unwrap();
                let other = TcpStream::connect(peer.peer_addr().unwrap()).unwrap();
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

struct Running {
    addr: std::net::SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    events: std_mpsc::Receiver<ListenerEvent>,
    thread: Option<std::thread::JoinHandle<io::Result<()>>>,
}
impl Running {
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
            stop: Some(stop),
            events,
            thread: Some(thread),
        }
    }
    fn connect(&self) -> TcpStream {
        let peer = TcpStream::connect(self.addr).unwrap();
        peer.set_read_timeout(Some(LONG)).unwrap();
        peer.set_write_timeout(Some(LONG)).unwrap();
        peer
    }
    /// The one failure so far is that the client has left.
    fn left(&self, phase: Phase, end: End) {
        let ListenerEvent::Failure {
            phase: seen, cause, ..
        } = self.events.recv_timeout(LONG).unwrap()
        else {
            panic!("no failure");
        };
        let kind = match end {
            End::Reset => ErrorKind::ConnectionReset,
            _ => ErrorKind::ConnectionAborted,
        };
        let left = FailureCause::Cancelled(Cancelled::PeerDisconnected(kind));
        assert_eq!((seen, cause), (phase, left), "{end:?}");
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        let _sent = self.stop.take().unwrap().send(());
        let done = self.thread.take().unwrap().join();
        if !std::thread::panicking() {
            done.unwrap().unwrap();
        }
    }
}

fn head(peer: &mut TcpStream) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        peer.read_exact(&mut byte).unwrap();
        head.extend(byte);
    }
    String::from_utf8(head).unwrap()
}
fn rest(peer: &mut TcpStream) -> String {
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
            let mut peer = server.connect();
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

async fn work(does: Does, mut req: Request) {
    let mut byte = [0];
    match does {
        Does::Nothing | Does::Holds | Does::Spins => {}
        Does::DropsBody => drop(std::mem::replace(&mut req.body, Vec::new().into())),
        Does::Reads => assert_eq!(req.body.read(&mut byte).await.unwrap(), 1),
        Does::ReadsElsewhere => {
            let mut body = std::mem::replace(&mut req.body, Vec::new().into());
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(200)).await;
                assert_eq!(body.read(&mut [0]).await.unwrap(), 1);
                std::future::pending::<()>().await;
            });
        }
        Does::FailsElsewhere => {
            let mut body = std::mem::replace(&mut req.body, Vec::new().into());
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(200)).await;
                assert_eq!(body.read(&mut [0; 20]).await.unwrap(), 10);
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
            tokio::task::consume_budget().await;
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
    for (does, request) in [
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
    ] {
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
                        work(does, req).await;
                        Response::new(FinalStatus::OK)
                    }
                });
            }
            let server = Running::start(app, config(OnDisconnect::EndRequest));
            let mut peer = server.connect();
            peer.write_all(request).unwrap();
            entered.recv_timeout(LONG).unwrap();
            let _peer = end.meet(peer);
            wait(&mut dropped, &format!("{does:?} {end:?}"));
            if does != Does::SpinsAfterRead {
                server.left(Phase::Handler, end);
            }
        }
    }
}

/// Only its reply is given up under the other choice.
#[test]
fn a_handler_goes_on_unless_it_is_to_end_as_well() {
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
    let server = Running::start(app, config(OnDisconnect::EndReply));
    let mut peer = server.connect();
    peer.write_all(GET).unwrap();
    peer.shutdown(Shutdown::Write).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    assert!(dropped.try_recv().is_err());
    release.send(()).unwrap();
    assert!(rest(&mut peer).ends_with("done"));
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
    assert_eq!(served.unwrap().unwrap().leftover, b"abcd");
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
            let mut peer = TcpStream::connect(addr).unwrap();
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
    let mut peer = TcpStream::connect(socket.local_addr().unwrap()).unwrap();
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
        tls::{ClientConfig, ClientPolicy, Connection, ProtocolVersion, RootCertStore},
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
    let client = ClientConfig::builder(policy)
        .roots(roots)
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
/// socket under it.
#[cfg(feature = "tls")]
#[test]
fn a_client_that_leaves_tls_has_left() {
    use straumr_server::tls::{Acceptor, Identity};
    use straumr_tls::{
        TlsStream,
        tls::{ClientConfig, ClientPolicy, Connection, RootCertStore},
    };
    for (blocking, clean) in [(false, false), (false, true), (true, false), (true, true)] {
        let identity = Identity::self_signed(&["localhost"]).unwrap();
        let mut roots = RootCertStore::new();
        roots.add_pem(&identity.certificate_pem()).unwrap();
        let client = ClientConfig::builder(ClientPolicy::public())
            .roots(roots)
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
        let tcp = TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(LONG)).unwrap();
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
