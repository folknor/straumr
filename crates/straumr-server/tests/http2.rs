//! HTTP/2 on both servers of an `App`, over TLS and with prior knowledge. The
//! client is the engine of straumr-http-core with a blocking socket.
#![cfg(all(feature = "web", feature = "tls", feature = "tokio"))]
use std::{
    collections::BTreeMap,
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener},
    sync::{
        Arc, Barrier, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
use straumr_http_core::{
    Authority, OriginForm,
    h2::{
        ErrorCode,
        conn::{self, ClientConn, Event, RequestMarks, RequestParts, ResetCause, Scheme},
        frame::StreamId,
        hpack::{HeaderField, HeaderList},
    },
};
use straumr_server::{
    Admission, BodyError, BodyLimit, Cancelled, FailureCause, FinalStatus, HeadErrors, Http2Error,
    ListenerEvent, Method, Phase, Response, UploadLimit,
    tls::{Acceptor, Identity},
    web::{
        App, Body, BodyFilter, Config, Http2, OnDisconnect, Refusal, Reply, Trailers, blocking,
        runtime,
    },
};
use straumr_test_support::{AskedClock, HandClock, Peer};
use straumr_tls::{
    TlsStream,
    tls::{ClientConfig, ClientPolicy, Connection, RootCertStore, Trust},
};

const TIME: Duration = Duration::from_secs(8);
const MOMENT: Duration = Duration::from_millis(300);

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Threads,
    Tokio,
}
type At = (Kind, bool);

/// Run every combination at once, and say which it was that failed, and how.
fn everywhere(test: impl Fn(At) + Sync) {
    let all = [Kind::Threads, Kind::Tokio];
    let all = all
        .into_iter()
        .flat_map(|kind| [(kind, false), (kind, true)]);
    let failed: Vec<_> = thread::scope(|scope| {
        let test = &test;
        let runs: Vec<_> = all.map(|at| (at, scope.spawn(move || test(at)))).collect();
        let failed = runs.into_iter().filter_map(|(at, run)| {
            let panic = run.join().err()?;
            let text = panic.downcast_ref::<String>().cloned();
            let text = text.or_else(|| panic.downcast_ref::<&str>().map(|s| (*s).to_owned()));
            Some((at, text))
        });
        failed.collect()
    });
    assert!(failed.is_empty(), "{failed:?}");
}

mod lifecycle;

struct Running {
    addr: SocketAddr,
    identity: Option<Identity>,
    events: Mutex<mpsc::Receiver<ListenerEvent>>,
    stop: Box<dyn Fn() + Send + Sync>,
    join: thread::JoinHandle<()>,
}

struct Setup {
    config: Config,
    admission: Admission,
    expect_expiry: bool,
}

impl Setup {
    /// One connection has work until the drain expires. These cases use the
    /// system clock, including when AskedClock counts the reads.
    fn expire_after(&mut self, timeout: Duration) {
        self.admission.drain_timeout = timeout;
        self.expect_expiry = true;
    }
}

fn start(at: At, app: App) -> Running {
    start_with(at, app, |_| {})
}
fn start_with((kind, tls): At, app: App, set: impl Fn(&mut Setup)) -> Running {
    let identity = tls.then(|| Identity::self_signed(&["localhost"]).unwrap());
    let acceptor = identity.clone().map(|id| Acceptor::new(id).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, events) = mpsc::sync_channel(256);
    let mut config = Config::default();
    config.http2.as_mut().unwrap().prior_knowledge = true;
    config.on_disconnect = OnDisconnect::EndRequest;
    let mut setup = Setup {
        config,
        admission: Admission::default(),
        expect_expiry: false,
    };
    set(&mut setup);
    let Setup {
        config,
        admission,
        expect_expiry,
    } = setup;
    let (stop, join): (Box<dyn Fn() + Send + Sync>, _) = match kind {
        Kind::Threads => {
            let server = blocking::Server::new(app);
            let mut server = match acceptor {
                Some(acceptor) => server.tls(listener, acceptor),
                None => server.tcp(listener),
            }
            .with_events(tx);
            (server.admission, server.config) = (admission, config);
            let stop = server.shutdown_handle();
            let stopped = Arc::new(OnceLock::<Instant>::new());
            let first = Arc::clone(&stopped);
            let join = thread::spawn(move || {
                let timeout = server.admission.drain_timeout;
                let left = server.serve().unwrap();
                if expect_expiry {
                    // A worker can discover expiry and unregister before the
                    // listener counts. In either order it owes the full wait.
                    let waited = first.get().expect("returned before shutdown").elapsed();
                    assert!(
                        waited >= timeout && left <= 1,
                        "waited {waited:?} of {timeout:?}, {left} left"
                    );
                } else {
                    assert_eq!(left, 0);
                }
            });
            let stop = move || {
                stopped.get_or_init(Instant::now);
                stop.shutdown();
            };
            (Box::new(stop), join)
        }
        Kind::Tokio => {
            listener.set_nonblocking(true).unwrap();
            let mut server = runtime::Server::new(app).with_events(tx);
            (server.admission, server.config) = (admission, config);
            let (stop, mut stopped) = tokio::sync::watch::channel(false);
            let join = thread::spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let served = runtime.block_on(async {
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    let stop = async {
                        stopped.wait_for(|v| *v).await.unwrap();
                    };
                    match acceptor {
                        Some(acceptor) => server.tls(listener, acceptor, stop).await,
                        None => server.tcp(listener, stop).await,
                    }
                });
                served.unwrap();
            });
            let stop = move || {
                stop.send_replace(true);
            };
            (Box::new(stop), join)
        }
    };
    Running {
        addr,
        identity,
        events: Mutex::new(events),
        stop,
        join,
    }
}

trait Stream: Read + Write + Send {}
impl<S: Read + Write + Send> Stream for S {}

impl Running {
    fn stream(&self, alpn: &[&[u8]]) -> Box<dyn Stream> {
        self.stream_on(Peer::connect(self.addr, TIME), alpn)
    }
    fn stream_on(&self, socket: Peer, alpn: &[&[u8]]) -> Box<dyn Stream> {
        let Some(identity) = &self.identity else {
            return Box::new(socket);
        };
        let mut roots = RootCertStore::new();
        roots.add_pem(&identity.certificate_pem()).unwrap();
        let config = ClientConfig::builder(
            ClientPolicy::public().tls13_only(),
            Trust::roots(roots).unwrap(),
        )
        .server_name("localhost")
        .alpn(alpn.iter().map(|name| name.to_vec()).collect())
        .build()
        .unwrap();
        let client = Connection::client(&config).unwrap();
        let stream = TlsStream::new(socket, client).unwrap();
        assert_eq!(stream.connection().alpn_selected(), alpn.first().copied());
        Box::new(stream)
    }
    fn client(&self) -> Client {
        self.client_with(conn::Config::default().auto_release(true))
    }
    fn client_with(&self, config: conn::Config) -> Client {
        Client::new(self.stream(&[b"h2", b"http/1.1"]), config)
    }
    fn event(&self) -> ListenerEvent {
        let events = self.events.lock().unwrap();
        lifecycle::next(&events, TIME)
    }
    /// Stop, and return what the server has reported.
    fn finish(self) -> Vec<ListenerEvent> {
        (self.stop)();
        if let Err(panic) = self.join.join() {
            std::panic::resume_unwind(panic);
        }
        lifecycle::without_the_end(self.events.into_inner().unwrap())
    }
}

type Fields = Vec<(String, String)>;
fn list(fields: &HeaderList) -> Fields {
    let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
    let fields = fields.iter();
    fields.map(|f| (text(f.name), text(f.value))).collect()
}
fn field<'a>(fields: &'a Fields, name: &str) -> Option<&'a str> {
    let found = fields.iter().find(|(n, _)| n == name);
    found.map(|(_, value)| &value[..])
}

/// What has come on one stream.
#[derive(Default, Debug)]
struct Got {
    interim: Vec<u16>,
    status: u16,
    fields: Fields,
    body: Vec<u8>,
    trailers: Option<Fields>,
    ended: bool,
    reset: Option<ResetCause>,
}
impl Got {
    fn over(&self) -> bool {
        self.ended || self.reset.is_some()
    }
}

struct Client {
    io: Box<dyn Stream>,
    conn: ClientConn,
    got: BTreeMap<u32, Got>,
    goaway: Option<ErrorCode>,
    eof: bool,
}
impl Client {
    fn new(io: Box<dyn Stream>, config: conn::Config) -> Self {
        Self {
            io,
            conn: ClientConn::new(config),
            got: BTreeMap::new(),
            goaway: None,
            eof: false,
        }
    }
    fn ask(&mut self, method: Method, path: &str, fields: &[(&str, &str)], end: bool) -> StreamId {
        let fields: Vec<_> = fields
            .iter()
            .map(|(n, v)| HeaderField::new(n.as_bytes(), v.as_bytes()))
            .collect();
        let parts = RequestParts {
            method,
            scheme: Scheme::Https,
            authority: Authority::parse("localhost").unwrap(),
            path: OriginForm::parse(path),
            fields: &fields,
            marks: RequestMarks::default(),
        };
        let stream = self.conn.send_request(&parts, end).unwrap();
        self.got.insert(stream.value(), Got::default());
        self.flush().unwrap();
        stream
    }
    fn get(&mut self, path: &str) -> StreamId {
        self.ask(Method::GET, path, &[], true)
    }
    fn post(&mut self, path: &str) -> StreamId {
        self.ask(Method::POST, path, &[], false)
    }
    fn flush(&mut self) -> io::Result<()> {
        while !self.conn.output().is_empty() {
            let n = self.io.write(self.conn.output())?;
            self.conn.consume_output(n);
        }
        self.io.flush()
    }
    /// Send all of it, and take whatever comes meanwhile.
    fn send(&mut self, stream: StreamId, mut data: &[u8], end: bool) {
        loop {
            let n = self.conn.send_data(stream, data, end).unwrap();
            data = &data[n..];
            self.flush().unwrap();
            if data.is_empty() {
                return;
            }
            self.receive().unwrap();
        }
    }
    fn on(&self, stream: StreamId) -> &Got {
        &self.got[&stream.value()]
    }
    fn receive(&mut self) -> io::Result<()> {
        self.read_events()?;
        // Whether the server still listens is its own business.
        drop(self.flush());
        Ok(())
    }
    #[expect(
        clippy::unwrap_in_result,
        reason = "only the end of the connection is for the test to judge"
    )]
    fn read_events(&mut self) -> io::Result<()> {
        assert!(!self.eof, "the server has left: {:?}", self.goaway);
        let mut buf = [0; 16 * 1024];
        let n = self.io.read(&mut buf)?;
        if n == 0 {
            self.eof = true;
            return Ok(());
        }
        let mut input = &buf[..n];
        loop {
            let taken = self.conn.feed(input);
            input = &input[taken..];
            while let Some(event) = self.conn.poll().unwrap() {
                match event {
                    Event::Response {
                        stream,
                        status,
                        fields,
                        end_stream,
                    } => {
                        let got = self.got.get_mut(&stream.value()).unwrap();
                        assert_eq!(got.status, 0);
                        got.status = status.status.as_u16();
                        got.fields = list(fields);
                        got.ended = end_stream;
                    }
                    Event::Informational { stream, status, .. } => {
                        let got = self.got.get_mut(&stream.value()).unwrap();
                        got.interim.push(status.status.as_u16());
                    }
                    Event::Data {
                        stream,
                        data,
                        end_stream,
                    } => {
                        let got = self.got.get_mut(&stream.value()).unwrap();
                        got.body.extend_from_slice(data);
                        got.ended = end_stream;
                    }
                    Event::Trailers { stream, fields } => {
                        let got = self.got.get_mut(&stream.value()).unwrap();
                        got.trailers = Some(list(fields));
                        got.ended = true;
                    }
                    Event::Reset { stream, cause, .. } => {
                        self.got.get_mut(&stream.value()).unwrap().reset = Some(cause);
                    }
                    Event::GoAway { code } => self.goaway = Some(code),
                    _ => {}
                }
            }
            if input.is_empty() {
                break;
            }
        }
        Ok(())
    }
    fn until(&mut self, done: impl Fn(&Self) -> bool) {
        while !done(self) {
            self.receive().unwrap();
        }
    }
    fn wait(&mut self, stream: StreamId) -> &Got {
        self.until(|client| client.on(stream).over());
        self.on(stream)
    }
    /// The end of the connection, which the server says before it leaves.
    fn dismissed(&mut self) {
        self.until(|client| client.eof);
        assert_eq!(self.goaway, Some(ErrorCode::NO_ERROR));
    }
}

fn ok() -> Response {
    Response::new(FinalStatus::OK)
}

/// The body as it comes, block by block.
fn echo(body: Body) -> impl futures_lite::Stream<Item = io::Result<Vec<u8>>> + Send {
    futures_lite::stream::unfold(body, |mut body| async move {
        let mut block = vec![0; 8 * 1024];
        match futures_lite::AsyncReadExt::read(&mut body, &mut block).await {
            Ok(0) => None,
            Ok(n) => {
                block.truncate(n);
                Some((Ok(block), body))
            }
            Err(error) => Some((Err(error), body)),
        }
    })
}

/// An app with what most of the tests ask for.
fn app() -> App {
    let mut app = App::default();
    app.route(Method::GET, "/", BodyLimit(0), |req| async move {
        let head = req.head.view();
        let host = head.header("host").unwrap().to_vec();
        ok().body(host)
    });
    app.blocking_route(
        Method::POST,
        "/collect",
        BodyLimit(1 << 24),
        |req| match req.body.blocking().collect(BodyLimit(1 << 24)) {
            Ok(body) => Reply::from(ok().body(body.len().to_string().into_bytes())),
            Err(error) => error.into(),
        },
    );
    app.route(
        Method::POST,
        "/echo",
        BodyLimit(1 << 24),
        |req| async move {
            Reply::chunks(ok().chunked(), None, echo(req.body))
                .trailers(async { Ok(Trailers::new().field("grpc-status", "0")) })
        },
    );
    app.route(Method::POST, "/refuse", BodyLimit(1 << 24), |_| async {
        Response::new(FinalStatus::FORBIDDEN).body(&b"no"[..])
    });
    app.route(Method::GET, "/large", BodyLimit(0), |_| async {
        ok().body(vec![7; LARGE])
    });
    app
}
/// How many streams were refused since work goes on for others.
fn out_of_streams(events: &[ListenerEvent]) -> usize {
    let told = events.iter().filter(|event| {
        matches!(
            event,
            ListenerEvent::Refused {
                refusal: Refusal::Streams,
                ..
            }
        )
    });
    told.count()
}
const LARGE: usize = 1 << 20;
/// The least that there is without a change of the settings.
const WINDOW: u32 = 65_535;

fn failures(events: &[ListenerEvent]) -> Vec<(Phase, FailureCause)> {
    let events = events.iter().filter_map(|event| match event {
        ListenerEvent::Failure { phase, cause, .. } => Some((*phase, *cause)),
        _ => None,
    });
    events.collect()
}

#[test]
fn many_requests_share_a_connection() {
    everywhere(|at| {
        let server = start(at, app());
        let mut client = server.client();
        let gets: Vec<_> = (0..50).map(|_| client.get("/")).collect();
        let head = client.ask(Method::HEAD, "/", &[], true);
        let lost = client.get("/lost");
        let large = client.get("/large");
        let posts: Vec<_> = (0..10).map(|_| client.post("/collect")).collect();
        for (i, post) in posts.iter().enumerate() {
            client.send(*post, &vec![b'x'; i * 20_000], true);
        }
        for get in gets {
            let got = client.wait(get);
            assert_eq!((got.status, &got.body[..]), (200, &b"localhost"[..]));
            assert_eq!(field(&got.fields, "content-length"), Some("9"));
            assert!(field(&got.fields, "date").is_some());
            assert!(field(&got.fields, "connection").is_none());
        }
        for (i, post) in posts.into_iter().enumerate() {
            let want = (i * 20_000).to_string();
            assert_eq!(client.wait(post).body, want.as_bytes());
        }
        let got = client.wait(head);
        assert_eq!((got.status, got.body.len()), (200, 0));
        assert_eq!(field(&got.fields, "content-length"), Some("9"));
        assert_eq!(client.wait(lost).status, 404);
        assert_eq!(client.wait(large).body, vec![7; LARGE]);
        (server.stop)();
        client.dismissed();
        let events = server.finish();
        assert!(events.is_empty(), "{events:?}");
    });
}

/// Negotiating HTTP/2 on the blocking TLS listener can bring a request under
/// the worker limit even when the same request over HTTP/1.1 still succeeds.
#[test]
fn only_http2_needs_a_worker_on_the_blocking_connection_thread() {
    use straumr_server::web::NoWorker;

    fn check(got: &Got, status: u16) {
        assert!(got.ended && got.reset.is_none(), "{got:?}");
        assert_eq!(got.status, status);
        if status == 200 {
            assert_eq!(got.body, b"ok");
        }
    }

    let mut app = App::default();
    app.max_workers(1);
    let (entered, busy) = mpsc::channel();
    let (release, wait) = mpsc::channel();
    let wait = Mutex::new(wait);
    app.blocking_route(Method::GET, "/hold", BodyLimit(0), move |_| {
        entered.send(()).unwrap();
        let result = wait.lock().unwrap().recv_timeout(TIME);
        assert_ne!(result, Err(mpsc::RecvTimeoutError::Timeout));
        ok().body(&b"ok"[..])
    });
    let (called, calls) = mpsc::channel();
    let handled = called.clone();
    app.blocking_route(Method::GET, "/handler", BodyLimit(0), move |_| {
        handled.send("handler").unwrap();
        ok().body(&b"ok"[..])
    });
    app.route(Method::GET, "/writer", BodyLimit(0), move |_| {
        let written = called.clone();
        async move {
            Reply::writer(ok(), Some(2), move |out| {
                written.send("writer").unwrap();
                out.write_all(b"ok")
            })
        }
    });
    app.route(Method::GET, "/async", BodyLimit(0), |_| async {
        ok().body(&b"ok"[..])
    });

    let server = start_with((Kind::Threads, true), app, |s| s.config = Config::default());
    let mut client = server.client();
    let held = client.get("/hold");
    busy.recv_timeout(TIME).unwrap();
    for path in ["/handler", "/writer"] {
        let mut one = server.stream(&[b"http/1.1"]);
        write!(
            one,
            "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut answer = String::new();
        one.read_to_string(&mut answer).unwrap();
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(answer.ends_with("\r\n\r\nok"), "{answer}");

        let stream = client.get(path);
        check(client.wait(stream), 503);
    }
    let buffered = client.get("/async");
    check(client.wait(buffered), 200);
    let mut other = server.client();
    let stream = other.get("/handler");
    check(other.wait(stream), 503);
    assert_eq!(calls.try_iter().collect::<Vec<_>>(), ["handler", "writer"]);

    release.send(()).unwrap();
    check(client.wait(held), 200);
    for path in ["/handler", "/writer"] {
        let stream = client.get(path);
        check(client.wait(stream), 200);
    }
    (server.stop)();
    client.dismissed();
    other.dismissed();
    let events = server.finish();
    assert_eq!(calls.try_iter().collect::<Vec<_>>(), ["handler", "writer"]);
    assert_eq!(events.len(), 3, "{events:?}");
    for event in events {
        assert!(
            matches!(
                event,
                ListenerEvent::Refused {
                    refusal: Refusal::Worker(NoWorker::Full),
                    ..
                }
            ),
            "{event:?}"
        );
    }
}

/// What gRPC asks of a server: both directions at once, each under its window,
/// and the status behind the last message, or in the place of all of them.
#[test]
fn a_call_streams_both_ways_and_ends_with_trailers() {
    everywhere(|at| {
        let mut app = app();
        app.route(Method::POST, "/fail", BodyLimit(1 << 20), |_| async {
            ok().header("grpc-status", "12")
        });
        let server = start(at, app);
        let window = conn::Config::default()
            .try_stream_window(WINDOW)
            .unwrap()
            .auto_release(true);
        let mut client = server.client_with(window);
        let call = client.ask(Method::POST, "/echo", &[("te", "trailers")], false);
        // The answer begins before anything is asked.
        client.until(|client| client.on(call).status == 200);
        let mut sent = Vec::new();
        for round in 1..=20u8 {
            let message = vec![round; usize::from(round) * 10_000];
            sent.extend_from_slice(&message);
            client.send(call, &message, false);
            client.until(|client| client.on(call).body.len() >= sent.len());
            assert!(client.on(call).body == sent, "{round}");
        }
        let failed = client.post("/fail");
        client.send(failed, b"a message", true);
        let got = client.wait(failed);
        assert!(got.trailers.is_none() && got.body.is_empty());
        assert_eq!(field(&got.fields, "grpc-status"), Some("12"));
        client.send(call, b"", true);
        let got = client.wait(call);
        assert!(got.reset.is_none());
        let trailers = got.trailers.as_ref().unwrap();
        assert_eq!(field(trailers, "grpc-status"), Some("0"));
        drop(client);
        // The client may leave before it is told to.
        server.finish();
    });
}

/// Counts those that were let go of.
struct Guard(Arc<AtomicUsize>);
impl Drop for Guard {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}
fn reaches(count: &AtomicUsize, n: usize) {
    let start = Instant::now();
    while count.load(Ordering::SeqCst) < n {
        assert!(start.elapsed() < TIME, "it goes on");
        thread::sleep(Duration::from_millis(2));
    }
}

fn dropped_exactly(count: &AtomicUsize, n: usize) {
    reaches(count, n);
    assert_eq!(count.load(Ordering::SeqCst), n);
}

/// An app whose `/forever` never answers, with the count of those that were
/// begun and of those that were dropped.
fn endless() -> (App, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let (begun, dropped): (Arc<AtomicUsize>, Arc<AtomicUsize>) = Default::default();
    let mut app = app();
    let counts = (Arc::clone(&begun), Arc::clone(&dropped));
    app.route(Method::GET, "/forever", BodyLimit(0), move |_| {
        let guard = Guard(Arc::clone(&counts.1));
        counts.0.fetch_add(1, Ordering::SeqCst);
        async move {
            let _guard = guard;
            std::future::pending::<Response>().await
        }
    });
    (app, begun, dropped)
}

/// Add a `/hold` that reads four bytes of its body on a thread of its own, and
/// then waits for more. With the count of those that do, and what each was told
/// in the end, which the handler passes on as well.
fn hold(app: &mut App) -> (Arc<AtomicUsize>, mpsc::Receiver<BodyError>) {
    let (tx, told) = mpsc::channel();
    let begun = Arc::<AtomicUsize>::default();
    let count = Arc::clone(&begun);
    app.blocking_route(Method::POST, "/hold", BodyLimit(100), move |req| {
        let mut body = req.body.blocking();
        body.read_exact(&mut [0; 4])?;
        count.fetch_add(1, Ordering::SeqCst);
        let error = body.read(&mut [0; 4]).unwrap_err();
        // It stays that way.
        let again = body.read(&mut [0; 4]).unwrap_err();
        assert_eq!(format!("{again:?}"), format!("{error:?}"));
        tx.send(BodyError::of(&error).unwrap().clone()).unwrap();
        Err::<Response, _>(error)
    });
    (begun, told)
}
fn holding() -> (App, Arc<AtomicUsize>, mpsc::Receiver<BodyError>) {
    let mut app = app();
    let (begun, told) = hold(&mut app);
    (app, begun, told)
}
fn payload<E: std::error::Error + Copy + 'static>(error: &io::Error) -> Option<E> {
    error.get_ref()?.downcast_ref().copied()
}
/// What the reader of a body was told of the end of its connection.
fn lost(told: &mpsc::Receiver<BodyError>) -> Arc<io::Error> {
    match told.recv_timeout(TIME).expect("the reader still waits") {
        BodyError::Io(error) => error,
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_cancelled_request_ends_alone() {
    everywhere(|at| {
        let (mut app, begun, dropped) = endless();
        let (held, told) = hold(&mut app);
        let server = start(at, app);
        let mut client = server.client();
        let call = client.post("/echo");
        client.send(call, b"one", false);
        let left = Cancelled::PeerDisconnected(io::ErrorKind::ConnectionReset);
        for (n, code) in [ErrorCode::CANCEL, ErrorCode::INTERNAL_ERROR]
            .into_iter()
            .enumerate()
        {
            let gone = client.get("/forever");
            let hold = client.post("/hold");
            client.send(hold, b"part", false);
            reaches(&begun, n + 1);
            reaches(&held, n + 1);
            for stream in [gone, hold] {
                client.conn.reset(stream, code);
                client.flush().unwrap();
                let event = server.event();
                let ListenerEvent::Failure {
                    phase: Phase::Handler,
                    cause: FailureCause::Cancelled(cause),
                    error,
                    ..
                } = event
                else {
                    panic!("{event:?}");
                };
                assert_eq!(cause, left);
                assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
                assert_eq!(payload(&error), Some(ResetCause::Peer(code)));
            }
            reaches(&dropped, n + 1);
            assert_eq!(payload(&lost(&told)), Some(ResetCause::Peer(code)));
        }
        client.send(call, b"two", true);
        assert_eq!(client.wait(call).body, b"onetwo");
        assert!(client.on(call).trailers.is_some());
        // The same for a client that is gone altogether.
        client.get("/forever");
        reaches(&begun, 3);
        drop(client);
        reaches(&dropped, 3);
        let events = server.finish();
        let [(Phase::Handler, FailureCause::Cancelled(Cancelled::PeerDisconnected(_)))] =
            failures(&events)[..]
        else {
            panic!("{events:?}");
        };
    });
}

/// A client that does nothing wrong has cancelled more than the server puts up with.
/// It needs a new connection for the next request, and loses none by that.
#[test]
fn a_client_that_cancels_too_much_loses_no_other_request() {
    everywhere(|at| {
        for (burst, others) in [(3, true), (0, false)] {
            let (app, begun, _) = endless();
            let server = start_with(at, app, |setup| {
                let http2 = setup.config.http2.as_mut().unwrap();
                *http2 = http2.reset_budget(burst, 4);
            });
            let mut client = server.client();
            let call = others.then(|| {
                let call = client.post("/echo");
                client.send(call, b"one", false);
                call
            });
            let cancels = usize::try_from(burst).unwrap() + 1;
            for n in 0..cancels {
                let gone = client.get("/forever");
                reaches(&begun, n + 1);
                client.conn.reset(gone, ErrorCode::CANCEL);
                client.flush().unwrap();
            }
            // Under way before the client can know. It hears that nobody has seen it,
            // also if there never was a reply that the server would wait for.
            let late = client.get("/");
            let Some(ResetCause::GoAway { code, last_stream }) = client.wait(late).reset else {
                panic!("{:?}", client.on(late));
            };
            assert_eq!(code, ErrorCode::NO_ERROR);
            assert!(last_stream < late);
            if let Some(call) = call {
                client.send(call, b"two", true);
                assert_eq!(client.wait(call).body, b"onetwo");
                assert!(client.on(call).trailers.is_some());
            }
            client.dismissed();
            let mut next = server.client();
            let get = next.get("/");
            assert_eq!(next.wait(get).status, 200);
            (server.stop)();
            next.dismissed();
            let told = failures(&server.finish());
            let spent = FailureCause::Http2(Http2Error::ResetsSpent);
            let of_them = told.iter().filter(|(_, cause)| *cause == spent);
            assert_eq!(of_them.count(), 1, "{told:?}");
            assert_eq!(told.len(), cancels + 1, "{told:?}");
        }
    });
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Ends {
    /// The client breaks a rule.
    Broken,
    Left,
    /// The client takes nothing.
    Slow,
    /// `connection_timeout`.
    Time,
    /// `drain_timeout`.
    Drain,
}
fn ending(end: Ends) -> impl Fn(&mut Setup) {
    move |setup| match end {
        Ends::Broken | Ends::Left => {}
        Ends::Slow => setup.config.transport.write_timeout = MOMENT,
        Ends::Time => setup.config.transport.connection_timeout = Some(MOMENT * 3),
        Ends::Drain => setup.expire_after(MOMENT),
    }
}

/// It gets the error that the listener reports, or a copy, and not that the
/// client has left if it has not.
#[test]
fn whoever_reads_a_body_hears_what_has_ended_the_connection() {
    everywhere(|at| {
        for (end, policy) in [
            (Ends::Broken, OnDisconnect::EndRequest),
            (Ends::Broken, OnDisconnect::Ignore),
            (Ends::Left, OnDisconnect::EndRequest),
            (Ends::Slow, OnDisconnect::EndRequest),
            (Ends::Slow, OnDisconnect::Ignore),
            (Ends::Time, OnDisconnect::EndRequest),
            (Ends::Drain, OnDisconnect::EndRequest),
        ] {
            let (app, begun, told) = holding();
            let server = start_with(at, app, |setup| {
                ending(end)(setup);
                setup.config.on_disconnect = policy;
            });
            let wide = conn::Config::default()
                .try_stream_window(1 << 30)
                .unwrap()
                .try_connection_window(1 << 30)
                .unwrap();
            let mut client = slow_client(&server, wide);
            let hold = client.post("/hold");
            client.send(hold, b"part", false);
            reaches(&begun, 1);
            match end {
                // DATA on stream zero.
                Ends::Broken => {
                    let frame = [0, 0, 1, 0, 0, 0, 0, 0, 0, 9];
                    client.io.write_all(&frame).unwrap();
                    client.io.flush().unwrap();
                }
                Ends::Slow => {
                    for _ in 0..32 {
                        client.get("/large");
                    }
                }
                Ends::Drain => (server.stop)(),
                Ends::Left | Ends::Time => {}
            }
            let kept = (end != Ends::Left).then_some(client);
            let error = lost(&told);
            // Or the goodbye would fail as well.
            if let Some(mut client) = kept {
                let mut buf = vec![0; 1 << 16];
                while client.io.read(&mut buf).is_ok_and(|n| n > 0) {}
            }
            let events = server.finish();
            let causes = failures(&events);
            let [(_, cause)] = causes[..] else {
                panic!("{at:?} {end:?} {policy:?}: {events:?}");
            };
            let same = match end {
                Ends::Broken => {
                    payload(&error).is_some_and(|fault| cause == FailureCause::Http2(fault))
                }
                Ends::Slow => {
                    error.kind() == io::ErrorKind::TimedOut && cause == FailureCause::Timeout
                }
                Ends::Left | Ends::Time | Ends::Drain => {
                    let reason = payload::<Cancelled>(&error).unwrap();
                    let expected = match end {
                        Ends::Time => reason == Cancelled::ConnectionDeadline,
                        Ends::Drain => reason == Cancelled::DrainExpired,
                        _ => matches!(reason, Cancelled::PeerDisconnected(_)),
                    };
                    expected && cause == FailureCause::Cancelled(reason)
                }
            };
            assert!(same, "{at:?} {end:?} {policy:?}: {error:?} {events:?}");
        }
    });
}

/// The time for a head is about new requests. The client cannot send anything else
/// before it has finished that one, and goes on with the others then.
#[test]
fn a_late_head_ends_no_other_request() {
    everywhere(|at| {
        let server = start_with(at, app(), |setup| {
            setup.config.exchange.head_timeouts.head = MOMENT;
        });
        let mut client = server.client();
        let call = client.post("/collect");
        client.send(call, b"he", false);
        let parts = RequestParts {
            method: Method::GET,
            scheme: Scheme::Https,
            authority: Authority::parse("localhost").unwrap(),
            path: OriginForm::parse("/"),
            fields: &[],
            marks: RequestMarks::default(),
        };
        let late = client.conn.send_request(&parts, true).unwrap();
        client.got.insert(late.value(), Got::default());
        let head = client.conn.output().to_vec();
        client.conn.consume_output(head.len());
        let (last, begun) = head.split_last().unwrap();
        client.io.write_all(begun).unwrap();
        client.io.flush().unwrap();
        let event = server.event();
        assert_eq!(failures(&[event]), [(Phase::Head, FailureCause::Timeout)]);

        client.io.write_all(&[*last]).unwrap();
        client.io.flush().unwrap();
        let cause = client.wait(late).reset.unwrap();
        assert!(matches!(cause, ResetCause::Peer(ErrorCode::REFUSED_STREAM)));
        client.send(call, b"llo", true);
        assert_eq!(client.wait(call).body, b"5");
        client.dismissed();
        let events = server.finish();
        assert!(events.is_empty(), "{at:?} {events:?}");
    });
}

/// With `OnDisconnect::Ignore` a handler has all that its client has sent, whether
/// it comes to read that before or after the stream has ended.
#[test]
fn a_whole_upload_outlives_its_stream() {
    const SIZE: usize = 200_000;
    // How many of those there is room for.
    const KEPT: usize = 5;
    everywhere(|at| {
        for (policy, breaks) in [
            (OnDisconnect::Ignore, false),
            (OnDisconnect::Ignore, true),
            (OnDisconnect::EndRequest, false),
        ] {
            let begun = Arc::<AtomicUsize>::default();
            let (tx, read) = mpsc::channel();
            let (go, gate) = tokio::sync::watch::channel(false);
            let mut app = app();
            let begins = Arc::clone(&begun);
            app.route(Method::POST, "/later", BodyLimit(1 << 20), move |req| {
                let (tx, mut gate) = (tx.clone(), gate.clone());
                begins.fetch_add(1, Ordering::SeqCst);
                async move {
                    gate.wait_for(|go| *go).await.unwrap();
                    let body = req.body.collect(BodyLimit(1 << 20)).await;
                    let same = body.as_ref().map(|body| *body == [7; SIZE]);
                    tx.send(same.map_err(Clone::clone)).unwrap();
                    body.map(|_| ok())
                }
            });
            let server = start_with(at, app, |setup| setup.config.on_disconnect = policy);
            let mut client = server.client();
            let uploads = if breaks { KEPT } else { KEPT + 2 };
            let posts: Vec<_> = (1..=uploads)
                .map(|n| {
                    let post = client.post("/later");
                    client.send(post, &[7; SIZE], true);
                    // The server has all of it once it answers what follows.
                    let get = client.get("/");
                    assert_eq!(client.wait(get).status, 200);
                    reaches(&begun, n);
                    if !breaks {
                        client.conn.reset(post, ErrorCode::CANCEL);
                        client.flush().unwrap();
                        let [(Phase::Handler, FailureCause::Cancelled(_))] =
                            failures(&[server.event()])[..]
                        else {
                            panic!("{at:?}");
                        };
                    }
                    post
                })
                .collect();
            if breaks {
                // DATA on stream zero.
                let frame = [0, 0, 1, 0, 0, 0, 0, 0, 0, 9];
                client.io.write_all(&frame).unwrap();
                client.io.flush().unwrap();
                let [(_, FailureCause::Http2(_))] = failures(&[server.event()])[..] else {
                    panic!("{at:?}");
                };
                // Or the goodbye would fail as well.
                let mut buf = vec![0; 1 << 16];
                while client.io.read(&mut buf).is_ok_and(|n| n > 0) {}
                client.io = Box::new(io::Cursor::new(Vec::new()));
            }
            go.send_replace(true);
            if policy == OnDisconnect::EndRequest {
                assert!(read.recv_timeout(MOMENT).is_err());
            } else {
                let mut whole = 0;
                for _ in &posts {
                    match read.recv_timeout(TIME).unwrap() {
                        Ok(same) => {
                            assert!(same);
                            whole += 1;
                        }
                        Err(BodyError::Io(error)) => {
                            let cause = payload(&error);
                            assert_eq!(cause, Some(ResetCause::Peer(ErrorCode::CANCEL)));
                        }
                        Err(other) => panic!("{other:?}"),
                    }
                }
                assert_eq!(whole, KEPT, "{at:?} {breaks}");
            }
            if !breaks {
                (server.stop)();
                client.dismissed();
            }
            // What the handlers make of that is not told again.
            let events = server.finish();
            assert!(events.is_empty(), "{at:?} {events:?}");
        }
    });
}

/// It is the client that has been silent, whoever has stopped waiting for it.
#[test]
fn a_read_that_was_given_up_leaves_the_time_running() {
    everywhere(|at| {
        for http2 in [false, true] {
            let (tx, read) = mpsc::channel();
            let (go, gate) = tokio::sync::watch::channel(false);
            let begun = Arc::<AtomicUsize>::default();
            let count = Arc::clone(&begun);
            let mut app = App::default();
            app.route(Method::POST, "/", BodyLimit(100), move |mut req| {
                let (tx, mut gate) = (tx.clone(), gate.clone());
                let count = Arc::clone(&count);
                async move {
                    let mut buf = [0; 4];
                    let read = futures_lite::AsyncReadExt::read(&mut req.body, &mut buf);
                    let first = futures_lite::future::poll_once(read).await;
                    assert!(first.is_none());
                    count.fetch_add(1, Ordering::SeqCst);
                    gate.wait_for(|go| *go).await.unwrap();
                    let read = futures_lite::AsyncReadExt::read(&mut req.body, &mut buf);
                    let error = read.await.unwrap_err();
                    tx.send(BodyError::of(&error).unwrap().clone()).unwrap();
                    ok()
                }
            });
            let server = start_with(at, app, |setup| {
                setup.config.upload_timeout = MOMENT;
            });
            let kept: Box<dyn std::any::Any> = if http2 {
                let mut client = server.client();
                client.post("/");
                Box::new(client)
            } else {
                let mut stream = server.stream(&[b"http/1.1"]);
                stream
                    .write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\n")
                    .unwrap();
                stream.flush().unwrap();
                Box::new(stream)
            };
            reaches(&begun, 1);
            thread::sleep(MOMENT * 2);
            go.send_replace(true);
            let error = read.recv_timeout(TIME).unwrap();
            assert!(
                matches!(error, BodyError::Timeout(UploadLimit::Progress)),
                "{at:?} {http2} {error:?}"
            );
            drop(kept);
            server.finish();
        }
    });
}

/// The same over HTTP/1.1, whose driver may be dropped as well.
#[test]
fn whoever_reads_a_body_over_http1_hears_that_the_time_is_up() {
    everywhere(|at| {
        for (end, reason, kind) in [
            (
                Ends::Time,
                Cancelled::ConnectionDeadline,
                io::ErrorKind::TimedOut,
            ),
            (
                Ends::Drain,
                Cancelled::DrainExpired,
                io::ErrorKind::ConnectionAborted,
            ),
        ] {
            let (app, begun, told) = holding();
            let server = start_with(at, app, ending(end));
            let mut stream = server.stream(&[b"http/1.1"]);
            stream
                .write_all(b"POST /hold HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\npart")
                .unwrap();
            stream.flush().unwrap();
            reaches(&begun, 1);
            if end == Ends::Drain {
                (server.stop)();
            }
            let error = lost(&told);
            assert_eq!(error.kind(), kind, "{at:?} {end:?} {error:?}");
            assert_eq!(payload(&error), Some(reason), "{at:?} {end:?} {error:?}");
            let events = server.finish();
            assert!(
                !events
                    .iter()
                    .any(|e| matches!(e, ListenerEvent::Panicked { .. })),
                "{at:?} {end:?} {events:?}"
            );
            let causes: Vec<_> = failures(&events).into_iter().map(|(_, c)| c).collect();
            assert_eq!(causes, [FailureCause::Cancelled(reason)], "{at:?} {end:?}");
        }
    });
}

/// Nobody has set a reason then.
#[test]
fn whoever_reads_a_body_hears_of_an_abort() {
    let forced = Some(Cancelled::Forced);
    let hold = |addr, begun: &AtomicUsize| {
        let socket = Box::new(Peer::connect(addr, TIME));
        let mut client = Client::new(socket, conn::Config::default());
        let hold = client.post("/hold");
        client.send(hold, b"part", false);
        reaches(begun, 1);
        client
    };

    let (app, begun, told) = holding();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut server = blocking::Server::new(app).tcp(listener);
    server.config.http2.as_mut().unwrap().prior_knowledge = true;
    let stop = server.shutdown_handle();
    let serving = thread::spawn(move || server.serve().unwrap());
    let client = hold(addr, &begun);
    stop.abort();
    serving.join().unwrap();
    assert_eq!(payload(&lost(&told)), forced);
    drop(client);

    let (app, begun, told) = holding();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let mut server = runtime::Server::new(app);
    server.config.http2.as_mut().unwrap().prior_knowledge = true;
    let listener = runtime
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let serving = runtime.spawn(server.tcp(listener, std::future::pending()));
    let client = hold(addr, &begun);
    serving.abort();
    assert_eq!(payload(&lost(&told)), forced);
    drop(client);
}

/// A producer on a worker, or on the connection's own thread, gets the error that
/// has ended its connection or its stream, and not that the client has left if it
/// has not.
#[test]
fn whoever_writes_a_reply_hears_what_has_ended_it() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Way {
        /// Declared empty, so it runs ahead of the head.
        Empty,
        Written,
        /// Read and passed on by a layer.
        Layer,
    }
    everywhere(|at| {
        for (end, http2, way) in [Ends::Left, Ends::Slow, Ends::Time, Ends::Drain]
            .into_iter()
            .flat_map(|end| [(end, false), (end, true)])
            .flat_map(|(end, http2)| {
                [Way::Empty, Way::Written, Way::Layer].map(|way| (end, http2, way))
            })
        {
            // It writes nothing that a client could fail to take.
            if end == Ends::Slow && way == Way::Empty {
                continue;
            }
            let begun = Arc::<AtomicUsize>::default();
            let (tx, told) = mpsc::channel();
            let mut app = app();
            if way == Way::Layer {
                app.layer(|req, next| async move {
                    match next.run(req).await.into_reader() {
                        Ok(reader) => Reply::stream(ok(), None, reader),
                        Err(error) => error.into(),
                    }
                });
            }
            let begins = Arc::clone(&begun);
            app.route(Method::GET, "/write", BodyLimit(0), move |_| {
                let (tx, begins) = (tx.clone(), Arc::clone(&begins));
                let length = (way == Way::Empty).then_some(0);
                let reply = Reply::writer(ok(), length, move |out| {
                    begins.fetch_add(1, Ordering::SeqCst);
                    let block = vec![7; if end == Ends::Slow { 1 << 16 } else { 1 }];
                    let error = loop {
                        let wrote = if way == Way::Empty {
                            Ok(())
                        } else {
                            out.write_all(&block)
                        };
                        if let Err(error) = wrote.and_then(|()| out.flush()) {
                            break error;
                        }
                        if end != Ends::Slow {
                            thread::sleep(Duration::from_millis(5));
                        }
                    };
                    tx.send(error).unwrap();
                    // Whatever it makes of that.
                    Err(io::Error::other("the producer's own"))
                });
                async { reply }
            });
            let server = start_with(at, app, ending(end));
            let mut stream = None;
            let mut client = None;
            if http2 {
                client = Some(server.client_with(conn::Config::default().auto_release(false)));
                let client = client.as_mut().unwrap();
                let get = client.get("/write");
                reaches(&begun, 1);
                if end == Ends::Left {
                    client.conn.reset(get, ErrorCode::CANCEL);
                    client.flush().unwrap();
                }
            } else {
                let mut one = server.stream(&[b"http/1.1"]);
                one.write_all(b"GET /write HTTP/1.1\r\nHost: a\r\n\r\n")
                    .unwrap();
                one.flush().unwrap();
                reaches(&begun, 1);
                stream = (end != Ends::Left).then_some(one);
            }
            // On its own thread and ahead of the head it cannot find out.
            let blind = at.0 == Kind::Threads && !http2 && way == Way::Empty && end == Ends::Left;
            if end == Ends::Drain || blind {
                (server.stop)();
            }
            let at = format!("{at:?} {end:?} http2={http2} {way:?}");
            if blind {
                continue;
            }
            let error = told.recv_timeout(TIME).expect(&at);
            let reason = payload::<Cancelled>(&error);
            let same = match end {
                Ends::Time => reason == Some(Cancelled::ConnectionDeadline),
                Ends::Drain => reason == Some(Cancelled::DrainExpired),
                Ends::Slow => error.kind() == io::ErrorKind::TimedOut && reason.is_none(),
                Ends::Left if http2 => payload(&error) == Some(ResetCause::Peer(ErrorCode::CANCEL)),
                // By a look at the client, or by a write.
                _ => {
                    matches!(reason, Some(Cancelled::PeerDisconnected(_)))
                        || error.raw_os_error().is_some()
                }
            };
            assert!(same, "{at}: {error:?}");
            drop((stream, client));
            let events = server.finish();
            let mut causes = failures(&events);
            // The client has gone without a goodbye.
            causes.retain(|(phase, _)| *phase != Phase::Head);
            let [(_, cause)] = causes[..] else {
                panic!("{at}: {events:?}");
            };
            let same = match end {
                Ends::Time | Ends::Drain => Some(cause) == reason.map(FailureCause::Cancelled),
                Ends::Slow => cause == FailureCause::Timeout,
                _ => matches!(
                    cause,
                    FailureCause::Transport
                        | FailureCause::Cancelled(Cancelled::PeerDisconnected(_))
                ),
            };
            assert!(same, "{at}: {events:?}");
        }
    });
}

/// Nobody has waited for longer than `silence`, and the rest of an HTTP/2
/// connection goes on.
#[test]
fn a_producer_that_was_silent_for_too_long_hears_that() {
    everywhere(|at| {
        for http2 in [false, true] {
            // There it has the thread of the connection, and may take its time.
            if at.0 == Kind::Threads && !http2 {
                continue;
            }
            let (tx, told) = mpsc::channel();
            let mut app = app();
            app.route(Method::GET, "/quiet", BodyLimit(0), move |_| {
                let tx = tx.clone();
                let reply = Reply::writer(ok(), None, move |out| {
                    out.write_all(b"x")?;
                    out.flush()?;
                    thread::sleep(MOMENT * 3);
                    let error = out.write_all(b"y").and_then(|()| out.flush());
                    tx.send(error.unwrap_err()).unwrap();
                    Ok(())
                });
                async { reply }
            });
            let server = start_with(at, app, |setup| setup.config.silence = MOMENT);
            if http2 {
                let mut client = server.client();
                let get = client.get("/quiet");
                assert!(client.wait(get).reset.is_some());
            } else {
                let mut stream = server.stream(&[b"http/1.1"]);
                stream
                    .write_all(b"GET /quiet HTTP/1.1\r\nHost: a\r\n\r\n")
                    .unwrap();
                stream.flush().unwrap();
                let _cut_off = stream.read_to_end(&mut Vec::new());
            }
            let error = told.recv_timeout(TIME).unwrap();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert!(error.get_ref().is_some(), "{at:?} {error:?}");
            let mut causes = failures(&server.finish());
            // The client has gone without a goodbye.
            causes.retain(|(phase, _)| *phase != Phase::Head);
            let silent = (Phase::Response, FailureCause::Application);
            assert_eq!(causes, [silent], "{at:?} {http2}");
        }
    });
}

/// The upload has failed before that, and is told of first.
#[test]
fn a_failed_upload_is_told_if_its_handler_does_not_come_back() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Fate {
        Panics,
        Dropped,
        /// It outlives its stream, and nobody waits for it.
        Goes,
        Time,
    }
    everywhere(|at| {
        for (fate, http2, late) in [Fate::Panics, Fate::Dropped, Fate::Goes, Fate::Time]
            .into_iter()
            .flat_map(|fate| [(fate, false), (fate, true)])
            .flat_map(|(fate, http2)| [(fate, http2, false), (fate, http2, true)])
        {
            if fate == Fate::Goes && !http2 {
                continue;
            }
            let begun = Arc::<AtomicUsize>::default();
            let count = Arc::clone(&begun);
            let dropped = Arc::<AtomicUsize>::default();
            let drops = Arc::clone(&dropped);
            let mut app = app();
            app.route(Method::POST, "/lose", BodyLimit(4), move |req| {
                let count = Arc::clone(&count);
                let guard = Guard(Arc::clone(&drops));
                async move {
                    let _guard = guard;
                    assert!(req.body.collect(BodyLimit(4)).await.is_err());
                    count.fetch_add(1, Ordering::SeqCst);
                    assert!(fate != Fate::Panics, "on purpose");
                    std::future::pending::<Response>().await
                }
            });
            let server = start_with(at, app, |setup| {
                if late {
                    setup.config.upload_timeout = MOMENT;
                }
                if fate == Fate::Time {
                    setup.config.transport.connection_timeout = Some(MOMENT * 3);
                }
                if fate == Fate::Goes {
                    setup.config.on_disconnect = OnDisconnect::Ignore;
                    setup.expire_after(MOMENT);
                }
            });
            let part: &[u8] = if late { b"par" } else { b"parts" };
            let mut kept: Option<Box<dyn std::any::Any>>;
            if http2 {
                let mut client = server.client();
                let post = client.post("/lose");
                client.send(post, part, false);
                reaches(&begun, 1);
                if matches!(fate, Fate::Dropped | Fate::Goes) {
                    client.conn.reset(post, ErrorCode::CANCEL);
                    client.flush().unwrap();
                }
                if fate == Fate::Panics {
                    // The handler reports its panic before the driver writes
                    // the reset. Closing then can fail that write.
                    let reset = client.wait(post).reset;
                    assert!(
                        matches!(reset, Some(ResetCause::Peer(ErrorCode::INTERNAL_ERROR))),
                        "{at:?} late={late}: {reset:?}"
                    );
                }
                kept = Some(Box::new(client));
            } else {
                let mut stream = server.stream(&[b"http/1.1"]);
                let head = "POST /lose HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n";
                stream.write_all(head.as_bytes()).unwrap();
                write!(stream, "{}\r\n", part.len()).unwrap();
                stream.write_all(part).unwrap();
                stream.flush().unwrap();
                reaches(&begun, 1);
                kept = (fate != Fate::Dropped).then(|| Box::new(stream) as _);
            }
            let at = format!("{at:?} {fate:?} http2={http2} late={late}");
            let first = server.event();
            let cause = if late {
                FailureCause::Timeout
            } else {
                FailureCause::Limit
            };
            assert_eq!(failures(&[first]), [(Phase::Body, cause)], "{at}");
            let second = server.event();
            let left = matches!(
                second,
                ListenerEvent::Failure {
                    cause: FailureCause::Cancelled(Cancelled::PeerDisconnected(_)),
                    ..
                }
            );
            let same = match fate {
                Fate::Panics => matches!(second, ListenerEvent::Panicked { .. }),
                Fate::Dropped | Fate::Goes => left,
                Fate::Time => {
                    let over = FailureCause::Cancelled(Cancelled::ConnectionDeadline);
                    failures(std::slice::from_ref(&second)) == [(Phase::Connection, over)]
                }
            };
            assert!(same, "{at}: {second:?}");
            kept.take();
            if fate == Fate::Goes {
                assert_eq!(dropped.load(Ordering::SeqCst), 0, "{at}");
            }
            let mut events = failures(&server.finish());
            if fate == Fate::Goes {
                dropped_exactly(&dropped, 1);
            }
            // The client has gone without a goodbye.
            events.retain(|(phase, _)| *phase != Phase::Head);
            assert!(events.is_empty(), "{at}: {events:?}");
        }
    });
}

/// The client takes none of the reply, while the body is still read beside it.
#[test]
fn whoever_reads_a_body_hears_that_its_reply_was_given_up() {
    everywhere(|at| {
        let mut app = app();
        let (tx, told) = mpsc::channel();
        app.route(Method::POST, "/both", BodyLimit(100), move |req| {
            let (tx, mut body) = (tx.clone(), req.body.blocking());
            thread::spawn(move || {
                let error = body.read(&mut [0; 4]).unwrap_err();
                tx.send(BodyError::of(&error).unwrap().clone()).unwrap();
            });
            async { ok().body(vec![7; LARGE]) }
        });
        let server = start_with(at, app, |setup| {
            setup.config.transport.write_timeout = MOMENT;
        });
        let config = conn::Config::default()
            .try_stream_window(100_000)
            .unwrap()
            .try_connection_window(300_000)
            .unwrap()
            .auto_release(false);
        let mut client = server.client_with(config);
        let both = client.post("/both");
        let cause = client.wait(both).reset.unwrap();
        assert!(matches!(cause, ResetCause::Peer(ErrorCode::CANCEL)));
        assert_eq!(lost(&told).kind(), io::ErrorKind::TimedOut);
        let get = client.get("/");
        assert_eq!(client.wait(get).status, 200);
        (server.stop)();
        client.dismissed();
        let causes = failures(&server.finish());
        let given_up = (Phase::Response, FailureCause::Timeout);
        assert_eq!(causes, [given_up], "{at:?}");
    });
}

/// What a client does not take is held up alone, for as long as the connection
/// has room for the rest.
#[test]
fn a_stream_that_is_not_read_holds_up_no_other() {
    everywhere(|at| {
        let server = start_with(at, app(), |setup| {
            setup.config.transport.write_timeout = MOMENT * 2;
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
        let cause = client.wait(stuck).reset.unwrap();
        assert!(matches!(cause, ResetCause::Peer(ErrorCode::CANCEL)));
        assert_eq!(client.on(stuck).body.len(), 100_000);
        assert_eq!(
            failures(&[server.event()]),
            [(Phase::Response, FailureCause::Timeout)]
        );
        let next = client.get("/");
        assert_eq!(client.wait(next).status, 200);
        (server.stop)();
        client.dismissed();
        let events = server.finish();
        assert!(events.is_empty(), "{events:?}");
    });
}

/// It reads nothing at all, not even with its system.
#[test]
fn a_client_that_takes_nothing_is_cut_off() {
    everywhere(|at| {
        let server = start_with(at, app(), |setup| {
            setup.config.transport.write_timeout = MOMENT;
        });
        let socket = Peer::connect_with_buffer(server.addr, 1 << 14, TIME);
        let stream = server.stream_on(socket, &[b"h2", b"http/1.1"]);
        let mut client = Client::new(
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

/// A request already sent can arrive after drain starts. Hold the PING
/// acknowledgement behind it, as it would be on the wire in that race.
#[test]
fn a_stop_refuses_a_late_request_while_an_earlier_one_finishes() {
    everywhere(|at| {
        let server = start(at, app());
        let mut client = server.client();
        let call = client.post("/echo");
        client.send(call, b"before", false);
        client.until(|client| client.on(call).body.len() == 6);
        let parts = RequestParts {
            method: Method::GET,
            scheme: Scheme::Https,
            authority: Authority::parse("localhost").unwrap(),
            path: OriginForm::parse("/large"),
            fields: &[],
            marks: RequestMarks::default(),
        };
        let late = client.conn.send_request(&parts, true).unwrap();
        client.got.insert(late.value(), Got::default());
        let head = client.conn.output().to_vec();
        client.conn.consume_output(head.len());
        (server.stop)();
        while client.goaway.is_none() {
            client.read_events().unwrap();
        }
        client.io.write_all(&head).unwrap();
        client.flush().unwrap();
        let got = client.wait(late);
        assert_eq!(got.status, 0);
        assert!(got.body.is_empty());
        assert!(matches!(
            got.reset,
            Some(ResetCause::Peer(ErrorCode::REFUSED_STREAM))
        ));
        client.send(call, b" after", true);
        assert_eq!(client.wait(call).body, b"before after");
        client.dismissed();
        assert!(server.finish().is_empty());
    });
}

#[test]
fn a_stop_lets_the_requests_finish_and_takes_no_more() {
    everywhere(|at| {
        let server = start(at, app());
        let mut idle = server.client();
        let first = idle.get("/");
        idle.wait(first);
        // Not a request yet, and a client that has asked for nothing.
        let mut fresh = server.client();
        fresh.flush().unwrap();
        fresh.until(|client| client.conn.settings_acked());
        let mut client = server.client();
        let call = client.post("/echo");
        client.send(call, b"before", false);
        client.until(|client| client.on(call).body.len() == 6);
        (server.stop)();
        idle.dismissed();
        fresh.dismissed();
        client.until(|client| client.goaway.is_some());
        assert!(!client.conn.can_open());
        client.send(call, b" after", true);
        let got = client.wait(call);
        assert_eq!(got.body, b"before after");
        assert!(got.trailers.is_some());
        client.dismissed();
        let events = server.finish();
        assert!(events.is_empty(), "{events:?}");
    });
}

#[test]
fn the_drain_time_and_that_of_the_connection_end_it_all() {
    everywhere(|at| {
        for stops in [true, false] {
            let (app, begun, dropped) = endless();
            let server = start_with(at, app, |setup| {
                if stops {
                    setup.expire_after(MOMENT);
                } else {
                    setup.config.transport.connection_timeout = Some(MOMENT);
                }
            });
            let mut client = server.client();
            client.get("/forever");
            reaches(&begun, 1);
            if stops {
                (server.stop)();
            }
            let start = Instant::now();
            while client.receive().is_ok() && !client.eof {}
            assert!(start.elapsed() < TIME / 2, "{at:?}");
            reaches(&dropped, 1);
            let events = server.finish();
            let reason = if stops {
                Cancelled::DrainExpired
            } else {
                Cancelled::ConnectionDeadline
            };
            let told: Vec<_> = failures(&events).into_iter().map(|(_, c)| c).collect();
            assert_eq!(told, [FailureCause::Cancelled(reason)], "{at:?} {events:?}");
        }
    });
}

/// The handler was done long before, and it is the reply that is cut off.
#[test]
fn a_reply_that_the_drain_time_cuts_off_is_told_as_one() {
    everywhere(|at| {
        let server = start_with(at, app(), |setup| {
            setup.expire_after(MOMENT);
        });
        let config = conn::Config::default()
            .try_stream_window(WINDOW)
            .unwrap()
            .auto_release(false);
        let mut client = server.client_with(config);
        let stuck = client.get("/large");
        client.until(|client| client.on(stuck).body.len() == WINDOW as usize);
        (server.stop)();
        while client.receive().is_ok() && !client.eof {}
        let events = server.finish();
        let cut = FailureCause::Cancelled(Cancelled::DrainExpired);
        assert_eq!(failures(&events), [(Phase::Response, cut)], "{at:?}");
    });
}

#[test]
fn an_idle_connection_makes_room_and_says_so() {
    everywhere(|at| {
        let server = start_with(at, app(), |setup| {
            setup.admission.max_connections = 1;
            setup.admission.admission_timeout = TIME;
        });
        let mut old = server.client();
        let first = old.get("/");
        assert_eq!(old.wait(first).status, 200);
        let mut new = server.client();
        let second = new.get("/");
        assert_eq!(new.wait(second).status, 200);
        old.dismissed();
        // One with a request does not.
        let call = new.post("/echo");
        new.send(call, b"a", false);
        new.until(|client| client.on(call).body.len() == 1);
        let addr = server.addr;
        let waiting = thread::spawn(move || {
            let mut socket = Peer::connect(addr, TIME);
            // Whatever that is to the server, it is an answer or the end.
            let _sent = socket.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
            let _end = socket.read_to_end(&mut Vec::new());
        });
        thread::sleep(MOMENT);
        assert!(!waiting.is_finished());
        new.send(call, b"b", true);
        assert_eq!(new.wait(call).body, b"ab");
        new.dismissed();
        waiting.join().unwrap();
        server.finish();
    });
}

#[test]
fn a_quiet_client_is_dismissed_in_time() {
    everywhere(|at| {
        for asks in [false, true] {
            let server = start_with(at, app(), |setup| {
                let timeouts = &mut setup.config.exchange.head_timeouts;
                timeouts.idle = Some(if asks { MOMENT } else { TIME });
                timeouts.head = if asks { TIME } else { MOMENT };
            });
            let mut client = server.client();
            client.flush().unwrap();
            if asks {
                let first = client.get("/");
                client.wait(first);
            }
            let start = Instant::now();
            client.dismissed();
            let took = start.elapsed();
            assert!(took > MOMENT / 2 && took < TIME / 2, "{at:?} {took:?}");
            let told = failures(&server.finish());
            assert_eq!(told, [(Phase::Head, FailureCause::Timeout)]);
        }
    });
}

#[test]
fn a_client_that_asks_first_is_told_to_go_on_by_whoever_reads() {
    everywhere(|at| {
        let server = start(at, app());
        let mut client = server.client();
        let expects = [("expect", "100-continue"), ("content-length", "5")];
        let refused = client.ask(Method::POST, "/refuse", &expects, false);
        let got = client.wait(refused);
        assert_eq!((got.status, got.interim.len()), (403, 0));
        let taken = client.ask(Method::POST, "/collect", &expects, false);
        client.until(|client| client.on(taken).interim == [100]);
        assert_eq!(client.on(taken).status, 0);
        client.send(taken, b"hello", true);
        assert_eq!(client.wait(taken).body, b"5");
        drop(client);
        server.finish();
    });
}

/// It has the answer without having sent the rest, and the connection the room
/// that the rest would have taken.
#[test]
fn a_body_that_nobody_reads_is_not_waited_for() {
    everywhere(|at| {
        let server = start(at, app());
        let mut client = server.client();
        for _ in 0..40 {
            let post = client.post("/refuse");
            // As much as a window has room for, or the answer comes first.
            let _sent = client.conn.send_data(post, &[0; 60_000], false);
            client.flush().unwrap();
            let got = client.wait(post);
            assert_eq!((got.status, &got.body[..]), (403, &b"no"[..]));
            client.until(|client| client.on(post).reset.is_some());
            let cause = client.on(post).reset.unwrap();
            assert!(matches!(cause, ResetCause::Peer(ErrorCode::NO_ERROR)));
        }
        let post = client.post("/collect");
        client.send(post, &vec![0; 1 << 20], true);
        assert_eq!(client.wait(post).body, (1 << 20).to_string().as_bytes());
        (server.stop)();
        client.dismissed();
        let events = server.finish();
        assert!(events.is_empty(), "{events:?}");
    });
}

#[test]
fn a_body_that_is_too_large_is_refused() {
    everywhere(|at| {
        let mut app = app();
        app.route(Method::POST, "/small", BodyLimit(1000), |req| async move {
            match req.body.collect(BodyLimit(1000)).await {
                Ok(_) => Reply::from(ok()),
                Err(error) => error.into(),
            }
        });
        let server = start(at, app);
        let mut client = server.client();
        let declared = [("content-length", "1001")];
        let announced = client.ask(Method::POST, "/small", &declared, false);
        assert_eq!(client.wait(announced).status, 413);
        let found_out = client.post("/small");
        client.send(found_out, &[0; 1001], false);
        assert_eq!(client.wait(found_out).status, 413);
        let fits = client.post("/small");
        client.send(fits, &[0; 1000], true);
        assert_eq!(client.wait(fits).status, 200);
        drop(client);
        server.finish();
    });
}

/// RFC 9110 section 8.6: a length told to HEAD is that of GET, or left out.
#[test]
fn head_is_told_no_length_that_nobody_declared() {
    /// Changes nothing.
    struct Same;
    impl BodyFilter for Same {
        fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
            out.extend_from_slice(data);
            Ok(())
        }
        fn length(&self, source: Option<u64>) -> Option<u64> {
            source
        }
    }
    everywhere(|at| {
        for errors in [HeadErrors::Detailed, HeadErrors::Empty] {
            let mut app = app();
            for (path, filtered, declared) in [
                ("/bare", false, false),
                ("/empty", false, true),
                ("/filter-bare", true, false),
                ("/filter-empty", true, true),
            ] {
                app.route(Method::GET, path, BodyLimit(0), |_| async {
                    ok().body(&b"content"[..])
                });
                app.route(Method::HEAD, path, BodyLimit(0), move |_| async move {
                    let head = if declared { ok().body(&b""[..]) } else { ok() };
                    let reply = Reply::from(head);
                    if filtered {
                        reply.filter_body(Same)
                    } else {
                        reply
                    }
                });
            }
            let server = start_with(at, app, |setup| {
                let exchange = &mut setup.config.exchange;
                exchange.head_errors = errors;
                exchange.limits = exchange.limits.with_max_body(BodyLimit(1000));
            });
            let mut client = server.client();
            for (path, length) in [
                ("/bare", None),
                ("/empty", Some("0")),
                ("/filter-bare", None),
                ("/filter-empty", Some("0")),
            ] {
                let head = client.ask(Method::HEAD, path, &[], true);
                let got = client.wait(head);
                assert_eq!((got.status, got.body.len()), (200, 0), "{path}");
                assert_eq!(field(&got.fields, "content-length"), length, "{path}");
            }
            // It can announce content too, more than there may be.
            let declared = [("content-length", "1001")];
            let post = client.ask(Method::POST, "/collect", &declared, false);
            let detail = client.wait(post).body.len().to_string();
            let head = client.ask(Method::HEAD, "/", &declared, false);
            let got = client.wait(head);
            assert_eq!((got.status, got.body.len()), (413, 0));
            let length = (errors == HeadErrors::Detailed).then_some(&detail[..]);
            assert_eq!(field(&got.fields, "content-length"), length);
            assert!(errors == HeadErrors::Empty || detail != "0");
            drop(client);
            server.finish();
        }
    });
}

/// The server is asked for no more at a time than it has agreed to, whatever
/// becomes of the streams: work that goes on without its client counts too.
#[test]
fn work_that_outlives_its_stream_keeps_its_place() {
    everywhere(|at| {
        let (app, begun, dropped) = endless();
        let server = start_with(at, app, |setup| {
            setup.config.on_disconnect = OnDisconnect::Ignore;
            let limits = setup.config.http2.as_mut().unwrap();
            *limits = limits.try_max_concurrent_streams(3).unwrap();
            setup.expire_after(MOMENT);
        });
        let mut client = server.client();
        client.flush().unwrap();
        client.until(|client| client.conn.stream_limit() == 3);
        for n in 1..=3 {
            let stream = client.get("/forever");
            reaches(&begun, n);
            client.conn.reset(stream, ErrorCode::CANCEL);
            client.flush().unwrap();
        }
        let more = client.get("/forever");
        let cause = client.wait(more).reset.unwrap();
        assert!(matches!(cause, ResetCause::Peer(ErrorCode::REFUSED_STREAM)));
        assert_eq!(begun.load(Ordering::SeqCst), 3);
        assert_eq!(dropped.load(Ordering::SeqCst), 0);
        assert_eq!(out_of_streams(&server.finish()), 1);
        dropped_exactly(&dropped, 3);
    });
}

/// Each has a thread of its own, on a connection that has one at most.
#[test]
fn synchronous_handlers_of_one_connection_run_at_once() {
    everywhere(|at| {
        let mut app = app();
        app.max_workers(4);
        let meeting = Arc::new(Barrier::new(4));
        let met = Arc::clone(&meeting);
        app.blocking_route(Method::GET, "/meet", BodyLimit(0), move |_| {
            met.wait();
            ok().body(&b"met"[..])
        });
        app.route(Method::GET, "/written", BodyLimit(0), |_| async {
            Reply::writer(ok().chunked(), None, |out| {
                for _ in 0..64 {
                    out.write_all(&[1; 10_000])?;
                }
                Ok(())
            })
        });
        let server = start(at, app);
        let mut client = server.client();
        let meets: Vec<_> = (0..4).map(|_| client.get("/meet")).collect();
        for meet in meets {
            assert_eq!(client.wait(meet).body, b"met");
        }
        let written: Vec<_> = (0..3).map(|_| client.get("/written")).collect();
        for written in written {
            assert_eq!(client.wait(written).body, vec![1; 640_000]);
        }
        // There are four places, and none is waited for.
        let three: Vec<_> = (0..3).map(|_| client.get("/meet")).collect();
        thread::sleep(MOMENT);
        let last = client.get("/meet");
        assert_eq!(client.wait(last).status, 200);
        for meet in three {
            assert_eq!(client.wait(meet).status, 200);
        }
        drop(client);
        server.finish();
    });
}

#[test]
fn a_panic_ends_one_request_and_a_broken_reply_too() {
    everywhere(|at| {
        let mut app = app();
        app.route(Method::GET, "/panic", BodyLimit(0), |_| async {
            if true {
                panic!("on purpose");
            }
            ok()
        });
        app.route(Method::GET, "/short", BodyLimit(0), |_| async {
            Reply::stream(ok(), Some(9), &b"part"[..])
        });
        app.route(Method::GET, "/switch", BodyLimit(0), |_| async {
            Reply::upgrade(Response::switching_protocols("websocket"), ())
        });
        app.route(Method::GET, "/trailers", BodyLimit(0), |_| async {
            Reply::from(ok().body(&b"x"[..]))
                .trailers(async { Ok(Trailers::new().field("content-length", "9")) })
        });
        let server = start(at, app);
        let mut client = server.client();
        let call = client.post("/echo");
        client.send(call, b"one", false);
        let broken = |cause| matches!(cause, ResetCause::Peer(ErrorCode::INTERNAL_ERROR));
        let panic = client.get("/panic");
        let got = client.wait(panic);
        assert!(got.status == 0 && broken(got.reset.unwrap()));
        let event = server.event();
        let ListenerEvent::Panicked { phase, .. } = event else {
            panic!("{event:?}");
        };
        assert_eq!(phase, Phase::Handler);
        // The trailers are known before anything of the second is sent.
        for (path, status) in [("/short", 200), ("/trailers", 0)] {
            let short = client.get(path);
            let got = client.wait(short);
            assert!(got.status == status && !got.ended && broken(got.reset.unwrap()));
            let told = failures(&[server.event()]);
            assert_eq!(told, [(Phase::Response, FailureCause::Application)]);
        }
        let switch = client.get("/switch");
        assert_eq!(client.wait(switch).status, 500);
        let ListenerEvent::Failure { error, .. } = server.event() else {
            panic!("the refusal is told");
        };
        assert!(
            error
                .get_ref()
                .unwrap()
                .is::<straumr_server::HandoffRefused>()
        );
        client.send(call, b"two", true);
        assert_eq!(client.wait(call).body, b"onetwo");
        drop(client);
        server.finish();
    });
}

#[test]
fn a_client_that_breaks_the_rules_is_told_and_reported() {
    everywhere(|at| {
        let server = start(at, app());
        let mut stream = server.stream(&[b"h2", b"http/1.1"]);
        stream
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .unwrap();
        // DATA on stream zero, where the settings should come first.
        stream.write_all(&[0, 0, 1, 0, 0, 0, 0, 0, 0, 9]).unwrap();
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).unwrap();
        // A GOAWAY is the last frame.
        drop(stream);
        let goaway = answer.windows(5).any(|w| w == [0, 0, 8, 7, 0]);
        assert!(goaway, "{answer:?}");
        let told = failures(&server.finish());
        let [(_, FailureCause::Http2(Http2Error::Connection(error)))] = told[..] else {
            panic!("{told:?}");
        };
        assert_eq!(error.code(), ErrorCode::PROTOCOL_ERROR);
    });
}

/// Only those get it that ask, by a way they are allowed to.
#[test]
fn http2_is_agreed_on() {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    everywhere(|(kind, tls)| {
        for http2 in [
            None,
            Some(Http2::default()),
            Some(Http2::default().with_prior_knowledge(true)),
        ] {
            let server = start_with((kind, tls), app(), |setup| setup.config.http2 = http2);
            let read = |alpn: &[&[u8]], sent: &[u8]| {
                let mut stream = server.stream(alpn);
                stream.write_all(sent).unwrap();
                let mut answer = Vec::new();
                stream.read_to_end(&mut answer).unwrap();
                String::from_utf8_lossy(&answer).into_owned()
            };
            let one: &[&[u8]] = if http2.is_none() {
                &[b"http/1.1", b"h2"]
            } else {
                &[b"http/1.1"]
            };
            assert!(read(one, GET).starts_with("HTTP/1.1 200"));
            assert!(read(&[], GET).starts_with("HTTP/1.1 200"));
            let prior = http2.is_some_and(|http2| http2.prior_knowledge);
            if tls || !prior {
                // It is not to change its mind.
                let answer = read(one, PREFACE);
                assert!(answer.starts_with("HTTP/1.1 505"), "{answer}");
            }
            if if tls { http2.is_some() } else { prior } {
                let mut client = server.client();
                let get = client.get("/");
                assert_eq!(client.wait(get).status, 200);
                // Both on the same listener.
                assert!(read(one, GET).starts_with("HTTP/1.1 200"));
            }
            server.finish();
        }
    });
}

/// A reply that is quiet for a while, between two things that it has to say.
#[test]
fn a_quiet_event_stream_has_heartbeats_and_a_silent_source_ends() {
    everywhere(|at| {
        let mut app = app();
        app.route(Method::GET, "/events", BodyLimit(0), |_| async {
            Reply::sse(futures_lite::io::AsyncReadExt::chain(
                &b"data: 1\n\n"[..],
                Never,
            ))
        });
        app.route(Method::GET, "/silent", BodyLimit(0), |_| async {
            Reply::stream(ok(), None, Never)
        });
        let server = start_with(at, app, |setup| {
            setup.config.silence = MOMENT * 2;
            setup.config.heartbeat = straumr_server::NonZeroDuration::new(MOMENT / 4).unwrap();
        });
        let mut client = server.client();
        let events = client.get("/events");
        client.until(|client| {
            let body = String::from_utf8_lossy(&client.on(events).body);
            body.starts_with("data: 1\n\n") && body.matches("\n:").count() > 3
        });
        let silent = client.get("/silent");
        assert!(client.wait(silent).reset.is_some());
        let told = failures(&[server.event()]);
        assert_eq!(told, [(Phase::Response, FailureCause::Application)]);
        assert!(!client.on(events).over());
        drop(client);
        server.finish();
    });
}
struct Never;
impl futures_lite::AsyncRead for Never {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &mut [u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::task::Poll::Pending
    }
}

/// A client that stops half way loses its request, and the handler is told.
#[test]
fn an_upload_that_stops_has_a_time() {
    everywhere(|at| {
        let server = start_with(at, app(), |setup| setup.config.upload_timeout = MOMENT);
        let mut client = server.client();
        let post = client.post("/collect");
        client.send(post, b"part", false);
        assert_eq!(client.wait(post).status, 408);
        let ListenerEvent::Failure { error, .. } = server.event() else {
            panic!("it is told");
        };
        assert!(matches!(BodyError::of(&error), Some(BodyError::Timeout(_))));
        let get = client.get("/");
        assert_eq!(client.wait(get).status, 200);
        drop(client);
        server.finish();
    });
}

/// Chunks have room for them behind the last one. Nothing else has.
#[test]
fn trailers_reach_a_client_of_http1() {
    everywhere(|at| {
        let mut app = app();
        app.route(Method::GET, "/counted", BodyLimit(0), |_| async {
            Reply::stream(ok(), None, &b"abc"[..])
                .trailers(async { Ok(Trailers::new().field("grpc-status", "0")) })
        });
        let server = start(at, app);
        let mut stream = server.stream(&[b"http/1.1"]);
        stream
            .write_all(b"GET /counted HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(
            answer.ends_with("3\r\nabc\r\n0\r\ngrpc-status: 0\r\n\r\n"),
            "{answer}"
        );
        server.finish();
    });
}

/// How often the clock of [`a_connection_that_waits_does_nothing`] was asked.
static ASKED: AtomicUsize = AtomicUsize::new(0);

/// Whatever it waits for, it is left alone until that comes.
#[test]
fn a_connection_that_waits_does_nothing() {
    let clock = AskedClock::new(|| {
        ASKED.fetch_add(1, Ordering::Relaxed);
    });
    for at in [
        (Kind::Threads, false),
        (Kind::Threads, true),
        (Kind::Tokio, false),
        (Kind::Tokio, true),
    ] {
        let (app, begun, dropped) = endless();
        let server = start_with(at, app, |setup| {
            setup.config.transport.clocks.monotonic = Some(clock.handle());
            setup.config.on_disconnect = OnDisconnect::Ignore;
            setup.expire_after(MOMENT * 3);
        });
        let quiet = |what: &str| {
            thread::sleep(MOMENT / 3);
            let before = ASKED.load(Ordering::Relaxed);
            thread::sleep(MOMENT);
            let asked = ASKED.load(Ordering::Relaxed) - before;
            assert!(asked < 200, "{at:?} {what}: {asked}");
        };
        let config = conn::Config::default()
            .try_stream_window(WINDOW)
            .unwrap()
            .auto_release(false);
        let mut client = server.client_with(config);
        let first = client.get("/");
        client.wait(first);
        quiet("idle");
        client.get("/forever");
        reaches(&begun, 1);
        quiet("a handler");
        let stuck = client.get("/large");
        client.until(|client| client.on(stuck).body.len() == WINDOW as usize);
        quiet("a full window");
        let post = client.post("/collect");
        client.send(post, b"part", false);
        quiet("an upload");
        client.conn.reset(stuck, ErrorCode::CANCEL);
        client.send(post, b"", true);
        client.wait(post);
        drop(client);
        quiet("nobody there");
        assert_eq!(dropped.load(Ordering::SeqCst), 0);
        (server.stop)();
        quiet("a stop");
        server.finish();
        dropped_exactly(&dropped, 1);
    }
}

/// It takes some of it at a time, on the last of the buffers in between, while
/// it has something to say itself.
#[test]
fn a_slow_client_gets_all_of_it() {
    everywhere(|at| {
        let server = start(at, app());
        let socket = Peer::connect_with_buffer(server.addr, 1 << 14, TIME);
        let stream = server.stream_on(socket, &[b"h2", b"http/1.1"]);
        let config = conn::Config::default()
            .try_stream_window(1 << 30)
            .unwrap()
            .try_connection_window(1 << 30)
            .unwrap()
            .auto_release(true);
        let mut client = Client::new(stream, config);
        let large: Vec<_> = (0..8).map(|_| client.get("/large")).collect();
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

/// A stop finds it on its way out already, with a request that goes on.
#[test]
fn a_stop_leaves_a_connection_alone_that_takes_no_more() {
    static ASKED: AtomicUsize = AtomicUsize::new(0);
    let clock = AskedClock::new(|| {
        ASKED.fetch_add(1, Ordering::Relaxed);
    });
    for at in [(Kind::Threads, false), (Kind::Tokio, false)] {
        let (app, begun, dropped) = endless();
        let server = start_with(at, app, |setup| {
            setup.config.transport.clocks.monotonic = Some(clock.handle());
            setup.config.exchange.keep_alive = false;
            setup.expire_after(MOMENT * 4);
        });
        let mut client = server.client();
        client.get("/forever");
        reaches(&begun, 1);
        assert_eq!(dropped.load(Ordering::SeqCst), 0, "{at:?}");
        (server.stop)();
        thread::sleep(MOMENT / 3);
        let before = ASKED.load(Ordering::Relaxed);
        thread::sleep(MOMENT);
        let asked = ASKED.load(Ordering::Relaxed) - before;
        assert!(asked < 200, "{at:?}: {asked}");
        server.finish();
        dropped_exactly(&dropped, 1);
    }
}

/// What the system still has of a reply is lost if the server closes its socket
/// and the client goes on talking, as it does with every window it opens.
fn read_slowly(client: &mut Client, streams: &[StreamId]) {
    for &stream in streams {
        while !client.on(stream).over() {
            let _probe = client.conn.ping();
            client.receive().unwrap();
            thread::sleep(Duration::from_micros(200));
        }
        assert_eq!(client.on(stream).body, vec![7; LARGE]);
    }
}
fn slow_client(server: &Running, config: conn::Config) -> Client {
    let socket = Peer::connect_with_buffer(server.addr, 1 << 14, TIME);
    let stream = server.stream_on(socket, &[b"h2", b"http/1.1"]);
    Client::new(stream, config.auto_release(true))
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
            (server.stop)();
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
            setup.admission.admission_timeout = TIME;
        });
        let mut old = slow_client(&server, conn::Config::default());
        let large = [old.get("/large")];
        old.until(|client| !client.on(large[0]).body.is_empty());
        let addr = server.addr;
        let next = thread::spawn(move || {
            let mut socket = Peer::connect(addr, TIME);
            let _sent = socket.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n");
            let _end = socket.read_to_end(&mut Vec::new());
        });
        read_slowly(&mut old, &large);
        old.dismissed();
        next.join().unwrap();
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

/// The connection says why the body has failed. The handler that passes this on
/// has nothing to add.
#[test]
fn an_upload_that_is_cancelled_is_told_once() {
    everywhere(|at| {
        let (failed, app) = {
            let failed = Arc::new(AtomicUsize::new(0));
            let count = Arc::clone(&failed);
            let mut app = app();
            app.route(Method::POST, "/pass", BodyLimit(100), move |req| {
                let count = Arc::clone(&count);
                async move {
                    let read = req.body.collect(BodyLimit(100)).await;
                    count.fetch_add(1, Ordering::SeqCst);
                    read.map(|_| ok())
                }
            });
            (failed, app)
        };
        let server = start_with(at, app, |setup| {
            setup.config.on_disconnect = OnDisconnect::Ignore;
        });
        let mut client = server.client();
        let post = client.post("/pass");
        client.send(post, b"part", false);
        let get = client.get("/");
        client.wait(get);
        client.conn.reset(post, ErrorCode::CANCEL);
        client.flush().unwrap();
        reaches(&failed, 1);
        let get = client.get("/");
        client.wait(get);
        (server.stop)();
        client.dismissed();
        let events = server.finish();
        let [(_, FailureCause::Cancelled(Cancelled::PeerDisconnected(_)))] = failures(&events)[..]
        else {
            panic!("{at:?} {events:?}");
        };
    });
}

/// It is not kept until the work is done that the connection leaves behind, and
/// neither is the client.
#[test]
fn the_end_of_a_connection_waits_for_no_work() {
    everywhere(|at| {
        for breaks in [true, false] {
            let (app, begun, dropped) = endless();
            let server = start_with(at, app, |setup| {
                setup.config.on_disconnect = OnDisconnect::Ignore;
                setup.config.transport.write_timeout = MOMENT;
                setup.expire_after(MOMENT);
            });
            // Only the socket holds anything up.
            let wide = conn::Config::default()
                .try_stream_window(1 << 30)
                .unwrap()
                .try_connection_window(1 << 30)
                .unwrap();
            let mut client = slow_client(&server, wide);
            client.get("/forever");
            reaches(&begun, 1);
            if breaks {
                // DATA on stream zero.
                client
                    .io
                    .write_all(&[0, 0, 1, 0, 0, 0, 0, 0, 0, 9])
                    .unwrap();
                client.io.flush().unwrap();
            } else {
                for _ in 0..32 {
                    client.get("/large");
                }
            }
            let told = failures(&[server.event()]);
            match told[..] {
                [(_, FailureCause::Http2(Http2Error::Connection(_)))] if breaks => {}
                [(_, FailureCause::Timeout)] if !breaks => {}
                _ => panic!("{at:?} {told:?}"),
            }
            let start = Instant::now();
            let mut buf = vec![0; 1 << 16];
            while client.io.read(&mut buf).is_ok_and(|n| n > 0) {}
            assert!(start.elapsed() < TIME / 2, "{at:?} {breaks}");
            assert_eq!(dropped.load(Ordering::SeqCst), 0, "{at:?}");
            // Nor is it told again.
            let events = server.finish();
            dropped_exactly(&dropped, 1);
            assert!(events.is_empty(), "{at:?} {breaks} {events:?}");
        }
    });
}

/// Nothing is lost with a connection that waits for a request.
#[test]
fn an_abort_is_told_of_those_with_a_request_alone() {
    let (app, begun, _) = endless();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, events) = mpsc::sync_channel(16);
    let mut server = blocking::Server::new(app).tcp(listener).with_events(tx);
    server.config.http2.as_mut().unwrap().prior_knowledge = true;
    let stop = server.shutdown_handle();
    let serving = thread::spawn(move || server.serve().unwrap());
    let connect = || {
        let socket = Box::new(Peer::connect(addr, TIME));
        Client::new(socket, conn::Config::default())
    };
    let (mut idle, mut busy) = (connect(), connect());
    let first = idle.get("/");
    assert_eq!(idle.wait(first).status, 200);
    busy.get("/forever");
    reaches(&begun, 1);
    stop.abort();
    serving.join().unwrap();
    let told = failures(&events.iter().collect::<Vec<_>>());
    let forced = FailureCause::Cancelled(Cancelled::Forced);
    assert_eq!(told, [(Phase::Handler, forced)]);
}

/// A goodbye that takes too long is no failure, and that the client was late with
/// a request is told once.
#[test]
fn the_time_of_a_connection_hides_no_goodbye() {
    everywhere(|at| {
        for says_so in [true, false] {
            let server = start_with(at, app(), |setup| {
                setup.config.exchange.head_timeouts.idle = Some(MOMENT / 3);
                setup.config.transport.linger_timeout = TIME;
                setup.config.transport.connection_timeout = Some(MOMENT * 3);
            });
            let mut client = server.client();
            let get = client.get("/");
            client.wait(get);
            if says_so {
                client.conn.shutdown();
                client.flush().unwrap();
            }
            // It does not answer the PING.
            let start = Instant::now();
            let mut buf = [0; 1024];
            while client.io.read(&mut buf).is_ok_and(|n| n > 0) {}
            assert!(start.elapsed() < TIME / 2, "{at:?}");
            let told = failures(&server.finish());
            let late = (Phase::Head, FailureCause::Timeout);
            let expected = if says_so { vec![] } else { vec![late] };
            assert_eq!(told, expected, "{at:?}");
        }
    });
}

/// What the client did wrong is told, and that it does not leave after that is no second failure.
#[test]
fn a_connection_that_has_failed_does_not_fail_again_as_it_closes() {
    everywhere(|at| {
        let server = start_with(at, app(), |setup| {
            setup.config.transport.linger_timeout = MOMENT;
        });
        let mut client = server.client();
        let get = client.get("/");
        client.wait(get);
        // DATA on stream zero.
        let wrong = [0, 0, 1, 0, 0, 0, 0, 0, 0, 9];
        client.io.write_all(&wrong).unwrap();
        client.io.flush().unwrap();
        let mut buf = [0; 1024];
        while client.io.read(&mut buf).is_ok_and(|n| n > 0) {}
        // The server waits for the client to go for so long, and gives up.
        thread::sleep(MOMENT * 3);
        let told = failures(&server.finish());
        let [(Phase::Head, FailureCause::Http2(Http2Error::Connection(_)))] = &told[..] else {
            panic!("{at:?} {told:?}");
        };
        drop(client);
    });
}

/// Nor does it hide what the client did wrong, while that takes no goodbye.
#[test]
fn the_time_of_a_connection_hides_no_broken_rule() {
    everywhere(|at| {
        let server = start_with(at, app(), |setup| {
            setup.config.transport.write_timeout = TIME;
            setup.config.transport.connection_timeout = Some(MOMENT * 3);
        });
        let wide = conn::Config::default()
            .try_stream_window(1 << 30)
            .unwrap()
            .try_connection_window(1 << 30)
            .unwrap();
        let mut client = slow_client(&server, wide);
        for _ in 0..32 {
            client.get("/large");
        }
        thread::sleep(MOMENT / 3);
        // DATA on stream zero, and it reads nothing.
        client
            .io
            .write_all(&[0, 0, 1, 0, 0, 0, 0, 0, 0, 9])
            .unwrap();
        client.io.flush().unwrap();
        thread::sleep(MOMENT * 4);
        let told = failures(&server.finish());
        let [(_, FailureCause::Http2(Http2Error::Connection(_)))] = told[..] else {
            panic!("{at:?} {told:?}");
        };
    });
}

/// A thread cannot be taken back from the handler that has it, so a client
/// that cancels gets no other in its place.
#[test]
fn a_synchronous_handler_keeps_its_place_until_it_returns() {
    everywhere(|at| {
        let gate = Arc::new(Barrier::new(2));
        let begun = Arc::new(AtomicUsize::new(0));
        let mut app = app();
        let (waits, count) = (Arc::clone(&gate), Arc::clone(&begun));
        app.blocking_route(Method::GET, "/busy", BodyLimit(0), move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            waits.wait();
            ok()
        });
        let server = start_with(at, app, |setup| {
            let limits = setup.config.http2.as_mut().unwrap();
            *limits = limits.try_max_concurrent_streams(1).unwrap();
        });
        let mut client = server.client();
        client.flush().unwrap();
        client.until(|client| client.conn.stream_limit() == 1);
        let busy = client.get("/busy");
        reaches(&begun, 1);
        client.conn.reset(busy, ErrorCode::CANCEL);
        client.flush().unwrap();
        let stream = client.get("/busy");
        let cause = client.wait(stream).reset.unwrap();
        assert!(matches!(cause, ResetCause::Peer(ErrorCode::REFUSED_STREAM)));
        assert_eq!(begun.load(Ordering::SeqCst), 1);
        let mut refused = 1;
        gate.wait();
        let start = Instant::now();
        loop {
            let next = client.get("/");
            if client.wait(next).status == 200 {
                break;
            }
            refused += 1;
            assert!(start.elapsed() < TIME, "it never gets the place back");
            thread::sleep(Duration::from_millis(2));
        }
        drop(client);
        assert_eq!(out_of_streams(&server.finish()), refused);
    });
}

/// The same if whoever called it has given it up by itself, after the client did.
#[test]
fn a_synchronous_handler_that_was_given_up_keeps_its_place() {
    everywhere(|at| {
        let gate = Arc::new(Barrier::new(2));
        let begun = Arc::new(AtomicUsize::new(0));
        let quit = Arc::new(AtomicUsize::new(0));
        let mut app = app();
        let (waits, count) = (Arc::clone(&gate), Arc::clone(&begun));
        app.blocking_route(Method::GET, "/busy", BodyLimit(0), move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            waits.wait();
            ok()
        });
        let told = Arc::clone(&quit);
        app.layer(move |req, next| {
            let told = Arc::clone(&told);
            async move {
                if req.head.view().path() != "/busy" {
                    return next.run(req).await;
                }
                let late = std::future::poll_fn(|cx| {
                    if told.load(Ordering::SeqCst) == 0 {
                        cx.waker().wake_by_ref();
                        return std::task::Poll::Pending;
                    }
                    std::task::Poll::Ready(Reply::from(ok()))
                });
                futures_lite::future::or(next.run(req), late).await
            }
        });
        let server = start_with(at, app, |setup| {
            setup.config.on_disconnect = OnDisconnect::Ignore;
            let limits = setup.config.http2.as_mut().unwrap();
            *limits = limits.try_max_concurrent_streams(1).unwrap();
        });
        let mut client = server.client();
        client.flush().unwrap();
        client.until(|client| client.conn.stream_limit() == 1);
        let busy = client.get("/busy");
        reaches(&begun, 1);
        client.conn.reset(busy, ErrorCode::CANCEL);
        client.flush().unwrap();
        // The server has heard of it.
        server.event();
        quit.store(1, Ordering::SeqCst);
        thread::sleep(MOMENT / 3);
        let refused = client.get("/");
        let cause = client.wait(refused).reset.unwrap();
        assert!(matches!(cause, ResetCause::Peer(ErrorCode::REFUSED_STREAM)));
        gate.wait();
        let start = Instant::now();
        loop {
            let next = client.get("/");
            if client.wait(next).status == 200 {
                break;
            }
            assert!(start.elapsed() < TIME, "it never gets the place back");
            thread::sleep(Duration::from_millis(2));
        }
        drop(client);
        server.finish();
    });
}

/// The time of the connection runs out over work that it has left behind. Its
/// driver is still told what has ended it.
#[test]
fn whoever_drives_a_stream_hears_why_it_ended() {
    let (app, begun, dropped) = endless();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut config = Config::default();
    config.http2.as_mut().unwrap().prior_knowledge = true;
    config.transport.connection_timeout = Some(MOMENT * 2);
    config.transport.linger_timeout = Duration::ZERO;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let client = thread::spawn(move || {
        let socket = Box::new(Peer::connect(addr, TIME));
        let mut client = Client::new(socket, conn::Config::default());
        client.get("/forever");
        reaches(&begun, 1);
        client
            .io
            .write_all(&[0, 0, 1, 0, 0, 0, 0, 0, 0, 9])
            .unwrap();
        while client.receive().is_ok() && !client.eof {}
        client.goaway
    });
    let (stream, _) = listener.accept().unwrap();
    stream.set_nonblocking(true).unwrap();
    let ended = runtime.block_on(async {
        let stream = tokio::net::TcpStream::from_std(stream).unwrap();
        let info = straumr_server::web::ContextInfo::default();
        let events = straumr_server::EventSink::default();
        runtime::serve_connection(stream, &app, config, info, events).await
    });
    let ended = ended.err().unwrap();
    assert_eq!(ended.phase, Phase::Handler);
    let FailureCause::Http2(Http2Error::Connection(error)) = ended.cause else {
        panic!("{ended:?}");
    };
    assert_eq!(error.code(), ErrorCode::PROTOCOL_ERROR);
    assert_eq!(client.join().unwrap(), Some(ErrorCode::PROTOCOL_ERROR));
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
}

/// It has said that it leaves, so it is not late with a request.
#[test]
fn a_client_that_says_goodbye_is_not_late() {
    everywhere(|at| {
        let server = start_with(at, app(), |setup| {
            setup.config.exchange.head_timeouts.idle = Some(MOMENT / 3);
            setup.config.transport.write_timeout = MOMENT * 2;
        });
        let mut client = server.client();
        let get = client.get("/");
        client.wait(get);
        client.conn.shutdown();
        client.flush().unwrap();
        // It does not answer the PING, and the server leaves without that.
        let start = Instant::now();
        let mut buf = [0; 1024];
        while client.io.read(&mut buf).unwrap() > 0 {}
        assert!(start.elapsed() < TIME / 2);
        let events = server.finish();
        assert!(events.is_empty(), "{at:?} {events:?}");
    });
}

/// Whoever waits for the server can take away what the handlers use.
#[test]
fn a_tokio_server_that_is_done_has_no_handler_left() {
    struct Slow(Arc<AtomicUsize>);
    impl Drop for Slow {
        fn drop(&mut self) {
            thread::sleep(MOMENT);
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let (begun, dropped): (Arc<AtomicUsize>, Arc<AtomicUsize>) = Default::default();
    let mut app = app();
    let counts = (Arc::clone(&begun), Arc::clone(&dropped));
    app.route(Method::GET, "/slow", BodyLimit(0), move |_| {
        let slow = Slow(Arc::clone(&counts.1));
        counts.0.fetch_add(1, Ordering::SeqCst);
        async move {
            let _slow = slow;
            std::future::pending::<Response>().await
        }
    });
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(3)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut server = runtime::Server::new(app);
        server.config.http2.as_mut().unwrap().prior_knowledge = true;
        server.admission.drain_timeout = MOMENT;
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let serving = tokio::spawn(server.tcp(listener, async { drop(stopped.await) }));
        let client = tokio::task::spawn_blocking(move || {
            let mut client =
                Client::new(Box::new(Peer::connect(addr, TIME)), conn::Config::default());
            client.get("/slow");
            client
        });
        let client = client.await.unwrap();
        tokio::task::spawn_blocking(move || reaches(&begun, 1))
            .await
            .unwrap();
        stop.send(()).unwrap();
        serving.await.unwrap().unwrap();
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        drop(client);
    });
}

/// The server hears nothing of what such a hook has agreed on.
#[test]
fn a_hook_that_shakes_hands_itself_speaks_http1() {
    let identity = Identity::self_signed(&["localhost"]).unwrap();
    let acceptor = Acceptor::new(identity.clone()).unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let accept = move |socket| {
            let acceptor = acceptor.clone();
            async move { Ok(acceptor.accept_async(socket).await?.0) }
        };
        let serving = tokio::spawn(runtime::Server::new(app()).tcp_with(
            listener,
            async { drop(stopped.await) },
            accept,
        ));
        let answer = tokio::task::spawn_blocking(move || {
            let mut roots = RootCertStore::new();
            roots.add_pem(&identity.certificate_pem()).unwrap();
            let config = ClientConfig::builder(
                ClientPolicy::public().tls13_only(),
                Trust::roots(roots).unwrap(),
            )
            .server_name("localhost")
            .alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
            .build()
            .unwrap();
            let client = Connection::client(&config).unwrap();
            let mut stream = TlsStream::new(Peer::connect(addr, TIME), client).unwrap();
            let chosen = stream.connection().alpn_selected().map(<[u8]>::to_vec);
            assert_eq!(chosen.as_deref(), Some(&b"http/1.1"[..]));
            stream
                .write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
                .unwrap();
            let mut answer = String::new();
            stream.read_to_string(&mut answer).unwrap();
            answer
        });
        let answer = answer.await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        stop.send(()).unwrap();
        serving.await.unwrap().unwrap();
    });
}

/// A client that shares no code with this server.
#[test]
fn node_speaks_with_both_servers() {
    let Some(node) = straumr_test_support::test_peer("node") else {
        return;
    };
    const SCRIPT: &str = r#"
const http2 = require('http2');
const [url, ca] = process.argv.slice(1);
const client = http2.connect(url, ca ? { ca: require('fs').readFileSync(ca) } : {});
client.on('error', fail);
function fail(e) { console.error(e); process.exit(1); }
const ask = (head, parts) => new Promise((ok, bad) => {
  const r = client.request(head, { endStream: !parts });
  let status, trailers, body = '';
  r.setEncoding('latin1');
  r.on('response', h => status = h[':status']);
  r.on('trailers', h => trailers = h['grpc-status']);
  r.on('data', d => { body += d; if (parts && parts.length) r.write(parts.shift()); else if (parts) { r.end(); parts = null; } });
  r.on('end', () => ok([status, trailers, parts === undefined ? body.length : body]));
  r.on('error', bad);
  if (parts) r.write(parts.shift());
});
setTimeout(() => fail('too slow'), 8000).unref();
(async () => {
  const all = [ask({ ':path': '/large' }), ask({ ':path': '/lost' })];
  for (let i = 0; i < 20; i++) all.push(ask({ ':path': '/' }));
  all.push(ask({ ':path': '/echo', ':method': 'POST' }, ['one', 'two', 'three'].map(s => s.repeat(1000))));
  process.stdout.write(JSON.stringify(await Promise.all(all)));
  client.close();
})().catch(fail);"#;
    for at in [
        (Kind::Threads, false),
        (Kind::Threads, true),
        (Kind::Tokio, false),
        (Kind::Tokio, true),
    ] {
        let server = start(at, app());
        let scratch = straumr_test_support::Scratch::new("server-http2");
        let mut args = vec!["-e".to_owned(), SCRIPT.to_owned()];
        if let Some(identity) = &server.identity {
            let path = scratch.path().join("ca.pem");
            std::fs::write(&path, identity.certificate_pem()).unwrap();
            args.push(format!("https://localhost:{}", server.addr.port()));
            args.push(path.to_str().unwrap().to_owned());
        } else {
            args.push(format!("http://{}", server.addr));
        }
        let out = node.command().args(args).output().unwrap();
        assert!(out.status.success(), "{at:?} {out:?}");
        // Node names the port as well, which has as many digits.
        let host = server.addr.to_string().len();
        let gets = format!("[200,null,{host}],").repeat(20);
        let echo = ["one", "two", "three"].map(|s| s.repeat(1000)).concat();
        let want = format!("[[200,null,{LARGE}],[404,null,0],{gets}[200,\"0\",\"{echo}\"]]");

        assert_eq!(String::from_utf8(out.stdout).unwrap(), want, "{at:?}");
        let events = server.finish();
        assert!(events.is_empty(), "{at:?} {events:?}");
    }
}

/// With both windows exhausted no reply can progress. A stream timeout
/// applies only while the connection still has room.
#[test]
fn a_shared_window_stall_belongs_to_the_connection() {
    everywhere(|at| {
        let server = start_with(at, app(), |setup| {
            setup.config.transport.write_timeout = MOMENT;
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

#[test]
fn a_writer_panic_before_the_head_ends_only_its_stream() {
    everywhere(|at| {
        let mut app = app();
        app.route(Method::GET, "/writer", BodyLimit(0), |_| async {
            Reply::writer(ok(), Some(0), |_| panic!("empty writer"))
        });
        let server = start(at, app);
        let mut client = server.client();
        let stream = client.get("/writer");
        let got = client.wait(stream);
        assert_eq!(got.status, 0);
        assert!(matches!(
            got.reset,
            Some(ResetCause::Peer(ErrorCode::INTERNAL_ERROR))
        ));
        assert!(matches!(
            server.event(),
            ListenerEvent::Panicked {
                phase: Phase::Response,
                ..
            }
        ));
        let next = client.get("/");
        assert_eq!(client.wait(next).status, 200);
        drop(client);
        server.finish();
    });
}

/// One request as either version of HTTP sends it. What frames a body of
/// unknown length in HTTP/1.1 goes into the head there.
struct Ask {
    method: Method,
    path: String,
    fields: Vec<(&'static str, String)>,
    /// One cookie in each, which HTTP/2 sends apart (RFC 9113 section 8.2.3).
    crumbs: Vec<&'static str>,
    /// There is a body of undeclared length, and these are behind it.
    trailers: Option<Vec<(&'static str, &'static str)>>,
}
impl Ask {
    fn get(path: String, fields: Vec<(&'static str, String)>) -> Self {
        Self {
            method: Method::GET,
            path,
            fields,
            crumbs: Vec::new(),
            trailers: None,
        }
    }
    /// The request line and the field lines, each with its end.
    fn lines(&self) -> Vec<String> {
        let mut lines = vec![
            format!("{} {} HTTP/1.1\r\n", self.method, self.path),
            "host: localhost\r\n".to_owned(),
        ];
        let fields = self.fields.iter();
        lines.extend(fields.map(|(name, value)| format!("{name}: {value}\r\n")));
        if !self.crumbs.is_empty() {
            lines.push(format!("cookie: {}\r\n", self.crumbs.join("; ")));
        }
        if self.trailers.is_some() {
            lines.push("transfer-encoding: chunked\r\n".to_owned());
        }
        lines
    }
    fn over_http1(&self, server: &Running) -> u16 {
        let mut io = server.stream(&[b"http/1.1"]);
        let mut wire = self.lines().concat() + "\r\n";
        if let Some(trailers) = &self.trailers {
            wire += "1\r\nx\r\n0\r\n";
            for (name, value) in trailers {
                wire += &format!("{name}: {value}\r\n");
            }
            wire += "\r\n";
        }
        // It can be refused before all of it is out.
        let _sent = io.write_all(wire.as_bytes());
        let mut answer = [0; 12];
        io.read_exact(&mut answer).unwrap();
        std::str::from_utf8(&answer[9..]).unwrap().parse().unwrap()
    }
    /// Zero is a stream that was reset.
    fn over_http2(&self, client: &mut Client) -> u16 {
        let fields = self.fields.iter().map(|(name, value)| (*name, &value[..]));
        let crumbs = self.crumbs.iter().map(|crumb| ("cookie", *crumb));
        let fields: Vec<_> = fields.chain(crumbs).collect();
        let method = self.method.clone();
        let stream = client.ask(method, &self.path, &fields, self.trailers.is_none());
        if let Some(trailers) = &self.trailers {
            client.send(stream, b"x", false);
            let trailers = trailers
                .iter()
                .map(|(name, value)| HeaderField::new(name.as_bytes(), value.as_bytes()));
            let trailers: Vec<_> = trailers.collect();
            // The server may have refused the head by then.
            let _sent = client.conn.send_trailers(stream, &trailers);
            client.flush().unwrap();
        }
        client.wait(stream).status
    }
}

/// The client chooses the version, so it must not choose the limits with it.
#[test]
fn both_versions_hold_a_request_to_the_same_limits() {
    use straumr_http_core::Limits;
    let usual = || Ask {
        crumbs: vec!["a=1", "b=2", "c=3"],
        ..Ask::get(
            format!("/?q={}", "x".repeat(40)),
            vec![("one", "1".to_owned()), ("long", "y".repeat(90))],
        )
    };
    let upload = |trailers| Ask {
        method: Method::POST,
        path: "/collect".to_owned(),
        trailers: Some(trailers),
        ..usual()
    };
    let many = |n| Ask::get("/".to_owned(), vec![("a", "1".to_owned()); n]);
    let mut cases = Vec::new();
    for ask in [usual, || Ask {
        method: Method::POST,
        path: "/collect".to_owned(),
        trailers: Some(Vec::new()),
        crumbs: vec!["a=1", "b=2", "c=3"],
        fields: vec![("one", "1".to_owned()), ("long", "y".repeat(90))],
    }] {
        let lines = ask().lines();
        let line = lines[0].len();
        let section = lines[1..].concat().len() + 2;
        let longest = lines[1..].iter().map(String::len).max().unwrap();
        type Set = fn(Limits, usize) -> Limits;
        let exact: [(Set, usize, u16); 5] = [
            (|l, n| l.try_with_max_start_line(n).unwrap(), line, 414),
            (|l, n| l.try_with_max_header_bytes(n).unwrap(), section, 431),
            (
                |l, n| l.try_with_max_headers(n).unwrap(),
                lines.len() - 1,
                431,
            ),
            (|l, n| l.try_with_max_field_line(n).unwrap(), longest, 431),
            (
                |l, n| l.try_with_max_head_bytes(n).unwrap(),
                line + section,
                431,
            ),
        ];
        for (set, n, refusal) in exact {
            cases.push((set(Limits::new(), n), ask(), 200));
            cases.push((set(Limits::new(), n - 1), ask(), refusal));
        }
    }
    let default = Limits::new();
    let wide = "w".repeat(7900);
    cases.extend([
        (default, many(99), 200),
        (default, many(100), 431),
        (
            default,
            Ask::get("/".to_owned(), vec![("a", "y".repeat(9000))]),
            431,
        ),
        // All that the defaults allow, at once.
        (
            default,
            Ask::get(
                format!("/?{wide}"),
                vec![("a", wide.clone()), ("b", wide.clone())],
            ),
            200,
        ),
        (
            default,
            Ask::get(format!("/?{}", "q".repeat(9000)), vec![]),
            414,
        ),
        (
            default,
            Ask::get(format!("/?{}", "q".repeat(40_000)), vec![]),
            414,
        ),
        (
            default,
            Ask::get(
                format!("/?{}", "q".repeat(9000)),
                vec![("a", "y".repeat(40_000))],
            ),
            414,
        ),
        (
            default,
            Ask::get("/".to_owned(), vec![("a", "y".repeat(40_000))]),
            431,
        ),
        (
            default.try_with_max_trailer_fields(1).unwrap(),
            upload(vec![("a", "1")]),
            200,
        ),
    ]);
    // Behind a body there is no answer of the server's own in HTTP/2.
    let trailers = [
        default.try_with_max_trailer_fields(1).unwrap(),
        default.try_with_max_trailer_bytes(13).unwrap(),
    ];
    everywhere(|at| {
        for (limits, ask, want) in &cases {
            let server = start_with(at, app(), |setup| {
                setup.config.exchange.limits = limits.with_max_body(BodyLimit(1 << 24));
            });
            let mut client = server.client();
            let got = (ask.over_http1(&server), ask.over_http2(&mut client));
            assert_eq!(got, (*want, *want), "{limits:?} {}", ask.lines()[0].len());
            drop(client);
            server.finish();
        }
        for limits in trailers {
            let server = start_with(at, app(), |setup| {
                setup.config.exchange.limits = limits;
            });
            let ask = upload(vec![("a", "1"), ("b", "2")]);
            let mut client = server.client();
            let got = (ask.over_http1(&server), ask.over_http2(&mut client));
            assert!(got.0 != 200 && got.1 != 200, "{limits:?} {got:?}");
            drop(client);
            server.finish();
        }
    });
}

/// The refusals of a head are the same answers in both versions, with what the app
/// puts on every answer, and the connection goes on in HTTP/2.
#[test]
fn both_versions_refuse_a_head_with_the_same_answer() {
    const WALL: u64 = 784_111_777;
    const LIST: &str = "field section exceeds the configured limit";
    let big = |n| vec![("x-big", "y".repeat(n))];
    let heads = [
        (
            (431, "a field line exceeds the configured limit"),
            big(9000),
            "/".to_owned(),
        ),
        // Over the list limit of HTTP/2, which keeps nothing of the line.
        ((431, LIST), big(40_000), "/".to_owned()),
        (
            (414, "start line exceeds the configured limit"),
            vec![],
            format!("/?{}", "q".repeat(9000)),
        ),
        (
            (413, "body exceeds the configured limit"),
            vec![("content-length", "1001".to_owned())],
            "/".to_owned(),
        ),
    ];
    everywhere(|at| {
        for permissive in [false, true] {
            for errors in [HeadErrors::Detailed, HeadErrors::Empty] {
                let mut app = app();
                if permissive {
                    app.permissive_cors();
                }
                let server = start_with(at, app, |setup| {
                    let exchange = &mut setup.config.exchange;
                    exchange.head_errors = errors;
                    exchange.limits = exchange.limits.with_max_body(BodyLimit(1000));
                    setup.config.transport.clocks.wall =
                        HandClock::dated(Duration::from_secs(WALL));
                });
                let mut client = server.client();
                let mut refused = 0;
                for ((status, message), fields, path) in &heads {
                    let status = *status;
                    let ask = Ask::get(path.clone(), fields.clone());
                    let mut io = server.stream(&[b"http/1.1"]);
                    // It can be refused before all of it is out.
                    let _sent = io.write_all((ask.lines().concat() + "\r\n").as_bytes());
                    refused += 1;
                    let mut wire = Vec::new();
                    // It closes with something unread, which can end in a reset.
                    let _end = io.read_to_end(&mut wire);
                    let wire = String::from_utf8(wire).unwrap();
                    let (head, body) = wire.split_once("\r\n\r\n").unwrap();
                    let detail = match errors {
                        HeadErrors::Detailed => *message,
                        HeadErrors::Empty => "",
                    };
                    if *message != LIST {
                        assert_eq!(body, detail);
                    }
                    let mut lines = head.split("\r\n");
                    let line = lines.next().unwrap();
                    assert!(line.starts_with(&format!("HTTP/1.1 {status} ")), "{line}");
                    let mut first: Fields = lines
                        .map(|line| line.split_once(": ").unwrap())
                        .map(|(name, value)| (name.to_ascii_lowercase(), value.to_owned()))
                        // Of the connection, which only HTTP/1.1 has to end.
                        .filter(|(name, _)| name != "connection")
                        .collect();
                    let length = first.iter_mut().find(|(name, _)| name == "content-length");
                    if *message == LIST {
                        length.unwrap().1 = detail.len().to_string();
                    }
                    first.sort();

                    let asked: Vec<_> = fields.iter().map(|(n, v)| (*n, &v[..])).collect();
                    for (method, end) in [
                        (Method::GET, true),
                        (Method::POST, false),
                        (Method::HEAD, true),
                    ] {
                        // A declared body that does not come is another fault.
                        if status == 413 && end {
                            continue;
                        }
                        refused += 1;
                        let bare = method == Method::HEAD;
                        let stream = client.ask(method, path, &asked, end);
                        client.wait(stream);
                        if !end {
                            client.until(|client| client.on(stream).reset.is_some());
                        }
                        let got = client.on(stream);
                        assert_eq!(got.status, status);
                        let reset =
                            matches!(got.reset, Some(ResetCause::Peer(ErrorCode::NO_ERROR)));
                        assert_eq!((reset, got.reset.is_some()), (!end, !end));
                        let mut second = got.fields.clone();
                        second.retain(|(name, _)| name != ":status");
                        second.sort();
                        if bare && errors == HeadErrors::Empty {
                            // To HEAD that would say it of GET.
                            first.retain(|(name, _)| name != "content-length");
                        }
                        assert_eq!(second, first);
                        let want = if bare { "" } else { detail };
                        assert_eq!(got.body, want.as_bytes());
                        let get = |name| field(&got.fields, name);
                        assert_eq!(get("date"), Some("Sun, 06 Nov 1994 08:49:37 GMT"));
                        let open = permissive.then_some("*");
                        assert_eq!(get("access-control-allow-origin"), open);
                        assert_eq!(get("access-control-expose-headers"), open);
                        assert_eq!(get("vary"), permissive.then_some("Origin"));
                    }
                    let next = client.get("/");
                    assert_eq!(client.wait(next).status, 200);
                }
                // Dropped while the server still reads, it would be one more failure:
                // a client that went without close_notify.
                (server.stop)();
                client.dismissed();
                let events = server.finish();
                let told = failures(&events);
                assert!(
                    told.iter().all(|(phase, _)| *phase == Phase::Head),
                    "{events:?}"
                );
                assert_eq!((told.len(), events.len()), (refused, refused));
            }
        }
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
        let limit = Concurrency::with_queue(1, WAITING, Duration::MAX);
        let (entered, seen) = mpsc::channel();
        let mut app = app();
        app.sync_route(
            Method::POST,
            "/one",
            BodyLimit(1 << 20),
            &limit,
            move |req| {
                entered.send(()).unwrap();
                match req.body.blocking().collect(BodyLimit(1 << 20)) {
                    Ok(body) => Reply::from(ok().body(body.len().to_string().into_bytes())),
                    Err(error) => error.into(),
                }
            },
        );
        let server = start(at, app);
        let mut client = server.client();
        let first = client.post("/one");
        seen.recv_timeout(TIME).unwrap();
        // The windows of the server are known by then.
        let get = client.get("/");
        client.wait(get);
        let waiting: Vec<_> = (0..WAITING).map(|_| client.post("/one")).collect();
        let body = vec![1; UPLOAD];
        let mut sent = BTreeMap::new();
        for stream in &waiting {
            let n = client.conn.send_data(*stream, &body, false).unwrap();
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
                    *at += client.conn.send_data(*stream, rest, true).unwrap();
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
        (server.stop)();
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
        let limit = Concurrency::with_queue(1, ROOM - 1, Duration::MAX);
        let mut app = app();
        app.collected_route(Method::POST, "/", BodyLimit(1 << 20), &limit, |_, body| {
            ok().body(body.len().to_string().into_bytes())
        });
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
            assert!(start.elapsed() < TIME, "its room is not given back");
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

/// A reply that has begun does not end what is read of the request, so whoever counts
/// goes by the body and not by the reply. The path is that of the route.
#[test]
fn a_watcher_sees_an_upload_that_goes_on_beside_its_reply() {
    struct Count(Vec<u8>, bool, mpsc::Sender<(Vec<u8>, bool)>);
    impl straumr_server::web::BodyWatch for Count {
        fn push(&mut self, data: &[u8]) {
            self.0.extend_from_slice(data);
        }
        fn finish(&mut self) {
            self.1 = true;
        }
    }
    impl Drop for Count {
        fn drop(&mut self) {
            let _told = self.2.send((std::mem::take(&mut self.0), self.1));
        }
    }
    everywhere(|at| {
        let (tx, seen) = mpsc::channel();
        let mut app = app();
        app.rewrite_path(|path| path.trim_end_matches('/').into());
        app.layer(move |mut req, next| {
            assert_ne!(req.head.view().path(), "/echo/");
            req.body.watch(Count(Vec::new(), false, tx.clone()));
            next.run(req)
        });
        let server = start(at, app);
        let mut client = server.client();
        let call = client.post("/echo/?q=/");
        client.send(call, b"one", false);
        client.until(|client| client.on(call).body == b"one");
        assert!(
            seen.try_recv().is_err(),
            "the reply is under way, and so is the body"
        );
        client.send(call, b"two", true);
        assert_eq!(client.wait(call).body, b"onetwo");
        assert_eq!(seen.recv_timeout(TIME).unwrap(), (b"onetwo".to_vec(), true));
        // One that breaks off has not finished.
        let call = client.post("/echo");
        client.send(call, b"one", false);
        client.until(|client| client.on(call).body == b"one");
        client.conn.reset(call, ErrorCode::CANCEL);
        client.flush().unwrap();
        assert_eq!(seen.recv_timeout(TIME).unwrap(), (b"one".to_vec(), false));
        // A request without content has all of it.
        let call = client.get("/");
        assert_eq!(client.wait(call).status, 200);
        assert_eq!(seen.recv_timeout(TIME).unwrap(), (Vec::new(), true));
        drop(client);
        drop(server.finish());
    });
}
