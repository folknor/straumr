//! HTTP/2 on both servers of an `App`, over TLS and with prior knowledge. The
//! client is the engine of straumr-http-core with a blocking socket.
#![cfg(all(feature = "web", feature = "tls", feature = "tokio"))]
use crate::bind::Loopback as _;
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
use straumr_http_core::Scheme;
use straumr_http_core::{
    Authority, HeaderField, OriginForm,
    h2::{
        ErrorCode,
        conn::{self, ClientConn, Event, RequestMarks, RequestParts, ResetCause},
        frame::StreamId,
        hpack::CompleteSection,
    },
};
use straumr_server::{
    Admission, BodyError, BodyLimit, Cancelled, FailureCause, FinalStatus, HeadErrors, Http2Error,
    ListenerEvent, Method, Phase, Response, ServerStats, UploadLimit,
    tls::{Acceptor, Identity},
    web::{
        App, Body, BodyFilter, Config, Http2, OnDisconnect, Refusal, Reply, Trailers, blocking,
        runtime,
    },
};
use straumr_test_host::{AskedClock, Peer};
use straumr_test_support::{HandClock, eventually, patience};
use straumr_tls::{
    TlsStream,
    tls::{ClientPolicy, Connection},
};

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
    support::everywhere(all, test);
}

use crate::support;
use support::{AnyStop, BEYOND, Running, Stream, until_over};

mod cancellation;
mod flow_control;
mod limits;
mod shutdown;
mod workers;

struct Served {
    addr: SocketAddr,
    identity: Option<Identity>,
    events: Mutex<mpsc::Receiver<ListenerEvent>>,
    running: Running<AnyStop>,
    stats: ServerStats,
}

struct Setup {
    config: Config,
    admission: Admission,
    expect_expiry: bool,
    send_buffer: Option<usize>,
}

impl Setup {
    /// One connection has work until the drain expires. These cases use the
    /// system clock, including when AskedClock counts the reads.
    fn expire_after(&mut self, timeout: Duration) {
        self.admission.drain_timeout = straumr_base::time::Timeout::After(timeout);
        self.expect_expiry = true;
    }
}

fn start(at: At, app: App) -> Served {
    start_with(at, app, |_| {})
}
fn start_with((kind, tls): At, app: App, set: impl Fn(&mut Setup)) -> Served {
    let identity = tls.then(|| Identity::self_signed_loopback(&["localhost"]).unwrap());
    let acceptor = identity.clone().map(|id| Acceptor::new(id).unwrap());
    let (listener, addr) = support::loopback();
    let (tx, events) = mpsc::sync_channel(256);
    let mut config = Config::default();
    config.http2.as_mut().unwrap().prior_knowledge = true;
    config.on_disconnect = OnDisconnect::EndRequest;
    let mut setup = Setup {
        config,
        admission: Admission::default(),
        expect_expiry: false,
        send_buffer: None,
    };
    set(&mut setup);
    let Setup {
        config,
        admission,
        expect_expiry,
        send_buffer,
    } = setup;
    if let Some(size) = send_buffer {
        // Accepted sockets inherit this on both drivers.
        #[expect(clippy::disallowed_methods, reason = "there is no peer yet")]
        socket2::SockRef::from(&listener)
            .set_send_buffer_size(size)
            .unwrap();
    }
    let stats;
    let running = match kind {
        Kind::Threads => {
            let server = blocking::Server::new(app);
            let mut server = match acceptor {
                Some(acceptor) => server.tls(listener, acceptor),
                None => server.tcp(listener),
            }
            .with_events(tx);
            (server.admission, server.config) = (admission, config);
            let stop = server.shutdown_handle();
            stats = stop.stats();
            let stopped = Arc::new(OnceLock::<Instant>::new());
            let first = Arc::clone(&stopped);
            let serve = move || {
                let timeout = server.admission.drain_timeout;
                let left = server.serve().unwrap().survivors();
                if expect_expiry {
                    // A worker can discover expiry and unregister before the
                    // listener counts. In either order it owes the full wait.
                    let waited = first.get().expect("returned before shutdown").elapsed();
                    assert!(
                        waited >= timeout.expect("finite test budget") && left <= 1,
                        "waited {waited:?} of {timeout:?}, {left} left"
                    );
                    return 0;
                }
                left
            };
            let stop: AnyStop = Box::new(move || {
                stopped.get_or_init(Instant::now);
                stop.shutdown();
            });
            Running::on_thread(addr, stop, serve)
        }
        Kind::Tokio => {
            let mut server = runtime::Server::new(app).with_events(tx);
            (server.admission, server.config) = (admission, config);
            stats = server.stats();
            Running::on_runtime(addr, |stopped| async move {
                let listener = support::on_tokio(listener);
                match acceptor {
                    Some(acceptor) => server.tls(listener, acceptor, stopped).await,
                    None => server.tcp(listener, stopped).await,
                }
            })
            .any()
        }
    };
    Served {
        addr,
        identity,
        events: Mutex::new(events),
        running,
        stats,
    }
}

impl Served {
    fn stop(&self) {
        self.running.stop();
    }
    fn stream(&self, alpn: &[&[u8]]) -> Box<dyn Stream> {
        self.stream_on(Peer::loopback(self.addr), alpn)
    }
    fn stream_on(&self, socket: Peer, alpn: &[&[u8]]) -> Box<dyn Stream> {
        let Some(identity) = &self.identity else {
            return Box::new(socket);
        };
        let config = support::trusting(ClientPolicy::public().tls13_only(), identity)
            .alpn(alpn.iter().map(|name| name.to_vec()).collect())
            .build()
            .unwrap();
        let client = Connection::client(&config).unwrap();
        let stream = TlsStream::new(socket, client).unwrap();
        assert_eq!(stream.connection().alpn_selected(), alpn.first().copied());
        Box::new(stream)
    }
    fn client(&self) -> Client {
        self.client_with(conn::ClientConfig::default().auto_release(true))
    }
    fn client_with(&self, config: conn::ClientConfig) -> Client {
        self.client_on(self.stream(&[b"h2", b"http/1.1"]), config)
    }
    fn client_on(&self, stream: Box<dyn Stream>, config: conn::ClientConfig) -> Client {
        let mut client = Client::new(stream, config);
        if self.identity.is_some() {
            client.scheme = Scheme::Https;
        }
        client
    }
    fn event(&self) -> ListenerEvent {
        let events = self.events.lock().unwrap();
        support::next(&events)
    }
    /// Waits for the end of the only connection, which has been there. A stop before that can
    /// hide what it would have told.
    fn emptied(&self) {
        support::until_open(&self.stats, 0, 0);
    }
    /// Stop, and return what the server has reported.
    fn finish(self) -> Vec<ListenerEvent> {
        self.running.finish();
        support::without_the_end(self.events.into_inner().unwrap())
    }
}

type Fields = Vec<(String, String)>;
fn list(fields: CompleteSection<'_>) -> Fields {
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
    scheme: Scheme,
    io: Box<dyn Stream>,
    conn: ClientConn,
    got: BTreeMap<u32, Got>,
    goaway: Option<ErrorCode>,
    eof: bool,
}
impl Client {
    fn new(io: Box<dyn Stream>, config: conn::ClientConfig) -> Self {
        Self {
            scheme: Scheme::Http,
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
            target: conn::RequestTarget::origin(
                method,
                self.scheme,
                Authority::parse("localhost").unwrap(),
                OriginForm::parse(path).unwrap(),
            )
            .unwrap(),
            fields: &fields,
            marks: RequestMarks::default(),
        };
        let stream = self
            .conn
            .send_request(
                &parts,
                if end {
                    conn::AfterHeaders::End
                } else {
                    conn::AfterHeaders::More
                },
            )
            .unwrap();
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
    /// The bytes of a GET that is not sent yet, all but the last, that one, and its stream.
    fn head_without_end(&mut self, path: &str) -> (Vec<u8>, u8, StreamId) {
        let parts = RequestParts {
            target: conn::RequestTarget::origin(
                Method::GET,
                self.scheme,
                Authority::parse("localhost").unwrap(),
                OriginForm::parse(path).unwrap(),
            )
            .unwrap(),
            fields: &[],
            marks: RequestMarks::default(),
        };
        let stream = self
            .conn
            .send_request(&parts, conn::AfterHeaders::End)
            .unwrap();
        self.got.insert(stream.value(), Got::default());
        let mut head = self.conn.output().to_vec();
        self.conn.consume_output(head.len()).unwrap();
        let last = head.pop().unwrap();
        (head, last, stream)
    }
    fn flush(&mut self) -> io::Result<()> {
        while !self.conn.output().is_empty() {
            let n = self.io.write(self.conn.output())?;
            self.conn.consume_output(n)?;
        }
        self.io.flush()
    }
    /// Send all of it, and take whatever comes meanwhile.
    fn send(&mut self, stream: StreamId, mut data: &[u8], end: bool) {
        loop {
            let n = self
                .conn
                .send_data(
                    stream,
                    if end {
                        conn::DataOffer::End(data)
                    } else {
                        conn::DataOffer::More(data)
                    },
                )
                .map(conn::SendProgress::accepted)
                .unwrap();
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
                        ..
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
                    Event::Reset { stream, outcome } => {
                        let cause = outcome.cause();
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
    /// Reads until the server asks for an answer, which it does not get yet: that it wants to
    /// know what has arrived shows that it has heard the goodbye.
    fn probed(&mut self) {
        self.flush().unwrap();
        while self.conn.output().is_empty() {
            self.read_events().unwrap();
        }
    }
    /// The end of the connection, however it comes.
    fn over(&mut self) {
        while !self.eof {
            if let Err(error) = self.receive() {
                return support::is_over(&error);
            }
        }
    }
    /// The same, which the server says before it leaves.
    fn dismissed(&mut self) {
        self.until(|client| client.eof);
        assert_eq!(self.goaway, Some(ErrorCode::NO_ERROR));
    }
}

fn slow_client(server: &Served, config: conn::ClientConfig) -> Client {
    let socket = Peer::connect_with_buffer(server.addr, 1 << 14, patience());
    let stream = server.stream_on(socket, &[b"h2", b"http/1.1"]);
    server.client_on(stream, config.auto_release(true))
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
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(|req| async move {
            let head = req.head();
            let host = head.host().unwrap().as_bytes().to_vec();
            ok().body(host)
        }),
    );
    app.routes.add(
        Method::POST,
        "/collect",
        BodyLimit(1 << 24),
        straumr_server::web::Handler::blocking(|req| {
            match req.body().blocking().collect(BodyLimit(1 << 24)) {
                Ok(body) => Reply::from(ok().body(body.len().to_string().into_bytes())),
                Err(error) => error.into(),
            }
        }),
    );
    app.routes.add(
        Method::POST,
        "/echo",
        BodyLimit(1 << 24),
        straumr_server::web::Handler::future(|req| async move {
            Reply::chunks(FinalStatus::OK, None, echo(req.body()))
                .trailers(async { Ok(Trailers::new().field("grpc-status", "0")) })
        }),
    );
    app.routes.add(
        Method::POST,
        "/refuse",
        BodyLimit(1 << 24),
        straumr_server::web::Handler::future(|_| async {
            Response::new(FinalStatus::FORBIDDEN).body(&b"no"[..])
        }),
    );
    app.routes.add(
        Method::GET,
        "/large",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| async { ok().body(vec![7; LARGE]) }),
    );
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

/// A proxy in front can have ended TLS or added it, so the two need not agree, and the app
/// sees both.
#[test]
fn the_scheme_reaches_the_app_beside_the_transport() {
    everywhere(|at| {
        let mut app = App::default();
        app.routes.add(
            Method::GET,
            "/",
            BodyLimit(0),
            straumr_server::web::Handler::future(|req| async move {
                let scheme = req.http2_scheme().unwrap().as_str();
                ok().body(format!("{scheme} {}", req.info().tls.is_some()).into_bytes())
            }),
        );
        let server = start(at, app);
        let mut client = server.client();
        for scheme in [Scheme::Http, Scheme::Https] {
            client.scheme = scheme;
            let get = client.get("/");
            let expected = format!("{} {}", scheme.as_str(), at.1);
            assert_eq!(client.wait(get).body, expected.as_bytes());
        }
        server.stop();
        client.dismissed();
        assert_eq!(failures(&server.finish()), []);
    });
}

#[test]
fn a_nested_deadline_uses_the_http2_driver_even_after_request_replacement() {
    everywhere(|at| {
        let mut inner = App::default();
        inner.request_timeout(straumr_base::time::Timeout::After(Duration::ZERO));
        let inner = Arc::new(inner);
        let mut outer = App::default();
        outer.routes.layer(|_, next| async move {
            let replacement = straumr_server::web::Request::build(Method::GET, "/")
                .header("host", "localhost")
                .body("")
                .unwrap();
            next.run(replacement).await
        });
        outer.routes.layer(move |req, _| {
            let inner = Arc::clone(&inner);
            async move { inner.call(req).await }
        });
        let server = start(at, outer);
        let mut client = server.client();
        let stream = client.get("/");
        let status = match at.0 {
            Kind::Threads => 500,
            Kind::Tokio => 503,
        };
        assert_eq!(client.wait(stream).status, status);
        server.stop();
        client.dismissed();
        server.finish();
    });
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
        server.stop();
        client.dismissed();
        let events = server.finish();
        assert!(events.is_empty(), "{events:?}");
    });
}

/// What gRPC asks of a server: both directions at once, each under its window,
/// and the status behind the last message, or in the place of all of them.
#[test]
fn a_call_streams_both_ways_and_ends_with_trailers() {
    everywhere(|at| {
        let mut app = app();
        app.routes.add(
            Method::POST,
            "/fail",
            BodyLimit(1 << 20),
            straumr_server::web::Handler::future(|_| async { ok().header("grpc-status", "12") }),
        );
        let server = start(at, app);
        let window = conn::ClientConfig::default()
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
    eventually(&format!("{n} of them"), || {
        count.load(Ordering::SeqCst) >= n
    });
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
    app.routes.add(
        Method::GET,
        "/forever",
        BodyLimit(0),
        straumr_server::web::Handler::future(move |_| {
            let guard = Guard(Arc::clone(&counts.1));
            counts.0.fetch_add(1, Ordering::SeqCst);
            async move {
                let _guard = guard;
                std::future::pending::<Response>().await
            }
        }),
    );
    (app, begun, dropped)
}

/// The time for a head is about new requests. The client cannot send anything else
/// before it has finished that one, and goes on with the others then.
#[test]
fn a_late_head_ends_no_other_request() {
    everywhere(|at| {
        let server = start_with(at, app(), |setup| {
            setup.config.exchange.head_timeouts.head = straumr_base::time::Timeout::After(MOMENT);
        });
        let mut client = server.client();
        let call = client.post("/collect");
        client.send(call, b"he", false);
        let (begun, last, late) = client.head_without_end("/");
        client.io.write_all(&begun).unwrap();
        client.io.flush().unwrap();
        let event = server.event();
        assert_eq!(failures(&[event]), [(Phase::Head, FailureCause::Timeout)]);

        client.io.write_all(&[last]).unwrap();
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
            let _sent = client
                .conn
                .send_data(post, conn::DataOffer::More(&[0; 60_000]))
                .map(conn::SendProgress::accepted);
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
        server.stop();
        client.dismissed();
        let events = server.finish();
        assert!(events.is_empty(), "{events:?}");
    });
}

#[test]
fn a_body_that_is_too_large_is_refused() {
    everywhere(|at| {
        let mut app = app();
        app.routes.add(
            Method::POST,
            "/small",
            BodyLimit(1000),
            straumr_server::web::Handler::future(|req| async move {
                match req.body().collect(BodyLimit(1000)).await {
                    Ok(_) => Reply::from(ok()),
                    Err(error) => error.into(),
                }
            }),
        );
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
                app.routes.add(
                    Method::GET,
                    path,
                    BodyLimit(0),
                    straumr_server::web::Handler::future(|_| async { ok().body(&b"content"[..]) }),
                );
                app.routes.add(
                    Method::HEAD,
                    path,
                    BodyLimit(0),
                    straumr_server::web::Handler::future(move |_| async move {
                        let head = if declared { ok().body(&b""[..]) } else { ok() };
                        let reply = Reply::from(head);
                        if filtered {
                            reply.filter_body(Same)
                        } else {
                            reply
                        }
                    }),
                );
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

#[test]
fn a_panic_ends_one_request_and_a_broken_reply_too() {
    everywhere(|at| {
        let mut app = app();
        app.routes.add(
            Method::GET,
            "/panic",
            BodyLimit(0),
            straumr_server::web::Handler::future(|_| async {
                if true {
                    panic!("on purpose");
                }
                ok()
            }),
        );
        app.routes.add(
            Method::GET,
            "/short",
            BodyLimit(0),
            straumr_server::web::Handler::future(|_| async {
                Reply::stream(FinalStatus::OK, Some(9), &b"part"[..])
            }),
        );
        app.routes.add(
            Method::GET,
            "/switch",
            BodyLimit(0),
            straumr_server::web::Handler::future(|_| async {
                Reply::upgrade(Response::switching_protocols("websocket"), ())
            }),
        );
        app.routes.add(
            Method::GET,
            "/trailers",
            BodyLimit(0),
            straumr_server::web::Handler::future(|_| async {
                Reply::from(ok().body(&b"x"[..]))
                    .trailers(async { Ok(Trailers::new().field("content-length", "9")) })
            }),
        );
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
        assert_eq!(
            error.get_ref().unwrap().downcast_ref(),
            Some(&straumr_server::HandoffRefused::Http2)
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
        app.routes.add(
            Method::GET,
            "/events",
            BodyLimit(0),
            straumr_server::web::Handler::future(|_| async {
                Reply::sse(futures_lite::io::AsyncReadExt::chain(
                    &b"data: 1\n\n"[..],
                    Never,
                ))
            }),
        );
        app.routes.add(
            Method::GET,
            "/silent",
            BodyLimit(0),
            straumr_server::web::Handler::future(|_| async {
                Reply::stream(FinalStatus::OK, None, Never)
            }),
        );
        let server = start_with(at, app, |setup| {
            setup.config.silence = straumr_base::time::Timeout::After(MOMENT * 2);
            setup.config.heartbeat = straumr_base::time::Timeout::After(
                straumr_server::NonZeroDuration::new(MOMENT / 4).unwrap(),
            );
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
        let server = start_with(at, app(), |setup| {
            setup.config.upload_timeout = straumr_base::time::Timeout::After(MOMENT);
        });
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
        app.routes.add(
            Method::GET,
            "/counted",
            BodyLimit(0),
            straumr_server::web::Handler::future(|_| async {
                Reply::stream(FinalStatus::OK, None, &b"abc"[..])
                    .trailers(async { Ok(Trailers::new().field("grpc-status", "0")) })
            }),
        );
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

/// A hook that shakes hands itself speaks what came of it, and no more than its server does.
#[test]
fn a_hook_offers_what_its_server_speaks() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum By {
        Opening,
        /// With a stack of its own, which tells the server what the client has chosen.
        Itself,
    }
    let prior = Http2::default().with_prior_knowledge(true);
    let settings = [Some(Http2::default()), Some(prior), None];
    let all = [By::Opening, By::Itself].map(|by| settings.map(|http2| (by, http2)));
    for (by, http2) in all.into_iter().flatten() {
        let on = http2.is_some();
        let identity = Identity::self_signed_loopback(&["localhost"]).unwrap();
        let acceptor = Acceptor::new(identity.clone()).unwrap();
        let mut app = App::default();
        app.routes.add(
            Method::GET,
            "/",
            BodyLimit(0),
            straumr_server::web::Handler::future(|req| async move {
                let known = req.info().tls.as_ref().map(|tls| tls.alpn);
                Response::text(FinalStatus::OK, &format!("{known:?}"))
            }),
        );
        let mut server = runtime::Server::new(app);
        // Prior knowledge is not for TLS, whoever has made it.
        server.config.http2 = http2;
        let (listener, addr) = support::loopback();
        let running = Running::on_runtime(addr, move |stopped| async move {
            let accept = move |socket, opening: runtime::Opening| {
                let acceptor = acceptor.clone();
                async move {
                    if by == By::Opening {
                        return opening.accept_tls(&acceptor, socket).await;
                    }
                    let names = opening.offer().iter().map(|p| p.alpn().to_vec());
                    let now = acceptor.snapshot();
                    let own = now.config().with_alpn(names.collect()).unwrap();
                    let stream = TlsStream::new_async(socket, Connection::server(&own)).await?;
                    let chosen = stream.connection().alpn_selected().map(<[u8]>::to_vec);
                    opening.foreign_tls(stream, chosen.as_deref())
                }
            };
            let listener = support::on_tokio(listener);
            server.tcp_with(listener, stopped, accept).await
        });
        let connect = |alpn: &[&[u8]]| {
            let config = support::trusting(ClientPolicy::public().tls13_only(), &identity)
                .alpn(alpn.iter().map(|name| name.to_vec()).collect())
                .build()
                .unwrap();
            let client = Connection::client(&config).unwrap();
            TlsStream::new(Peer::loopback(addr), client).unwrap()
        };
        let stream = connect(&[b"h2", b"http/1.1"]);
        let chosen = stream.connection().alpn_selected().map(<[u8]>::to_vec);
        let expected: &[u8] = if on { b"h2" } else { b"http/1.1" };
        assert_eq!(chosen.as_deref(), Some(expected), "{by:?}");
        let known = |protocol: &str| match by {
            By::Opening if protocol.is_empty() => "Some(None)".to_owned(),
            By::Opening => format!("Some(Some({protocol}))"),
            By::Itself => "None".to_owned(),
        };
        if on {
            let config = conn::ClientConfig::default().auto_release(true);
            let mut client = Client::new(Box::new(stream), config);
            client.scheme = Scheme::Https;
            let get = client.get("/");
            let got = client.wait(get);
            assert_eq!(got.status, 200);
            assert_eq!(got.body, known("Http2").as_bytes());
        } else {
            drop(stream);
        }
        // One that has settled on HTTP/1.1 is held to that, and so is one that asked for nothing.
        let offers: [(&[&[u8]], &str); 2] = [(&[b"http/1.1"], "Http1"), (&[], "")];
        for ((offer, named), (input, status)) in offers.into_iter().flat_map(|offer| {
            [
                (
                    &b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"[..],
                    "HTTP/1.1 200",
                ),
                (straumr_http_core::H2_PREFACE, "HTTP/1.1 505"),
            ]
            .map(|case| (offer, case))
        }) {
            let mut stream = connect(offer);
            stream.write_all(input).unwrap();
            let mut answer = String::new();
            stream.read_to_string(&mut answer).unwrap();
            assert!(answer.starts_with(status), "{by:?} {on}: {answer}");
            if status.ends_with("200") {
                assert!(answer.ends_with(&known(named)), "{answer}");
            }
        }
        running.finish();
    }
}

/// Each would have the security and the limits of the other, and whoever looks at the peer of a
/// request would find somebody else's certificate beside it.
#[test]
fn a_hook_cannot_swap_two_connections() {
    use straumr_server::web::{
        OpeningError,
        runtime::{Opened, Opening, serve_connection},
    };
    use tokio::net::TcpStream;
    for own in [false, true] {
        let (tx, events) = mpsc::sync_channel(16);
        let server = runtime::Server::new(app()).with_events(tx);
        let (listener, addr) = support::loopback();
        let kept = Arc::<Mutex<Option<Opened<TcpStream>>>>::default();
        let of_hook = Arc::clone(&kept);
        let running = Running::on_runtime(addr, move |stopped| async move {
            let accept = move |socket, opening: Opening| {
                let kept = Arc::clone(&of_hook);
                async move {
                    if own {
                        return Ok(Opening::new(Config::default()).cleartext(socket));
                    }
                    let opened = opening.cleartext(socket);
                    let before = kept.lock().unwrap().replace(opened);
                    before.ok_or_else(|| io::ErrorKind::Other.into())
                }
            };
            let listener = support::on_tokio(listener);
            server.tcp_with(listener, stopped, accept).await
        });
        let failed = || {
            let ListenerEvent::Failure {
                phase,
                cause,
                error,
                ..
            } = support::next(&events)
            else {
                panic!("it was served");
            };
            assert_eq!(
                (phase, cause),
                (Phase::Handshake, FailureCause::Application)
            );
            error
        };
        // Whose stream the refused opening had. The first of two is kept by the hook, which gives it for
        // the other.
        let mut refused = Peer::loopback(addr);
        let _second = (!own).then(|| {
            assert!(failed().get_ref().is_none(), "it has nobody to swap with");
            Peer::loopback(addr)
        });
        let error = failed();
        assert_eq!(
            error.get_ref().and_then(|e| e.downcast_ref()),
            Some(&OpeningError::Elsewhere)
        );
        match refused.read(&mut [0; 1]) {
            Ok(0) => {}
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
            other => panic!("it is still open: {other:?}"),
        }
        running.finish();
        // Nor can whoever drives a stream of its own have that of a listener.
        let Some(opened) = kept.lock().unwrap().take() else {
            assert!(own);
            continue;
        };
        let ended = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(serve_connection(
                opened,
                &app(),
                Default::default(),
                Default::default(),
            ))
            .err()
            .unwrap();
        assert_eq!(ended.phase, Phase::Setup);
        assert_eq!(
            ended.error.get_ref().and_then(|e| e.downcast_ref()),
            Some(&OpeningError::Elsewhere)
        );
    }
}

/// A client that shares no code with this server.
#[test]
fn node_speaks_with_both_servers() {
    let Some(node) = straumr_test_support::test_peer(straumr_test_support::HostTool::Node) else {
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

#[test]
fn a_writer_panic_before_the_head_ends_only_its_stream() {
    everywhere(|at| {
        let mut app = app();
        app.routes.add(
            Method::GET,
            "/writer",
            BodyLimit(0),
            straumr_server::web::Handler::future(|_| async {
                Reply::writer(FinalStatus::OK, Some(0), |_| panic!("empty writer"))
            }),
        );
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
        app.routes.layer(move |mut req, next| {
            assert_ne!(req.head().path(), "/echo/");
            req.watch(Count(Vec::new(), false, tx.clone()));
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
        assert_eq!(
            seen.recv_timeout(patience()).unwrap(),
            (b"onetwo".to_vec(), true)
        );
        // One that breaks off has not finished.
        let call = client.post("/echo");
        client.send(call, b"one", false);
        client.until(|client| client.on(call).body == b"one");
        client.conn.reset(call, ErrorCode::CANCEL);
        client.flush().unwrap();
        assert_eq!(
            seen.recv_timeout(patience()).unwrap(),
            (b"one".to_vec(), false)
        );
        // A request without content has all of it.
        let call = client.get("/");
        assert_eq!(client.wait(call).status, 200);
        assert_eq!(seen.recv_timeout(patience()).unwrap(), (Vec::new(), true));
        drop(client);
        drop(server.finish());
    });
}
