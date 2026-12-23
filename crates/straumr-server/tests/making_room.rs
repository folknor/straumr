//! Who has to go when the server is full and somebody waits: the same on every
//! listener, with TLS and without.
#![cfg(all(feature = "web", feature = "tls", feature = "tokio"))]
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use straumr_server::{
    Admission, BodyError, BodyLimit, FinalStatus, ListenerEvent, Method, Response, TransportConfig,
    blocking::{self, Decision},
    tls::{Acceptor, Identity},
    web::{self, App, runtime},
};
use straumr_tls::{
    TlsStream,
    tls::{ClientConfig, ClientPolicy, Connection, RootCertStore},
};

const TIME: Duration = Duration::from_secs(8);
const GRACE: Duration = Duration::from_millis(500);
/// How long the handler of `/slow` takes.
const SLOW: Duration = Duration::from_millis(900);
const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
const LAST: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
const PART: &[u8] = b"GET / HTTP/1.1\r\nHo";
const REST: &[u8] = b"st: localhost\r\nConnection: close\r\n\r\n";

type Answer = Decision<fn(Result<Vec<u8>, BodyError>) -> Response>;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Blocking,
    Threads,
    Tokio,
}
const ALL: [Kind; 3] = [Kind::Blocking, Kind::Threads, Kind::Tokio];

/// Run every combination at once. Each has a server of its own, and says which it
/// was that failed, and how.
fn everywhere(test: impl Fn(Kind, bool) + Sync) {
    let failed: Vec<_> = thread::scope(|scope| {
        let runs = ALL
            .into_iter()
            .flat_map(|kind| [(kind, false), (kind, true)])
            .map(|(kind, tls)| {
                let test = &test;
                ((kind, tls), scope.spawn(move || test(kind, tls)))
            });
        let runs: Vec<_> = runs.collect();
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

/// What the handler of `/watch` was told, to see a server stop.
static WATCHED: std::sync::Mutex<Option<web::ContextInfo>> = std::sync::Mutex::new(None);

struct Running {
    addr: SocketAddr,
    identity: Option<Identity>,
    events: std::sync::Mutex<mpsc::Receiver<ListenerEvent>>,
    stop: Box<dyn Fn() + Send + Sync>,
    join: thread::JoinHandle<()>,
}

fn start(kind: Kind, tls: bool, admission: Admission) -> Running {
    start_with(kind, tls, admission, |_| {})
}
fn start_with(
    kind: Kind,
    tls: bool,
    admission: Admission,
    set: impl Fn(&mut TransportConfig),
) -> Running {
    let identity = tls.then(|| Identity::self_signed(&["localhost"]).unwrap());
    let acceptor = identity.clone().map(|id| Acceptor::new(id).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, events) = mpsc::sync_channel(64);
    let answer = || Response::text(FinalStatus::OK, "done");
    let mut app = App::default();
    app.blocking_route(Method::GET, "/", BodyLimit(0), move |_| answer());
    app.blocking_route(Method::GET, "/watch", BodyLimit(0), move |req| {
        *WATCHED.lock().unwrap() = Some(req.info);
        answer()
    });
    app.blocking_route(Method::GET, "/slow", BodyLimit(0), move |_| {
        thread::sleep(SLOW);
        answer()
    });
    let (stop, join): (Box<dyn Fn() + Send + Sync>, _) = match kind {
        Kind::Blocking => {
            let mut config = blocking::Config {
                exchange: straumr_server::ExchangeConfig {
                    keep_alive: true,
                    ..Default::default()
                },
                admission,
                ..blocking::Config::default()
            };
            set(&mut config.transport);
            let mut server = blocking::Server::from_listener(listener, config)
                .unwrap()
                .with_events(tx);
            if let Some(acceptor) = acceptor {
                server = server.with_tls(acceptor);
            }
            let stop = server.shutdown_handle();
            let join = thread::spawn(move || {
                let served = server.serve(move |head| -> Answer {
                    if head.target() == "/slow" {
                        thread::sleep(SLOW);
                    }
                    Decision::Respond(answer())
                });
                assert_eq!(served.unwrap(), 0);
            });
            (Box::new(move || stop.shutdown()), join)
        }
        Kind::Threads => {
            let server = web::blocking::Server::new(app);
            let mut server = match acceptor {
                Some(acceptor) => server.tls(listener, acceptor),
                None => server.tcp(listener),
            }
            .with_events(tx);
            server.admission = admission;
            set(&mut server.config.transport);
            let stop = server.shutdown_handle();
            let join = thread::spawn(move || assert_eq!(server.serve().unwrap(), 0));
            (Box::new(move || stop.shutdown()), join)
        }
        Kind::Tokio => {
            listener.set_nonblocking(true).unwrap();
            let mut server = runtime::Server::new(app).with_events(tx);
            server.admission = admission;
            set(&mut server.config.transport);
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
        events: std::sync::Mutex::new(events),
        stop,
        join,
    }
}

trait Stream: Read + Write + Send {}
impl<S: Read + Write + Send> Stream for S {}

impl Running {
    fn tcp(&self) -> TcpStream {
        let socket = TcpStream::connect(self.addr).unwrap();
        socket.set_read_timeout(Some(TIME)).unwrap();
        socket.set_write_timeout(Some(TIME)).unwrap();
        socket
    }
    /// A client that is ready to send its request.
    fn client(&self) -> Box<dyn Stream> {
        self.client_on(self.tcp())
    }
    fn client_on(&self, socket: TcpStream) -> Box<dyn Stream> {
        let Some(identity) = &self.identity else {
            return Box::new(socket);
        };
        let mut roots = RootCertStore::new();
        roots.add_pem(&identity.certificate_pem()).unwrap();
        let config = ClientConfig::builder(ClientPolicy::public())
            .roots(roots)
            .server_name("localhost")
            .build()
            .unwrap();
        let client = Connection::client(&config).unwrap();
        Box::new(TlsStream::new(socket, client).unwrap())
    }
    /// Stop, and return what the server has reported.
    fn finish(self) -> Vec<ListenerEvent> {
        (self.stop)();
        self.join.join().unwrap();
        self.events.into_inner().unwrap().iter().collect()
    }
}

/// Read one answer, which ends in "done".
fn answered(stream: &mut dyn Stream) {
    let mut out = Vec::new();
    while !out.ends_with(b"done") {
        let mut buf = [0; 512];
        let n = stream.read(&mut buf).unwrap();
        assert_ne!(n, 0, "{}", String::from_utf8_lossy(&out));
        out.extend_from_slice(&buf[..n]);
    }
    assert!(out.starts_with(b"HTTP/1.1 200"));
}

/// The last answer, and the end of the connection. Whoever leaves before that may
/// be reported for it.
fn served(stream: &mut dyn Stream) {
    let mut out = Vec::new();
    stream.read_to_end(&mut out).unwrap();
    assert!(out.starts_with(b"HTTP/1.1 200") && out.ends_with(b"done"));
}

/// The connection is over, and without an answer.
fn gone(stream: &mut dyn Stream) {
    let mut out = Vec::new();
    let end = stream.read_to_end(&mut out);
    assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
    if let Err(error) = end {
        let kind = error.kind();
        let late = [std::io::ErrorKind::WouldBlock, std::io::ErrorKind::TimedOut];
        assert!(!late.contains(&kind), "it is still open");
    }
}

fn full(places: usize, head_grace: Duration) -> Admission {
    Admission {
        max_connections: places,
        max_pending: 4,
        admission_timeout: TIME,
        // None of these may be what ends anything here.
        handshake_timeout: TIME * 2,
        head_grace,
        ..Admission::default()
    }
}

/// However a peer keeps its place without a request, another one gets it once
/// the grace is over, and not before.
#[test]
fn a_peer_that_sends_no_request_makes_room() {
    #[derive(Clone, Copy, Debug)]
    enum Late {
        /// Not a byte, of TLS either.
        Silent,
        /// The start of what comes first, a request or a hello.
        First,
        /// Ready to send, with these bytes.
        Ready(&'static [u8]),
        /// The same after a request that was answered.
        Second,
    }
    everywhere(|kind, tls| {
        thread::scope(|scope| {
            for late in [
                Late::Silent,
                Late::First,
                Late::Ready(b""),
                Late::Ready(b"\r\n"),
                Late::Ready(PART),
                Late::Second,
            ] {
                scope.spawn(move || {
                    let at = format!("{kind:?} tls={tls} {late:?}");
                    let server = start(kind, tls, full(1, GRACE));
                    let mut since = Instant::now();
                    let mut old: Box<dyn Stream> = match late {
                        Late::Silent => Box::new(server.tcp()),
                        Late::First => {
                            let mut socket = server.tcp();
                            let start: &[u8] = if tls { &[22, 3, 1, 1, 0, 1] } else { PART };
                            socket.write_all(start).unwrap();
                            Box::new(socket)
                        }
                        Late::Ready(start) => {
                            let mut client = server.client();
                            client.write_all(start).unwrap();
                            client
                        }
                        Late::Second => {
                            let mut client = server.client();
                            client.write_all(GET).unwrap();
                            answered(&mut *client);
                            since = Instant::now();
                            client.write_all(PART).unwrap();
                            // Until it is no longer idle.
                            thread::sleep(GRACE / 2);
                            client
                        }
                    };
                    let mut new = server.client();
                    new.write_all(LAST).unwrap();
                    served(&mut *new);
                    let took = since.elapsed();
                    assert!(took >= GRACE, "{at}: {took:?}");
                    assert!(took < GRACE + TIME / 2, "{at}: {took:?}");
                    gone(&mut *old);
                    // That is no failure of anybody's.
                    let events = server.finish();
                    assert!(events.is_empty(), "{at}: {events:?}");
                });
            }
        });
    });
}

/// Peers that come together and send a little later are all served, although
/// there is only one place.
#[test]
fn a_request_on_its_way_is_waited_for() {
    everywhere(|kind, tls| {
        let server = start(kind, tls, full(1, Admission::default().head_grace));
        let peers = [(); 3].map(|()| server.tcp());
        thread::scope(|scope| {
            for peer in peers {
                let server = &server;
                scope.spawn(move || {
                    thread::sleep(Duration::from_millis(200));
                    let mut client = server.client_on(peer);
                    client.write_all(LAST).unwrap();
                    served(&mut *client);
                });
            }
        });
        let events = server.finish();
        assert!(events.is_empty(), "{kind:?} tls={tls}: {events:?}");
    });
}

/// Nobody loses a request while an idle connection could go instead, however
/// long the request has been on its way.
#[test]
fn an_idle_connection_goes_before_a_late_one() {
    everywhere(|kind, tls| {
        let server = start(kind, tls, full(2, GRACE));
        let mut late = server.client();
        late.write_all(PART).unwrap();
        thread::sleep(GRACE + GRACE / 2);
        let mut idle = server.client();
        idle.write_all(GET).unwrap();
        answered(&mut *idle);
        // The answer is there before the server waits for more.
        thread::sleep(GRACE / 2);

        let start = Instant::now();
        let mut new = server.client();
        new.write_all(LAST).unwrap();
        served(&mut *new);
        assert!(start.elapsed() < TIME / 2);
        gone(&mut *idle);
        late.write_all(REST).unwrap();
        served(&mut *late);
        let events = server.finish();
        assert!(events.is_empty(), "{kind:?} tls={tls}: {events:?}");
    });
}

/// A request that the application has is never given up for another.
#[test]
fn a_request_in_progress_keeps_its_place() {
    everywhere(|kind, tls| {
        let server = start(kind, tls, full(1, GRACE));
        let start = Instant::now();
        let mut busy = server.client();
        busy.write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        thread::scope(|scope| {
            scope.spawn(|| {
                thread::sleep(GRACE / 4);
                let mut new = server.client();
                new.write_all(LAST).unwrap();
                served(&mut *new);
                assert!(start.elapsed() >= SLOW, "{kind:?} tls={tls}");
            });
            answered(&mut *busy);
        });
        // It was idle after that, and had to go.
        gone(&mut *busy);
        let events = server.finish();
        assert!(events.is_empty(), "{kind:?} tls={tls}: {events:?}");
    });
}

/// The hook of an application is dropped where it waits, does nothing after
/// that, and has not failed.
#[test]
fn an_accept_hook_makes_room() {
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    static DROPS: AtomicUsize = AtomicUsize::new(0);
    struct Waits;
    impl Drop for Waits {
        fn drop(&mut self) {
            DROPS.fetch_add(1, SeqCst);
        }
    }
    let mut app = App::default();
    app.blocking_route(Method::GET, "/", BodyLimit(0), |_| {
        Response::text(FinalStatus::OK, "done")
    });
    let (tx, events) = mpsc::sync_channel(8);
    let mut server = runtime::Server::new(app).with_events(tx);
    server.admission = full(1, GRACE);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let clients = tokio::task::spawn_blocking(move || {
            let mut old = TcpStream::connect(addr).unwrap();
            let mut new = TcpStream::connect(addr).unwrap();
            for peer in [&old, &new] {
                peer.set_read_timeout(Some(TIME)).unwrap();
            }
            new.write_all(LAST).unwrap();
            served(&mut new);
            gone(&mut old);
        });
        let accept = |socket: tokio::net::TcpStream| async {
            if CALLS.fetch_add(1, SeqCst) == 0 {
                let _waits = Waits;
                std::future::pending::<()>().await;
            }
            Ok(socket)
        };
        let done = async { clients.await.unwrap() };
        let upgrade = |_| async { Ok(()) };
        server
            .tcp_with(listener, done, accept, upgrade)
            .await
            .unwrap();
    });
    assert_eq!((CALLS.load(SeqCst), DROPS.load(SeqCst)), (2, 1));
    let events: Vec<_> = events.iter().collect();
    assert!(events.is_empty(), "{events:?}");
}

/// The small server lets peers wait as the others do, so it makes room too.
#[test]
fn every_server_has_a_queue_unless_told_otherwise() {
    let usual = Admission::default();
    assert!(usual.max_pending != 0 && usual.head_grace < usual.admission_timeout);
    let small = blocking::Config::default().admission;
    assert_eq!(small.max_pending, usual.max_pending);
}

/// Without a grace that ends, only idle connections go, and without a queue
/// nobody does.
#[test]
fn making_room_can_be_turned_off() {
    everywhere(|kind, tls| {
        for queue in [false, true] {
            let mut admission = full(1, if queue { Duration::MAX } else { GRACE / 10 });
            admission.admission_timeout = GRACE;
            if !queue {
                admission.max_pending = 0;
            }
            let server = start(kind, tls, admission);
            let mut old = server.client();
            old.write_all(PART).unwrap();
            thread::sleep(GRACE / 5);
            gone(&mut server.tcp());
            old.write_all(REST).unwrap();
            served(&mut *old);
            let events = server.finish();
            assert!(
                matches!(events[..], [ListenerEvent::Rejected { total: 1, .. }]),
                "{kind:?} tls={tls} queue={queue}: {events:?}"
            );
        }
    });
}

/// A server that stops ends every wait for a request, and here it gets round to
/// that only when every time is up as well. None of that has failed, whatever the
/// peer had sent of a request. The small server has nobody to ask whether it has
/// stopped, so its clock goes on as usual.
#[test]
fn a_stop_that_is_noticed_late_is_no_failure() {
    /// An hour later from the stop on, and not a moment before.
    fn clock() -> Instant {
        let watched = WATCHED.lock().unwrap().clone();
        let stopped = watched.is_some_and(|info| info.stopping());
        let hour = Duration::from_secs(3600);
        Instant::now() + if stopped { hour } else { Duration::ZERO }
    }
    for kind in ALL {
        for tls in [false, true] {
            for total in [None, Some(TIME * 4)] {
                *WATCHED.lock().unwrap() = None;
                let mut admission = full(9, GRACE);
                // The server has yet to see them go.
                admission.drain_timeout = Duration::from_secs(2 * 3600);
                let server = start_with(kind, tls, admission, |transport| {
                    transport.clocks.monotonic = clock;
                    transport.connection_timeout = total;
                });
                let mut watch = server.client();
                watch
                    .write_all(b"GET /watch HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    .unwrap();
                answered(&mut *watch);
                let watched = WATCHED.lock().unwrap().is_some();
                assert_eq!(watched, kind != Kind::Blocking);
                let starts: [&[u8]; 4] = [b"", b"\r\n", PART, b"PRI * HTTP/2.0\r\n"];
                let mut clients: Vec<_> = starts
                    .into_iter()
                    .flat_map(|start| [(start, false), (start, true)])
                    .map(|(start, second)| {
                        let mut client = server.client();
                        if second {
                            client.write_all(GET).unwrap();
                            answered(&mut *client);
                        }
                        client.write_all(start).unwrap();
                        client
                    })
                    .collect();
                // Until the server waits for the rest.
                thread::sleep(Duration::from_millis(100));
                let events = server.finish();
                assert!(
                    events.is_empty(),
                    "{kind:?} tls={tls} {total:?}: {events:?}"
                );
                for client in &mut clients {
                    gone(&mut **client);
                }
            }
        }
    }
}
