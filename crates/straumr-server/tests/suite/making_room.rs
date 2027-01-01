//! Who has to go when the server is full and somebody waits: the same on every
//! listener, with TLS and without.
#![cfg(all(feature = "web", feature = "tls", feature = "tokio"))]
use crate::bind::Loopback as _;
use std::{
    io::Write,
    sync::{Arc, Mutex, mpsc},
    thread,
    time::Duration,
};
use straumr_server::{
    Admission, BodyError, BodyLimit, FinalStatus, ListenerEvent, Method, Response, ServerStats,
    TransportConfig,
    blocking::{self, Decision},
    tls::{Acceptor, Identity},
    web::{self, App, runtime},
};
use straumr_test_host::{Peer, SkewedClock};
use straumr_test_support::{HandClock, eventually, patience};
use straumr_tls::{
    TlsStream,
    tls::{ClientPolicy, Connection},
};

use crate::support;
use support::{AnyStop, BEYOND, Running, Stream, until_over, without_the_end};

const GRACE: Duration = Duration::from_millis(500);
/// How long somebody waits for a place at most. Nothing else here takes as long, so whoever
/// waits for that waits for no grace.
const QUEUE: Duration = Duration::from_secs(1000);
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

/// Run every combination at once, each with a server of its own.
fn everywhere(test: impl Fn(Kind, bool) + Sync) {
    let all = ALL
        .into_iter()
        .flat_map(|kind| [(kind, false), (kind, true)]);
    support::everywhere(all, |(kind, tls)| test(kind, tls));
}

/// What the handler of `/watch` was told, to see a server stop.
static WATCHED: Mutex<Option<web::ContextInfo>> = Mutex::new(None);

struct Served {
    identity: Option<Identity>,
    events: Mutex<mpsc::Receiver<ListenerEvent>>,
    stats: ServerStats,
    running: Running<AnyStop>,
    /// The handler of `/slow` says when it runs, and returns once it is told to.
    entered: Mutex<mpsc::Receiver<()>>,
    release: mpsc::Sender<()>,
}

/// By a clock that nobody else moves.
fn start(kind: Kind, tls: bool, admission: Admission) -> (Served, Arc<HandClock>) {
    let clock = HandClock::new();
    let server = start_with(kind, tls, admission, |transport| {
        transport.clocks.monotonic = Some(clock.handle());
    });
    (server, clock)
}
fn start_with(
    kind: Kind,
    tls: bool,
    admission: Admission,
    set: impl Fn(&mut TransportConfig),
) -> Served {
    let identity = tls.then(|| Identity::self_signed_loopback(&["localhost"]).unwrap());
    let acceptor = identity.clone().map(|id| Acceptor::new(id).unwrap());
    let (listener, addr) = support::loopback();
    let (tx, events) = mpsc::sync_channel(64);
    let answer = || Response::text(FinalStatus::OK, "done");
    let (enter, entered) = mpsc::channel();
    let (release, gate) = mpsc::channel::<()>();
    let gate = Arc::new(Mutex::new(gate));
    let hold = move || {
        enter.send(()).unwrap();
        gate.lock().unwrap().recv_timeout(patience()).unwrap();
    };
    let held = hold.clone();
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |_| answer()),
    );
    app.routes.add(
        Method::GET,
        "/watch",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |req| {
            *WATCHED.lock().unwrap() = Some(req.info().clone());
            answer()
        }),
    );
    app.routes.add(
        Method::GET,
        "/slow",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |_| {
            held();
            answer()
        }),
    );
    let stats;
    let running = match kind {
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
            stats = stop.stats();
            let serve = move || {
                let served = server.serve(move |head| -> Answer {
                    if head.target() == "/slow" {
                        hold();
                    }
                    Decision::Respond(answer())
                });
                served.unwrap().survivors()
            };
            Running::on_thread(addr, stop, serve).any()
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
            stats = server.shutdown_handle().stats();
            Running::serving(addr, server).any()
        }
        Kind::Tokio => {
            let mut server = runtime::Server::new(app).with_events(tx);
            server.admission = admission;
            set(&mut server.config.transport);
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
        identity,
        events: Mutex::new(events),
        stats,
        running,
        entered: Mutex::new(entered),
        release,
    }
}

impl Served {
    fn tcp(&self) -> Peer {
        self.running.connect()
    }
    /// A client that is ready to send its request.
    fn client(&self) -> Box<dyn Stream> {
        self.client_on(self.tcp())
    }
    fn client_on(&self, socket: Peer) -> Box<dyn Stream> {
        let Some(identity) = &self.identity else {
            return Box::new(socket);
        };
        let config = support::trusting(ClientPolicy::public(), identity);
        let client = Connection::client(&config.build().unwrap()).unwrap();
        Box::new(TlsStream::new(socket, client).unwrap())
    }
    /// Stop, and return what the server has reported.
    fn finish(self) -> Vec<ListenerEvent> {
        self.running.finish();
        without_the_end(self.events.into_inner().unwrap())
    }
}

/// How many places were given to others. Nothing else was reported.
fn evicted(events: &[ListenerEvent]) -> usize {
    let ids = events.iter().map(|event| match event {
        ListenerEvent::Evicted { ids } => ids.len(),
        other => panic!("{other:?}"),
    });
    ids.sum()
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
    let out = until_over(stream);
    assert!(out.is_empty(), "{}", String::from_utf8_lossy(&out));
}

fn full(places: usize, head_grace: straumr_base::time::Timeout) -> Admission {
    Admission {
        max_connections: places,
        max_pending: 4,
        // None of these may be what ends anything here.
        admission_timeout: straumr_base::time::Timeout::After(QUEUE),
        handshake_timeout: straumr_base::time::Timeout::After(BEYOND),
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
                    let (server, clock) = start(
                        kind,
                        tls,
                        full(1, straumr_base::time::Timeout::After(GRACE)),
                    );
                    let mut left = GRACE;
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
                            if tls {
                                // It has shaken hands, so its grace has begun, without anybody
                                // who waits.
                                left = GRACE / 2;
                                clock.advance(GRACE - left);
                            }
                            client
                        }
                        Late::Second => {
                            let mut client = server.client();
                            client.write_all(GET).unwrap();
                            answered(&mut *client);
                            support::until_open(&server.stats, 1, 1);
                            // The grace of the first is over, and says nothing of the second.
                            clock.advance(GRACE);
                            client.write_all(PART).unwrap();
                            // One that is still idle for the server would have to go at once.
                            support::until_open(&server.stats, 1, 0);
                            left = GRACE / 2;
                            clock.advance(GRACE - left);
                            client
                        }
                    };
                    let new = server.tcp();
                    eventually(&format!("{at}: the rest of the grace"), || {
                        clock.waiting(straumr_test_support::Wait::One(left))
                    });
                    clock.advance(left);
                    let mut new = server.client_on(new);
                    new.write_all(LAST).unwrap();
                    served(&mut *new);
                    gone(&mut *old);
                    // That is no failure of anybody's.
                    let events = server.finish();
                    assert_eq!(evicted(&events), 1, "{at}");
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
        let mut admission = full(1, straumr_base::time::Timeout::After(GRACE));
        admission.max_pending = 3;
        let (server, clock) = start(kind, tls, admission);
        let [a, b, c] = [(); 3].map(|()| server.tcp());
        // One has the place and somebody waits for it, and no request is there.
        eventually("the grace", || {
            clock.waiting(straumr_test_support::Wait::One(GRACE))
        });
        clock.advance(GRACE / 2);
        // Others come at a later moment, and nobody has to go for them either. With this one all
        // places to wait are taken, so the next is turned away once the server has seen to all.
        let peers = [a, b, c, server.tcp()];
        gone(&mut server.tcp());
        thread::scope(|scope| {
            for peer in peers {
                let server = &server;
                scope.spawn(move || {
                    let mut client = server.client_on(peer);
                    client.write_all(LAST).unwrap();
                    served(&mut *client);
                });
            }
        });
        let events = server.finish();
        assert!(
            matches!(events[..], [ListenerEvent::Rejected { total: 1, .. }]),
            "{kind:?} tls={tls}: {events:?}"
        );
    });
}

/// Nobody loses a request while an idle connection could go instead, however
/// long the request has been on its way.
#[test]
fn an_idle_connection_goes_before_a_late_one() {
    everywhere(|kind, tls| {
        let (server, clock) = start(
            kind,
            tls,
            full(2, straumr_base::time::Timeout::After(GRACE)),
        );
        let mut late = server.client();
        late.write_all(PART).unwrap();
        let mut idle = server.client();
        idle.write_all(GET).unwrap();
        answered(&mut *idle);
        // The answer is there before the server waits for more, and until then the late one
        // would have to go.
        support::until_open(&server.stats, 2, 1);
        // That one came before this, so it has its place, and here its grace ends.
        clock.advance(GRACE * 2);

        let mut new = server.client();
        new.write_all(LAST).unwrap();
        served(&mut *new);
        gone(&mut *idle);
        late.write_all(REST).unwrap();
        served(&mut *late);
        let events = server.finish();
        assert_eq!(evicted(&events), 1, "{kind:?} tls={tls}");
    });
}

/// A request that the application has is never given up for another, whether its grace is
/// over before the other comes or not.
#[test]
fn a_request_in_progress_keeps_its_place() {
    everywhere(|kind, tls| {
        for late in [false, true] {
            let (server, clock) = start(
                kind,
                tls,
                full(1, straumr_base::time::Timeout::After(GRACE)),
            );
            let mut busy = server.client();
            busy.write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .unwrap();
            let entered = server.entered.lock().unwrap().recv_timeout(patience());
            entered.unwrap();
            if late {
                clock.advance(GRACE * 2);
            }
            let new = server.tcp();
            // For as long as it may, and for the end of no grace.
            eventually("the other to wait", || {
                clock.waiting(straumr_test_support::Wait::One(QUEUE))
            });
            server.release.send(()).unwrap();
            answered(&mut *busy);
            let mut new = server.client_on(new);
            new.write_all(LAST).unwrap();
            served(&mut *new);
            // It was idle after its answer, and had to go.
            gone(&mut *busy);
            let events = server.finish();
            assert_eq!(evicted(&events), 1, "{kind:?} tls={tls} late={late}");
        }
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
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(|_| Response::text(FinalStatus::OK, "done")),
    );
    let (tx, events) = mpsc::sync_channel(8);
    let mut server = runtime::Server::new(app).with_events(tx);
    server.admission = full(1, straumr_base::time::Timeout::After(GRACE));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let listener = tokio::net::TcpListener::loopback();
        let addr = listener.local_addr().unwrap();
        let clients = tokio::task::spawn_blocking(move || {
            let mut old = Peer::loopback(addr);
            let mut new = Peer::loopback(addr);
            new.write_all(LAST).unwrap();
            served(&mut new);
            gone(&mut old);
        });
        let accept = |socket: tokio::net::TcpStream, opening: runtime::Opening| async {
            if CALLS.fetch_add(1, SeqCst) == 0 {
                let _waits = Waits;
                std::future::pending::<()>().await;
            }
            Ok(opening.cleartext(socket))
        };
        let done = async { clients.await.unwrap() };
        server.tcp_with(listener, done, accept).await.unwrap();
    });
    assert_eq!((CALLS.load(SeqCst), DROPS.load(SeqCst)), (2, 1));
    assert_eq!(evicted(&without_the_end(events)), 1);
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
            let mut admission = full(
                1,
                if queue {
                    straumr_base::time::Timeout::Off
                } else {
                    straumr_base::time::Timeout::After(GRACE / 10)
                },
            );
            admission.admission_timeout = straumr_base::time::Timeout::After(GRACE);
            if !queue {
                admission.max_pending = 0;
            }
            let (server, clock) = start(kind, tls, admission);
            let mut old = server.client();
            if !queue {
                // So that it has its place, and has had it for long.
                old.write_all(GET).unwrap();
                answered(&mut *old);
                clock.advance(GRACE);
            }
            old.write_all(PART).unwrap();
            let mut new = server.tcp();
            if queue {
                eventually("the other to wait", || {
                    clock.waiting(straumr_test_support::Wait::One(GRACE))
                });
                clock.advance(GRACE);
            }
            gone(&mut new);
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
    // An hour later from the stop on, and not a moment before.
    let clock = SkewedClock::new(|| {
        let watched = WATCHED.lock().unwrap().clone();
        let stopped = watched.is_some_and(|info| info.stop.stopping());
        let hour = Duration::from_secs(3600);
        if stopped { hour } else { Duration::ZERO }
    });
    for kind in ALL {
        for tls in [false, true] {
            for total in [
                straumr_base::time::Timeout::Off,
                straumr_base::time::Timeout::After(BEYOND / 2),
            ] {
                *WATCHED.lock().unwrap() = None;
                let mut admission = full(9, straumr_base::time::Timeout::After(GRACE));
                // The server has yet to see them go.
                admission.drain_timeout =
                    straumr_base::time::Timeout::After(Duration::from_secs(2 * 3600));
                let server = start_with(kind, tls, admission, |transport| {
                    transport.clocks.monotonic = Some(clock.handle());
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
                // Nothing tells of empty lines, or of a first head that is not whole.
                // real-time: until the server has all of that. The end is the same if not.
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
