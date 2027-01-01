//! What the process-wide diagnostics hear of several servers, and whose it is.
#[path = "support/bind.rs"]
mod bind;
use crate::bind::Loopback as _;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    sync::{Arc, mpsc},
    thread,
    time::Duration,
};
use straumr_base::time::UnixSecond;
use straumr_pki::x509::{Certificate, Time, Validity};
use straumr_server::model::{ServerIdentityStage as Stage, ServerSecurity, ServerTransport};
use straumr_server::telemetry::Event;
use straumr_server::{
    BodyLimit, ConnectionId, FinalStatus, ListenerEvent, ListenerId, ListenerTransport, Method,
    ReceiveError, Response, Security,
    blocking::{self, Decision},
    tls::{Acceptor, Identity, straumr_tls::tls::ServerConfig},
    web::{self, App, runtime},
};
use straumr_test_host::Peer;
use straumr_test_support::process_events;
use straumr_test_support::{HandClock, patience};
use straumr_tls::tls::{ClientAuth, ClientAuthMode, ServerPolicy};

fn seen<T>(of: impl Fn(Event) -> Option<T>) -> Vec<T> {
    process_events::snapshot()
        .into_iter()
        .filter_map(|e| of(e.get()?))
        .collect()
}

/// Says which connection and which listener it was.
fn app() -> App {
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(|req| async move {
            let body = format!(
                "{} {}",
                req.info().connection.id.unwrap(),
                req.info().connection.listener
            );
            Response::text(FinalStatus::OK, &body)
        }),
    );
    let inner = Arc::new(app);
    let mut outer = App::default();
    outer.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(move |req| {
            let inner = Arc::clone(&inner);
            async move { inner.call(req).await }
        }),
    );
    outer
}
const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
fn ask(addr: SocketAddr) -> (u64, usize) {
    let mut peer = Peer::loopback(addr);
    peer.write_all(GET).unwrap();
    let mut out = String::new();
    peer.read_to_string(&mut out).unwrap();
    let body = out.rsplit("\r\n").next().unwrap();
    let (id, listener) = body.split_once(' ').expect(&out);
    (id.parse().unwrap(), listener.parse().unwrap())
}

/// The number of the server, and what it has answered to one client for each of its two
/// addresses, the first of which is for HTTP.
fn on_threads(
    shared: &Arc<App>,
    first: usize,
) -> (
    Option<straumr_base::ids::ServerId>,
    Vec<(u64, usize)>,
    [SocketAddr; 2],
) {
    let listeners = [(); 2].map(|()| TcpListener::loopback());
    let addrs = [0, 1].map(|at: usize| listeners[at].local_addr().unwrap());
    let [plain, secure] = listeners;
    let acceptor = Acceptor::new(Identity::self_signed_loopback(&[]).unwrap()).unwrap();
    let (tx, events) = mpsc::sync_channel(4);
    let mut server = web::blocking::Server::new(App::default())
        .tcp(plain)
        .tls(secure, acceptor)
        .with_events(tx);
    server.app = Arc::clone(shared);
    server.listener = ListenerId(first);
    let stop = server.shutdown_handle();
    let serving = thread::spawn(move || server.serve().unwrap());
    let ListenerEvent::Listening { listeners } = events.recv_timeout(patience()).unwrap() else {
        panic!("it says something else first")
    };
    let told: Vec<_> = listeners
        .iter()
        .map(|on| (on.listener.0, on.transport, on.security))
        .collect();
    let tcp = |at: usize| ListenerTransport::Tcp {
        address: Ok(addrs[at]),
    };
    let expected = [
        (first, tcp(0), Security::Plain),
        (first + 1, tcp(1), Security::Tls),
    ];
    assert_eq!(told, expected);
    let answers = vec![ask(addrs[0]), ask(addrs[0])];
    stop.shutdown();
    assert_eq!(
        straumr_test_support::joined("server", patience(), serving).survivors(),
        0
    );
    (stop.stats().server(), answers, addrs)
}

fn on_tokio(
    shared: &Arc<App>,
    first: usize,
) -> (
    Option<straumr_base::ids::ServerId>,
    Vec<(u64, usize)>,
    [SocketAddr; 2],
) {
    let mut server = runtime::Server::new(App::default());
    server.app = Arc::clone(shared);
    server.listener = ListenerId(first);
    let stats = server.stats();
    let mut found = None;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let plain = tokio::net::TcpListener::loopback();
        let secure = tokio::net::TcpListener::loopback();
        let addrs = [plain.local_addr().unwrap(), secure.local_addr().unwrap()];
        let acceptor = Acceptor::new(Identity::self_signed_loopback(&[]).unwrap()).unwrap();
        let listeners = [
            runtime::Listener::Tcp(plain),
            runtime::Listener::Tls(secure, acceptor),
        ];
        let asked = tokio::task::spawn_blocking(move || vec![ask(addrs[0]), ask(addrs[0])]);
        let done = async { found = Some((asked.await.unwrap(), addrs)) };
        server.serve(listeners, done).await.unwrap();
    });
    let (answers, addrs) = found.unwrap();
    (stats.server(), answers, addrs)
}

// They have one application, and listeners of the same number unless somebody sees to that.
straumr_test_support::isolated_test!(
    servers_that_share_an_app_can_be_told_apart,
    run_servers_that_share_an_app_can_be_told_apart
);

fn run_servers_that_share_an_app_can_be_told_apart() {
    let _capture = process_events::listen();
    let shared = Arc::new(app());
    let own = ConnectionId::next().get();
    let servers = [
        (0, on_threads(&shared, 0)),
        (0, on_tokio(&shared, 0)),
        (7, on_threads(&shared, 7)),
        (7, on_tokio(&shared, 7)),
    ];
    let mut ids = vec![0, own];
    let mut numbers = vec![0];
    for (first, (server, answers, addrs)) in servers {
        numbers.push(server.unwrap().get());
        for &(id, listener) in &answers {
            assert_eq!(listener, first);
            ids.push(id);
        }
        let accepted = seen(|event| match event {
            Event::ServerAccepted { connection } if connection.server == server => Some(connection),
            _ => None,
        });
        let expected = answers
            .iter()
            .map(|&(id, listener)| (server, Some(id), ListenerId(listener)));
        assert_eq!(
            accepted
                .iter()
                .map(|c| (c.server, c.id.map(ConnectionId::get), c.listener))
                .collect::<Vec<_>>(),
            expected.collect::<Vec<_>>()
        );

        let listening = seen(|event| match event {
            Event::ServerListening {
                server: of,
                listener,
                transport,
                security,
            } if of == server => Some((listener.0, transport, security)),
            _ => None,
        });
        let tcp = |at: usize| ServerTransport::Tcp {
            port: Ok(addrs[at].port()),
        };
        let expected = [
            (first, tcp(0), ServerSecurity::Plain),
            (first + 1, tcp(1), ServerSecurity::Tls),
        ];
        assert_eq!(listening, expected);
        let ends = seen(|event| match event {
            Event::ServerStopping { server: of, kind } if of == server => Some(kind),
            _ => None,
        });
        assert_eq!(ends, [straumr_server::StopKind::Graceful]);
    }
    for all in [&mut ids, &mut numbers] {
        let len = all.len();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), len, "two have the same number");
    }
}

// Its reader is told nothing it can miss, so somebody else has to say that there are gaps.
straumr_test_support::isolated_test!(
    a_channel_that_is_full_is_told_to_the_diagnostics,
    run_a_channel_that_is_full_is_told_to_the_diagnostics
);

fn run_a_channel_that_is_full_is_told_to_the_diagnostics() {
    type Answer = Decision<fn(Result<Vec<u8>, ReceiveError>) -> Response>;
    let _capture = process_events::listen();
    let config = blocking::Config::default();
    let server = blocking::Server::bind("127.0.0.1:0", config).unwrap();
    let addr = server.local_addr().unwrap();
    let stop = server.shutdown_handle();
    // That it listens takes the one place.
    let (tx, events) = mpsc::sync_channel(1);
    let serving = thread::spawn(move || {
        let server = server.with_events(tx).with_listener(ListenerId(3));
        server.serve(|_| -> Answer { panic!("test panic of a handler") })
    });
    for _ in 0..5 {
        let mut peer = Peer::loopback(addr);
        peer.write_all(GET).unwrap();
        // Closed or reset, and in any case over.
        let _end = peer.read_to_end(&mut Vec::new());
        assert_eq!(stop.wait(straumr_base::time::Timeout::After(patience())), 0);
    }
    assert_eq!(stop.stats().dropped_events(), 5);
    let server = stop.stats().server();
    let told = seen(|event| match event {
        Event::ServerEventsDropped { server: of, total } if of == server => {
            assert_eq!(event.level(), straumr_diagnostics::Level::Warn);
            Some(total)
        }
        _ => None,
    });
    assert_eq!(told, [1, 2, 4]);
    let panicked = seen(|event| match event {
        Event::ServerPanicked { connection, .. } if connection.server == server => {
            Some(connection.listener.0)
        }
        _ => None,
    });
    assert_eq!(panicked, [3; 5]);
    stop.shutdown();
    straumr_test_support::joined("server", patience(), serving).unwrap();
    drop(events);
}

const DAY: u64 = 86400;
/// Certificates of one test alone, by the end of their validity.
fn told(not_after: UnixSecond) -> Vec<Stage> {
    seen(|event| match event {
        Event::ServerIdentityAges {
            stage,
            not_after: at,
            ..
        } if at == not_after => Some(stage),
        _ => None,
    })
}

straumr_test_support::isolated_test!(
    an_acceptor_says_that_its_certificate_ages,
    run_an_acceptor_says_that_its_certificate_ages
);

fn run_an_acceptor_says_that_its_certificate_ages() {
    let _capture = process_events::listen();
    // For a hundred days.
    let identity = |from: UnixSecond| {
        let end = from.checked_add(100 * DAY).unwrap();
        let validity = Validity::new(Time::from_unix(from), Time::from_unix(end)).unwrap();
        let (cert, key) = Certificate::loopback_server(&validity, &[]).unwrap();
        let identity = Identity::from_pem(&cert.to_pem(), &key.to_pkcs8_pem()).unwrap();
        (identity, end)
    };
    let clock = HandClock::new();
    let at = |unix: Option<UnixSecond>| clock.date(Some(unix.unwrap().into()));
    let begun = UnixSecond::new(1_800_000_000);
    let next = begun.checked_add(DAY).unwrap();
    let ((first, end), (second, later)) = (identity(begun), identity(next));
    let config = |identity: &Identity, alpn: &[&[u8]]| {
        let config = ServerConfig::builder(ServerPolicy::public(), identity.clone());
        let config = config.alpn(alpn.iter().map(|name| name.to_vec()).collect());
        let wall: Arc<HandClock> = Arc::clone(&clock);
        let config = config.clock(wall).build().unwrap();
        // Clients are judged at a time of their own, which is not when the certificate ends.
        let mut roots = straumr_pki::RootCertStore::new();
        let own = config.identity().identity().chain().leaf();
        roots.add_der(own).unwrap();
        let clients = ClientAuth::new(roots, ClientAuthMode::Optional).unwrap();
        let clients = clients.verification_time(Time::from_unix(begun));
        config.to_builder().client_auth(clients).build().unwrap()
    };
    #[cfg(feature = "h2")]
    let both: &[&[u8]] = &[b"h2", b"http/1.1"];
    #[cfg(not(feature = "h2"))]
    let both: &[&[u8]] = &[b"http/1.1"];
    // A client that says nothing is one that the server would show it to.
    let handshake = |acceptor: &Acceptor| {
        let listener = TcpListener::loopback();
        let _peer = Peer::loopback(listener.local_addr().unwrap());
        let socket = listener.accept().unwrap().0;
        assert!(acceptor.accept(socket, Duration::ZERO).is_err());
    };

    at(begun.checked_add(50 * DAY));
    let acceptor = Acceptor::with_config(&config(&first, both)).unwrap();
    handshake(&acceptor);
    assert_eq!(told(end), []);
    at(end.checked_sub(9 * DAY));
    handshake(&acceptor);
    handshake(&acceptor.clone());
    assert_eq!(told(end), [Stage::Ending]);
    // Something else is new, and the certificate is not.
    let now = acceptor.snapshot();
    acceptor.replace(&now, &config(&first, &[])).unwrap();
    acceptor.set_identity(first.clone()).unwrap();
    assert_eq!(told(end), [Stage::Ending]);

    // Nobody serves this one: the snapshot is old.
    at(later.checked_add(1));
    acceptor.replace(&now, &config(&second, both)).unwrap_err();
    assert_eq!(told(later), []);
    handshake(&acceptor);
    assert_eq!(told(end), [Stage::Ending, Stage::Expired]);

    // One that is over already is told as it comes, before any client does, and nothing else.
    acceptor.set_identity(second).unwrap();
    assert_eq!(told(later), [Stage::Expired]);
    // The old one is back, which is news again.
    acceptor.set_identity(first).unwrap();
    assert_eq!(told(end), [Stage::Ending, Stage::Expired, Stage::Expired]);
}

// Of all that an acceptor is given and does, only a new identity makes it build one.
straumr_test_support::isolated_test!(
    an_acceptor_that_logs_keys_says_so_once_for_each_identity,
    run_an_acceptor_that_logs_keys_says_so_once_for_each_identity
);

fn run_an_acceptor_that_logs_keys_says_so_once_for_each_identity() {
    struct Sink;
    impl straumr_tls::tls::KeyLog for Sink {
        fn log(&self, _: straumr_tls::tls::KeyLogRecord<'_>) {}
    }
    let _capture = process_events::listen();
    // Nothing else in this binary logs keys.
    let told = || {
        process_events::snapshot()
            .iter()
            .filter(|e| {
                matches!(
                    e.get(),
                    Some(straumr_tls::telemetry::Event::TlsKeyLogEnabled { .. })
                )
            })
            .count()
    };
    let identity = || Identity::self_signed_loopback(&[]).unwrap();
    let config = ServerConfig::builder(ServerPolicy::public(), identity());
    #[cfg(feature = "h2")]
    let config = config.alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    let config = config.key_log(Arc::new(Sink)).build().unwrap();
    assert_eq!(told(), 1);
    let acceptor = Acceptor::with_config(&config).unwrap();
    let now = acceptor.snapshot();
    acceptor.replace(&now, &config).unwrap();
    acceptor.replace(&now, &config).unwrap_err();
    assert_eq!(told(), 1);
    for times in 2..5 {
        acceptor.set_identity(identity()).unwrap();
        assert_eq!(told(), times);
    }
}

straumr_test_support::isolated_test!(
    a_clock_that_fails_is_no_failure_of_the_acceptor,
    run_a_clock_that_fails_is_no_failure_of_the_acceptor
);

fn run_a_clock_that_fails_is_no_failure_of_the_acceptor() {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    struct Broken(AtomicBool);
    // own clock: its calendar panics.
    impl straumr_server::WallClock for Broken {
        fn unix(&self) -> Option<straumr_base::time::UnixTime> {
            self.0.store(true, SeqCst);
            panic!("test panic of a clock")
        }
    }
    let _capture = process_events::listen();
    let identity = Identity::self_signed_loopback(&[]).unwrap();
    let config = ServerConfig::builder(ServerPolicy::public(), identity.clone());
    let clock = Arc::new(Broken(AtomicBool::new(false)));
    let config = config
        .clock(Arc::clone(&clock) as Arc<dyn straumr_server::WallClock>)
        .build()
        .unwrap();
    let acceptor = Acceptor::with_config(&config).unwrap();
    acceptor.set_identity(identity).unwrap();
    assert!(
        clock.0.load(SeqCst),
        "the acceptor never consulted the clock"
    );
    // A known event proves the listener is live even when no age can be reported.
    straumr_diagnostics::emit(straumr_host::telemetry::Event::TimerFallback);
    assert_eq!(
        process_events::take(),
        [straumr_host::telemetry::Event::TimerFallback]
    );
}
