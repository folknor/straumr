//! What the process-wide diagnostics hear of TLS that a server has set up. The observer hears the
//! threads of all servers here, which are told apart by their numbers.
#![cfg(all(feature = "web", feature = "tokio", feature = "tls"))]
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener},
    sync::{
        Arc, Mutex, Once,
        atomic::{AtomicU64, Ordering::SeqCst},
    },
    thread::{self, JoinHandle},
    time::Duration,
};
use straumr_diagnostics::{
    Event, EventSubject, Level, ServerConnection, ServerPhase, TlsHandshake,
};
use straumr_server::{
    BodyError, BodyLimit, FinalStatus, Method, Response,
    blocking::{self, Decision},
    tls::{Acceptor, Identity},
    web::{self, App, runtime},
};
use straumr_test_support::{Peer, SkewedClock, patience};
use straumr_time::Clock;
use straumr_tls::{
    TlsStream,
    tls::{
        ClientConfig, ClientPolicy, Connection, NamedGroup, ProtocolVersion, RootCertStore, Trust,
    },
};

static SEEN: Mutex<Vec<Event>> = Mutex::new(Vec::new());

fn listen() {
    static INSTALLED: Once = Once::new();
    INSTALLED.call_once(|| {
        straumr_diagnostics::set_observer(|event| SEEN.lock().unwrap().push(event))
            .expect("the only observer of this binary");
    });
}
/// What `of` makes of all events so far.
fn seen<T>(of: impl Fn(Event) -> Option<T>) -> Vec<T> {
    SEEN.lock().unwrap().iter().filter_map(|&e| of(e)).collect()
}
fn accepted(server: u64) -> Vec<ServerConnection> {
    seen(|event| match event {
        Event::ServerAccepted { connection } if connection.server == server => Some(connection),
        _ => None,
    })
}
/// Everything that any event says of a handshake of this server.
fn established(server: u64) -> Vec<(ServerConnection, TlsHandshake)> {
    seen(|event| {
        let handshake = event.handshake()?;
        let Event::ServerTlsEstablished { connection, .. } = event else {
            panic!("{event:?}")
        };
        assert_eq!(
            event.subject(),
            Some(EventSubject::Connection(connection.id))
        );
        assert_eq!(event.level(), Level::Debug);
        (connection.server == server).then_some((connection, handshake))
    })
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    /// One listener, for the callbacks of `blocking`.
    Simple,
    /// The others have one for HTTP before that for HTTPS, if they can.
    Threads,
    Tokio,
    Mixed,
    /// The application runs TLS itself.
    Hook,
}

struct Running {
    server: u64,
    /// The second is that for HTTPS.
    plain: Option<SocketAddr>,
    secure: SocketAddr,
    stop: Box<dyn Fn()>,
    serving: JoinHandle<()>,
}
impl Running {
    fn finish(self) -> u64 {
        (self.stop)();
        self.serving.join().unwrap();
        self.server
    }
}

const FIRST: usize = 4;
const LIMIT: Duration = Duration::from_secs(3600);

fn start(kind: Kind, acceptor: Acceptor, clock: Option<Arc<dyn Clock>>) -> Running {
    type Answer = Decision<fn(Result<Vec<u8>, BodyError>) -> Response>;
    let secure = TcpListener::bind("127.0.0.1:0").unwrap();
    let plain = TcpListener::bind("127.0.0.1:0").unwrap();
    let [on_secure, on_plain] = [&secure, &plain].map(|l| l.local_addr().unwrap());
    let mut app = App::default();
    app.route(Method::GET, "/", BodyLimit(0), |_| async {
        Response::new(FinalStatus::NO_CONTENT)
    });
    let running = |server, plain, stop: Box<dyn Fn()>, serving| Running {
        server,
        plain,
        secure: on_secure,
        stop,
        serving,
    };
    match kind {
        Kind::Simple => {
            let mut config = blocking::Config::default();
            config.transport.clocks.monotonic = clock;
            config.admission.handshake_timeout = LIMIT;
            let server = blocking::Server::from_listener(secure, config).unwrap();
            let server = server.with_tls(acceptor).with_listener(FIRST);
            let stop = server.shutdown_handle();
            let number = stop.server();
            let serving = thread::spawn(move || {
                let left = server.serve(|_| -> Answer {
                    Decision::Respond(Response::new(FinalStatus::NO_CONTENT))
                });
                assert_eq!(left.unwrap(), 0);
            });
            running(number, None, Box::new(move || stop.shutdown()), serving)
        }
        Kind::Threads => {
            let mut server = web::blocking::Server::new(app)
                .tcp(plain)
                .tls(secure, acceptor);
            server.listener = FIRST;
            server.config.transport.clocks.monotonic = clock;
            server.admission.handshake_timeout = LIMIT;
            let stop = server.shutdown_handle();
            let number = stop.server();
            let serving = thread::spawn(move || assert_eq!(server.serve().unwrap(), 0));
            let stop = Box::new(move || stop.shutdown());
            running(number, Some(on_plain), stop, serving)
        }
        Kind::Tokio | Kind::Mixed | Kind::Hook => {
            let mut server = runtime::Server::new(app);
            server.listener = FIRST;
            server.config.transport.clocks.monotonic = clock;
            server.admission.handshake_timeout = LIMIT;
            let number = server.admission_stats().server();
            let (stop, mut stopped) = tokio::sync::watch::channel(false);
            for listener in [&plain, &secure] {
                listener.set_nonblocking(true).unwrap();
            }
            let serve = async move {
                let [plain, secure] =
                    [plain, secure].map(|l| tokio::net::TcpListener::from_std(l).unwrap());
                let stop = async {
                    stopped.wait_for(|stop| *stop).await.unwrap();
                };
                match kind {
                    Kind::Mixed => {
                        let listeners = [
                            runtime::Listener::Tcp(plain),
                            runtime::Listener::Tls(secure, acceptor),
                        ];
                        server.serve(listeners, stop).await
                    }
                    Kind::Hook => {
                        let accept = move |socket| {
                            let acceptor = acceptor.clone();
                            async move { Ok(acceptor.accept_async(socket).await?.0) }
                        };
                        server.tcp_with(secure, stop, accept).await
                    }
                    _ => server.tls(secure, acceptor, stop).await,
                }
                .unwrap();
            };
            let serving = thread::spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(serve);
            });
            let stop = Box::new(move || {
                stop.send_replace(true);
            });
            let plain = (kind == Kind::Mixed).then_some(on_plain);
            running(number, plain, stop, serving)
        }
    }
}

fn trusting(policy: ClientPolicy, identity: &Identity) -> ClientConfig {
    let mut roots = RootCertStore::new();
    roots.add_pem(&identity.certificate_pem()).unwrap();
    let config = ClientConfig::builder(policy, Trust::roots(roots).unwrap());
    config.server_name("localhost").build().unwrap()
}

/// Makes a request. What the client says that the handshake settled.
fn ask(addr: SocketAddr, config: &ClientConfig) -> io::Result<TlsHandshake> {
    let client = Connection::client(config).map_err(io::Error::other)?;
    let mut stream = TlsStream::new(Peer::connect(addr, patience()), client)?;
    let settled = stream.connection().handshake_info().unwrap().diagnostic();
    exchange(&mut stream)?;
    Ok(settled)
}
fn exchange(stream: &mut (impl Read + Write)) -> io::Result<()> {
    stream.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut reply = Vec::new();
    stream.read_to_end(&mut reply)?;
    if !reply.starts_with(b"HTTP/1.1 204 ") {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

/// So whoever wants to know which clients still agree on TLS 1.2 counts these.
#[test]
fn a_server_tells_once_what_the_tls_of_a_connection_has_settled() {
    listen();
    let identity = Identity::self_signed(&["localhost"]).unwrap();
    let stranger = Identity::self_signed(&["localhost"]).unwrap();
    for kind in [
        Kind::Simple,
        Kind::Threads,
        Kind::Tokio,
        Kind::Mixed,
        Kind::Hook,
    ] {
        let running = start(kind, Acceptor::new(identity.clone()).unwrap(), None);
        if let Some(plain) = running.plain {
            exchange(&mut Peer::connect(plain, patience())).unwrap();
        }
        let public = ClientPolicy::public;
        let expected = [
            (
                public().versions(&[ProtocolVersion::TLSv1_2]),
                0x0303,
                false,
            ),
            (public().tls13_only(), 0x0304, false),
            // The server asks for the group that it prefers.
            (
                public().first_shares(&[NamedGroup::Secp384r1]),
                0x0304,
                true,
            ),
        ]
        .map(|(policy, version, retried)| {
            let settled = ask(running.secure, &trusting(policy, &identity)).unwrap();
            assert_eq!((settled.version, settled.retried), (version, retried));
            settled
        });
        // This client does not go on.
        ask(running.secure, &trusting(public(), &stranger)).unwrap_err();
        let has_plain = running.plain.is_some();
        // Then all is told.
        let server = running.finish();

        let mut connections = accepted(server);
        if has_plain {
            assert_eq!(connections.remove(0).listener, FIRST);
        }
        assert_eq!(connections.len(), 4, "{kind:?}");
        let listener = FIRST + usize::from(has_plain);
        assert!(connections.iter().all(|c| c.listener == listener));
        let expected: Vec<_> = match kind {
            Kind::Hook => Vec::new(),
            _ => connections.into_iter().zip(expected).collect(),
        };
        assert_eq!(established(server), expected, "{kind:?}");
    }
}

/// The time for the handshake runs out behind each look at the clock in turn, the last one
/// included, which comes after TLS has done its part. One that is turned down for that is a failure
/// and nothing else.
#[test]
fn a_handshake_that_is_done_too_late_is_not_told() {
    listen();
    let identity = Identity::self_signed(&["localhost"]).unwrap();
    let client = trusting(ClientPolicy::public().tls13_only(), &identity);
    for kind in [Kind::Threads, Kind::Tokio] {
        /// How often the clock is still asked before it jumps, and how often it has.
        struct Jumps {
            left: AtomicU64,
            made: AtomicU64,
        }
        let jumps = Arc::new(Jumps {
            left: AtomicU64::new(0),
            made: AtomicU64::new(0),
        });
        let asked = Arc::clone(&jumps);
        let clock = SkewedClock::new(move || {
            let one_less = |left: u64| left.checked_sub(1);
            if asked.left.try_update(SeqCst, SeqCst, one_less) == Ok(1) {
                asked.made.fetch_add(1, SeqCst);
            }
            LIMIT * u32::try_from(asked.made.load(SeqCst)).unwrap()
        });
        let acceptor = Acceptor::new(identity.clone()).unwrap();
        let running = start(kind, acceptor, Some(clock.handle()));
        let mut looks = 1;
        loop {
            jumps.left.store(looks, SeqCst);
            let answered = ask(running.secure, &client).is_ok();
            // It was asked less often than that for all of the connection.
            if answered && jumps.left.swap(0, SeqCst) > 0 {
                break;
            }
            looks += 1;
            assert!(looks < 1000, "{kind:?}");
        }
        let server = running.finish();
        let late = seen(|event| match event {
            Event::ServerFailed {
                connection,
                phase: ServerPhase::Setup | ServerPhase::Handshake,
                ..
            } if connection.server == server => Some(connection),
            _ => None,
        });
        assert!(!late.is_empty());
        let in_time: Vec<_> = accepted(server)
            .into_iter()
            .filter(|connection| !late.contains(connection))
            .map(|connection| connection.id)
            .collect();
        let told: Vec<_> = established(server).iter().map(|(c, _)| c.id).collect();
        assert_eq!(told, in_time, "{kind:?}");
    }
}
