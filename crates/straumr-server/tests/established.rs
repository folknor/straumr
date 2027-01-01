//! What the process-wide diagnostics hear of TLS that a server has set up. The observer hears the
//! threads of all servers here, which are told apart by their numbers.
use std::{
    io::{self, Read, Write},
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::SeqCst},
    },
};
use straumr_base::time::Clock;
use straumr_diagnostics::{EventSubject, Level};
use straumr_server::model::{ServerConnection, ServerPhase};
use straumr_server::telemetry::Event;
use straumr_server::{
    BodyLimit, FinalStatus, Method, ReceiveError, Response,
    blocking::{self, Decision},
    tls::{Acceptor, Identity},
    web::{self, App, runtime},
};
use straumr_test_events::process_events;
use straumr_test_host::{Peer, SkewedClock};
use straumr_tls::tls::Negotiated;
use straumr_tls::{
    TlsStream,
    tls::{ClientPolicy, ClientTarget, Connection, NamedGroup, ProtocolVersion},
};

use straumr_test_server as support;
use support::{AnyStop, BEYOND, Running};

fn seen<T>(of: impl Fn(Event) -> Option<T>) -> Vec<T> {
    process_events::snapshot()
        .into_iter()
        .filter_map(|e| of(e.get()?))
        .collect()
}
fn accepted(server: Option<straumr_base::ids::ServerId>) -> Vec<ServerConnection> {
    seen(|event| match event {
        Event::ServerAccepted { connection } if connection.server == server => Some(connection),
        _ => None,
    })
}
/// Everything that any event says of a handshake of this server.
fn established(server: Option<straumr_base::ids::ServerId>) -> Vec<(ServerConnection, Negotiated)> {
    seen(|event| {
        let Event::ServerTlsEstablished { handshake, .. } = event else {
            return None;
        };
        let Event::ServerTlsEstablished { connection, .. } = event else {
            panic!("{event:?}")
        };
        assert_eq!(event.subject(), connection.id.map(EventSubject::Connection));
        assert_eq!(event.level(), Level::Debug);
        (connection.server == server).then_some((connection, handshake))
    })
}

#[derive(Clone, Copy, Debug, PartialEq)]
// These are handshake arrangements. The same driver can use a hook,
// a separate connection for opening, or a mixture of listeners.
enum Kind {
    /// One listener, for the callbacks of `blocking`.
    Simple,
    /// The others have one for HTTP before that for HTTPS, if they can.
    Threads,
    Tokio,
    Mixed,
    /// The hook of the application has the server's opening do it.
    Hook,
    /// The same with an opening that is not that of the connection.
    Elsewhere,
}

struct Served {
    server: Option<straumr_base::ids::ServerId>,
    /// The second is that for HTTPS.
    plain: Option<SocketAddr>,
    secure: SocketAddr,
    running: Running<AnyStop>,
}
impl Served {
    fn finish(self) -> Option<straumr_base::ids::ServerId> {
        self.running.finish();
        self.server
    }
}

const FIRST: usize = 4;

fn start(kind: Kind, acceptor: Acceptor, clock: Option<straumr_base::Shared<dyn Clock>>) -> Served {
    type Answer = Decision<fn(Result<Vec<u8>, ReceiveError>) -> Response>;
    let (secure, on_secure) = support::loopback();
    let (plain, on_plain) = support::loopback();
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| async { Response::new(FinalStatus::NO_CONTENT) }),
    );
    let served = |server, plain, running| Served {
        server,
        plain,
        secure: on_secure,
        running,
    };
    match kind {
        Kind::Simple => {
            let mut config = blocking::Config::default();
            config.transport.clocks.monotonic = clock;
            config.admission.handshake_timeout = straumr_base::time::Timeout::After(BEYOND);
            let server = blocking::Server::from_listener(secure, config).unwrap();
            let server = server
                .with_tls(acceptor)
                .with_listener(straumr_server::ListenerId(FIRST));
            let stop = server.shutdown_handle();
            let number = stop.stats().server();
            let serve = move || {
                let left = server.serve(|_| -> Answer {
                    Decision::Respond(Response::new(FinalStatus::NO_CONTENT))
                });
                left.unwrap().survivors()
            };
            let running = Running::on_thread(on_secure, stop, serve);
            served(number, None, running.any())
        }
        Kind::Threads => {
            let mut server = web::blocking::Server::new(app)
                .tcp(plain)
                .tls(secure, acceptor);
            server.listener = straumr_server::ListenerId(FIRST);
            server.config.transport.clocks.monotonic = clock;
            server.admission.handshake_timeout = straumr_base::time::Timeout::After(BEYOND);
            let running = Running::on_thread(on_secure, server.shutdown_handle(), move || {
                server.serve().unwrap().survivors()
            });
            let number = running.stop.stats().server();
            served(number, Some(on_plain), running.any())
        }
        Kind::Tokio | Kind::Mixed | Kind::Hook | Kind::Elsewhere => {
            let mut server = runtime::Server::new(app);
            server.listener = straumr_server::ListenerId(FIRST);
            server.config.transport.clocks.monotonic = clock;
            server.admission.handshake_timeout = straumr_base::time::Timeout::After(BEYOND);
            let number = server.stats().server();
            let running = Running::on_runtime(on_secure, move |stop| async move {
                let [plain, secure] = [plain, secure].map(support::on_tokio);
                match kind {
                    Kind::Mixed => {
                        let listeners = [
                            runtime::Listener::Tcp(plain),
                            runtime::Listener::Tls(secure, acceptor),
                        ];
                        server.serve(listeners, stop).await
                    }
                    Kind::Hook | Kind::Elsewhere => {
                        let accept = move |socket, opening: runtime::Opening| {
                            let acceptor = acceptor.clone();
                            let opening = if kind == Kind::Elsewhere {
                                runtime::Opening::new(web::Config::default())
                            } else {
                                opening
                            };
                            async move { opening.accept_tls(&acceptor, socket).await }
                        };
                        server.tcp_with(secure, stop, accept).await
                    }
                    _ => server.tls(secure, acceptor, stop).await,
                }
            });
            let plain = (kind == Kind::Mixed).then_some(on_plain);
            served(number, plain, running.any())
        }
    }
}

fn trusting(policy: ClientPolicy, identity: &Identity) -> ClientTarget {
    support::trusting(policy, identity).build().unwrap()
}

/// Makes a request. What the client says that the handshake settled.
fn ask(addr: SocketAddr, config: &ClientTarget) -> io::Result<Negotiated> {
    let client = Connection::client(config).map_err(io::Error::other)?;
    let mut stream = TlsStream::new(Peer::loopback(addr), client)?;
    let settled = stream.connection().handshake_info().unwrap().negotiated;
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

// So whoever wants to know which clients still agree on TLS 1.2 counts these.
straumr_test_wait::isolated_test!(
    a_server_tells_once_what_the_tls_of_a_connection_has_settled,
    run_a_server_tells_once_what_the_tls_of_a_connection_has_settled
);

fn run_a_server_tells_once_what_the_tls_of_a_connection_has_settled() {
    let _capture = process_events::listen();
    let identity = Identity::self_signed_loopback(&["localhost"]).unwrap();
    let stranger = Identity::self_signed_loopback(&["localhost"]).unwrap();
    for kind in [
        Kind::Simple,
        Kind::Threads,
        Kind::Tokio,
        Kind::Mixed,
        Kind::Hook,
    ] {
        let running = start(kind, Acceptor::new(identity.clone()).unwrap(), None);
        if let Some(plain) = running.plain {
            exchange(&mut Peer::loopback(plain)).unwrap();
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
            assert_eq!(
                (settled.version().as_u16(), settled.retried),
                (version, retried)
            );
            settled
        });
        // This client does not go on.
        ask(running.secure, &trusting(public(), &stranger)).unwrap_err();
        let has_plain = running.plain.is_some();
        // Then all is told.
        let server = running.finish();

        let mut connections = accepted(server);
        if has_plain {
            assert_eq!(connections.remove(0).listener.0, FIRST);
        }
        assert_eq!(connections.len(), 4, "{kind:?}");
        let listener = FIRST + usize::from(has_plain);
        assert!(connections.iter().all(|c| c.listener.0 == listener));
        let expected: Vec<_> = connections.into_iter().zip(expected).collect();
        assert_eq!(established(server), expected, "{kind:?}");
    }
    // TLS is done there, but for a connection that nobody serves.
    let acceptor = Acceptor::new(identity.clone()).unwrap();
    let running = start(Kind::Elsewhere, acceptor, None);
    let client = trusting(ClientPolicy::public().tls13_only(), &identity);
    ask(running.secure, &client).unwrap_err();
    let server = running.finish();
    assert_eq!(accepted(server).len(), 1);
    // It is the application that is at fault, so TLS had done its part.
    let failed = seen(|event| match event {
        Event::ServerFailed {
            connection,
            phase,
            cause,
            ..
        } if connection.server == server => Some((phase, cause)),
        _ => None,
    });
    let expected = (
        ServerPhase::Handshake,
        straumr_server::FailureCause::Application,
    );
    assert_eq!(failed, [expected]);
    assert_eq!(established(server), []);
}

// The time for the handshake runs out behind one look at the clock after another, the last one
// included, which comes after TLS has done its part. One that is turned down for that is a failure
// and nothing else. Most looks come while TLS computes, and are all alike: of those only some are
// tried, since each takes most of a handshake.
straumr_test_wait::isolated_test!(
    a_handshake_that_is_done_too_late_is_not_told,
    run_a_handshake_that_is_done_too_late_is_not_told,
    // Many handshakes on both drivers.
    5 * straumr_test_wait::patience()
);

fn run_a_handshake_that_is_done_too_late_is_not_told() {
    /// More looks than any connection takes.
    const MANY: u64 = 1000;
    /// Every look is tried this close to either end of a connection, and one in so many between.
    const EDGE: u64 = 40;
    const STRIDE: u64 = 16;
    let _capture = process_events::listen();
    let identity = Identity::self_signed_loopback(&["localhost"]).unwrap();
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
            BEYOND * u32::try_from(asked.made.load(SeqCst)).unwrap()
        });
        let acceptor = Acceptor::new(identity.clone()).unwrap();
        let running = start(kind, acceptor, Some(clock.handle()));
        // How often one connection asks in all. A busy machine can only add to that.
        let whole = (0..3)
            .map(|_| {
                jumps.left.store(MANY, SeqCst);
                ask(running.secure, &client).unwrap();
                MANY - jumps.left.swap(0, SeqCst)
            })
            .min()
            .unwrap();
        let mut looks = 1;
        loop {
            jumps.left.store(looks, SeqCst);
            let answered = ask(running.secure, &client).is_ok();
            // It was asked less often than that for all of the connection.
            if answered && jumps.left.swap(0, SeqCst) > 0 {
                break;
            }
            let middle = EDGE < looks && looks + EDGE + STRIDE < whole;
            looks += if middle { STRIDE } else { 1 };
            assert!(looks < MANY, "{kind:?}");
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
