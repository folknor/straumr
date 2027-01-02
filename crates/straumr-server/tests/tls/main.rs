//! HTTPS over every listener, against our own client.
use crate::bind::Loopback as _;
use crate::dial::Dial as _;
use std::{
    io::{self, ErrorKind, Read, Write},
    net::{SocketAddr, TcpListener},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
use straumr_pki::RootCertStore;
use straumr_server::{
    BodyLimit, FailureCause, InvalidSetting, ListenerEvent, Phase, ReceiveError, Response,
    ServerStats,
    blocking::{self, Decision},
    tls::{Acceptor, Identity, Info},
    web::{self, App, ContextInfo, Reply, runtime},
};
use straumr_test_host::Peer;
use straumr_test_server::bind;
use straumr_test_server::dial;
use straumr_test_support::HandClock;
use straumr_test_wait::{eventually, patience};
use straumr_tls::{
    TlsStream,
    tls::ProtocolVersion::{TLSv1_2, TLSv1_3},
    tls::{
        ClientAuth, ClientConfig, ClientPolicy, ClientTargetBuilder, Connection, ServerConfig,
        ServerPolicy, SigningKey, Trust,
    },
};
use straumr_ws::ServerHandshake;

use straumr_test_server as support;
use straumr_test_server::drivers;
use support::{AnyStop, BEYOND, PROMPT, Running};

mod identities;
mod interop;
mod sessions;

const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
const LAST: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
type Answer = Decision<fn(Result<Vec<u8>, ReceiveError>) -> Response>;
type Finish = fn(
    Result<Vec<u8>, ReceiveError>,
    &blocking::Context<'_>,
) -> Result<Response, straumr_server::Cancelled>;
type ContextAnswer = Decision<Finish>;

fn identity() -> Identity {
    Identity::self_signed_loopback(&["localhost", "::1"]).unwrap()
}

fn describe(info: Option<&Info>) -> String {
    let info = info.expect("TLS info");
    format!(
        "group={}{} sni={} alpn={} certs={} {:?}",
        info.handshake.group().name(),
        if info.handshake.retried() {
            "(retried)"
        } else {
            ""
        },
        info.server_name.as_deref().unwrap_or("-"),
        String::from_utf8_lossy(
            info.alpn
                .map(straumr_server::HttpProtocol::alpn)
                .unwrap_or(b"-")
        ),
        info.client_certificates
            .as_ref()
            .map_or(0, |chain| chain.as_slice().len()),
        info.handshake.version(),
    )
}

use crate::drivers::Listener as Kind;
/// Those that serve an `App`.
fn apps() -> impl Iterator<Item = Kind> {
    Kind::ALL
        .iter()
        .copied()
        .filter(|kind| *kind != Kind::CallbackServer)
}

fn app() -> App {
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(|req| async move {
            Response::text(
                straumr_server::FinalStatus::OK,
                &describe(req.info().tls.as_deref()),
            )
        }),
    );
    app.routes.add(
        straumr_server::Method::GET,
        "/broken",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| async {
            struct Broken;
            impl Read for Broken {
                fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                    Err(io::Error::other("lost the source"))
                }
            }
            Reply::reader(
                straumr_server::FinalStatus::OK,
                Some(9),
                Read::chain(&b"part"[..], Broken),
            )
        }),
    );
    app.routes.add(
        straumr_server::Method::GET,
        "/ws",
        BodyLimit(0),
        straumr_server::web::Handler::future(|req| async move { Reply::upgrade(switch(&req), ()) }),
    );
    app
}

fn switch(req: &web::Request) -> Response<straumr_server::Handoff> {
    let h = req.head();
    let accepted = ServerHandshake::from_request(&h.method(), h.target(), h.headers());
    Response::switching_protocols("websocket").header(
        "sec-websocket-accept",
        accepted.unwrap().accept_key().as_bytes(),
    )
}

#[expect(
    clippy::unwrap_in_result,
    reason = "A failed echo or close handshake must fail the TLS upgrade fixture"
)]
fn echo_blocking(up: web::Upgraded<web::blocking::Stream>) -> io::Result<()> {
    assert!(up.info.tls.is_some());
    let mut ws = straumr_ws::blocking::WebSocket::from_upgraded(
        up.stream,
        &up.leftover,
        straumr_ws::Connection::server(),
    );
    let text = loop {
        match ws.read() {
            Ok(text) => break text,
            // The server stops while the session waits.
            Err(e) => assert!(e.is_timeout() && up.info.stop.stopping()),
        }
    };
    ws.send_text(&format!("echo {}", text.as_text().unwrap()))
        .unwrap();
    ws.close(straumr_ws::CloseCode::NORMAL).unwrap();
    ws.finish().unwrap();
    ws.get_mut().close()
}

fn start(
    kind: Kind,
    acceptor: Acceptor,
    handshake: Duration,
    connections: usize,
) -> Running<AnyStop> {
    telling(kind, acceptor, handshake, connections).0
}

/// A server, what it tells and its numbers.
type Told = (Running<AnyStop>, mpsc::Receiver<ListenerEvent>, ServerStats);

fn telling(kind: Kind, acceptor: Acceptor, handshake: Duration, connections: usize) -> Told {
    timed(None, kind, acceptor, handshake, connections)
}

/// The same by a clock of the test's.
fn timed(
    clock: Option<&Arc<HandClock>>,
    kind: Kind,
    acceptor: Acceptor,
    handshake: Duration,
    connections: usize,
) -> Told {
    let clock = clock.map(HandClock::handle);
    let (tx, events) = mpsc::sync_channel(32);
    let stats;
    let running = match kind {
        Kind::CallbackServer => {
            let mut config = blocking::Config {
                exchange: straumr_server::ExchangeConfig {
                    keep_alive: true,
                    ..Default::default()
                },
                admission: straumr_server::Admission {
                    handshake_timeout: straumr_base::time::Timeout::After(handshake),
                    max_connections: connections,
                    max_pending: 1,
                    ..straumr_server::Admission::default()
                },
                ..blocking::Config::default()
            };
            config.transport.clocks.monotonic = clock;
            let server = blocking::Server::bind("127.0.0.1:0", config)
                .unwrap()
                .with_events(tx)
                .with_tls(acceptor);
            let addr = server.local_addr().unwrap();
            let stop = server.shutdown_handle();
            stats = stop.stats();
            let serve = move || {
                let left = server.serve_with_context(
                    straumr_server::blocking::Monitoring::Off,
                    |_, ctx| -> ContextAnswer {
                        Decision::Respond(Response::text(
                            straumr_server::FinalStatus::OK,
                            &describe(ctx.tls()),
                        ))
                    },
                );
                left.unwrap().survivors()
            };
            Running::on_thread(addr, stop, serve).any()
        }
        Kind::WebServer => {
            let (listener, addr) = support::loopback();
            let mut app = app();
            app.routes.add(
                straumr_server::Method::GET,
                "/wss",
                BodyLimit(0),
                straumr_server::web::Handler::blocking(|req| {
                    Reply::takeover(switch(&req), echo_blocking)
                }),
            );
            let mut server = web::blocking::Server::new(app)
                .tls(listener, acceptor)
                .with_events(tx);
            server.admission.handshake_timeout = straumr_base::time::Timeout::After(handshake);
            server.admission.max_connections = connections;
            server.admission.max_pending = 1;
            server.config.transport.clocks.monotonic = clock;
            stats = server.shutdown_handle().stats();
            Running::on_thread(addr, server.shutdown_handle(), move || {
                server.serve().unwrap().survivors()
            })
            .any()
        }
        Kind::TokioServer => {
            let (listener, addr) = support::loopback();
            let mut app = app();
            app.routes.add(
                straumr_server::Method::GET,
                "/wss",
                BodyLimit(0),
                straumr_server::web::Handler::future(|req| async move {
                    Reply::takeover_tokio(switch(&req), echo)
                }),
            );
            let mut server = runtime::Server::new(app).with_events(tx);
            server.admission.handshake_timeout = straumr_base::time::Timeout::After(handshake);
            server.admission.max_connections = connections;
            server.admission.max_pending = 1;
            server.config.transport.clocks.monotonic = clock;
            stats = server.stats();
            Running::on_runtime(addr, |stopped| async move {
                let listener = support::on_tokio(listener);
                server.tls(listener, acceptor, stopped).await
            })
            .any()
        }
    };
    (running, events, stats)
}

/// Returns once somebody waits for a place. Only one may, so another one is turned away then.
fn until_one_waits(addr: SocketAddr, events: &mpsc::Receiver<ListenerEvent>) {
    let mut third = tcp(addr);
    let event = support::next(events);
    assert!(matches!(event, ListenerEvent::Rejected { .. }), "{event:?}");
    assert_eq!(support::until_over(&mut third), b"");
}

async fn echo(up: web::Upgraded<runtime::Stream>) -> io::Result<()> {
    assert!(up.info.tls.is_some());
    let mut ws = straumr_ws::tokio::WebSocket::from_upgraded(
        up.stream,
        &up.leftover,
        straumr_ws::Connection::server(),
    )
    .map_err(std::io::Error::other)?;
    let text = ws.recv().await.unwrap().unwrap();
    ws.send(format!("echo {}", text.as_text().unwrap()).as_str())
        .await
        .unwrap();
    ws.close(straumr_ws::CloseCode::NORMAL).await.unwrap();
    ws.finish().await.unwrap();
    Ok(())
}

fn trust(identity: &Identity) -> ClientTargetBuilder {
    support::trusting(ClientPolicy::public(), identity)
}

/// A client for this version alone.
fn only(version: straumr_tls::tls::ProtocolVersion) -> ClientPolicy {
    ClientPolicy::public().versions(&[version])
}

fn tcp(addr: SocketAddr) -> Peer {
    Peer::loopback(addr)
}

#[expect(
    clippy::unwrap_in_result,
    reason = "Invalid fixture configuration must fail independently of the transport result"
)]
fn connect(addr: SocketAddr, config: ClientTargetBuilder) -> io::Result<TlsStream<Peer>> {
    TlsStream::new(
        tcp(addr),
        Connection::client(&config.build().unwrap()).unwrap(),
    )
    .map_err(straumr_tls::StreamError::into_io)
}

/// One keep-alive exchange whose body ends in the negotiated version.
fn ask(stream: &mut TlsStream<Peer>) -> String {
    stream.write_all(GET).unwrap();
    let mut out = String::new();
    while !out.contains("TLSv1_") || !out.ends_with(['2', '3']) {
        let mut buf = [0; 1024];
        let n = stream.read(&mut buf).unwrap();
        assert_ne!(n, 0, "{out}");
        out.push_str(std::str::from_utf8(&buf[..n]).unwrap());
    }
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    out
}

#[test]
fn custom_alpn_respects_membership_and_server_order() {
    let id = identity();
    let (h1, h2) = (b"http/1.1".to_vec(), b"h2".to_vec());
    for (protocols, expected) in [
        (vec![], &h1),
        (vec![h1.clone()], &h1),
        #[cfg(feature = "h2")]
        (vec![h1.clone(), h2.clone()], &h1),
        #[cfg(feature = "h2")]
        (vec![h2.clone(), h1.clone()], &h2),
    ] {
        let allows_h2 = protocols.contains(&h2);
        let config = ServerConfig::builder(ServerPolicy::public(), id.clone())
            .alpn(protocols)
            .build()
            .unwrap();
        for kind in apps() {
            let acceptor = Acceptor::with_config(&config).unwrap();
            let server = start(kind, acceptor.clone(), BEYOND, 8);
            let client = support::trusting(only(TLSv1_3), &id).alpn(vec![h2.clone(), h1.clone()]);
            let mut stream = connect(server.addr, client).unwrap();
            assert_eq!(
                stream.connection().alpn_selected(),
                Some(expected.as_slice())
            );
            if expected == &h1 {
                assert!(ask(&mut stream).contains("alpn=http/1.1"));
            }
            drop(stream);

            // A new certificate does not change what is offered.
            acceptor.set_identity(id.clone()).unwrap();
            let only_h2 = support::trusting(only(TLSv1_3), &id).alpn(vec![h2.clone()]);
            let opened = connect(server.addr, only_h2);
            if allows_h2 {
                assert_eq!(
                    opened.unwrap().connection().alpn_selected(),
                    Some(h2.as_slice())
                );
            } else {
                let error = opened.err().unwrap();
                assert_eq!(
                    straumr_tls::tls::Error::of(&error)
                        .and_then(straumr_tls::tls::Error::peer_alert),
                    Some(straumr_tls::tls::AlertDescription::NoApplicationProtocol),
                    "{kind:?}: {error:?}"
                );
            }
            server.finish();
        }
    }
}

/// It has said that it leaves, and nothing was under way. That the goodbye of the server
/// finds nobody any more is no failure of anything.
#[test]
fn a_client_that_leaves_with_its_goodbye_has_not_failed() {
    let (h1, h2) = (b"http/1.1".to_vec(), b"h2".to_vec());
    let mut told = Vec::new();
    for &kind in Kind::ALL {
        let id = identity();
        let acceptor = Acceptor::new(id.clone()).unwrap();
        let (server, events, stats) = telling(kind, acceptor, BEYOND, 32);
        let listening = events.recv_timeout(patience()).unwrap();
        assert!(matches!(listening, ListenerEvent::Listening { .. }));
        for (version, alpn) in [(TLSv1_2, &h1), (TLSv1_3, &h1), (TLSv1_3, &h2)] {
            if (!cfg!(feature = "h2") || kind == Kind::CallbackServer) && alpn == &h2 {
                continue;
            }
            // Elsewhere a reset can take along what had come before it.
            let resets: &[bool] = if cfg!(target_os = "linux") && alpn == &h1 {
                &[false, true]
            } else {
                &[false]
            };
            for &reset in resets {
                for _ in 0..4 {
                    let client = support::trusting(only(version), &id).alpn(vec![alpn.clone()]);
                    let mut peer = connect(server.addr, client).unwrap();
                    if alpn == &h2 {
                        let hello = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0";
                        peer.write_all(hello).unwrap();
                        // Until the server has nothing more to say: it takes a client
                        // that is gone before it has said goodbye for a failure.
                        let mut seen = Vec::new();
                        while !seen.ends_with(b"\0\0\0\x04\x01\0\0\0\0") {
                            let mut buf = [0; 1024];
                            let n = peer.read(&mut buf).unwrap();
                            assert_ne!(n, 0, "{seen:?}");
                            seen.extend_from_slice(&buf[..n]);
                        }
                    } else {
                        ask(&mut peer);
                    }
                    if reset {
                        // The system resets a connection that is closed with input left.
                        peer.write_all(GET).unwrap();
                        assert_ne!(peer.get_ref().peek(&mut [0]).unwrap(), 0);
                    }
                    peer.close().unwrap();
                    drop(peer);
                }
                // Before the stop, which would excuse it. Each of them had its place, and gives
                // that back once it has told what went wrong.
                support::until_open(&stats, 0, 0);
                for event in events.try_iter() {
                    let alpn = String::from_utf8_lossy(alpn);
                    told.push(format!("{kind:?} {version:?} {alpn} {reset}: {event:?}"));
                }
            }
        }
        server.finish();
        told.extend(
            support::without_the_end(events)
                .iter()
                .map(|event| format!("{kind:?}, late: {event:?}")),
        );
    }
    assert!(told.is_empty(), "{told:#?}");
}

#[test]
fn versions_names_alpn_and_clean_close() {
    for &kind in Kind::ALL {
        let id = identity();
        let server = start(kind, Acceptor::new(id.clone()).unwrap(), BEYOND, 8);
        let (h1, h2) = (b"http/1.1".to_vec(), b"h2".to_vec());
        let both = vec![h2.clone(), h1.clone()];
        for (version, alpn) in [
            (TLSv1_2, both.clone()),
            (TLSv1_3, both),
            (TLSv1_3, vec![h1.clone()]),
            (TLSv1_3, Vec::new()),
        ] {
            let mut s = connect(
                server.addr,
                support::trusting(only(version), &id).alpn(alpn.clone()),
            )
            .unwrap();
            // The web servers speak HTTP/2, on TLS 1.3 alone.
            let web = cfg!(feature = "h2") && kind != Kind::CallbackServer && version == TLSv1_3;
            let chosen = if web && alpn.contains(&h2) {
                Some(&h2[..])
            } else {
                alpn.last().map(|_| &h1[..])
            };
            assert_eq!(s.connection().alpn_selected(), chosen);
            if chosen == Some(&h2) {
                continue;
            }
            let seen = if chosen.is_some() { "http/1.1" } else { "-" };
            let group = match version {
                TLSv1_2 => "secp384r1",
                _ => "X25519MLKEM768",
            };
            let want = format!("group={group} sni=localhost alpn={seen} certs=0 {version:?}");
            assert!(ask(&mut s).ends_with(&want));
            assert!(ask(&mut s).ends_with(&want));
            s.write_all(LAST).unwrap();
            let mut rest = String::new();
            s.read_to_string(&mut rest).unwrap();
            assert!(s.connection().received_close_notify());
            assert!(rest.ends_with(&want), "{rest}");
        }
        // Without a common protocol there is no HTTP/1.1 fallback.
        let client = support::trusting(only(TLSv1_2), &id).alpn(vec![h2]);
        let error = connect(server.addr, client).err().unwrap();
        assert_eq!(
            straumr_tls::tls::Error::of(&error).and_then(straumr_tls::tls::Error::peer_alert),
            Some(straumr_tls::tls::AlertDescription::NoApplicationProtocol),
            "{kind:?}: {error:?}"
        );
        server.finish();
    }
}

/// The server asks for its better group and tells the handler that it did. It has
/// nothing for a client that only knows curves of 256 bits.
#[test]
fn a_retry_is_reported_and_curves_of_256_bits_alone_are_refused() {
    use straumr_tls::tls::NamedGroup::{Secp256r1, Secp384r1, X25519};
    for &kind in Kind::ALL {
        let id = identity();
        let server = start(kind, Acceptor::new(id.clone()).unwrap(), BEYOND, 8);
        // It has a key for P-384, which the server would take, and none for what it prefers.
        let policy = ClientPolicy::public().first_shares(&[Secp384r1]);
        let classic = support::trusting(policy, &id);
        let mut s = connect(server.addr, classic).unwrap();
        assert!(ask(&mut s).contains("group=X25519MLKEM768(retried) "));
        for groups in [&[Secp256r1][..], &[X25519], &[X25519, Secp256r1]] {
            let old = ClientPolicy::public().key_exchange_groups(groups);
            let error = connect(server.addr, support::trusting(old, &id))
                .err()
                .unwrap();
            assert_eq!(
                straumr_tls::tls::Error::of(&error).and_then(straumr_tls::tls::Error::peer_alert),
                Some(straumr_tls::tls::AlertDescription::HandshakeFailure),
                "{kind:?} {groups:?}: {error:?}"
            );
        }
        drop(s);
        server.finish();
    }
}

/// Private listeners accept public clients after a retry for the larger hybrid.
#[test]
fn a_private_acceptor_serves_private_clients() {
    use straumr_tls::tls::{Error, NamedGroup};
    for &kind in Kind::ALL {
        let id = identity();
        let server = start(kind, Acceptor::private(id.clone()).unwrap(), BEYOND, 8);
        let ours = support::trusting(ClientPolicy::private(), &id);
        let mut s = connect(server.addr, ours).unwrap();
        assert!(ask(&mut s).contains("group=SecP384r1MLKEM1024 "));
        let classic = [NamedGroup::Secp384r1, NamedGroup::X25519];
        for policy in [ClientPolicy::public(), ClientPolicy::public().hybrid_only()] {
            let mut peer = connect(server.addr, support::trusting(policy, &id)).unwrap();
            assert!(ask(&mut peer).contains("group=SecP384r1MLKEM1024(retried) "));
        }
        for policy in [
            ClientPolicy::public().key_exchange_groups(&[NamedGroup::X25519MlKem768]),
            only(TLSv1_2),
            only(TLSv1_3).key_exchange_groups(&classic),
        ] {
            let error = connect(server.addr, support::trusting(policy, &id))
                .err()
                .unwrap();
            assert!(Error::of(&error).unwrap().peer_alert().is_some());
        }
        drop(s);
        server.finish();
    }
}

/// What a client says first, which is all that this takes down.
struct Hello(Vec<u8>);
impl Read for Hello {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(ErrorKind::ConnectionAborted.into())
    }
}
impl Write for Hello {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Stop after the first byte of the server flight, with the handshake in progress.
fn mid_handshake(addr: SocketAddr, id: &Identity) -> Peer {
    let mut hello = Hello(Vec::new());
    let client = Connection::client(&trust(id).build().unwrap()).unwrap();
    assert!(TlsStream::new(&mut hello, client).is_err());
    let mut peer = tcp(addr);
    peer.write_all(&hello.0).unwrap();
    peer.read_exact(&mut [0]).unwrap();
    peer
}

/// The time stands still but where the test moves it. So nobody is held up by those who stall,
/// and each has its whole time and no more, however slow the machine is.
#[test]
fn stalled_dripping_and_garbage_handshakes() {
    let budget = Duration::from_millis(1500);
    let least = Duration::from_nanos(1);
    for &kind in Kind::ALL {
        let id = identity();
        let clock = HandClock::new();
        let acceptor = Acceptor::new(id.clone()).unwrap();
        let (server, events, stats) = timed(Some(&clock), kind, acceptor, budget, 8);
        // The time of these runs once they have an answer. Nothing tells of the others below.
        let mut answered = [(); 2].map(|()| mid_handshake(server.addr, &id));
        let silent = tcp(server.addr);
        let mut partial = tcp(server.addr);
        partial.write_all(&[22, 3, 1, 1, 0, 1]).unwrap();
        // Whoever does not speak TLS is refused at the first byte, and not in HTTP. Each has gone
        // by the end of its round: the server may wait for that, by a clock that stands still.
        for said in [GET, &[b'G'; 20000][..]] {
            let mut foreign = tcp(server.addr);
            drop(foreign.write_all(said));
            let mut reply = Vec::new();
            drop(foreign.read_to_end(&mut reply));
            assert!(!reply.starts_with(b"HTTP"));
        }
        // The four before them are still pending, and nobody else waits for that.
        ask(&mut connect(server.addr, trust(&id)).unwrap());
        support::until_open(&stats, 4, 0);

        // Parts of a record that is never whole come over the whole of the time.
        let quarter = budget / 4;
        for byte in [23, 3, 3] {
            answered[1].write_all(&[byte]).unwrap();
            // If the server has yet to read it, this shows less of what a part buys: nothing.
            // real-time: nothing tells the client that it has.
            thread::sleep(Duration::from_millis(25));
            clock.advance(quarter);
        }
        clock.advance(quarter - least);
        ask(&mut connect(server.addr, trust(&id)).unwrap());
        support::until_open(&stats, 4, 0);
        // The clock stays there until both have gone.
        clock.advance(least);
        for peer in &mut answered {
            let _flight = support::until_over(peer);
        }
        // The server may have got to the others later, and they have as much time from then on.
        let mut others = [silent, partial];
        eventually("the end of the others", || {
            clock.advance(quarter);
            stats.connections().open == 0
        });
        for peer in &mut others {
            let _alert = support::until_over(peer);
        }
        server.finish();
        let late = support::without_the_end(events)
            .into_iter()
            .filter(|event| {
                matches!(
                    event,
                    ListenerEvent::Failure {
                        phase: Phase::Handshake,
                        cause: FailureCause::Timeout,
                        ..
                    }
                )
            });
        assert_eq!(late.count(), 4, "{kind:?}");
    }
}

#[test]
fn handshakes_hold_an_admission_slot() {
    let id = identity();
    for kind in apps() {
        let clock = HandClock::new();
        let acceptor = Acceptor::new(id.clone()).unwrap();
        let (server, events, _) = timed(Some(&clock), kind, acceptor, BEYOND, 1);
        let stalled = tcp(server.addr);
        let waiting = tcp(server.addr);
        // It begins its handshake at once, and gets on with it only after the first has gone.
        let gone = Arc::new(AtomicBool::new(false));
        let freed = Arc::clone(&gone);
        let client = Connection::client(&trust(&id).build().unwrap()).unwrap();
        let asking = thread::spawn(move || {
            let mut stream = TlsStream::new(waiting, client).unwrap();
            assert!(freed.load(Ordering::SeqCst), "it had no place yet");
            ask(&mut stream);
        });
        until_one_waits(server.addr, &events);
        // For the end of the grace that the first has, which has the place.
        let grace = straumr_server::Admission::default().head_grace;
        eventually("the grace of the first", || {
            clock.waiting(straumr_test_support::Wait::One(
                grace.expect("finite test budget"),
            ))
        });
        gone.store(true, Ordering::SeqCst);
        drop(stalled);
        straumr_test_wait::joined("asking", patience(), asking);
        server.finish();
    }

    let (tx, events) = mpsc::sync_channel(8);
    let clock = HandClock::new();
    let budget = Duration::from_millis(300);
    let mut config = blocking::Config {
        admission: straumr_server::Admission {
            max_connections: 1,
            handshake_timeout: straumr_base::time::Timeout::After(budget),

            max_pending: 0,
            ..straumr_server::Admission::default()
        },
        ..blocking::Config::default()
    };
    config.transport.clocks.monotonic = Some(clock.handle());
    let server = blocking::Server::bind("127.0.0.1:0", config)
        .unwrap()
        .with_tls(Acceptor::new(id.clone()).unwrap())
        .with_events(tx);
    let addr = server.local_addr().unwrap();
    let stop = server.shutdown_handle();
    let join = thread::spawn(move || {
        server.serve(|_| -> Answer {
            Decision::Respond(Response::new(straumr_server::FinalStatus::NO_CONTENT))
        })
    });
    let _stalled = tcp(addr);
    support::until_open(&stop.stats(), 1, 0);
    assert!(connect(addr, trust(&id)).is_err());
    let rejected = support::next(&events);
    assert!(matches!(rejected, ListenerEvent::Rejected { .. }));
    // Its time may begin only now, for all that anybody can tell.
    let stats = stop.stats();
    eventually("the end of the first", || {
        clock.advance(budget);
        stats.connections().open == 0
    });
    match support::next(&events) {
        ListenerEvent::Failure { phase, error, .. } => {
            assert_eq!(phase, Phase::Handshake);
            assert_eq!(error.kind(), ErrorKind::TimedOut);
        }
        other => panic!("{other:?}"),
    }
    stop.shutdown();
    assert_eq!(
        straumr_test_wait::joined("server", patience(), join)
            .unwrap()
            .survivors(),
        0
    );
}

// The first peer has shaken hands and holds the only slot. The next one waits
// for longer than its own handshake may take.
straumr_test_wait::isolated_test!(
    waiting_for_a_slot_costs_nothing_of_the_handshake,
    waiting_for_a_slot
);

fn waiting_for_a_slot() {
    let _capture = straumr_test_events::process_events::listen();
    let budget = Duration::from_millis(700);
    for &kind in Kind::ALL {
        let id = identity();
        let clock = HandClock::new();
        let acceptor = Acceptor::new(id.clone()).unwrap();
        let (server, events, stats) = timed(Some(&clock), kind, acceptor.clone(), budget, 1);
        let holder = connect(server.addr, trust(&id)).unwrap();
        eventually("the server's end of the handshake", || {
            let id = stats.server().expect("a running server has an identity");
            straumr_test_events::process_events::snapshot().iter().filter_map(straumr_diagnostics::Event::get::<straumr_server::telemetry::Event>).any(|event| matches!(event,
                straumr_server::telemetry::Event::ServerTlsEstablished {connection, ..} if connection.server == Some(id)
            ))
        });
        let waiting = tcp(server.addr);
        until_one_waits(server.addr, &events);
        clock.advance(budget * 2);
        // It gets the certificate that is there as it begins, not that of its arrival.
        let renewed = identity();
        acceptor.set_identity(renewed.clone()).unwrap();
        drop(holder);
        let client = Connection::client(&trust(&renewed).build().unwrap()).unwrap();
        ask(&mut TlsStream::new(waiting, client).unwrap());
        server.finish();
    }
}

/// A handshake that the connection's own budget cuts short is not blamed on
/// the handshake.
#[test]
fn a_connection_budget_that_ends_a_handshake_is_named() {
    let total = Duration::from_millis(100);
    let id = identity();
    let acceptor = Acceptor::new(id.clone()).unwrap();
    let listener = TcpListener::loopback();
    let addr = listener.local_addr().unwrap();
    for web in [false, true] {
        let clock = HandClock::new();
        let (tx, events) = mpsc::sync_channel(8);
        let listener = listener.try_clone().unwrap();
        let (stop, join) = if web {
            let mut server = web::blocking::Server::new(app())
                .tls(listener, acceptor.clone())
                .with_events(tx);
            server.config.transport.clocks.monotonic = Some(clock.handle());
            server.config.transport.connection_timeout = straumr_base::time::Timeout::After(total);
            (
                server.shutdown_handle(),
                thread::spawn(move || server.serve()),
            )
        } else {
            let mut config = blocking::Config::default();
            config.transport.clocks.monotonic = Some(clock.handle());
            config.transport.connection_timeout = straumr_base::time::Timeout::After(total);
            let server = blocking::Server::from_listener(listener, config)
                .unwrap()
                .with_tls(acceptor.clone())
                .with_events(tx);
            (
                server.shutdown_handle(),
                thread::spawn(move || {
                    server.serve(|_| -> Answer {
                        Decision::Respond(Response::new(straumr_server::FinalStatus::NO_CONTENT))
                    })
                }),
            )
        };
        let _stalled = mid_handshake(addr, &id);
        clock.advance(total);
        match support::next(&events) {
            ListenerEvent::Failure { phase, cause, .. } => {
                assert_eq!(phase, Phase::Connection);
                let expired = straumr_server::Cancelled::ConnectionDeadline;
                assert_eq!(cause, straumr_server::FailureCause::Cancelled(expired));
            }
            other => panic!("{other:?}"),
        }
        stop.shutdown();
        assert_eq!(
            straumr_test_wait::joined("server", patience(), join)
                .unwrap()
                .survivors(),
            0
        );
    }
}

#[test]
fn shutdown_ends_handshakes_and_says_goodbye_to_idle_peers() {
    for &kind in Kind::ALL {
        let id = identity();
        let acceptor = Acceptor::new(id.clone()).unwrap();
        let (server, _events, stats) = telling(kind, acceptor, BEYOND, 8);
        let mut partial = tcp(server.addr);
        partial.write_all(&[22, 3, 1, 1, 0, 1]).unwrap();
        let mut idle = connect(server.addr, trust(&id)).unwrap();
        ask(&mut idle);
        let mut fresh = connect(server.addr, trust(&id)).unwrap();
        // One of them is idle, and the server is done with its answer.
        support::until_open(&stats, 3, 1);
        // real-time: nothing tells how far the others are. They end the same.
        thread::sleep(Duration::from_millis(50));
        let stopped = Instant::now();
        server.stop();
        for peer in [&mut idle, &mut fresh] {
            assert_eq!(peer.read(&mut [0; 8]).unwrap(), 0, "{kind:?}");
            assert!(peer.connection().received_close_notify());
        }
        assert_eq!(server.ended(), 0);
        // Perhaps with an alert.
        let _last = support::until_over(&mut partial);
        assert!(stopped.elapsed() < PROMPT, "{kind:?}");
    }
}

#[test]
fn abandoned_response_has_no_close_notify() {
    for kind in apps() {
        let id = identity();
        let server = start(kind, Acceptor::new(id.clone()).unwrap(), BEYOND, 8);
        let mut s = connect(server.addr, trust(&id)).unwrap();
        s.write_all(b"GET /broken HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut out = Vec::new();
        let error = s.read_to_end(&mut out).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
        assert!(!s.connection().received_close_notify());
        assert!(out.starts_with(b"HTTP/1.1 200"));
        server.finish();
    }
}

#[test]
fn truncated_upload_and_disconnects() {
    let id = identity();
    let config = blocking::Config {
        ..blocking::Config::default()
    };
    let server = blocking::Server::bind("127.0.0.1:0", config)
        .unwrap()
        .with_tls(Acceptor::new(id.clone()).unwrap());
    let addr = server.local_addr().unwrap();
    let stop = server.shutdown_handle();
    let (tx, seen) = mpsc::channel();
    let join = thread::spawn(move || {
        server.serve_with_context(
            straumr_server::blocking::Monitoring::Disconnect(Default::default()),
            move |_, _| {
                let tx = tx.clone();
                Decision::ReadBody(
                    move |body: Result<Vec<u8>, ReceiveError>, ctx: &blocking::Context<'_>| {
                        let bytes = match body {
                            Err(ReceiveError::Io(e)) => {
                                tx.send(format!("{:?}", e.kind())).unwrap();
                                return Ok(Response::new(straumr_server::FinalStatus::BAD_REQUEST));
                            }
                            body => body.unwrap(),
                        };
                        tx.send("started".into()).unwrap();
                        let (_hold, rx) = blocking::reply_channel::<()>();
                        let end = Instant::now() + Duration::from_millis(300);
                        let result =
                            ctx.wait(&rx, straumr_base::time::TimeBase::System.reading(end));
                        tx.send(format!("waited {}", result.is_ok())).unwrap();
                        result?;
                        Ok(Response::new(straumr_server::FinalStatus::OK).body(bytes))
                    },
                )
            },
        )
    });
    let head = b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\n";

    let mut s = connect(addr, trust(&id)).unwrap();
    s.write_all(head).unwrap();
    s.write_all(b"ab").unwrap();
    drop(s);
    assert_eq!(seen.recv_timeout(patience()).unwrap(), "UnexpectedEof");

    // Both a goodbye and a bare FIN cancel the wait.
    for clean in [true, false] {
        let mut s = connect(addr, trust(&id)).unwrap();
        s.write_all(head).unwrap();
        s.write_all(b"abc").unwrap();
        assert_eq!(seen.recv_timeout(patience()).unwrap(), "started");
        if clean {
            s.close().unwrap();
        } else {
            s.get_mut().shutdown(std::net::Shutdown::Write).unwrap();
        }
        assert_eq!(seen.recv_timeout(patience()).unwrap(), "waited false");
        let mut out = Vec::new();
        drop(s.read_to_end(&mut out));
        assert!(out.is_empty());
    }

    // Records that arrive during the wait leave the session in step, even
    // when they make the probe write.
    let mut s = connect(addr, trust(&id)).unwrap();
    s.write_all(head).unwrap();
    s.write_all(b"abc").unwrap();
    assert_eq!(seen.recv_timeout(patience()).unwrap(), "started");
    s.request_key_update().unwrap();
    s.write_all(&[b'x'; 40000]).unwrap();
    s.request_key_update().unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    assert_eq!(seen.recv_timeout(patience()).unwrap(), "waited true");
    assert!(out.ends_with(b"\r\n\r\nabc"));
    stop.shutdown();
    assert_eq!(
        straumr_test_wait::joined("server", patience(), join)
            .unwrap()
            .survivors(),
        0
    );
}

#[test]
fn client_certificates_reach_the_handler() {
    use straumr_base::entropy::OsRng;
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};
    use straumr_pki::x509::{CertSigner, DistinguishedName};
    let key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut OsRng).unwrap();
    let cert = Issuer::self_signed(
        CertSigner::Ecdsa(&key),
        Profile::new(
            &DistinguishedName::common_name("client"),
            &CertSigner::Ecdsa(&key).public_key(),
            &straumr_test_tls::validity(),
            1,
            straumr_pki::x509::DeclaredRole::EndEntity,
        )
        .with_names(&straumr_pki::x509::GeneralName::hosts(["client"]).unwrap())
        .unwrap(),
    )
    .unwrap();
    let chain = vec![cert.to_der().to_vec()];
    let own = straumr_tls::tls::Identity::new(chain.clone(), SigningKey::Ecdsa(key)).unwrap();
    for &kind in Kind::ALL {
        let id = identity();
        let mut roots = RootCertStore::new();
        roots.add_der(chain[0].clone()).unwrap();
        let config = ServerConfig::builder(ServerPolicy::public(), id.clone())
            .client_auth(
                ClientAuth::new(roots, straumr_tls::tls::ClientAuthMode::Required).unwrap(),
            )
            .build()
            .unwrap();
        let acceptor = Acceptor::with_config(&config).unwrap();
        let server = start(kind, acceptor, BEYOND, 8);
        for version in [TLSv1_2, TLSv1_3] {
            let config = support::trusting(only(version), &id).identity(own.clone());
            let out = ask(&mut connect(server.addr, config).unwrap());
            assert!(out.contains("certs=1"), "{out}");
            let anonymous = connect(server.addr, support::trusting(only(version), &id));
            // A TLS 1.3 client learns of the refusal with its first read.
            let refused = anonymous.and_then(|mut s| {
                s.write_all(GET)?;
                s.read(&mut [0; 64])
            });
            assert!(refused.is_err());
        }
        server.finish();
    }
}

#[test]
fn identities_and_configuration() {
    let refused = |alpn: &[&[u8]]| {
        let config = ServerConfig::builder(ServerPolicy::public(), identity())
            .alpn(alpn.iter().map(|name| name.to_vec()).collect());
        let made = Acceptor::with_config(&config.build().unwrap());
        made.err()
            .map(|error| InvalidSetting::of(&error.into()).unwrap())
    };
    assert_eq!(refused(&[b"http/1.1"]), None);
    #[cfg(feature = "h2")]
    assert_eq!(refused(&[b"http/1.1", b"h2"]), None);
    // A client of TLS 1.2 would be left without any.
    #[cfg(feature = "h2")]
    assert_eq!(refused(&[b"h2"]), Some(InvalidSetting::Http11Missing));
    #[cfg(not(feature = "h2"))]
    {
        assert_eq!(
            refused(&[b"http/1.1", b"h2"]),
            Some(InvalidSetting::UnknownProtocol)
        );
        assert_eq!(refused(&[b"h2"]), Some(InvalidSetting::UnknownProtocol));
    }
    let other = refused(&[b"http/1.1", b"other"]);
    assert_eq!(other, Some(InvalidSetting::UnknownProtocol));
    assert!(Identity::self_signed_loopback(&["not a name"]).is_err());
}

/// What a driver would not speak is never agreed on, whoever makes the handshake.
#[tokio::test(flavor = "current_thread")]
#[cfg(feature = "h2")]
async fn a_driver_offers_what_it_speaks() {
    use straumr_server::{HttpProtocol, web::OpeningError};
    let id = identity();
    let acceptor = Acceptor::new(id.clone()).unwrap();
    let both: &[&[u8]] = &[b"h2", b"http/1.1"];
    for (on, offered, chosen) in [
        (true, both, Some(Some(HttpProtocol::Http2))),
        (true, &[], Some(None)),
        (false, both, Some(Some(HttpProtocol::Http1))),
        (false, &both[..1], None),
    ] {
        let config = || web::Config {
            http2: on.then(web::Http2::default),
            ..web::Config::default()
        };
        let offer = trust(&id).alpn(offered.iter().map(|name| name.to_vec()).collect());
        let (near, far) = tokio::io::duplex(1 << 16);
        let client =
            TlsStream::new_async(near, Connection::client(&offer.build().unwrap()).unwrap());
        let opening = runtime::Opening::new(config());
        assert_eq!(opening.offer().contains(&HttpProtocol::Http2), on);
        let accepting = opening.accept_tls(&acceptor, far);
        let (client, accepted) = straumr_test_wait::join_woken!(client, accepting);
        let Some(chosen) = chosen else {
            assert!(accepted.is_err());
            let error = client.err().unwrap().into_io();
            assert_eq!(
                straumr_tls::tls::Error::of(&error).and_then(straumr_tls::tls::Error::peer_alert),
                Some(straumr_tls::tls::AlertDescription::NoApplicationProtocol)
            );
            continue;
        };
        let (client, _served) = (client.unwrap(), accepted.unwrap());
        let named = client.connection().alpn_selected();
        assert_eq!(named, chosen.map(HttpProtocol::alpn));

        // The same for somebody else's handshake, who has to say what that has chosen.
        let foreign = |selected| {
            let opened = runtime::Opening::new(config()).foreign_tls((), selected);
            opened.map(drop).map_err(|error| {
                assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
                *error.get_ref().unwrap().downcast_ref().unwrap()
            })
        };
        assert_eq!(foreign(named), Ok(()));
        assert_eq!(foreign(None), Ok(()));
        for unknown in [&b""[..], b"h3", b"http/1.0"] {
            assert_eq!(foreign(Some(unknown)), Err(OpeningError::Unoffered));
        }
        let http2 = if on {
            Ok(())
        } else {
            Err(OpeningError::Unoffered)
        };
        assert_eq!(foreign(Some(b"h2")), http2);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn mixed_tokio_listener_preserves_tls_identity() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };
    let id = identity();
    let clear = TcpListener::loopback();
    let secure = TcpListener::loopback();
    let http = clear.local_addr().unwrap();
    let https = secure.local_addr().unwrap();
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(|req| async move {
            let body = match (req.info().connection.listener.0, req.info().tls.clone()) {
                (0, None) => "plain".to_owned(),
                (1, Some(info)) => describe(Some(&info)),
                _ => panic!("wrong listener security"),
            };
            Response::text(straumr_server::FinalStatus::OK, &body)
        }),
    );
    let (stop, rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(runtime::Server::new(app).serve(
        [
            runtime::Listener::Tcp(clear),
            runtime::Listener::Tls(secure, Acceptor::new(id.clone()).unwrap()),
        ],
        async { rx.await.unwrap() },
    ));
    let mut plain = TcpStream::dial(http).await.unwrap();
    plain.write_all(LAST).await.unwrap();
    let mut out = String::new();
    plain.read_to_string(&mut out).await.unwrap();
    assert!(out.ends_with("plain"), "{out}");
    let client = Connection::client(&trust(&id).build().unwrap()).unwrap();
    let mut stream = TlsStream::new_async(TcpStream::dial(https).await.unwrap(), client)
        .await
        .unwrap();
    stream.write_all(LAST).await.unwrap();
    out.clear();
    stream.read_to_string(&mut out).await.unwrap();
    assert!(out.contains("sni=localhost"), "{out}");
    assert!(stream.connection().received_close_notify());
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}

use straumr_pki::issue::{Issuer, Profile};
