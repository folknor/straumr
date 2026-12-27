//! HTTPS over every listener, against our own client, OpenSSL and Node.
#![cfg(all(feature = "web", feature = "tls", feature = "tokio"))]
use std::{
    io::{self, ErrorKind, Read, Write},
    net::{SocketAddr, TcpListener},
    process::Stdio,
    sync::mpsc,
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use straumr_server::{
    BodyError, BodyLimit, EventSink, FailureCause, InvalidSetting, ListenerEvent, Phase, Response,
    blocking::{self, Decision},
    tls::{Acceptor, Identity, Info},
    web::{self, App, ContextInfo, Reply, runtime},
};
use straumr_test_support::Peer;
use straumr_tls::{
    TlsStream,
    tls::{
        ClientAuth, ClientConfig, ClientConfigBuilder, ClientPolicy, Connection,
        ProtocolVersion::{TLSv1_2, TLSv1_3},
        RootCertStore, ServerConfig, ServerPolicy, SigningKey, Trust,
    },
};
use straumr_ws::ServerHandshake;

mod lifecycle;

const TIME: Duration = Duration::from_secs(5);
const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
const LAST: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
type Answer = Decision<fn(Result<Vec<u8>, BodyError>) -> Response>;
type Finish = fn(
    Result<Vec<u8>, BodyError>,
    &blocking::Context<'_>,
) -> Result<Response, straumr_server::Cancelled>;
type ContextAnswer = Decision<Finish>;

fn identity() -> Identity {
    Identity::self_signed(&["localhost", "::1"]).unwrap()
}

fn describe(info: Option<&Info>) -> String {
    let info = info.expect("TLS info");
    format!(
        "group={}{} sni={} alpn={} certs={} {:?}",
        info.handshake.group.name(),
        if info.handshake.retried {
            "(retried)"
        } else {
            ""
        },
        info.server_name.as_deref().unwrap_or("-"),
        String::from_utf8_lossy(info.alpn.as_deref().unwrap_or(b"-")),
        info.client_certificates.len(),
        info.handshake.version,
    )
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Blocking,
    Tokio,
    Threads,
}
const ALL: [Kind; 3] = [Kind::Blocking, Kind::Tokio, Kind::Threads];
/// Those that serve an `App`.
const APPS: [Kind; 2] = [Kind::Tokio, Kind::Threads];

struct Running {
    addr: SocketAddr,
    stop: Box<dyn Fn()>,
    join: JoinHandle<()>,
}
impl Running {
    /// Stop and require a prompt end.
    fn finish(self) {
        (self.stop)();
        self.ended();
    }
    fn ended(self) {
        let start = Instant::now();
        while !self.join.is_finished() {
            assert!(start.elapsed() < Duration::from_secs(2), "slow shutdown");
            thread::sleep(Duration::from_millis(5));
        }
        self.join.join().unwrap();
    }
}

fn app() -> App {
    let mut app = App::default();
    app.route(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        |req| async move {
            Response::text(
                straumr_server::FinalStatus::OK,
                &describe(req.info.tls.as_deref()),
            )
        },
    );
    app.route(
        straumr_server::Method::GET,
        "/broken",
        BodyLimit(0),
        |_| async {
            struct Broken;
            impl Read for Broken {
                fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                    Err(io::Error::other("lost the source"))
                }
            }
            Reply::reader(
                Response::new(straumr_server::FinalStatus::OK),
                Some(9),
                Read::chain(&b"part"[..], Broken),
            )
        },
    );
    app.route(
        straumr_server::Method::GET,
        "/ws",
        BodyLimit(0),
        |req| async move { Reply::upgrade(switch(&req), ()) },
    );
    app
}

fn switch(req: &web::Request) -> Response {
    let h = req.head.view();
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
            Err(e) => assert!(e.is_timeout() && up.info.stopping()),
        }
    };
    ws.send_text(&format!("echo {}", text.as_text().unwrap()))
        .unwrap();
    ws.close(straumr_ws::CloseCode::NORMAL, "").unwrap();
    ws.finish().unwrap();
    ws.get_mut().close()
}

fn start(kind: Kind, acceptor: Acceptor, handshake: Duration, connections: usize) -> Running {
    telling(kind, acceptor, handshake, connections).0
}

/// A server and what it tells.
fn telling(
    kind: Kind,
    acceptor: Acceptor,
    handshake: Duration,
    connections: usize,
) -> (Running, mpsc::Receiver<ListenerEvent>) {
    let (tx, events) = mpsc::sync_channel(32);
    let running = match kind {
        Kind::Blocking => {
            let config = blocking::Config {
                exchange: straumr_server::ExchangeConfig {
                    keep_alive: true,
                    ..Default::default()
                },
                admission: straumr_server::Admission {
                    handshake_timeout: handshake,
                    max_connections: connections,
                    max_pending: 1,
                    ..straumr_server::Admission::default()
                },
                ..blocking::Config::default()
            };
            let server = blocking::Server::bind("127.0.0.1:0", config)
                .unwrap()
                .with_events(tx)
                .with_tls(acceptor);
            let addr = server.local_addr().unwrap();
            let stop = server.shutdown_handle();
            let join = thread::spawn(move || {
                let left = server.serve_with_context(|_, ctx| -> ContextAnswer {
                    Decision::Respond(Response::text(
                        straumr_server::FinalStatus::OK,
                        &describe(ctx.tls()),
                    ))
                });
                assert_eq!(left.unwrap(), 0);
            });
            Running {
                addr,
                stop: Box::new(move || stop.shutdown()),
                join,
            }
        }
        Kind::Threads => {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let mut app = app();
            app.blocking_route(straumr_server::Method::GET, "/wss", BodyLimit(0), |req| {
                Reply::takeover(switch(&req), echo_blocking)
            });
            let mut server = web::blocking::Server::new(app)
                .tls(listener, acceptor)
                .with_events(tx);
            server.admission.handshake_timeout = handshake;
            server.admission.max_connections = connections;
            server.admission.max_pending = 1;
            let stop = server.shutdown_handle();
            let join = thread::spawn(move || assert_eq!(server.serve().unwrap(), 0));
            Running {
                addr,
                stop: Box::new(move || stop.shutdown()),
                join,
            }
        }
        Kind::Tokio => {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            listener.set_nonblocking(true).unwrap();
            let (stop, mut stopped) = tokio::sync::watch::channel(false);
            let mut app = app();
            app.route(
                straumr_server::Method::GET,
                "/wss",
                BodyLimit(0),
                |req| async move { Reply::takeover_tokio(switch(&req), echo) },
            );
            let mut server = runtime::Server::new(app).with_events(tx);
            server.admission.handshake_timeout = handshake;
            server.admission.max_connections = connections;
            server.admission.max_pending = 1;
            let join = thread::spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(async {
                        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                        let stop = async {
                            stopped.wait_for(|v| *v).await.unwrap();
                        };
                        server.tls(listener, acceptor, stop).await
                    })
                    .unwrap();
            });
            Running {
                addr,
                stop: Box::new(move || {
                    stop.send_replace(true);
                }),
                join,
            }
        }
    };
    (running, events)
}

async fn echo(up: web::Upgraded<runtime::Stream>) -> io::Result<()> {
    assert!(up.info.tls.is_some());
    let mut ws = straumr_ws::tokio::WebSocket::from_upgraded(
        up.stream,
        &up.leftover,
        straumr_ws::Connection::server(),
    );
    let text = ws.recv().await.unwrap().unwrap();
    ws.send(format!("echo {}", text.as_text().unwrap()).as_str())
        .await
        .unwrap();
    ws.close(straumr_ws::CloseCode::NORMAL, "").await.unwrap();
    ws.finish().await.unwrap();
    Ok(())
}

fn trust(identity: &Identity) -> ClientConfigBuilder {
    trust_under(ClientPolicy::public(), identity)
}

fn trust_under(policy: ClientPolicy, identity: &Identity) -> ClientConfigBuilder {
    let mut roots = RootCertStore::new();
    roots.add_pem(&identity.certificate_pem()).unwrap();
    ClientConfig::builder(policy, Trust::roots(roots).unwrap()).server_name("localhost")
}

/// A client for this version alone.
fn only(version: straumr_tls::tls::ProtocolVersion) -> ClientPolicy {
    ClientPolicy::public().versions(&[version])
}

fn tcp(addr: SocketAddr) -> Peer {
    Peer::connect(addr, TIME)
}

#[expect(
    clippy::unwrap_in_result,
    reason = "Invalid fixture configuration must fail independently of the transport result"
)]
fn connect(addr: SocketAddr, config: ClientConfigBuilder) -> io::Result<TlsStream<Peer>> {
    TlsStream::new(
        tcp(addr),
        Connection::client(&config.build().unwrap()).unwrap(),
    )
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
        (vec![h1.clone(), h2.clone()], &h1),
        (vec![h2.clone(), h1.clone()], &h2),
    ] {
        let allows_h2 = protocols.contains(&h2);
        let config = ServerConfig::builder(ServerPolicy::public(), id.clone())
            .alpn(protocols)
            .build()
            .unwrap();
        for kind in APPS {
            let acceptor = Acceptor::with_config(&config).unwrap();
            let server = start(kind, acceptor.clone(), TIME, 8);
            let client = trust_under(only(TLSv1_3), &id).alpn(vec![h2.clone(), h1.clone()]);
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
            let only_h2 = trust_under(only(TLSv1_3), &id).alpn(vec![h2.clone()]);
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
    for kind in ALL {
        let id = identity();
        let (server, events) = telling(kind, Acceptor::new(id.clone()).unwrap(), TIME, 32);
        for (version, alpn) in [(TLSv1_2, &h1), (TLSv1_3, &h1), (TLSv1_3, &h2)] {
            if kind == Kind::Blocking && alpn == &h2 {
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
                    let client = trust_under(only(version), &id).alpn(vec![alpn.clone()]);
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
                // Before the stop, which would excuse it.
                while let Ok(event) = events.recv_timeout(Duration::from_millis(100)) {
                    if matches!(event, ListenerEvent::Listening { .. }) {
                        continue;
                    }
                    let alpn = String::from_utf8_lossy(alpn);
                    told.push(format!("{kind:?} {version:?} {alpn} {reset}: {event:?}"));
                }
            }
        }
        server.finish();
        told.extend(
            lifecycle::without_the_end(events)
                .iter()
                .map(|event| format!("{kind:?}, late: {event:?}")),
        );
    }
    assert!(told.is_empty(), "{told:#?}");
}

#[test]
fn versions_names_alpn_and_clean_close() {
    for kind in ALL {
        let id = identity();
        let server = start(kind, Acceptor::new(id.clone()).unwrap(), TIME, 8);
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
                trust_under(only(version), &id).alpn(alpn.clone()),
            )
            .unwrap();
            // The web servers speak HTTP/2, on TLS 1.3 alone.
            let web = kind != Kind::Blocking && version == TLSv1_3;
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
        let client = trust_under(only(TLSv1_2), &id).alpn(vec![h2]);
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
/// nothing for a client that only knows P-256.
#[test]
fn a_retry_is_reported_and_p256_alone_is_refused() {
    use straumr_tls::tls::NamedGroup::{Secp256r1, Secp384r1};
    for kind in ALL {
        let id = identity();
        let server = start(kind, Acceptor::new(id.clone()).unwrap(), TIME, 8);
        // It has a key for P-384, which the server would take, and none for what it prefers.
        let policy = ClientPolicy::public().first_shares(&[Secp384r1]);
        let classic = trust_under(policy, &id);
        let mut s = connect(server.addr, classic).unwrap();
        assert!(ask(&mut s).contains("group=X25519MLKEM768(retried) "));
        let old = trust_under(
            ClientPolicy::public().key_exchange_groups(&[Secp256r1]),
            &id,
        );
        let error = connect(server.addr, old).err().unwrap();
        assert_eq!(
            straumr_tls::tls::Error::of(&error).and_then(straumr_tls::tls::Error::peer_alert),
            Some(straumr_tls::tls::AlertDescription::HandshakeFailure),
            "{kind:?}: {error:?}"
        );
        drop(s);
        server.finish();
    }
}

/// The private profile at both ends of every listener, and nothing for anybody else.
#[test]
fn a_private_acceptor_serves_private_clients() {
    use straumr_tls::tls::{Error, NamedGroup};
    for kind in ALL {
        let id = identity();
        let server = start(kind, Acceptor::private(id.clone()).unwrap(), TIME, 8);
        let ours = trust_under(ClientPolicy::private(), &id);
        let mut s = connect(server.addr, ours).unwrap();
        assert!(ask(&mut s).contains("group=X25519MLKEM768 "));
        // The public profile has what it asks for, too.
        ask(&mut connect(server.addr, trust(&id)).unwrap());
        let classic = [NamedGroup::Secp384r1, NamedGroup::X25519];
        for policy in [only(TLSv1_2), only(TLSv1_3).key_exchange_groups(&classic)] {
            let error = connect(server.addr, trust_under(policy, &id))
                .err()
                .unwrap();
            assert!(Error::of(&error).unwrap().peer_alert().is_some());
        }
        drop(s);
        server.finish();
    }
}

/// A signer in this process is never waited for, so every listener takes one. TLS 1.2 has
/// no way to ask it.
#[test]
fn a_local_signer_serves_every_listener() {
    use straumr_tls::{
        tls::LocalSigner,
        x509::{Certificate, Time, Validity},
    };
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2044, 1, 1, 0, 0, 0),
    );
    let (leaf, key) = Certificate::loopback_server(&validity, &["localhost"]).unwrap();
    let id = Identity::from_pem(&leaf.to_pem(), &key.to_pkcs8_pem()).unwrap();
    let signer = LocalSigner::new(SigningKey::Ecdsa(key));
    let own = straumr_tls::tls::Identity::with_signer(
        vec![leaf.to_der().to_vec()],
        std::sync::Arc::new(signer),
    )
    .unwrap();
    let config = ServerConfig::builder(ServerPolicy::public(), own)
        .build()
        .unwrap();
    for kind in ALL {
        let server = start(kind, Acceptor::with_config(&config).unwrap(), TIME, 8);
        let out = ask(&mut connect(server.addr, trust(&id)).unwrap());
        assert!(out.ends_with(&format!("{TLSv1_3:?}")), "{kind:?}: {out}");
        assert!(connect(server.addr, trust_under(only(TLSv1_2), &id)).is_err());
        server.finish();
    }
}

/// A key in a device, which signs after a while or never.
struct Device {
    key: straumr_tls::tls::LocalSigner,
    signs: bool,
    /// It has something to wait on. Otherwise it is asked now and then.
    #[cfg_attr(not(unix), expect(dead_code))]
    descriptor: bool,
    /// Told when it is asked, and when nobody wants the signature any more.
    said: mpsc::Sender<bool>,
}
struct Signing {
    signature: Option<Box<dyn straumr_tls::tls::SignOp>>,
    at: Option<Instant>,
    #[cfg(unix)]
    ends: Option<(straumr_tls::tls::Readiness, std::os::unix::net::UnixStream)>,
    said: mpsc::Sender<bool>,
}
/// A descriptor and the device's end of it.
#[cfg(unix)]
fn ready_after(
    wait: Option<Duration>,
) -> (straumr_tls::tls::Readiness, std::os::unix::net::UnixStream) {
    let (near, far) = std::os::unix::net::UnixStream::pair().unwrap();
    if let Some(wait) = wait {
        let mut device = far.try_clone().unwrap();
        thread::spawn(move || {
            thread::sleep(wait);
            device.write_all(b"x")
        });
    }
    (straumr_tls::tls::Readiness::new(near.into()), far)
}
impl straumr_tls::tls::HandshakeSigner for Device {
    fn schemes(&self) -> Vec<straumr_tls::signature_registry::SignatureScheme> {
        self.key.schemes()
    }
    fn start_sign(
        &self,
        scheme: straumr_tls::signature_registry::SignatureScheme,
        message: &[u8],
        entropy: &dyn straumr_crypto::rng::EntropySource,
    ) -> Result<Box<dyn straumr_tls::tls::SignOp>, straumr_tls::tls::Error> {
        let signature = Some(self.key.start_sign(scheme, message, entropy)?);
        let wait = Duration::from_millis(120);
        #[cfg(unix)]
        let ends = self
            .descriptor
            .then(|| ready_after(self.signs.then_some(wait)));
        let _heard = self.said.send(true);
        Ok(Box::new(Signing {
            signature,
            at: self.signs.then(|| Instant::now() + wait),
            #[cfg(unix)]
            ends,
            said: self.said.clone(),
        }))
    }
}
impl straumr_tls::tls::SignOp for Signing {
    fn resume(&mut self) -> Result<straumr_tls::tls::SignProgress, straumr_tls::tls::Error> {
        match self.at {
            Some(at) if at <= Instant::now() => self.signature.as_mut().unwrap().resume(),
            _ => Ok(straumr_tls::tls::SignProgress::Pending),
        }
    }
    #[cfg(unix)]
    fn readiness(&self) -> Option<straumr_tls::tls::Readiness> {
        self.ends.as_ref().map(|(near, _)| near.clone())
    }
}
impl Drop for Signing {
    fn drop(&mut self) {
        let _heard = self.said.send(false);
    }
}

/// An acceptor whose key is in a device, and what its clients have to trust.
fn with_device(signs: bool, descriptor: bool) -> (Acceptor, Identity, mpsc::Receiver<bool>) {
    let (own, id, heard) = device(signs, descriptor);
    let config = ServerConfig::builder(ServerPolicy::public(), own);
    let acceptor = Acceptor::with_config(&config.build().unwrap()).unwrap();
    (acceptor, id, heard)
}

/// An identity whose key is in a device, and what its clients have to trust.
fn device(
    signs: bool,
    descriptor: bool,
) -> (straumr_tls::tls::Identity, Identity, mpsc::Receiver<bool>) {
    use straumr_tls::x509::{Certificate, Time, Validity};
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2044, 1, 1, 0, 0, 0),
    );
    let (leaf, key) = Certificate::loopback_server(&validity, &["localhost"]).unwrap();
    let id = Identity::from_pem(&leaf.to_pem(), &key.to_pkcs8_pem()).unwrap();
    let (said, heard) = mpsc::channel();
    let device = Device {
        key: straumr_tls::tls::LocalSigner::new(SigningKey::Ecdsa(key)),
        signs,
        descriptor,
        said,
    };
    let chain = vec![leaf.to_der().to_vec()];
    let own = straumr_tls::tls::Identity::with_signer(chain, std::sync::Arc::new(device));
    (own.unwrap(), id, heard)
}

#[test]
fn a_device_signs_on_every_listener() {
    for kind in ALL {
        for descriptor in [false, true] {
            let (acceptor, id, _heard) = with_device(true, descriptor);
            let server = start(kind, acceptor, TIME, 8);
            ask(&mut connect(server.addr, trust(&id)).unwrap());
            server.finish();
        }
    }
}

/// Nobody touches the device. It is left alone, and the place is free, as soon as the client
/// leaves, the time is up or the server stops.
#[test]
fn a_device_that_does_not_sign_holds_no_listener() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Over {
        Fin,
        Alert,
        Time,
        Stop,
    }
    for kind in ALL {
        for descriptor in [false, true] {
            for over in [Over::Fin, Over::Alert, Over::Time, Over::Stop] {
                let (acceptor, id, heard) = with_device(false, descriptor);
                let budget = match over {
                    Over::Time => Duration::from_millis(300),
                    _ => Duration::from_secs(60),
                };
                let server = start(kind, acceptor, budget, 1);
                let mut peer = tcp(server.addr);
                let mut client = Connection::client(&trust(&id).build().unwrap()).unwrap();
                peer.write_all(&client.pop()).unwrap();
                assert!(heard.recv_timeout(TIME).unwrap());
                let since = Instant::now();
                let mut server = Some(server);
                match over {
                    Over::Fin => peer.shutdown(std::net::Shutdown::Write).unwrap(),
                    Over::Alert => peer.write_all(&[21, 3, 3, 0, 2, 2, 40]).unwrap(),
                    Over::Time => {}
                    Over::Stop => (server.as_ref().unwrap().stop)(),
                }
                let what = format!("{kind:?} {descriptor} {over:?}");
                let left = heard.recv_timeout(TIME);
                assert_eq!(left, Ok(false), "{what}");
                assert!(since.elapsed() < Duration::from_secs(2), "{what}");
                if over != Over::Stop {
                    // The only place is another client's now.
                    let mut next = tcp(server.as_ref().unwrap().addr);
                    let mut client = Connection::client(&trust(&id).build().unwrap()).unwrap();
                    next.write_all(&client.pop()).unwrap();
                    assert!(heard.recv_timeout(TIME).unwrap(), "{what}");
                    drop(next);
                }
                server.take().unwrap().finish();
            }
        }
    }
}

#[test]
fn swap_affects_only_later_handshakes() {
    for kind in ALL {
        let (old, new) = (identity(), identity());
        let acceptor = Acceptor::new(old.clone()).unwrap();
        let server = start(kind, acceptor.clone(), TIME, 8);
        let mut open = connect(server.addr, trust(&old)).unwrap();
        ask(&mut open);
        acceptor.set_identity(new.clone()).unwrap();
        ask(&mut open);
        assert!(connect(server.addr, trust(&old)).is_err());
        ask(&mut connect(server.addr, trust(&new)).unwrap());
        server.finish();
    }
}

fn signed_once(heard: &mpsc::Receiver<bool>) {
    for asked in [true, false] {
        assert_eq!(heard.recv_timeout(TIME), Ok(asked));
    }
}

/// From a key in memory to one in a device, and to another device.
#[test]
fn a_device_takes_over_while_the_server_runs() {
    for kind in ALL {
        let mut old = identity();
        let acceptor = Acceptor::new(old.clone()).unwrap();
        let server = start(kind, acceptor.clone(), TIME, 8);
        for _ in 0..2 {
            let mut open = connect(server.addr, trust(&old)).unwrap();
            ask(&mut open);
            let (own, new, heard) = device(true, false);
            acceptor.set_identity(own).unwrap();
            ask(&mut open);
            assert!(connect(server.addr, trust(&old)).is_err());
            signed_once(&heard);
            ask(&mut connect(server.addr, trust(&new)).unwrap());
            signed_once(&heard);
            old = new;
        }
        server.finish();
    }
}

/// The key stays where it is, and so does the certificate.
#[test]
fn a_staple_is_renewed_under_the_same_device() {
    use straumr_crypto::{
        ec::{BoxedEcdsaPrivateKey, CurveId},
        rng::OsRng,
    };
    use straumr_tls::x509::{CertSigner, Certificate, OcspResponseBuilder, Time};
    // Nobody here checks who has signed the response.
    let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P384, &mut OsRng).unwrap();
    for kind in ALL {
        let (acceptor, id, heard) = with_device(true, false);
        let server = start(kind, acceptor.clone(), TIME, 8);
        let stapled = || {
            let trust = Trust::dangerously_accept_invalid_certificates();
            let client = ClientConfig::builder(ClientPolicy::public(), trust);
            let mut stream = connect(server.addr, client.server_name("localhost")).unwrap();
            ask(&mut stream);
            signed_once(&heard);
            let shown = stream.connection();
            assert_eq!(
                shown.peer_certificates(),
                Some(straumr_tls::tls::Identity::from(id.clone()).chain())
            );
            shown.peer_ocsp_response(0).map(<[u8]>::to_vec)
        };
        assert_eq!(stapled(), None);
        for year in [2025, 2026] {
            let now = acceptor.snapshot();
            let own = now.config().identity().clone();
            let leaf = Certificate::from_der(own.identity().chain().leaf().to_vec()).unwrap();
            let from = Time::utc(year, 1, 1, 0, 0, 0);
            let response = OcspResponseBuilder::good(&leaf, &leaf, from, None).unwrap();
            let response = response.sign(&CertSigner::Ecdsa(&key)).unwrap();
            let response = response.to_der().to_vec();
            let own = own.stapled_ocsp_response(response.clone()).unwrap();
            let next = now.config().to_builder().identity(own).build().unwrap();
            acceptor.replace(&now, &next).unwrap();
            assert_eq!(stapled(), Some(response), "{kind:?}");
        }
        server.finish();
    }
}

/// Whoever is in stays in, and the server is who it was.
#[test]
fn new_crls_count_for_clients_that_come_later() {
    use straumr_crypto::{
        ec::{BoxedEcdsaPrivateKey, CurveId},
        keys::AnyPublicKey,
        rng::OsRng,
    };
    use straumr_tls::{
        tls::CrlStore,
        x509::{CertSigner, Certificate, CrlBuilder, DistinguishedName, Time, Validity},
    };
    let (from, until) = (
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2044, 1, 1, 0, 0, 0),
    );
    let validity = Validity::new(from, until);
    let key = || BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut OsRng).unwrap();
    let (ca_key, client_key) = (key(), key());
    let ca_signer = CertSigner::Ecdsa(&ca_key);
    let ca_name = DistinguishedName::common_name("client CA");
    let ca = Certificate::self_signed_general(&ca_signer, &ca_name, &validity, 1, true, &[]);
    let leaf = Certificate::issue_general(
        &ca_signer,
        &ca_name,
        &DistinguishedName::common_name("client"),
        &AnyPublicKey::Ecdsa(client_key.public_key()),
        &validity,
        2,
        false,
        &["client"],
    );
    let own = straumr_tls::tls::Identity::new(
        vec![leaf.unwrap().to_der().to_vec()],
        SigningKey::Ecdsa(client_key),
    )
    .unwrap();
    let mut roots = RootCertStore::new();
    roots.add_der(ca.unwrap().to_der().to_vec()).unwrap();
    let crls = |revoked: &[u64]| {
        let mut crl = CrlBuilder::new(&ca_name, from, until).unwrap();
        for &serial in revoked {
            crl.revoke(serial.into(), from, None);
        }
        let mut store = CrlStore::new();
        store.add(crl.sign(&ca_signer).unwrap());
        store
    };
    for kind in ALL {
        let id = identity();
        let config = ServerConfig::builder(ServerPolicy::public(), id.clone())
            .client_auth(ClientAuth::new(roots.clone(), true).unwrap())
            .crls(crls(&[]))
            .build()
            .unwrap();
        let acceptor = Acceptor::with_config(&config).unwrap();
        let server = start(kind, acceptor.clone(), TIME, 8);
        // A TLS 1.2 client learns of the refusal in the handshake.
        let client = || trust_under(only(TLSv1_2), &id).identity(own.clone());
        let mut open = connect(server.addr, client()).unwrap();
        assert!(ask(&mut open).contains("certs=1"));

        let now = acceptor.snapshot();
        let next = now.config().to_builder().crls(crls(&[2])).build().unwrap();
        acceptor.replace(&now, &next).unwrap();
        assert!(ask(&mut open).contains("certs=1"));
        let error = connect(server.addr, client()).err().unwrap();
        assert_eq!(
            straumr_tls::tls::Error::of(&error).and_then(straumr_tls::tls::Error::peer_alert),
            Some(straumr_tls::tls::AlertDescription::CertificateRevoked),
            "{kind:?}: {error:?}"
        );
        server.finish();
    }
}

#[test]
fn stalled_dripping_and_garbage_handshakes() {
    let budget = Duration::from_millis(1500);
    for kind in ALL {
        let id = identity();
        let server = start(kind, Acceptor::new(id.clone()).unwrap(), budget, 8);
        let start = Instant::now();
        let mut silent = tcp(server.addr);
        let mut partial = tcp(server.addr);
        partial.write_all(&[22, 3, 1, 1, 0, 1]).unwrap();
        let mut dripping = tcp(server.addr);
        let mut writer = dripping.try_clone().unwrap();
        let drip = thread::spawn(move || {
            for byte in [22, 3, 1, 1, 0, 1, 0, 0].into_iter().chain([0; 90]) {
                if writer.write_all(&[byte]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
        });
        // Read as a record header, this announces 8 KiB that never come.
        let mut plain = tcp(server.addr);
        plain.write_all(GET).unwrap();
        let mut garbage = tcp(server.addr);
        drop(garbage.write_all(&[b'G'; 20000]));
        let mut reply = Vec::new();
        drop(garbage.read_to_end(&mut reply));
        assert!(!reply.starts_with(b"HTTP"));
        // All of them are still pending, and nobody else waits for that.
        ask(&mut connect(server.addr, trust(&id)).unwrap());
        assert!(start.elapsed() < budget, "{kind:?}");
        for peer in [&mut silent, &mut partial, &mut plain, &mut dripping] {
            drop(peer.read(&mut [0; 64]));
            assert!(start.elapsed() >= budget - Duration::from_millis(50));
            assert!(
                start.elapsed() < budget + Duration::from_millis(500),
                "{kind:?}"
            );
        }
        drip.join().unwrap();
        server.finish();
    }
}

#[test]
fn handshakes_hold_an_admission_slot() {
    let id = identity();
    for kind in APPS {
        let server = start(kind, Acceptor::new(id.clone()).unwrap(), TIME, 1);
        let stalled = tcp(server.addr);
        thread::sleep(Duration::from_millis(50));
        let waiting = {
            let addr = server.addr;
            let config = trust(&id);
            thread::spawn(move || ask(&mut connect(addr, config).unwrap()))
        };
        thread::sleep(Duration::from_millis(150));
        assert!(!waiting.is_finished());
        drop(stalled);
        waiting.join().unwrap();
        server.finish();
    }

    let (tx, events) = mpsc::sync_channel(8);
    let config = blocking::Config {
        admission: straumr_server::Admission {
            max_connections: 1,
            handshake_timeout: Duration::from_millis(300),

            max_pending: 0,
            ..straumr_server::Admission::default()
        },
        ..blocking::Config::default()
    };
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
    while stop.active() == 0 {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(connect(addr, trust(&id)).is_err());
    let rejected = lifecycle::next(&events, TIME);
    assert!(matches!(rejected, ListenerEvent::Rejected { .. }));
    match lifecycle::next(&events, TIME) {
        ListenerEvent::Failure { phase, error, .. } => {
            assert_eq!(phase, Phase::Handshake);
            assert_eq!(error.kind(), ErrorKind::TimedOut);
        }
        other => panic!("{other:?}"),
    }
    stop.shutdown();
    assert_eq!(join.join().unwrap().unwrap(), 0);
}

/// The first peer has shaken hands and holds the only slot. The next one waits
/// for longer than its own handshake may take.
#[test]
fn waiting_for_a_slot_costs_nothing_of_the_handshake() {
    let budget = Duration::from_millis(700);
    for kind in ALL {
        let id = identity();
        let server = start(kind, Acceptor::new(id.clone()).unwrap(), budget, 1);
        let holder = connect(server.addr, trust(&id)).unwrap();
        let waiting = tcp(server.addr);
        // One may wait, so this one is turned away once that one does.
        assert_eq!(tcp(server.addr).read(&mut [0; 1]).unwrap_or(0), 0);
        thread::sleep(budget + Duration::from_millis(50));
        drop(holder);
        let client = Connection::client(&trust(&id).build().unwrap()).unwrap();
        ask(&mut TlsStream::new(waiting, client).unwrap());
        server.finish();
    }
}

/// A handshake that the connection's own budget cuts short is not blamed on
/// the handshake.
#[test]
fn a_connection_budget_that_ends_a_handshake_is_named() {
    let total = Some(Duration::from_millis(100));
    let acceptor = Acceptor::new(identity()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    for web in [false, true] {
        let (tx, events) = mpsc::sync_channel(8);
        let listener = listener.try_clone().unwrap();
        let (stop, join) = if web {
            let mut server = web::blocking::Server::new(app())
                .tls(listener, acceptor.clone())
                .with_events(tx);
            server.config.transport.connection_timeout = total;
            (
                server.shutdown_handle(),
                thread::spawn(move || server.serve()),
            )
        } else {
            let mut config = blocking::Config::default();
            config.transport.connection_timeout = total;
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
        let _silent = tcp(addr);
        match lifecycle::next(&events, TIME) {
            ListenerEvent::Failure { phase, cause, .. } => {
                assert_eq!(phase, Phase::Connection);
                let expired = straumr_server::Cancelled::ConnectionDeadline;
                assert_eq!(cause, straumr_server::FailureCause::Cancelled(expired));
            }
            other => panic!("{other:?}"),
        }
        stop.shutdown();
        assert_eq!(join.join().unwrap().unwrap(), 0);
    }
}

#[test]
fn shutdown_ends_handshakes_and_says_goodbye_to_idle_peers() {
    for kind in ALL {
        let id = identity();
        let server = start(kind, Acceptor::new(id.clone()).unwrap(), TIME, 8);
        let mut partial = tcp(server.addr);
        partial.write_all(&[22, 3, 1, 1, 0, 1]).unwrap();
        let mut idle = connect(server.addr, trust(&id)).unwrap();
        ask(&mut idle);
        let mut fresh = connect(server.addr, trust(&id)).unwrap();
        thread::sleep(Duration::from_millis(50));
        (server.stop)();
        for peer in [&mut idle, &mut fresh] {
            assert_eq!(peer.read(&mut [0; 8]).unwrap(), 0, "{kind:?}");
            assert!(peer.connection().received_close_notify());
        }
        server.ended();
        drop(partial.read(&mut [0; 8]));
    }
}

#[test]
fn abandoned_response_has_no_close_notify() {
    for kind in APPS {
        let id = identity();
        let server = start(kind, Acceptor::new(id.clone()).unwrap(), TIME, 8);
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

/// The socket is a peer of the tests, which has timeouts of its own.
fn websocket<S: Read + Write>(stream: S, path: &str) -> straumr_ws::blocking::WebSocket<S> {
    let handshake = straumr_ws::ClientHandshake::try_new().unwrap();
    let end = straumr_ws::Deadline::NEVER;
    straumr_ws::blocking::connect_over(stream, "localhost", path, &handshake, end)
        .unwrap()
        .0
}

#[test]
fn websocket_over_the_threaded_listener() {
    // Also a message that arrives after the stop is still answered.
    for stopping in [false, true] {
        let id = identity();
        let server = start(Kind::Threads, Acceptor::new(id.clone()).unwrap(), TIME, 8);
        let stream = connect(server.addr, trust(&id)).unwrap();
        let mut ws = websocket(stream, "/wss");
        if stopping {
            (server.stop)();
            thread::sleep(Duration::from_millis(200));
        }
        ws.send_text("hello").unwrap();
        assert_eq!(ws.read().unwrap().as_text(), Some("echo hello"));
        ws.finish().unwrap();
        assert_eq!(ws.get_mut().read(&mut [0; 8]).unwrap(), 0);
        assert!(ws.get_ref().connection().received_close_notify());
        server.finish();
    }
}

/// A peer that takes nothing holds no thread, not even with a key update that
/// has to be answered, and finds every record whole when it goes on.
#[test]
fn a_parked_session_over_tls_leaves_its_output_to_the_server() {
    use straumr_server::web::blocking::{Event, Next};
    const FLOOD: usize = 16 << 20;
    let id = identity();
    let (tx, calls) = mpsc::channel();
    let (go, gate) = mpsc::channel::<()>();
    let gate = std::sync::Arc::new(std::sync::Mutex::new(gate));
    let mut app = App::default();
    app.blocking_route(straumr_server::Method::GET, "/", BodyLimit(0), move |_| {
        let tx = tx.clone();
        let mut gate = Some(std::sync::Arc::clone(&gate));
        let head = Response::switching_protocols("demo");
        Reply::session(head, move |up, _| {
            let mut stream = up.stream;
            Ok(move |_: Event| {
                // The peer has sent by then. The first read is let through and
                // has a key update to answer, with no room for that.
                let first = gate.take();
                if let Some(gate) = &first {
                    gate.lock().unwrap().recv().unwrap();
                    stream.write_all(&vec![7; FLOOD])?;
                }
                let next = loop {
                    let mut buf = [0; 1];
                    match stream.read(&mut buf) {
                        Ok(0) => {
                            stream.close()?;
                            break Next::Close;
                        }
                        Ok(_) => stream.write_all(&buf)?,
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break Next::Wait,
                        Err(e) => return Err(e),
                    }
                };
                if first.is_some() {
                    tx.send(()).unwrap();
                }
                Ok(next)
            })
        })
    });
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = web::blocking::Server::new(app).tls(listener, Acceptor::new(id.clone()).unwrap());
    let stop = server.shutdown_handle();
    let join = thread::spawn(move || server.serve());
    for version in [TLSv1_2, TLSv1_3] {
        let mut peer = connect(addr, trust_under(only(version), &id)).unwrap();
        peer.write_all(
            b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: demo\r\n\r\n",
        )
        .unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            peer.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
        }
        if version == TLSv1_3 {
            peer.request_key_update().unwrap();
        }
        // One record, whose rest is owed once the output is out. Nothing else
        // comes to remind anybody of it.
        peer.write_all(b"abc").unwrap();
        thread::sleep(Duration::from_millis(50));
        go.send(()).unwrap();
        // Before the peer has taken any.
        calls.recv_timeout(TIME).unwrap();
        let mut got = vec![0; FLOOD + 3];
        peer.read_exact(&mut got).unwrap();
        assert!(got.ends_with(b"\x07abc"), "{version:?}");
        let updates = u64::from(version == TLSv1_3);
        assert_eq!(peer.connection().peer_key_updates(), updates);
        peer.close().unwrap();
        assert_eq!(peer.read(&mut [0; 8]).unwrap(), 0);
        assert!(peer.connection().received_close_notify());
    }
    stop.shutdown();
    assert_eq!(join.join().unwrap().unwrap(), 0);
}

/// TLS has taken the plaintext by then, so the write itself succeeds. Nobody
/// asks the stream again, and the connection must not wait for that.
#[test]
fn a_record_that_is_not_sent_in_time_ends_a_parked_session() {
    use straumr_server::web::blocking::{Event, Next};
    let budget = Duration::from_millis(300);
    let id = identity();
    let (lend, lent) = mpsc::channel();
    let mut app = App::default();
    app.blocking_route(straumr_server::Method::GET, "/", BodyLimit(0), move |_| {
        let lend = lend.clone();
        Reply::session(Response::switching_protocols("demo"), move |up, _| {
            lend.send(up.stream).unwrap();
            Ok(|_: Event| Ok(Next::Wait))
        })
    });
    let (tx, events) = mpsc::sync_channel(4);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = web::blocking::Server::new(app)
        .tls(listener, Acceptor::new(id.clone()).unwrap())
        .with_events(tx);
    let stop = server.shutdown_handle();
    let join = thread::spawn(move || server.serve());
    let mut peer = connect(addr, trust(&id)).unwrap();
    peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: demo\r\n\r\n")
        .unwrap();
    let mut stream = lent.recv_timeout(TIME).unwrap();
    stream.set_write_timeout(budget);
    // It is parked by then, most likely.
    thread::sleep(Duration::from_millis(50));
    let limit = Instant::now() + TIME * 2;
    let first = events.recv_timeout(TIME);
    assert!(matches!(first, Ok(ListenerEvent::Listening { .. })));
    let event = loop {
        let start = Instant::now();
        assert!(start < limit, "nothing is reported");
        let taken = stream.write(&[7; 1 << 16]);
        assert!(taken.expect("the plaintext was taken") > 0);
        // One that took so long has failed, unless this thread was held up.
        if start.elapsed() >= budget
            && let Ok(event) = events.recv_timeout(TIME)
        {
            break event;
        }
    };
    match event {
        ListenerEvent::Failure { phase, cause, .. } => {
            assert_eq!(phase, Phase::Upgrade);
            assert_eq!(cause, straumr_server::FailureCause::Timeout);
        }
        other => panic!("{other:?}"),
    }
    drop(stream);
    stop.shutdown();
    assert_eq!(join.join().unwrap().unwrap(), 0);
}

/// The failure of the output comes back to the session through TLS, and is known
/// there as what it is.
#[test]
fn a_parked_session_over_tls_passes_on_why_its_output_failed() {
    use straumr_server::web::blocking::{Event, Next};
    let id = identity();
    let mut app = App::default();
    app.blocking_route(straumr_server::Method::GET, "/", BodyLimit(0), move |_| {
        Reply::session(Response::switching_protocols("demo"), |up, _| {
            let mut stream = up.stream;
            stream.set_write_timeout(Duration::from_millis(100));
            Ok(move |_: Event| -> io::Result<Next> {
                // It can fail in here already, before TLS is asked.
                drop(stream.write_all(&vec![7; 16 << 20]));
                let limit = Instant::now() + TIME;
                loop {
                    assert!(Instant::now() < limit, "the peer has all the time it wants");
                    if let Err(error) = stream.flush() {
                        assert_eq!(error.kind(), ErrorKind::ConnectionAborted);
                        let said = straumr_tls::transport_error(&error);
                        assert_eq!(said.unwrap().kind(), ErrorKind::TimedOut);
                        return Err(io::Error::other(error));
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            })
        })
    });
    let (tx, events) = mpsc::sync_channel(4);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = web::blocking::Server::new(app)
        .tls(listener, Acceptor::new(id.clone()).unwrap())
        .with_events(tx);
    let stop = server.shutdown_handle();
    let join = thread::spawn(move || server.serve());
    let mut peer = connect(addr, trust(&id)).unwrap();
    peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: demo\r\n\r\n")
        .unwrap();
    match lifecycle::next(&events, TIME) {
        ListenerEvent::Failure { phase, cause, .. } => {
            assert_eq!(phase, Phase::Upgrade);
            assert_eq!(cause, straumr_server::FailureCause::Timeout);
        }
        other => panic!("{other:?}"),
    }
    stop.shutdown();
    assert_eq!(join.join().unwrap().unwrap(), 0);
    assert!(lifecycle::without_the_end(events).is_empty());
}

#[test]
fn truncated_upload_and_disconnects() {
    let id = identity();
    let config = blocking::Config {
        cancel_on_disconnect: true,
        ..blocking::Config::default()
    };
    let server = blocking::Server::bind("127.0.0.1:0", config)
        .unwrap()
        .with_tls(Acceptor::new(id.clone()).unwrap());
    let addr = server.local_addr().unwrap();
    let stop = server.shutdown_handle();
    let (tx, seen) = mpsc::channel();
    let join = thread::spawn(move || {
        server.serve_with_context(move |_, _| {
            let tx = tx.clone();
            Decision::ReadBody(
                move |body: Result<Vec<u8>, BodyError>, ctx: &blocking::Context<'_>| {
                    let bytes = match body {
                        Err(BodyError::Io(e)) => {
                            tx.send(format!("{:?}", e.kind())).unwrap();
                            return Ok(Response::new(straumr_server::FinalStatus::BAD_REQUEST));
                        }
                        body => body.unwrap(),
                    };
                    tx.send("started".into()).unwrap();
                    let (_hold, rx) = mpsc::channel::<()>();
                    let end = Instant::now() + Duration::from_millis(300);
                    let result = ctx.wait(&rx, end);
                    tx.send(format!("waited {}", result.is_ok())).unwrap();
                    result?;
                    Ok(Response::new(straumr_server::FinalStatus::OK).body(bytes))
                },
            )
        })
    });
    let head = b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\n";

    let mut s = connect(addr, trust(&id)).unwrap();
    s.write_all(head).unwrap();
    s.write_all(b"ab").unwrap();
    drop(s);
    assert_eq!(seen.recv_timeout(TIME).unwrap(), "UnexpectedEof");

    // Both a goodbye and a bare FIN cancel the wait.
    for clean in [true, false] {
        let mut s = connect(addr, trust(&id)).unwrap();
        s.write_all(head).unwrap();
        s.write_all(b"abc").unwrap();
        assert_eq!(seen.recv_timeout(TIME).unwrap(), "started");
        if clean {
            s.close().unwrap();
        } else {
            s.get_mut().shutdown(std::net::Shutdown::Write).unwrap();
        }
        assert_eq!(seen.recv_timeout(TIME).unwrap(), "waited false");
        let mut out = Vec::new();
        drop(s.read_to_end(&mut out));
        assert!(out.is_empty());
    }

    // Records that arrive during the wait leave the session in step, even
    // when they make the probe write.
    let mut s = connect(addr, trust(&id)).unwrap();
    s.write_all(head).unwrap();
    s.write_all(b"abc").unwrap();
    assert_eq!(seen.recv_timeout(TIME).unwrap(), "started");
    s.request_key_update().unwrap();
    s.write_all(&[b'x'; 40000]).unwrap();
    s.request_key_update().unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    assert_eq!(seen.recv_timeout(TIME).unwrap(), "waited true");
    assert!(out.ends_with(b"\r\n\r\nabc"));
    stop.shutdown();
    assert_eq!(join.join().unwrap().unwrap(), 0);
}

#[test]
fn client_certificates_reach_the_handler() {
    use straumr_crypto::{
        ec::{BoxedEcdsaPrivateKey, CurveId},
        rng::OsRng,
    };
    use straumr_tls::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};
    let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut OsRng).unwrap();
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &DistinguishedName::common_name("client"),
        &Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2045, 1, 1, 0, 0, 0),
        ),
        1,
        false,
        &["client"],
    )
    .unwrap();
    let chain = vec![cert.to_der().to_vec()];
    let own = straumr_tls::tls::Identity::new(chain.clone(), SigningKey::Ecdsa(key)).unwrap();
    for kind in ALL {
        let id = identity();
        let mut roots = RootCertStore::new();
        roots.add_der(chain[0].clone()).unwrap();
        let config = ServerConfig::builder(ServerPolicy::public(), id.clone())
            .client_auth(ClientAuth::new(roots, true).unwrap())
            .build()
            .unwrap();
        let acceptor = Acceptor::with_config(&config).unwrap();
        let server = start(kind, acceptor, TIME, 8);
        for version in [TLSv1_2, TLSv1_3] {
            let config = trust_under(only(version), &id).identity(own.clone());
            let out = ask(&mut connect(server.addr, config).unwrap());
            assert!(out.contains("certs=1"), "{out}");
            let anonymous = connect(server.addr, trust_under(only(version), &id));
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

#[tokio::test(flavor = "current_thread")]
async fn websocket_over_the_tokio_listener() {
    let id = identity();
    let server = start(Kind::Tokio, Acceptor::new(id.clone()).unwrap(), TIME, 8);
    let socket = tokio::net::TcpStream::connect(server.addr).await.unwrap();
    let client = Connection::client(&trust(&id).build().unwrap()).unwrap();
    let stream = TlsStream::new_async(socket, client).await.unwrap();
    let mut ws = straumr_ws::tokio::connect(stream, "localhost", "/wss")
        .await
        .unwrap();
    ws.send("hello").await.unwrap();
    let reply = ws.recv().await.unwrap().unwrap();
    assert_eq!(reply.as_text(), Some("echo hello"));
    ws.finish().await.unwrap();
    assert!(ws.get_ref().connection().received_close_notify());
    server.finish();
}

#[test]
fn websocket_over_a_blocking_stream() {
    let id = identity();
    let acceptor = Acceptor::new(id.clone()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let stream = acceptor.accept(listener.accept().unwrap().0, TIME).unwrap();
        let info = ContextInfo {
            tls: Some(std::sync::Arc::<_>::clone(stream.info())),
            ..ContextInfo::default()
        };
        let (up, _) = web::serve_connection(
            stream,
            &app(),
            web::Config::default(),
            info,
            Default::default(),
        )
        .unwrap()
        .unwrap();
        let info = up.info.tls.as_ref().unwrap();
        assert_eq!(info.server_name.as_deref(), Some("localhost"));
        let mut stream = up.stream;
        stream.set_read_timeout(TIME);
        let mut ws = straumr_ws::blocking::WebSocket::from_upgraded(
            stream,
            &up.leftover,
            straumr_ws::Connection::server(),
        );
        let text = ws.read().unwrap();
        ws.send_text(&format!("echo {}", text.as_text().unwrap()))
            .unwrap();
        assert!(matches!(ws.read().unwrap(), straumr_ws::Message::Close(_)));
        ws.finish().unwrap();
        ws.get_mut().close().unwrap();
    });
    let stream = connect(addr, trust(&id)).unwrap();
    let mut ws = websocket(stream, "/ws");
    ws.send_text("hello").unwrap();
    assert_eq!(ws.read().unwrap().as_text(), Some("echo hello"));
    ws.close(straumr_ws::CloseCode::NORMAL, "").unwrap();
    assert!(matches!(ws.read().unwrap(), straumr_ws::Message::Close(_)));
    peer.join().unwrap();
    assert_eq!(ws.get_mut().read(&mut [0; 8]).unwrap(), 0);
}

fn pem_file(scratch: &straumr_test_support::Scratch, name: &str, id: &Identity) -> String {
    let path = scratch
        .path()
        .join(format!("{name}.pem"))
        .into_os_string()
        .into_string()
        .unwrap();
    std::fs::write(&path, id.certificate_pem()).unwrap();
    path
}

#[test]
fn openssl_s_client() {
    let Some(openssl) = straumr_test_support::test_peer("openssl") else {
        return;
    };
    for kind in ALL {
        let id = identity();
        let scratch = straumr_test_support::Scratch::new("server-ca");
        let ca = pem_file(&scratch, &format!("s-client-{kind:?}"), &id);
        let server = start(kind, Acceptor::new(id).unwrap(), TIME, 8);
        let run = |version: &str, alpn: &str, input: &[u8]| {
            let mut child = openssl
                .command()
                .args(["s_client", "-connect", &server.addr.to_string()])
                .args(["-CAfile", &ca, "-verify_return_error"])
                .args(["-servername", "localhost", "-verify_hostname", "localhost"])
                .args([version, "-alpn", alpn, "-ign_eof"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            drop(child.stdin.take().unwrap().write_all(input));
            let out = child.wait_with_output().unwrap();
            let text = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
            (out.status.success(), text)
        };
        for (flag, version) in [("-tls1_2", "TLSv1_2"), ("-tls1_3", "TLSv1_3")] {
            let web = kind != Kind::Blocking && flag == "-tls1_3";
            // It has no HTTP/2 to go on with, and is served what it says.
            let offer = if web { "http/1.1" } else { "h2,http/1.1" };
            let (ok, text) = run(flag, offer, LAST);
            assert!(ok, "{text}");
            let body = format!("sni=localhost alpn=http/1.1 certs=0 {version}");
            assert!(text.contains(&body), "{text}");
            assert!(text.contains("Verify return code: 0 (ok)"), "{text}");
            assert!(!text.contains("unexpected eof"), "{text}");

            let (ok, text) = run(flag, "h2", LAST);
            if web {
                assert!(text.contains("ALPN protocol: h2"), "{text}");
                continue;
            }
            assert!(!ok && !text.contains("HTTP/1.1 200"), "{text}");
            if kind != Kind::Tokio {
                assert!(text.contains("no application protocol"), "{text}");
            }
        }
        server.finish();
    }
}

#[test]
fn node_https() {
    let Some(node) = straumr_test_support::test_peer("node") else {
        return;
    };
    for kind in ALL {
        let id = identity();
        let scratch = straumr_test_support::Scratch::new("server-ca");
        let ca = pem_file(&scratch, &format!("node-{kind:?}"), &id);
        let server = start(kind, Acceptor::new(id).unwrap(), TIME, 8);
        let script = r#"
const https = require('https');
const [port, ca] = process.argv.slice(1);
const agent = new https.Agent({ keepAlive: true, maxSockets: 1, ca: require('fs').readFileSync(ca) });
const get = () => new Promise((ok, fail) => https.get(
  { host: 'localhost', family: 4, port, agent, timeout: 4000, ALPNProtocols: ['http/1.1'] },
  r => { let s = ''; const from = r.socket.localPort; r.on('data', d => s += d); r.on('end', () => ok([s, from])); }
).on('error', fail));
(async () => {
  const [a, b] = [await get(), await get()];
  if (a[1] !== b[1]) throw new Error('connection was not reused');
  process.stdout.write(b[0]);
  agent.destroy();
})().catch(e => { console.error(e); process.exit(1); });"#;
        let out = node
            .command()
            .args(["-e", script, &server.addr.port().to_string(), &ca])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        let body = String::from_utf8(out.stdout).unwrap();
        assert!(body.contains("sni=localhost alpn=http/1.1"), "{body}");
        server.finish();
    }
}

#[test]
fn identities_from_openssl() {
    let Some(openssl) = straumr_test_support::test_peer("openssl") else {
        return;
    };
    let openssl = |args: &[&str]| {
        let out = openssl.command().args(args).output().unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    let scratch = straumr_test_support::Scratch::new("server-identity");
    let path = scratch.path().join("identity-key.pem");
    let path = path.to_str().unwrap();
    for kind in ["P-256", "rsa:2048"] {
        let mut args = vec!["req", "-x509", "-nodes", "-subj", "/CN=localhost"];
        args.extend(["-addext", "subjectAltName=DNS:localhost", "-keyout", path]);
        match kind {
            "P-256" => args.extend(["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"]),
            other => args.extend(["-newkey", other]),
        }
        let cert = openssl(&args);
        let pkcs8 = std::fs::read_to_string(path).unwrap();
        let mut forms = vec![pkcs8];
        let tool = if kind == "P-256" { "ec" } else { "rsa" };
        let mut args = vec![tool, "-in", path];
        if tool == "rsa" {
            args.push("-traditional");
        }
        forms.push(openssl(&args));
        assert!(forms[1].contains(&format!("{} PRIVATE", tool.to_uppercase())));
        for key in forms {
            let id = Identity::from_pem(&cert, &key).unwrap();
            let server = start(Kind::Blocking, Acceptor::new(id.clone()).unwrap(), TIME, 8);
            ask(&mut connect(server.addr, trust(&id)).unwrap());
            server.finish();
            let chain = format!("{cert}{}", identity().certificate_pem());
            let two = Identity::from_pem(&chain, &key).unwrap().certificate_pem();
            assert_eq!(two.matches("BEGIN CERTIFICATE").count(), 2);
            assert!(Identity::from_pem(&identity().certificate_pem(), &key).is_err());
            assert!(Identity::from_pem("", &key).is_err());
            assert!(Identity::from_pem(&cert[..cert.len() / 2], &key).is_err());
        }
        assert!(Identity::from_pem(&cert, &cert).is_err());
    }
}

#[test]
fn identities_and_configuration() {
    let refused = |alpn: &[&[u8]]| {
        let config = ServerConfig::builder(ServerPolicy::public(), identity())
            .alpn(alpn.iter().map(|name| name.to_vec()).collect());
        let made = Acceptor::with_config(&config.build().unwrap());
        made.err().map(|error| InvalidSetting::of(&error).unwrap())
    };
    assert_eq!(refused(&[b"http/1.1"]), None);
    assert_eq!(refused(&[b"http/1.1", b"h2"]), None);
    // A client of TLS 1.2 would be left without any.
    assert_eq!(refused(&[b"h2"]), Some(InvalidSetting::Http11Missing));
    let other = refused(&[b"http/1.1", b"other"]);
    assert_eq!(other, Some(InvalidSetting::UnknownProtocol));
    assert!(Identity::self_signed(&["not a name"]).is_err());
}

/// Nothing gets as far as this stream.
struct Untouched;
impl blocking::Stream for Untouched {
    fn read_within(&mut self, _: &mut [u8], _: Duration, _: Duration) -> io::Result<usize> {
        unreachable!()
    }
    fn write_within(&mut self, _: &[u8], _: Duration) -> io::Result<usize> {
        unreachable!()
    }
    fn flush_within(&mut self, _: Duration) -> io::Result<()> {
        unreachable!()
    }
    fn finish_writing(&mut self, _: Duration) -> io::Result<()> {
        unreachable!()
    }
}

/// The caller has made the handshake, and the client keeps to what came of it.
#[tokio::test(flavor = "current_thread")]
async fn a_driver_without_http2_refuses_a_client_that_has_chosen_it() {
    let id = identity();
    let acceptor = Acceptor::new(id.clone()).unwrap();
    let offer = trust(&id).alpn(vec![b"h2".to_vec()]).build().unwrap();
    let (near, far) = tokio::io::duplex(1 << 16);
    let client = TlsStream::new_async(near, Connection::client(&offer).unwrap());
    let (client, accepted) = tokio::join!(client, acceptor.accept_http2(far));
    let (_client, (stream, tls)) = (client.unwrap(), accepted.unwrap());
    let info = ContextInfo {
        tls: Some(tls),
        ..ContextInfo::default()
    };
    let config = web::Config {
        http2: None,
        ..web::Config::default()
    };
    let (app, events) = (app(), EventSink::default());
    let served = runtime::serve_connection(stream, &app, config, info.clone(), events.clone());
    let off = served.await.err().unwrap();
    // One without it has nothing to turn on.
    let config = web::Config::default();
    let served = web::serve_connection(Untouched, &app, config, info, events);
    let unsupported = served.err().unwrap();
    for (ended, reason) in [
        (off, InvalidSetting::Http2Off),
        (unsupported, InvalidSetting::Http2Unsupported),
    ] {
        assert_eq!(InvalidSetting::of(&ended.error), Some(reason));
        assert_eq!(ended.cause, FailureCause::Application);
        assert_eq!(ended.phase, Phase::Setup);
        // It is not hidden from whoever prints it.
        let printed = format!("{ended:?}");
        assert!(printed.contains(&format!("{reason:?}")), "{printed}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn mixed_tokio_listener_preserves_tls_identity() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };
    let id = identity();
    let clear = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let secure = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http = clear.local_addr().unwrap();
    let https = secure.local_addr().unwrap();
    let mut app = App::default();
    app.route(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        |req| async move {
            let body = match (req.info.listener, req.info.tls) {
                (0, None) => "plain".to_owned(),
                (1, Some(info)) => describe(Some(&info)),
                _ => panic!("wrong listener security"),
            };
            Response::text(straumr_server::FinalStatus::OK, &body)
        },
    );
    let (stop, rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(runtime::Server::new(app).serve(
        [
            runtime::Listener::Tcp(clear),
            runtime::Listener::Tls(secure, Acceptor::new(id.clone()).unwrap()),
        ],
        async { rx.await.unwrap() },
    ));
    let mut plain = TcpStream::connect(http).await.unwrap();
    plain.write_all(LAST).await.unwrap();
    let mut out = String::new();
    plain.read_to_string(&mut out).await.unwrap();
    assert!(out.ends_with("plain"), "{out}");
    let client = Connection::client(&trust(&id).build().unwrap()).unwrap();
    let mut stream = TlsStream::new_async(TcpStream::connect(https).await.unwrap(), client)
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
