//! Opening connections from a URL, in both drivers, against local servers.

#[path = "dial/backpressure.rs"]
mod backpressure;
#[path = "dial/connector.rs"]
mod connector;
#[path = "dial/deadlines.rs"]
mod deadlines;

use std::{
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

use straumr_crypto::{
    ec::{CurveId, EcdsaPrivateKey},
    rng::OsRng,
};
use straumr_http::{Connect, Protocol, Target, TlsPeer, Transport};
use straumr_proxy::{HttpConnector, ProxyConfig, ProxyConnector, Resolver};
use straumr_test_support::{ClosedPort, Peer};
use straumr_tls::{
    TlsStream,
    tls::{
        ClientConfig, ClientPolicy, Connection, Identity, RootCertStore, ServerConfig,
        ServerPolicy, SigningKey, Trust,
    },
    x509::{CertSigner, Certificate, DistinguishedName, Time, Validity},
};
use straumr_ws::{
    AcceptPolicy, ClientHandshake, Connector, DialError, Dialer, Error, Message, ResponseRejected,
    Stage, TlsPolicy, WsError, blocking, tokio as ws,
};

const LIMIT: Duration = Duration::from_secs(20);
const SHORT: Duration = Duration::from_millis(200);

struct Server {
    addr: SocketAddr,
    stop: mpsc::Sender<()>,
    listener: Option<thread::JoinHandle<()>>,
}

impl std::fmt::Display for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.addr.fmt(f)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _stopped = self.stop.send(());
        if let Err(panic) = self.listener.take().unwrap().join()
            && !thread::panicking()
        {
            std::panic::resume_unwind(panic);
        }
    }
}

/// Stop once the accept queue is empty. The scope joins every handler before
/// the listener returns, including those still running after the client left.
fn serve(f: impl Fn(Peer) + Send + Sync + 'static) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let (stop, done) = mpsc::channel();
    let listener = thread::spawn(move || {
        let mut stopping = false;
        thread::scope(|scope| {
            loop {
                match listener.accept() {
                    Ok((socket, _)) => {
                        scope.spawn(|| f(Peer::new(socket, LIMIT)));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if stopping {
                            break;
                        }
                        stopping = done.recv_timeout(Duration::from_millis(1)).is_ok();
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => panic!("accept failed: {e}"),
                }
            }
        });
    });
    Server {
        addr,
        stop,
        listener: Some(listener),
    }
}

fn disconnected(e: &io::Error) -> bool {
    use io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, NotConnected};
    matches!(
        e.kind(),
        BrokenPipe | ConnectionAborted | ConnectionReset | NotConnected
    )
}

/// Once the answer is out, a client may leave without reading the rest.
fn until_disconnect<T>(result: io::Result<T>) {
    if let Err(e) = result {
        assert!(disconnected(&e), "unexpected server error: {e:?}");
    }
}

/// A server that takes the connection and says nothing.
fn silent() -> Server {
    serve(|mut s| {
        until_disconnect(io::copy(&mut s, &mut io::sink()));
    })
}

/// A server that reads the request and gives a fixed answer.
fn answers(reply: &'static [u8]) -> Server {
    serve(move |mut s| {
        read_head(&mut s);
        s.write_all(reply).unwrap();
        until_disconnect(io::copy(&mut s, &mut io::sink()));
    })
}

fn read_head(s: &mut impl Read) -> Vec<u8> {
    let mut head = Vec::new();
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
    }
    head
}

fn greet<S: blocking::Punctual>(stream: S) -> blocking::WebSocket<S> {
    let policy = AcceptPolicy::new().with_protocols(&["jmap"]).unwrap();
    let (mut ws, request) = blocking::accept_with(stream, &policy).unwrap();
    ws.send_text(request.target()).unwrap();
    ws
}

/// Says which target was asked for, then echoes until the closing handshake.
fn echo_on<S: blocking::Punctual>(stream: S) -> S {
    let mut ws = greet(stream);
    loop {
        match ws.read() {
            Ok(message) if message.is_data() => ws.send(&message).unwrap(),
            Ok(_) => {}
            Err(Error::Closed) => return ws.into_inner(),
            Err(e) => panic!("echo failed: {e:?}"),
        }
    }
}

fn echo(peer: Peer) {
    drop(echo_on(peer.into_timed()));
}

/// A server certificate for localhost and the policy that trusts only it.
fn identity(alpn: &[&[u8]]) -> (ServerConfig, TlsPolicy) {
    let key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut OsRng).unwrap();
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &DistinguishedName::common_name("localhost"),
        &Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2045, 1, 1, 0, 0, 0),
        ),
        1,
        false,
        &["localhost"],
    )
    .unwrap();
    let mut roots = RootCertStore::new();
    roots.add_der(cert.to_der().to_vec()).unwrap();
    let config = ServerConfig::builder(
        ServerPolicy::public(),
        Identity::new(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key)).unwrap(),
    )
    .alpn(alpn.iter().map(|p| p.to_vec()).collect())
    .build()
    .unwrap();
    (config, TlsPolicy::with_trust(Trust::roots(roots).unwrap()))
}

fn secure_echo() -> (Server, TlsPolicy) {
    // Prefers HTTP/2, which a client must not have offered.
    let (config, policy) = identity(&[b"h2", b"http/1.1"]);
    let server = serve(move |s| {
        use straumr_tls::tls::Error as TlsError;
        let s = match TlsStream::new(s.into_timed(), Connection::server(&config)) {
            Ok(s) => s,
            // The certificate tests refuse the server, with or without an alert.
            Err(e)
                if disconnected(&e)
                    || matches!(
                        TlsError::of(&e),
                        Some(TlsError::AlertReceived(_) | TlsError::Truncated)
                    ) =>
            {
                return;
            }
            Err(e) => panic!("server handshake failed: {e:?}"),
        };
        assert_eq!(s.connection().alpn_selected(), Some(&b"http/1.1"[..]));
        echo_on(s).close().unwrap();
    });
    (server, policy)
}

/// A CONNECT proxy that keeps the request heads.
fn proxy() -> (Server, Arc<Mutex<Vec<String>>>) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let seen = std::sync::Arc::<_>::clone(&log);
    let addr = serve(move |mut client| {
        client.set_read_timeout(None);
        let head = String::from_utf8(read_head(&mut client)).unwrap();
        let place = head.split(' ').nth(1).unwrap_or_default().to_owned();
        let connect = head.starts_with("CONNECT ");
        seen.lock().unwrap().push(head);
        let up = match TcpStream::connect(place.replace("localhost", "127.0.0.1")) {
            Ok(up) if connect => Peer::new(up, None),
            _ => {
                client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                    .unwrap();
                return;
            }
        };
        client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        let copy = |mut from: Peer, mut to: Peer| {
            let copied = io::copy(&mut from, &mut to);
            until_disconnect(to.shutdown(Shutdown::Write));
            until_disconnect(copied);
        };
        let pair = (client.try_clone().unwrap(), up.try_clone().unwrap());
        thread::scope(|scope| {
            scope.spawn(move || copy(pair.0, pair.1));
            copy(up, client);
        });
    });
    (addr, log)
}

fn through(proxy: SocketAddr, origin: TlsPolicy) -> Dialer {
    let resolver = Resolver::explicit(&ProxyConfig {
        all: format!("http://{proxy}").into(),
        ..Default::default()
    })
    .unwrap();
    let routes = ProxyConnector::new(resolver).with_origin_tls(origin);
    // Forwarding is on: an upgrade has to get a tunnel all the same.
    Dialer::new().with_connector(Arc::new(HttpConnector::new(routes).forward_http()))
}

fn request() -> ClientHandshake {
    ClientHandshake::try_new()
        .unwrap()
        .with_protocols(&["jmap"])
        .unwrap()
        .with_header("authorization", b"Bearer t0k3n")
        .unwrap()
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// Dials in both drivers and wants the same kind of failure from each.
fn fails(url: &str, request: &ClientHandshake, dialer: &Dialer, check: impl Fn(&DialError)) {
    check(&blocking::dial(url, request, dialer).unwrap_err());
    let e = runtime().block_on(async { ws::dial(url, request, dialer).await.unwrap_err() });
    check(&e);
}

/// Dials twice through the blocking route and exchanges messages.
fn works_blocking(url: &str, dialer: &Dialer) {
    let large = "x".repeat(200_000);
    let request = request();
    // Twice: the request and the dialer can be used again.
    for _ in 0..2 {
        let (mut ws, protocol) = blocking::dial(url, &request, dialer).unwrap();
        assert_eq!(protocol.as_deref(), Some("jmap"));
        assert_eq!(ws.read().unwrap(), Message::text("/ws?v=1"));
        ws.get_mut()
            .set_read_timeout(Some(Duration::from_millis(20)));
        assert!(ws.read().unwrap_err().is_timeout());
        ws.get_mut().set_read_timeout(Some(LIMIT));
        ws.send_text(&large).unwrap();
        assert_eq!(ws.read().unwrap(), Message::text(large.as_str()));
        ws.shutdown().unwrap();
    }
}

fn works_tokio(url: &str, dialer: &Dialer) {
    let large = "x".repeat(200_000);
    let request = request();
    runtime().block_on(async {
        let (ws, protocol) = ws::dial(url, &request, dialer).await.unwrap();
        assert_eq!(protocol.as_deref(), Some("jmap"));
        let (mut recv, mut send) = ws.split();
        assert_eq!(
            recv.recv().await.unwrap().unwrap(),
            Message::text("/ws?v=1")
        );
        let (sent, got) = tokio::join!(send.send(large.as_str()), recv.recv());
        sent.unwrap();
        assert_eq!(got.unwrap().unwrap(), Message::text(large.as_str()));
        recv.finish().await.unwrap();
    });
}

fn works(url: &str, dialer: &Dialer) {
    works_blocking(url, dialer);
    works_tokio(url, dialer);
}

#[test]
fn test_ws_and_wss_direct() {
    let plain = serve(echo);
    works(&format!("ws://{plain}/ws?v=1"), &Dialer::new());
    let (secure, policy) = secure_echo();
    let url = format!("wss://localhost:{}/ws?v=1", secure.addr.port());
    works(&url, &Dialer::new().with_tls(policy.clone()));
    // The address is pinned and the certificate is still checked by name.
    works(
        &format!("wss://localhost:{}/ws?v=1", 1),
        &Dialer::new().with_tls(policy).with_address(secure.addr),
    );
}

#[test]
fn test_ws_and_wss_through_a_connect_proxy() {
    let (proxy, log) = proxy();
    let plain = serve(echo);
    let (secure, policy) = secure_echo();
    let dialer = through(proxy.addr, policy);
    for (scheme, port) in [("ws", plain.addr.port()), ("wss", secure.addr.port())] {
        log.lock().unwrap().clear();
        let url = format!("{scheme}://localhost:{port}/ws?v=1");
        works_blocking(&url, &dialer);
        assert_eq!(log.lock().unwrap().len(), 2);
        works_tokio(&url, &dialer);
        let log = log.lock().unwrap();
        assert_eq!(log.len(), 3);
        for head in log.iter() {
            assert!(head.starts_with(&format!("CONNECT localhost:{port} ")));
            assert!(!head.contains("t0k3n") && !head.contains("/ws"));
        }
    }
    // A proxy that will not.
    let gone = ClosedPort::new();
    let url = format!("ws://{}/", gone.address());
    fails(&url, &request(), &dialer, |e| {
        let refused = straumr_http::ErrorKind::ProxyRefused(straumr_http::StatusCode::BAD_GATEWAY);
        assert!(
            matches!(e, DialError::Connector(e) if e.kind() == refused),
            "{e:?}"
        );
    });
}

#[test]
fn test_refusal_keeps_status_and_headers() {
    let addr = answers(
        b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer\r\nSet-Cookie: a=s3same\r\n\
          Set-Cookie: b=2\r\nContent-Length: 4\r\n\r\nbody",
    );
    fails(&format!("ws://{addr}/"), &request(), &Dialer::new(), |e| {
        let DialError::Refused(r) = e else {
            panic!("{e:?}");
        };
        assert_eq!(r.status(), 401);
        assert_eq!(r.header("www-authenticate"), Some(&b"Bearer"[..]));
        assert_eq!(r.header("x-none"), None);
        let all: Vec<_> = r.headers().collect();
        assert_eq!(all.len(), 4);
        assert_eq!(all[2], ("Set-Cookie", &b"b=2"[..]));
        assert!(!format!("{e:?} {e}").contains("s3same"));
    });
}

#[test]
fn test_interim_responses_precede_the_answer() {
    let addr = serve(|mut s| {
        let head = read_head(&mut s);
        s.write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 100 Continue\r\n\r\n")
            .unwrap();
        let (request, _) = straumr_ws::ServerHandshake::from_head(&head)
            .unwrap()
            .unwrap();
        let mut reply = Vec::new();
        AcceptPolicy::new()
            .with_protocols(&["jmap"])
            .unwrap()
            .check(&request)
            .unwrap()
            .write_response(&mut reply);
        // The first frame comes along with the head.
        reply.extend_from_slice(&[0x81, 2, b'h', b'i']);
        s.write_all(&reply).unwrap();
        until_disconnect(io::copy(&mut s, &mut io::sink()));
    });
    let url = format!("ws://{addr}/");
    let (mut ws, _) = blocking::dial(&url, &request(), &Dialer::new()).unwrap();
    assert_eq!(ws.read().unwrap(), Message::text("hi"));
    runtime().block_on(async {
        let (mut socket, protocol) = ws::dial(&url, &request(), &Dialer::new()).await.unwrap();
        assert_eq!(protocol.as_deref(), Some("jmap"));
        assert_eq!(
            socket.recv().await.transpose().unwrap(),
            Some(Message::text("hi"))
        );
    });
    // Without end, they hit the budget of a head.
    let addr = serve(|mut s| {
        read_head(&mut s);
        loop {
            if let Err(e) = s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n") {
                assert!(disconnected(&e), "{e:?}");
                break;
            }
        }
    });
    fails(&format!("ws://{addr}/"), &request(), &Dialer::new(), |e| {
        let large = ResponseRejected::HeadTooLarge;
        assert!(matches!(e, DialError::Response(e) if *e == large), "{e:?}");
    });
}

#[test]
fn test_bad_switch_and_broken_streams() {
    let wrong = answers(
        b"HTTP/1.1 101 OK\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\
          Sec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n",
    );
    fails(&format!("ws://{wrong}/"), &request(), &Dialer::new(), |e| {
        let mismatch = ResponseRejected::AcceptMismatch;
        assert!(
            matches!(e, DialError::Response(e) if *e == mismatch),
            "{e:?}"
        );
    });
    let hangs_up = serve(|mut s| {
        read_head(&mut s);
    });
    fails(
        &format!("ws://{hangs_up}/"),
        &request(),
        &Dialer::new(),
        |e| {
            let DialError::Io(e) = e else { panic!("{e:?}") };
            assert_eq!(e.kind(), straumr_http::ErrorKind::Truncated);
        },
    );
    let gone = ClosedPort::new();
    let url = format!("ws://{}/", gone.address());
    fails(&url, &request(), &Dialer::new(), |e| {
        assert!(
            matches!(e, DialError::Connect(error) if error.connect_stage() == Some(straumr_http::ConnectStage::Dial)),
            "{e:?}"
        );
    });
    // And so is a proxy that is down.
    let dialer = through(gone.address(), TlsPolicy::default());
    fails("ws://a.test/", &request(), &dialer, |e| {
        assert!(
            matches!(e, DialError::Connect(error) if error.connect_stage() == Some(straumr_http::ConnectStage::Dial)),
            "{e:?}"
        );
    });
}

#[test]
fn test_untrusted_certificates_are_refused() {
    let (server, trusted) = secure_echo();
    let (_, other) = identity(&[]);
    let named = format!("wss://localhost:{}/", server.addr.port());
    for (url, policy) in [
        (&named, other.clone()),
        // The right root, for another name.
        (&format!("wss://{server}/"), trusted),
    ] {
        let dialer = Dialer::new().with_tls(policy);
        fails(url, &request(), &dialer, |e| {
            let untrusted = matches!(e, DialError::Certificate(error) if error.connect_stage() == Some(straumr_http::ConnectStage::Tls));
            assert!(untrusted, "{url} {e:?}");
        });
    }
    let (proxy, _) = proxy();
    fails(&named, &request(), &through(proxy.addr, other), |e| {
        // The same refusal as without the proxy.
        assert!(
            matches!(e, DialError::Certificate(error) if error.connect_stage() == Some(straumr_http::ConnectStage::Tls)),
            "{e:?}"
        );
        assert!(matches!(e.tls(), Some((TlsPeer::Origin, _))), "{e:?}");
    });
    let anyone = TlsPolicy::with_trust(Trust::dangerously_accept_invalid_certificates());
    let dialer = Dialer::new().with_tls(anyone);
    let (mut ws, _) = blocking::dial(&named, &request(), &dialer).unwrap();
    ws.shutdown().unwrap();
}

/// The server looks for our certificate after we are done with the handshake.
#[test]
fn test_a_missing_client_certificate_is_a_failure_of_tls() {
    use straumr_tls::tls::{ClientAuth, Error as TlsError};
    let (server, _) = identity(&[b"http/1.1"]);
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2045, 1, 1, 0, 0, 0),
    );
    let (other, _) = Certificate::loopback_server(&validity, &[]).unwrap();
    let mut roots = RootCertStore::new();
    roots.add_der(other.to_der().to_vec()).unwrap();
    // Every client needs a certificate, and these have none.
    let strict = server
        .to_builder()
        .client_auth(ClientAuth::new(roots, true).unwrap())
        .build()
        .unwrap();
    let server = serve(move |s| {
        let mut open = s.try_clone().unwrap();
        assert!(TlsStream::new(s, Connection::server(&strict)).is_err());
        until_disconnect(io::copy(&mut open, &mut io::sink()));
    });
    let anyone = || TlsPolicy::with_trust(Trust::dangerously_accept_invalid_certificates());
    let (proxy, _) = proxy();
    let url = format!("wss://localhost:{}/", server.addr.port());
    for dialer in [
        Dialer::new().with_tls(anyone()),
        through(proxy.addr, anyone()),
    ] {
        fails(&url, &request(), &dialer, |e| {
            assert!(matches!(e, DialError::Tls(_)), "{e:?}");
            let (peer, cause) = e.tls().unwrap();
            assert_eq!(peer, TlsPeer::Origin);
            assert!(matches!(cause, TlsError::AlertReceived(_)), "{cause:?}");
        });
    }
}

#[test]
fn test_a_tls_policy_that_cannot_be_used_is_named_the_same_through_a_proxy() {
    let unusable = || TlsPolicy::custom(|_, _| Err(io::Error::other("hunter2")));
    let (proxy, log) = proxy();
    for dialer in [
        Dialer::new().with_tls(unusable()),
        through(proxy.addr, unusable()),
    ] {
        // A factory is not run before there is a name to run it for.
        assert!(dialer.check().is_ok());
        fails("wss://localhost:9/", &request(), &dialer, |e| {
            assert!(matches!(e, DialError::TlsSetup(_)), "{e:?}");
            assert!(e.tls().is_none() && !format!("{e:?}").contains("hunter2"));
        });
    }
    // What is wrong with the settings themselves is said without a target.
    let at_odds = || unusable().with_client_policy(ClientPolicy::public());
    for dialer in [
        Dialer::new().with_tls(at_odds()),
        through(proxy.addr, at_odds()),
    ] {
        assert!(matches!(dialer.check(), Err(DialError::TlsSetup(_))));
    }
    assert!(log.lock().unwrap().is_empty());
}

/// TLS knows that the end was not meant, and says it of the server.
#[test]
fn test_an_upgrade_cut_off_over_tls_keeps_its_owner() {
    use straumr_tls::tls::Error as TlsError;
    let (server, policy) = identity(&[b"http/1.1"]);
    let server = serve(move |s| {
        let mut s = TlsStream::new(s, Connection::server(&server)).unwrap();
        read_head(&mut s);
    });
    let url = format!("wss://localhost:{}/", server.addr.port());
    fails(&url, &request(), &Dialer::new().with_tls(policy), |e| {
        assert!(matches!(e, DialError::Io(_)), "{e:?}");
        assert_eq!(e.tls(), Some((TlsPeer::Origin, &TlsError::Truncated)));
    });
}

/// The WebSocket is still there when the server hears of the end, so it is no drop.
#[test]
fn test_a_dialled_shutdown_ends_the_stream() {
    let (config, policy) = identity(&[b"http/1.1"]);
    for secure in [false, true] {
        let (told, heard) = mpsc::channel();
        let config = config.clone();
        let server = serve(move |s| {
            let s = s.into_timed();
            let ended = if secure {
                let tls = TlsStream::new(s, Connection::server(&config)).unwrap();
                let mut tls = echo_on(tls);
                tls.close().unwrap();
                tls.get_ref().shutdown(Shutdown::Write).unwrap();
                // Without the goodbye of the client this is an error.
                let ended = tls.read(&mut [0]);
                ended.and_then(|n| Ok(n + tls.get_mut().read(&mut [0])?))
            } else {
                let mut s = echo_on(s);
                s.shutdown(Shutdown::Write).unwrap();
                s.read(&mut [0])
            };
            told.send(ended.map_err(|e| e.kind())).unwrap();
        });
        let scheme = if secure { "wss" } else { "ws" };
        let url = format!("{scheme}://localhost:{}/", server.addr.port());
        let dialer = Dialer::new()
            .with_tls(policy.clone())
            .with_address(server.addr);
        let (mut ws, _) = blocking::dial(&url, &request(), &dialer).unwrap();
        ws.shutdown().unwrap();
        assert_eq!(heard.recv_timeout(LIMIT).unwrap(), Ok(0));
        drop(ws);
    }
}

/// Many servers just close the socket. Once both Closes were exchanged, that cuts
/// nothing off, though TLS cannot know it.
#[test]
fn test_finish_accepts_an_end_without_close_notify() {
    let (config, policy) = identity(&[b"http/1.1"]);
    let server = serve(move |s| {
        let s = TlsStream::new(s.into_timed(), Connection::server(&config)).unwrap();
        drop(echo_on(s));
    });
    let url = format!("wss://localhost:{}/", server.addr.port());
    let dialer = Dialer::new().with_tls(policy);
    runtime().block_on(async {
        let (mut ws, _) = ws::dial(&url, &request(), &dialer).await.unwrap();
        let first = ws.recv().await.transpose().unwrap();
        assert_eq!(first, Some(Message::text("/")));
        ws.finish().await.unwrap();
        ws.finish().await.unwrap();
    });
}

#[test]
fn test_a_dialled_stream_says_whose_tls_it_runs() {
    let plain = serve(echo);
    let (secure, policy) = secure_echo();
    for (url, peer) in [
        (format!("ws://{plain}/"), None),
        (
            format!("wss://localhost:{}/", secure.addr.port()),
            Some(TlsPeer::Origin),
        ),
    ] {
        let dialer = Dialer::new().with_tls(policy.clone());
        let (mut ws, _) = blocking::dial(&url, &request(), &dialer).unwrap();
        assert_eq!(ws.get_mut().tls_peer(), peer);
        assert_eq!(ws.get_mut().handshake().is_some(), peer.is_some());
        assert!(Error::Closed.tls().is_none());
        ws.shutdown().unwrap();
    }
}

#[cfg(feature = "system-trust")]
mod trust {
    use straumr_tls::SystemTrust;

    include!("../../straumr-tls/tests/support/trust.rs");
}

/// The forwarded `system-trust` feature: the machine does not know the test
/// server's certificate.
#[cfg(feature = "system-trust")]
#[test]
fn test_system_trust_refuses_a_private_server() {
    straumr_test_support::on_test_machine(|| {
        let (server, _) = secure_echo();
        let trust = trust::test_trust([]);
        let dialer = Dialer::new().with_tls(TlsPolicy::with_trust(Trust::system(&trust)));
        let url = format!("wss://localhost:{}/", server.addr.port());
        fails(&url, &request(), &dialer, |e| {
            let untrusted = matches!(e, DialError::Certificate(error) if error.connect_stage() == Some(straumr_http::ConnectStage::Tls));
            assert!(untrusted, "{e:?}");
        });
    });
}

#[test]
fn test_every_dial_sends_a_fresh_nonce() {
    let (keys, sent) = mpsc::channel();
    let addr = serve(move |mut s| {
        let head = String::from_utf8(read_head(&mut s)).unwrap();
        let key = head.lines().find(|l| l.starts_with("sec-websocket-key"));
        keys.send(key.unwrap().to_owned()).unwrap();
    });
    let request = ClientHandshake::with_nonce([7; 16]);
    let own = format!("sec-websocket-key: {}", request.key());
    fails(&format!("ws://{addr}/"), &request, &Dialer::new(), |e| {
        assert!(matches!(e, DialError::Io(_)), "{e:?}");
    });
    drop(addr);
    let (a, b) = (sent.recv().unwrap(), sent.recv().unwrap());
    assert!(a != b && a != own && b != own);
}

/// Each says something of its own, and the rest is in the source.
#[test]
fn test_a_dial_error_does_not_repeat_its_source() {
    use std::error::Error as _;
    let gone = ClosedPort::new();
    let down = format!("ws://{}/", gone.address());
    for url in ["http://a.test/", &down, "wss://localhost:9/"] {
        let unusable = TlsPolicy::custom(|_, _| Err(io::Error::other("no roots")));
        let dialer = Dialer::new().with_tls(unusable);
        fails(url, &request(), &dialer, |e| {
            let source = e.source().unwrap().to_string();
            assert!(!e.to_string().contains(&source), "{e} / {source}");
        });
    }
}
