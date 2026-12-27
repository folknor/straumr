//! Opening connections from a URL, in both drivers, against local servers.

use std::{
    collections::HashMap,
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    task::{Context, Poll},
    thread,
    time::{Duration, Instant},
};

use straumr_crypto::{
    ec::{BoxedEcdsaPrivateKey, CurveId},
    rng::OsRng,
};
use straumr_http::{Clock, Connect, Protocol, Sleep, Target, TlsPeer, Transport};
use straumr_proxy::{HttpConnector, ProxyConfig, ProxyConnector, Resolver};
use straumr_test_support::{ClosedPort, HandClock, Peer};
use straumr_tls::{
    TlsStream,
    tls::{
        ClientConfig, ClientPolicy, Connection, Identity, RootCertStore, ServerConfig,
        ServerPolicy, SigningKey, Trust,
    },
    x509::{CertSigner, Certificate, DistinguishedName, Time, Validity},
};
use straumr_ws::{
    AcceptPolicy, ClientHandshake, Connector, DialError, Dialer, Error, Keepalive, Message,
    ResponseRejected, Stage, TlsPolicy, WsError, blocking, tokio as ws,
};

const LIMIT: Duration = Duration::from_secs(20);
const SHORT: Duration = Duration::from_millis(200);

/// Serves every connection on its own thread.
fn serve(f: impl Fn(Peer) + Send + Sync + 'static) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let f = Arc::new(f);
    thread::spawn(move || {
        for socket in listener.incoming().flatten() {
            let f = Arc::clone(&f);
            thread::spawn(move || f(Peer::new(socket, LIMIT)));
        }
    });
    addr
}

/// A server that takes the connection and says nothing.
fn silent() -> SocketAddr {
    serve(|mut s| {
        drop(io::copy(&mut s, &mut io::sink()));
    })
}

/// A server that reads the request and gives a fixed answer.
fn answers(reply: &'static [u8]) -> SocketAddr {
    serve(move |mut s| {
        read_head(&mut s);
        drop(s.write_all(reply));
        drop(io::copy(&mut s, &mut io::sink()));
    })
}

fn read_head(s: &mut impl Read) -> Vec<u8> {
    let mut head = Vec::new();
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") && matches!(s.read(&mut byte), Ok(1)) {
        head.push(byte[0]);
    }
    head
}

/// Says which target was asked for, then echoes.
fn echo_on<S: blocking::Punctual>(stream: S) -> Option<S> {
    let policy = AcceptPolicy::new().with_protocols(&["jmap"]).unwrap();
    let (mut ws, request) = blocking::accept_with(stream, &policy).ok()?;
    drop(ws.send_text(request.target()));
    while let Ok(message) = ws.read() {
        if message.is_data() && ws.send(&message).is_err() {
            break;
        }
    }
    Some(ws.into_inner())
}

fn echo(peer: Peer) {
    drop(echo_on(peer.into_timed()));
}

/// A server certificate for localhost and the policy that trusts only it.
fn identity(alpn: &[&[u8]]) -> (ServerConfig, TlsPolicy) {
    let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut OsRng).unwrap();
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

fn secure_echo() -> (SocketAddr, TlsPolicy) {
    // Prefers HTTP/2, which a client must not have offered.
    let (config, policy) = identity(&[b"h2", b"http/1.1"]);
    let addr = serve(move |s| {
        if let Ok(s) = TlsStream::new(s.into_timed(), Connection::server(&config)) {
            assert_eq!(s.connection().alpn_selected(), Some(&b"http/1.1"[..]));
            // The WebSocket Close completes the upgrade protocol. The TLS
            // peer also needs close_notify before the TCP stream goes away.
            if let Some(mut s) = echo_on(s) {
                s.close().unwrap();
            }
        }
    });
    (addr, policy)
}

/// A CONNECT proxy that keeps the request heads.
fn proxy() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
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
                drop(client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n"));
                return;
            }
        };
        client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        let copy = |mut from: Peer, mut to: Peer| {
            drop(io::copy(&mut from, &mut to));
            drop(to.shutdown(Shutdown::Write));
        };
        let pair = (client.try_clone().unwrap(), up.try_clone().unwrap());
        thread::spawn(move || copy(pair.0, pair.1));
        copy(up, client);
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

/// A socket that takes only so much, and then says that.
struct Choked {
    stream: Peer,
    room: usize,
    full: io::ErrorKind,
}

impl Read for Choked {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.read(buf)
    }
}

impl Write for Choked {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.room == 0 {
            return Err(self.full.into());
        }
        let n = self.stream.write(&buf[..buf.len().min(self.room)])?;
        self.room -= n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// The blocking driver over blocking TLS, open and greeted.
fn choked(full: io::ErrorKind) -> blocking::WebSocket<TlsStream<Choked>> {
    let (addr, _) = secure_echo();
    let config = ClientConfig::builder(
        ClientPolicy::public(),
        Trust::dangerously_accept_invalid_certificates(),
    )
    .alpn(vec![b"http/1.1".to_vec()])
    .server_name("localhost")
    .build()
    .unwrap();
    let choked = Choked {
        stream: Peer::connect(addr, LIMIT),
        room: usize::MAX,
        full,
    };
    let tls = TlsStream::new(choked, Connection::client(&config).unwrap()).unwrap();
    let hs = ClientHandshake::try_new().unwrap();
    let never = straumr_ws::Deadline::NEVER;
    let (mut ws, _) = blocking::connect_over(tls, "localhost", "/", &hs, never).unwrap();
    assert_eq!(ws.read().unwrap(), Message::text("/"));
    ws
}

#[test]
fn test_blocking_tls_goes_on_after_a_write_without_room() {
    let mut ws = choked(io::ErrorKind::WouldBlock);
    let large = "x".repeat(40_000);
    ws.get_mut().get_mut().room = 20_000;
    assert!(ws.send_text(&large).unwrap_err().is_timeout());
    for _ in 0..3 {
        assert!(ws.flush().unwrap_err().is_timeout());
        // It is not left waiting for the echo of what is not out yet.
        assert!(ws.read().unwrap_err().is_timeout());
    }
    ws.get_mut().get_mut().room = usize::MAX;
    ws.flush().unwrap();
    assert_eq!(ws.read().unwrap(), Message::text(large));
    ws.finish().unwrap();
    ws.get_mut().close().unwrap();
}

#[test]
fn test_every_report_of_a_failure_has_its_cause() {
    use straumr_tls::{tls::Error as TlsError, transport_error};
    let io = |error: Error| match error {
        Error::Io(error) => error,
        error => panic!("{error:?}"),
    };

    let mut ws = choked(io::ErrorKind::TimedOut);
    ws.get_mut().get_mut().room = 3;
    // TLS takes this one, so its failure is found by the flush.
    for error in [
        ws.send_text("x").unwrap_err(),
        ws.send_text("y").unwrap_err(),
        ws.flush().unwrap_err(),
        ws.read().unwrap_err(),
    ] {
        assert!(!error.is_timeout());
        let error = io(error);
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        let said = transport_error(&error).unwrap();
        assert_eq!(said.kind(), io::ErrorKind::TimedOut);
        assert!(TlsError::of(&error).is_none());
    }

    // Our own session refuses what the peer never sent.
    let broken = |ws: &mut blocking::WebSocket<TlsStream<Choked>>| {
        let garbage = [&[23, 3, 3, 0, 32][..], &[0; 32]].concat();
        let session = ws.get_mut();
        // Read below the WebSocket: the next to ask hears it repeated.
        let (client, server) = (session.get_mut(), TcpListener::bind("127.0.0.1:0").unwrap());
        let mut peer = TcpStream::connect(server.local_addr().unwrap()).unwrap();
        client.stream = Peer::accept(&server, LIMIT);
        peer.write_all(&garbage).unwrap();
        peer
    };
    let mac = Some(&TlsError::BadRecordMac);
    let mut ws = choked(io::ErrorKind::WouldBlock);
    let _peer = broken(&mut ws);
    assert_eq!(TlsError::of(&io(ws.read().unwrap_err())), mac);

    let mut ws = choked(io::ErrorKind::WouldBlock);
    let _peer = broken(&mut ws);
    let first = ws.get_mut().read(&mut [0; 8]).unwrap_err();
    assert_eq!(TlsError::of(&first), mac);
    for error in [
        ws.send_text("x").unwrap_err(),
        ws.send_text("y").unwrap_err(),
        ws.read().unwrap_err(),
    ] {
        assert_eq!(TlsError::of(&io(error)), mac);
    }
}

#[test]
fn test_ws_and_wss_direct() {
    let plain = serve(echo);
    works(&format!("ws://{plain}/ws?v=1"), &Dialer::new());
    let (secure, policy) = secure_echo();
    let url = format!("wss://localhost:{}/ws?v=1", secure.port());
    works(&url, &Dialer::new().with_tls(policy.clone()));
    // The address is pinned and the certificate is still checked by name.
    works(
        &format!("wss://localhost:{}/ws?v=1", 1),
        &Dialer::new().with_tls(policy).with_address(secure),
    );
}

#[test]
fn test_ws_and_wss_through_a_connect_proxy() {
    let (addr, log) = proxy();
    let plain = serve(echo);
    let (secure, policy) = secure_echo();
    let dialer = through(addr, policy);
    for (scheme, port) in [("ws", plain.port()), ("wss", secure.port())] {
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
        drop(io::copy(&mut s, &mut io::sink()));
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
        while s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").is_ok() {}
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
    let (addr, trusted) = secure_echo();
    let (_, other) = identity(&[]);
    let named = format!("wss://localhost:{}/", addr.port());
    for (url, policy) in [
        (&named, other.clone()),
        // The right root, for another name.
        (&format!("wss://{addr}/"), trusted),
    ] {
        let dialer = Dialer::new().with_tls(policy);
        fails(url, &request(), &dialer, |e| {
            let untrusted = matches!(e, DialError::Certificate(error) if error.connect_stage() == Some(straumr_http::ConnectStage::Tls));
            assert!(untrusted, "{url} {e:?}");
        });
    }
    let (proxy, _) = proxy();
    fails(&named, &request(), &through(proxy, other), |e| {
        // The same refusal as without the proxy.
        assert!(
            matches!(e, DialError::Certificate(error) if error.connect_stage() == Some(straumr_http::ConnectStage::Tls)),
            "{e:?}"
        );
        assert!(matches!(e.tls(), Some((TlsPeer::Origin, _))), "{e:?}");
    });
    let anyone = TlsPolicy::with_trust(Trust::dangerously_accept_invalid_certificates());
    let dialer = Dialer::new().with_tls(anyone);
    assert!(blocking::dial(&named, &request(), &dialer).is_ok());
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
    let addr = serve(move |s| {
        let mut open = s.try_clone().unwrap();
        assert!(TlsStream::new(s, Connection::server(&strict)).is_err());
        drop(io::copy(&mut open, &mut io::sink()));
    });
    let anyone = || TlsPolicy::with_trust(Trust::dangerously_accept_invalid_certificates());
    let (proxy, _) = proxy();
    let url = format!("wss://localhost:{}/", addr.port());
    for dialer in [Dialer::new().with_tls(anyone()), through(proxy, anyone())] {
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
        through(proxy, unusable()),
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
    for dialer in [Dialer::new().with_tls(at_odds()), through(proxy, at_odds())] {
        assert!(matches!(dialer.check(), Err(DialError::TlsSetup(_))));
    }
    assert!(log.lock().unwrap().is_empty());
}

/// TLS knows that the end was not meant, and says it of the server.
#[test]
fn test_an_upgrade_cut_off_over_tls_keeps_its_owner() {
    use straumr_tls::tls::Error as TlsError;
    let (server, policy) = identity(&[b"http/1.1"]);
    let addr = serve(move |s| {
        let mut s = TlsStream::new(s, Connection::server(&server)).unwrap();
        read_head(&mut s);
    });
    let url = format!("wss://localhost:{}/", addr.port());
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
        let addr = serve(move |s| {
            let s = s.into_timed();
            let ended = if secure {
                let tls = TlsStream::new(s, Connection::server(&config)).unwrap();
                let mut tls = echo_on(tls).unwrap();
                tls.close().unwrap();
                tls.get_ref().shutdown(Shutdown::Write).unwrap();
                // Without the goodbye of the client this is an error.
                let ended = tls.read(&mut [0]);
                ended.and_then(|n| Ok(n + tls.get_mut().read(&mut [0])?))
            } else {
                let mut s = echo_on(s).unwrap();
                s.shutdown(Shutdown::Write).unwrap();
                s.read(&mut [0])
            };
            told.send(ended.map_err(|e| e.kind())).unwrap();
        });
        let scheme = if secure { "wss" } else { "ws" };
        let url = format!("{scheme}://localhost:{}/", addr.port());
        let dialer = Dialer::new().with_tls(policy.clone()).with_address(addr);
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
    let addr = serve(move |s| {
        if let Ok(s) = TlsStream::new(s.into_timed(), Connection::server(&config)) {
            drop(echo_on(s));
        }
    });
    let url = format!("wss://localhost:{}/", addr.port());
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
            format!("wss://localhost:{}/", secure.port()),
            Some(TlsPeer::Origin),
        ),
    ] {
        let dialer = Dialer::new().with_tls(policy.clone());
        let (mut ws, _) = blocking::dial(&url, &request(), &dialer).unwrap();
        assert_eq!(ws.get_mut().tls_peer(), peer);
        assert_eq!(ws.get_mut().handshake().is_some(), peer.is_some());
        assert!(Error::Closed.tls().is_none());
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
        let (addr, _) = secure_echo();
        let trust = trust::test_trust([]);
        let dialer = Dialer::new().with_tls(TlsPolicy::with_trust(Trust::system(&trust)));
        let url = format!("wss://localhost:{}/", addr.port());
        fails(&url, &request(), &dialer, |e| {
            let untrusted = matches!(e, DialError::Certificate(error) if error.connect_stage() == Some(straumr_http::ConnectStage::Tls));
            assert!(untrusted, "{e:?}");
        });
    });
}

/// The time there is to dial, on a clock that is moved once the dial waits.
const TIME: Duration = Duration::from_secs(1);

/// Never finishes, like a lookup that hangs. Its time passes meanwhile.
struct Stuck(Arc<HandClock>);
impl Connector for Stuck {
    fn connect(&self, _: Target) -> Connect<'_> {
        let clock = Arc::clone(&self.0);
        Box::pin(std::future::poll_fn(move |_| {
            clock.advance(TIME);
            Poll::Pending
        }))
    }
}

/// Takes a request, or the first of a TLS handshake, and lets the time pass
/// instead of answering. The client does not wait for that before it has said all.
fn silent_while(clock: &Arc<HandClock>) -> SocketAddr {
    let clock = Arc::clone(clock);
    serve(move |mut s| {
        // However long either takes: only the clock counts.
        s.set_read_timeout(None);
        let mut start = [0; 5];
        s.read_exact(&mut start).unwrap();
        if start[0] == 22 {
            let length = u16::from_be_bytes([start[3], start[4]]);
            s.read_exact(&mut vec![0; length.into()]).unwrap();
        } else {
            assert!(read_head(&mut s).ends_with(b"\r\n\r\n"));
        }
        // It stays until the client goes.
        clock.advance(TIME);
        drop(io::copy(&mut s, &mut io::sink()));
    })
}

#[test]
fn test_deadline_at_each_stage() {
    let clock = HandClock::new();
    let silent = silent_while(&clock);
    let (proxy, _) = proxy();
    let (_, policy) = identity(&[]);
    let short = |d: Dialer| d.with_timeout(TIME).with_clock(clock.handle());
    let local = format!("ws://{silent}/");
    let secure = format!("wss://{silent}/");
    for (url, dialer, stage) in [
        (&local, Dialer::new(), Stage::Upgrade),
        // Roots of the test's own, so that no host without a root bundle fails
        // the dial before the handshake waits.
        (&secure, Dialer::new().with_tls(policy.clone()), Stage::Tls),
        (
            &local,
            Dialer::new().with_connector(Arc::new(Stuck(Arc::clone(&clock)))),
            Stage::Connector,
        ),
        // The proxy never answers the CONNECT.
        (&local, through(silent, policy.clone()), Stage::Connector),
        // The tunnel is there and the server behind it says nothing.
        (&secure, through(proxy, policy.clone()), Stage::Tls),
        (&local, through(proxy, policy), Stage::Upgrade),
    ] {
        fails(url, &request(), &short(dialer), |e| {
            let DialError::Timeout { stage: s, source } = e else {
                panic!("{e:?}")
            };
            // The upgrade is no connector's.
            assert_eq!(source.is_none(), stage == Stage::Upgrade);
            let timeout = *s == stage;
            assert!(timeout, "{url} {stage:?} {e:?}");
        });
    }
    // No time at all: the first thing that has to wait is what ran out.
    let none = Dialer::new().with_timeout(Duration::ZERO);
    fails("ws://localhost:9/", &request(), &none, |e| {
        assert!(
            matches!(
                e,
                DialError::Timeout {
                    stage: Stage::Resolve,
                    ..
                }
            ),
            "{e:?}"
        );
    });
}

#[test]
fn test_timeouts_can_be_off_or_huge() {
    let slow = serve(|s| {
        thread::sleep(SHORT);
        echo(s);
    });
    let url = format!("ws://{slow}/ws?v=1");
    for timeout in [Duration::MAX, Duration::MAX - Duration::from_nanos(1)] {
        let dialer = Dialer::new().with_timeout(timeout);
        works_tokio(&url, &dialer);
        let (mut ws, _) = blocking::dial(&url, &request(), &dialer).unwrap();
        ws.get_mut().set_read_timeout(Some(timeout));
        ws.get_mut().set_write_timeout(Some(timeout));
        assert_eq!(ws.read().unwrap(), Message::text("/ws?v=1"));
        ws.send_text("hi").unwrap();
        assert_eq!(ws.read().unwrap(), Message::text("hi"));
        ws.finish().unwrap();
        ws.into_inner().shutdown().unwrap();
    }
}

/// Stands still until told to leap, and then jumps to whatever is waited for.
struct Leap {
    now: Mutex<Instant>,
    leaping: AtomicBool,
}

impl Clock for Leap {
    fn now(&self) -> Instant {
        *self.now.lock().unwrap()
    }

    fn sleep_until(&self, at: Instant) -> Sleep {
        if !self.leaping.load(Ordering::SeqCst) {
            return Box::pin(std::future::pending());
        }
        *self.now.lock().unwrap() = at;
        Box::pin(std::future::ready(()))
    }
}

/// An hour of silence passes at once, in both drivers.
#[test]
fn test_the_clock_of_the_dialer_runs_the_open_connection() {
    const HOUR: Duration = Duration::from_secs(3600);
    let url = format!("ws://{}/ws?v=1", serve(echo));
    let request = request().with_keepalive(Keepalive::new().with_idle_timeout(HOUR));
    let leap = || {
        Arc::new(Leap {
            now: Mutex::new(Instant::now()),
            leaping: AtomicBool::new(false),
        })
    };
    let begun = Instant::now();

    let clock = leap();
    let dialer = Dialer::new().with_clock(Arc::<Leap>::clone(&clock));
    let (mut ws, _) = blocking::dial(&url, &request, &dialer).unwrap();
    assert_eq!(ws.read().unwrap(), Message::text("/ws?v=1"));
    clock.leaping.store(true, Ordering::SeqCst);
    // The stream's timeouts and the keepalive are on the same clock.
    ws.get_mut().set_read_timeout(Some(HOUR / 3));
    let received = clock.now();
    for _ in 0..2 {
        assert!(ws.read().unwrap_err().is_timeout());
    }
    let e = ws.read().unwrap_err();
    // The engine counts in whole milliseconds, and may be one ahead.
    let took = clock.now() - received;
    assert!(
        took <= HOUR && took + Duration::from_millis(1) > HOUR,
        "{took:?}"
    );
    assert!(
        matches!(e, Error::Protocol(WsError::IdleTimeout)),
        "blocking {e:?}"
    );

    runtime().block_on(async {
        let clock = leap();
        let dialer = Dialer::new().with_clock(Arc::<Leap>::clone(&clock));
        let (mut ws, _) = ws::dial(&url, &request, &dialer).await.unwrap();
        let first = ws.recv().await.transpose().unwrap();
        assert_eq!(first, Some(Message::text("/ws?v=1")));
        clock.leaping.store(true, Ordering::SeqCst);
        let end = tokio::time::timeout(LIMIT / 2, ws.recv()).await;
        let end = end.expect("the clock was dropped");
        assert!(
            matches!(end, Some(Err(Error::Protocol(WsError::IdleTimeout)))),
            "tokio {end:?}"
        );
    });
    assert!(begun.elapsed() < LIMIT);
}

/// The `101` is read in a poll that begins in time and ends too late.
#[test]
fn test_an_upgrade_that_ends_too_late_is_a_timeout() {
    struct Jump(Arc<Leap>);
    impl Connector for Jump {
        fn connect(&self, target: Target) -> Connect<'_> {
            let clock = Arc::clone(&self.0);
            Box::pin(async move {
                let transport = straumr_http::Tcp.connect(target).await?;
                Ok(Transport::origin(
                    Late(transport.io, clock),
                    transport.route.protocol(),
                ))
            })
        }
    }
    struct Late(Box<dyn straumr_http::Duplex>, Arc<Leap>);
    impl futures_util::AsyncRead for Late {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            let read = Pin::new(&mut self.0).poll_read(cx, buf);
            if read.is_ready() {
                *self.1.now.lock().unwrap() += LIMIT;
            }
            read
        }
    }
    impl futures_util::AsyncWrite for Late {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_close(cx)
        }
    }
    let clock = Arc::new(Leap {
        now: Mutex::new(Instant::now()),
        leaping: AtomicBool::new(false),
    });
    let dialer = Dialer::new()
        .with_connector(Arc::new(Jump(Arc::clone(&clock))))
        .with_timeout(LIMIT)
        .with_clock(clock);
    fails(
        &format!("ws://{}/", serve(echo)),
        &request(),
        &dialer,
        |e| {
            assert!(
                matches!(
                    e,
                    DialError::Timeout {
                        stage: Stage::Upgrade,
                        ..
                    }
                ),
                "{e:?}"
            );
        },
    );
}

/// A direct route. The time to dial passes once it waits for the connection.
#[cfg(target_os = "linux")]
struct Unanswered(Arc<HandClock>);
#[cfg(target_os = "linux")]
impl Connector for Unanswered {
    /// As the one below says it: the stage is that connector's own.
    fn connect(&self, target: Target) -> Connect<'_> {
        let mut dial = straumr_http::Tcp.connect(target);
        Box::pin(std::future::poll_fn(move |cx| {
            let dialled = dial.as_mut().poll(cx);
            if dialled.is_pending() {
                self.0.advance(TIME);
            }
            dialled
        }))
    }
}

/// A listener whose queue is full leaves the next SYN unanswered.
#[cfg(target_os = "linux")]
#[test]
fn test_deadline_while_connecting() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut held = Vec::new();
    // On loopback a connection that is answered is there at once.
    let full = loop {
        match TcpStream::connect_timeout(&addr, SHORT) {
            Ok(s) => held.push(s),
            Err(e) => break e,
        }
    };
    assert_eq!(full.kind(), io::ErrorKind::TimedOut);
    let clock = HandClock::new();
    let dialer = Dialer::new()
        .with_connector(Arc::new(Unanswered(Arc::clone(&clock))))
        .with_timeout(TIME)
        .with_clock(clock.handle());
    fails(&format!("ws://{addr}/"), &request(), &dialer, |e| {
        assert!(
            matches!(
                e,
                DialError::Timeout {
                    stage: Stage::Connect,
                    ..
                }
            ),
            "{e:?}"
        );
    });
    drop((held, listener));
}

/// Keeps what it was asked for and hands out an HTTP/2 stream.
#[derive(Default)]
struct Wrong(Arc<Mutex<HashMap<String, straumr_http::RouteRequirement>>>);
impl Connector for Wrong {
    fn connect(&self, target: Target) -> Connect<'_> {
        let asked = target.origin.url().to_string();
        self.0.lock().unwrap().insert(asked, target.requirement);
        Box::pin(async move {
            let mut transport = straumr_http::Tcp.connect(target).await?;
            transport.route = straumr_http::TransportRoute::Origin(Protocol::Http2);
            Ok::<Transport, _>(transport)
        })
    }
}

#[test]
fn test_connector_contract() {
    let addr = silent();
    let wrong = Wrong::default();
    let asked = std::sync::Arc::<_>::clone(&wrong.0);
    let dialer = Dialer::new().with_connector(Arc::new(wrong));
    fails(&format!("ws://{addr}/a?b"), &request(), &dialer, |e| {
        let protocol = straumr_http::ErrorKind::Invalid;
        assert!(
            matches!(e, DialError::Connector(e) if e.kind() == protocol),
            "{e:?}"
        );
    });
    let asked = asked.lock().unwrap();
    assert_eq!(
        asked.get(&format!("http://{addr}/a?b")),
        Some(&straumr_http::RouteRequirement::Tunnel)
    );
}

#[test]
fn test_invalid_requests_dial_nothing() {
    let wrong = Wrong::default();
    let asked = std::sync::Arc::<_>::clone(&wrong.0);
    let dialer = Dialer::new().with_connector(Arc::new(wrong));

    let plain = ClientHandshake::try_new().unwrap();
    for name in [
        "Proxy-Authorization",
        "Keep-Alive",
        "TE",
        "Trailer",
        "Proxy-Connection",
        "Expect",
    ] {
        assert!(plain.clone().with_header(name, b"x").is_err(), "{name}");
    }
    assert!(plain.clone().with_header("host", b"b.example").is_err());
    assert!(plain.clone().with_header("x", b"a\r\nb: c").is_err());
    assert!(plain.clone().with_protocols(&["a b"]).is_err());
    for (url, request) in [
        ("http://a.example/", plain.clone()),
        ("ws://u:p@a.example/", plain.clone()),
        ("ws://xn--a/", plain.clone()),
        ("ws://%61.example/", plain.clone()),
        ("ws://0x7f.1/", plain.clone()),
        ("ws://127.0.0.1./", plain.clone()),
        ("ws://a.example\\@b.example/", plain.clone()),
    ] {
        fails(url, &request, &dialer, |e| {
            assert!(matches!(e, DialError::Url(_)), "{url} {e:?}");
        });
    }
    assert!(asked.lock().unwrap().is_empty());
}

#[test]
fn nonce_and_mask_failures_precede_connect() {
    use straumr_ws::WsError;
    use straumr_ws::straumr_crypto::rng::{RngError, entropy_source};
    let wrong = Wrong::default();
    let asked = Arc::clone(&wrong.0);
    let dialer = Dialer::new().with_connector(Arc::new(wrong));
    for fail_at in [16, 1024] {
        let dialer = dialer.clone().with_entropy(entropy_source(move |bytes| {
            if bytes.len() == fail_at {
                return Err(RngError::Unavailable);
            }
            bytes.fill(1);
            Ok(())
        }));
        fails(
            "ws://a.example/",
            &ClientHandshake::template(),
            &dialer,
            |e| {
                assert!(
                    matches!(
                        e,
                        DialError::ConnectionSetup(WsError::RandomUnavailable(
                            RngError::Unavailable
                        ))
                    ),
                    "{e:?}"
                );
            },
        );
    }
    assert!(asked.lock().unwrap().is_empty());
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

/// Takes a stream, reads nothing until asked to, and answers once it has all of the
/// messages.
fn answers_late<S: blocking::Punctual>(stream: S, go: &mpsc::Receiver<usize>) {
    let policy = AcceptPolicy::new().with_protocols(&["jmap"]).unwrap();
    let mut ws = blocking::accept_with(stream, &policy).unwrap().0;
    for _ in 0..go.recv().unwrap() {
        assert_eq!(ws.read().unwrap(), Message::Binary(vec![7; BLOCK]));
    }
    ws.send_text("all of it").unwrap();
    assert!(ws.read().unwrap().is_close());
}
const BLOCK: usize = 60_000;

/// No read timeout is set, and the peer is silent until it has the whole message, so
/// the read has to send the rest.
#[test]
fn test_a_dialled_read_sends_what_is_stuck() {
    let (config, policy) = identity(&[b"http/1.1"]);
    for secure in [false, true] {
        let (go, told) = mpsc::channel();
        let told = Mutex::new(told);
        let config = config.clone();
        let addr = serve(move |s| {
            let (s, told) = (s.into_timed(), told.lock().unwrap());
            if secure {
                let tls = TlsStream::new(s, Connection::server(&config)).unwrap();
                answers_late(tls, &told);
            } else {
                answers_late(s, &told);
            }
        });
        let scheme = if secure { "wss" } else { "ws" };
        let url = format!("{scheme}://localhost:{}/", addr.port());
        let dialer = Dialer::new().with_tls(policy.clone()).with_address(addr);
        let (mut ws, _) = blocking::dial(&url, &request(), &dialer).unwrap();
        ws.get_mut().set_write_timeout(Some(SHORT));
        let mut sent = 1;
        while ws.send_binary(&vec![7; BLOCK]).is_ok() {
            sent += 1;
        }
        let peer = thread::spawn(move || {
            thread::sleep(SHORT * 2);
            go.send(sent).unwrap();
        });
        let (done, end) = mpsc::channel();
        let reader = thread::spawn(move || {
            assert_eq!(ws.read().unwrap(), Message::text("all of it"));
            ws.finish().unwrap();
            done.send(()).unwrap();
        });
        end.recv_timeout(LIMIT / 2).expect("the read hangs");
        reader.join().unwrap();
        peer.join().unwrap();
    }
}
