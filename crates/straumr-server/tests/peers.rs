#![cfg(feature = "web")]
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};
use straumr_server::{
    BodyLimit, Deadline, EventSink, Response,
    blocking::{Socket, Stream},
    web::*,
};

fn socket() -> (TcpListener, std::net::SocketAddr) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    (l, addr)
}
fn config() -> Config {
    Config {
        exchange: straumr_server::ExchangeConfig {
            keep_alive: false,
            ..straumr_server::ExchangeConfig::streaming()
        },
        ..Config::default()
    }
}
fn app() -> App {
    let mut app = App::default();
    app.route(
        straumr_server::Method::GET,
        "/callback",
        BodyLimit(0),
        |req| async move {
            assert_eq!(req.head.view().query(), Some("code=x&state=y"));
            Response::text(straumr_server::FinalStatus::OK, "done")
        },
    );
    app.sync_route(
        straumr_server::Method::POST,
        "/echo",
        BodyLimit(4096),
        &straumr_server::web::Concurrency::new(2),
        |req| {
            let mut data = Vec::new();
            req.body.blocking().read_to_end(&mut data).unwrap();
            Reply::reader(
                Response::new(straumr_server::FinalStatus::OK),
                None,
                std::io::Cursor::new(data),
            )
        },
    );
    app
}
/// Serves one connection, and gives the URL that echoes.
fn echo_once() -> (thread::JoinHandle<()>, String) {
    let (listener, addr) = socket();
    let server = thread::spawn(move || {
        let stream = Socket::new(listener.accept().unwrap().0).unwrap();
        serve_connection(
            stream,
            &app(),
            config(),
            ContextInfo::default(),
            EventSink::default(),
        )
        .unwrap();
    });
    (server, format!("http://{addr}/echo"))
}
#[test]
fn curl_posts() {
    let Some(curl) = straumr_test_support::test_peer("curl") else {
        return;
    };
    let (server, url) = echo_once();
    let curl = curl
        .command()
        .args([
            "--noproxy",
            "*",
            "--max-time",
            "5",
            "--fail",
            "--silent",
            "--show-error",
            "-H",
            "Expect: 100-continue",
            "--data-binary",
            "abc",
            &url,
        ])
        .output()
        .unwrap();
    assert!(curl.status.success(), "{curl:?}");
    assert_eq!(curl.stdout, b"abc");
    server.join().unwrap();
}
#[test]
fn node_posts() {
    let Some(node) = straumr_test_support::test_peer("node") else {
        return;
    };
    let (server, url) = echo_once();
    let node = node
        .command()
        .args([
            "-e",
            r#"const http=require('http');
 const req=http.request(process.argv[1],{method:'POST',agent:false},r=>r.pipe(process.stdout));
 req.setTimeout(5000,()=>req.destroy());req.write('one');req.end('two');"#,
            &url,
        ])
        .output()
        .unwrap();
    assert!(node.status.success(), "{node:?}");
    assert_eq!(node.stdout, b"onetwo");
    server.join().unwrap();
}
#[test]
fn websocket() {
    use straumr_ws::{Connection, ServerHandshake, blocking::WebSocket};
    let (l, a) = socket();
    let mut peer = TcpStream::connect(a).unwrap();
    let mut server = App::default();
    server.route(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        |req| async move {
            let h = req.head.view();
            let accepted =
                ServerHandshake::from_request(&h.method(), h.target(), h.headers()).unwrap();
            Reply::upgrade(
                Response::switching_protocols("websocket")
                    .header("sec-websocket-accept", accepted.accept_key().as_bytes()),
                Connection::server(),
            )
        },
    );
    let mut wire=b"GET / HTTP/1.1\r\nHost: example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n".to_vec();
    wire.extend_from_slice(&[0x81, 0x82, 1, 2, 3, 4, b'h' ^ 1, b'i' ^ 2]);
    peer.write_all(&wire).unwrap();
    let (up, state) = serve_connection(
        Socket::new(l.accept().unwrap().0).unwrap(),
        &server,
        config(),
        ContextInfo::default(),
        EventSink::default(),
    )
    .unwrap()
    .unwrap();
    let mut ws = WebSocket::from_upgraded(
        up.stream.into_inner().unwrap(),
        &up.leftover,
        *state.downcast::<Connection>().ok().unwrap(),
    );
    assert_eq!(ws.read().unwrap().as_text(), Some("hi"));
    let mut response = [0; 12];
    peer.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"HTTP/1.1 101");
}
use straumr_crypto::{
    ec::{BoxedEcdsaPrivateKey, CurveId},
    rng::OsRng,
};
use straumr_tls::{
    TlsStream,
    tls::{
        ClientConfig, ClientPolicy, Connection, Identity, RootCertStore, ServerConfig,
        ServerPolicy, SigningKey, Trust,
    },
    x509::{CertSigner, Certificate, DistinguishedName, Time, Validity},
};
/// The caller's own TLS, over a socket that waits on the driver's behalf.
struct Tls(TlsStream<Bounded>);
struct Bounded {
    socket: Socket,
    /// One operation takes many reads and writes, which share these.
    read_end: Deadline,
    write_end: Deadline,
}
impl Read for Bounded {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        loop {
            let left = self.read_end.left(Instant::now());
            match self.socket.read_within(b, left, left) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock && !left.is_zero() => {}
                result => return result,
            }
        }
    }
}
impl Write for Bounded {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        loop {
            let left = self.write_end.left(Instant::now());
            match self.socket.write_within(b, left) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    // Half a record is the end of the stream, so it says so.
                    if left.is_zero() {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                }
                result => return result,
            }
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl Tls {
    fn within(&mut self, wait: Duration, left: Duration) -> &mut TlsStream<Bounded> {
        let io = self.0.get_mut();
        let now = Instant::now();
        io.read_end = Deadline::after(now, wait);
        io.write_end = Deadline::after(now, left);
        &mut self.0
    }
}
impl Stream for Tls {
    fn read_within(&mut self, b: &mut [u8], wait: Duration, left: Duration) -> io::Result<usize> {
        self.within(wait, left).read(b)
    }
    fn write_within(&mut self, b: &[u8], left: Duration) -> io::Result<usize> {
        self.within(left, left).write(b)
    }
    fn flush_within(&mut self, left: Duration) -> io::Result<()> {
        self.within(left, left).flush()
    }
    fn finish_writing(&mut self, left: Duration) -> io::Result<()> {
        self.within(left, left).close()
    }
}
#[test]
fn tls_callback() {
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
    let cfg = ServerConfig::builder(
        ServerPolicy::public(),
        Identity::new(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key)).unwrap(),
    )
    .build()
    .unwrap();
    let (l, a) = socket();
    let task = thread::spawn(move || {
        let handshake = Deadline::after(Instant::now(), Duration::from_secs(5));
        let socket = Bounded {
            socket: Socket::new(l.accept().unwrap().0).unwrap(),
            read_end: handshake,
            write_end: handshake,
        };
        let stream = Tls(TlsStream::new(socket, Connection::server(&cfg)).unwrap());
        serve_connection(
            stream,
            &app(),
            config(),
            ContextInfo::default(),
            EventSink::default(),
        )
        .unwrap();
    });
    let cfg = ClientConfig::builder(ClientPolicy::public(), Trust::roots(roots).unwrap())
        .server_name("localhost")
        .build()
        .unwrap();
    let mut s = TlsStream::new(
        TcpStream::connect(a).unwrap(),
        Connection::client(&cfg).unwrap(),
    )
    .unwrap();
    s.write_all(b"GET /callback?code=x&state=y HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    s.flush().unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    assert!(out.ends_with("done"));
    task.join().unwrap();
}
