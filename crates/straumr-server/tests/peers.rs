#![cfg(feature = "web")]
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    thread,
    time::Duration,
};
use straumr_server::{BodyLimit, Response, blocking::Stream, web::*};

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
            Response::text(straumr_server::FinalStatus::OK, "done").into()
        },
    );
    app.sync_route(
        straumr_server::Method::POST,
        "/echo",
        BodyLimit(4096),
        2,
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
#[test]
fn curl_node() {
    let (listener, addr) = socket();
    let server = thread::spawn(move || {
        for _ in 0..2 {
            let stream = listener.accept().unwrap().0;
            serve_connection(stream, &app(), config(), ContextInfo::default()).unwrap();
        }
    });
    let url = format!("http://{addr}/echo");
    let curl = straumr_test_support::require_peer("curl")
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
    let node = straumr_test_support::require_peer("node")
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
    let up = serve_connection(
        l.accept().unwrap().0,
        &server,
        config(),
        ContextInfo::default(),
    )
    .unwrap()
    .unwrap();
    let mut ws = WebSocket::from_upgraded(
        up.stream,
        &up.leftover,
        *up.state.downcast::<Connection>().ok().unwrap(),
    );
    assert_eq!(ws.read().unwrap().as_text(), Some("hi"));
    let mut response = [0; 12];
    peer.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"HTTP/1.1 101");
}
use straumr_tls::{
    TlsStream,
    ec::{BoxedEcdsaPrivateKey, CurveId},
    rng::OsRng,
    tls::{Config as TlsConfig, Connection, RootCertStore, SigningKey},
    x509::{CertSigner, Certificate, DistinguishedName, Time, Validity},
};
struct Tls(TlsStream<TcpStream>);
impl Read for Tls {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.0.read(b)
    }
}
impl Write for Tls {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}
impl Stream for Tls {
    fn read_timeout(&mut self, d: Duration) -> io::Result<()> {
        self.0.get_mut().set_read_timeout(Some(d))
    }
    fn write_timeout(&mut self, d: Duration) -> io::Result<()> {
        self.0.get_mut().set_write_timeout(Some(d))
    }
    fn finish_writing(&mut self) -> io::Result<()> {
        self.0.close()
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
    let cfg = TlsConfig::builder()
        .os_rng()
        .identity(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key))
        .build()
        .unwrap();
    let (l, a) = socket();
    let task = thread::spawn(move || {
        let socket = l.accept().unwrap().0;
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let stream = Tls(TlsStream::new(socket, Connection::server(&cfg).unwrap()).unwrap());
        serve_connection(stream, &app(), config(), ContextInfo::default()).unwrap();
    });
    let cfg = TlsConfig::builder()
        .os_rng()
        .roots(roots)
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
#[test]
fn same_wire() {
    for request in [
        "GET /callback?code=x&state=y HTTP/1.1\r\nHost: a\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n",
    ] {
        let mut replies = vec![];
        for legacy in [false, true] {
            let (l, a) = socket();
            let task = thread::spawn(move || {
                let stream = l.accept().unwrap().0;
                if legacy {
                    use straumr_server::blocking::*;
                    serve_connection(stream, Config::default(), |_| {
                        Decision::<fn(Result<Vec<u8>, BodyError>) -> Response>::Respond(
                            Response::text(straumr_server::FinalStatus::OK, "done"),
                        )
                    })
                    .unwrap();
                } else {
                    serve_connection(stream, &app(), config(), ContextInfo::default()).unwrap();
                }
            });
            let mut peer = TcpStream::connect(a).unwrap();
            peer.write_all(request.as_bytes()).unwrap();
            peer.shutdown(std::net::Shutdown::Write).unwrap();
            let mut response = String::new();
            peer.read_to_string(&mut response).unwrap();
            task.join().unwrap();
            replies.push(
                response
                    .lines()
                    .filter(|line| !line.starts_with("date:"))
                    .map(str::to_owned)
                    .collect::<Vec<_>>(),
            );
        }
        assert_eq!(replies[0], replies[1]);
    }
}
