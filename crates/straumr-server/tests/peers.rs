#[path = "support/bind.rs"]
mod bind;
use crate::bind::Loopback as _;
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    thread,
    time::Duration,
};
use straumr_base::time::Remaining;
use straumr_server::{
    BodyLimit, Deadline, Response,
    blocking::{Socket, Stream},
    web::*,
};

fn socket() -> (TcpListener, std::net::SocketAddr) {
    let l = TcpListener::loopback();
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
    app.routes.add(
        straumr_server::Method::GET,
        "/callback",
        BodyLimit(0),
        straumr_server::web::Handler::future(|req| async move {
            assert_eq!(req.head().query(), Some("code=x&state=y"));
            Response::text(straumr_server::FinalStatus::OK, "done")
        }),
    );
    app.routes.add(
        straumr_server::Method::POST,
        "/echo",
        BodyLimit(4096),
        straumr_server::web::Handler::limited(&straumr_server::web::Concurrency::new(2), |req| {
            let mut data = Vec::new();
            req.body().blocking().read_to_end(&mut data).unwrap();
            Reply::reader(
                straumr_server::FinalStatus::OK,
                None,
                std::io::Cursor::new(data),
            )
        }),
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
            Default::default(),
        )
        .unwrap();
    });
    (server, format!("http://{addr}/echo"))
}
#[test]
fn curl_posts() {
    let Some(curl) = straumr_test_support::test_peer(straumr_test_support::HostTool::Curl) else {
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
    straumr_test_support::joined("server", straumr_test_support::patience(), server);
}
#[test]
fn node_posts() {
    let Some(node) = straumr_test_support::test_peer(straumr_test_support::HostTool::Node) else {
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
    straumr_test_support::joined("server", straumr_test_support::patience(), server);
}
#[test]
fn websocket() {
    use straumr_ws::{Connection, ServerHandshake, blocking::WebSocket};
    let (l, a) = socket();
    let mut peer = TcpStream::connect_timeout(&a, straumr_test_support::patience()).unwrap();
    let mut server = App::default();
    server.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(|req| async move {
            let h = req.head();
            let accepted =
                ServerHandshake::from_request(&h.method(), h.target(), h.headers()).unwrap();
            Reply::upgrade(
                Response::switching_protocols("websocket")
                    .header("sec-websocket-accept", accepted.accept_key().as_bytes()),
                Connection::server(),
            )
        }),
    );
    let mut wire=b"GET / HTTP/1.1\r\nHost: example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n".to_vec();
    wire.extend_from_slice(&[0x81, 0x82, 1, 2, 3, 4, b'h' ^ 1, b'i' ^ 2]);
    peer.write_all(&wire).unwrap();
    let (up, state) = serve_connection(
        Socket::new(l.accept().unwrap().0).unwrap(),
        &server,
        config(),
        ContextInfo::default(),
        Default::default(),
    )
    .unwrap()
    .unwrap();
    let mut ws = WebSocket::from_upgraded(
        straumr_ws::blocking::Untimed(up.stream.into_inner().unwrap()),
        &up.leftover,
        *state.downcast::<Connection>().ok().unwrap(),
    );
    assert_eq!(ws.read().unwrap().as_text(), Some("hi"));
    let mut response = [0; 12];
    peer.read_exact(&mut response).unwrap();
    assert_eq!(&response, b"HTTP/1.1 101");
}
use straumr_tls::{
    TlsStream,
    tls::{ClientConfig, ClientPolicy, Connection, ServerConfig, ServerPolicy},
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
            let left = self
                .read_end
                .left(straumr_base::time::Reading::system())
                .expect("one server clock");
            match self
                .socket
                .read_within(b, left.capped(straumr_base::time::MAX_WAIT), left.into())
            {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock && !left.is_zero() => {}
                result => return result,
            }
        }
    }
}
impl Write for Bounded {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        loop {
            let left = self
                .write_end
                .left(straumr_base::time::Reading::system())
                .expect("one server clock");
            match self.socket.write_within(b, left.into()) {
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
    fn within(&mut self, wait: Duration, left: Remaining) -> &mut TlsStream<Bounded> {
        let io = self.0.get_mut();
        let now = straumr_base::time::Reading::system();
        io.read_end = Deadline::after(now, wait);
        io.write_end = Deadline::after(now, left.timeout());
        &mut self.0
    }
}
impl Stream for Tls {
    fn write_policy(&self) -> straumr_server::blocking::WritePolicy {
        straumr_server::blocking::WritePolicy::Whole
    }
    fn has_left(&self) -> bool {
        true
    }
    fn read_within(
        &mut self,
        b: &mut [u8],
        wait: Duration,
        left: straumr_server::blocking::Bounds<'_>,
    ) -> io::Result<usize> {
        let left = left.left();
        self.within(wait, left).read(b)
    }
    fn write_within(
        &mut self,
        b: &[u8],
        left: straumr_server::blocking::Bounds<'_>,
    ) -> io::Result<usize> {
        let left = left.left();
        self.within(left.capped(straumr_base::time::MAX_WAIT), left)
            .write(b)
    }
    fn flush_within(&mut self, left: straumr_server::blocking::Bounds<'_>) -> io::Result<()> {
        let left = left.left();
        self.within(left.capped(straumr_base::time::MAX_WAIT), left)
            .flush()
    }
    fn finish_writing(&mut self, left: straumr_server::blocking::Bounds<'_>) -> io::Result<()> {
        let left = left.left();
        self.within(left.capped(straumr_base::time::MAX_WAIT), left)
            .close()
    }
}
#[test]
fn tls_callback() {
    let own = straumr_test_tls::ServerCertificate::localhost();
    let cfg = ServerConfig::builder(ServerPolicy::public(), own.identity())
        .build()
        .unwrap();
    let (l, a) = socket();
    let task = thread::spawn(move || {
        let handshake = Deadline::after(
            straumr_base::time::Reading::system(),
            straumr_test_support::patience(),
        );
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
            Default::default(),
        )
        .unwrap();
    });
    let cfg = ClientConfig::builder(ClientPolicy::public(), own.trust())
        .server_name("localhost")
        .build()
        .unwrap();
    let mut s = TlsStream::new(
        TcpStream::connect_timeout(&a, straumr_test_support::patience()).unwrap(),
        Connection::client(&cfg).unwrap(),
    )
    .unwrap();
    s.write_all(b"GET /callback?code=x&state=y HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    s.flush().unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    assert!(out.ends_with("done"));
    straumr_test_support::joined("task", straumr_test_support::patience(), task);
}
