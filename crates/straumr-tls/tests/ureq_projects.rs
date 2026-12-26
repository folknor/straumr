#![cfg(feature = "ureq")]

mod support;

use std::{
    io::{self, Cursor, Read, Write},
    net::TcpListener,
    sync::{Arc, Mutex, mpsc},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use straumr_test_support::{ClosedPort, Peer, patience};
use straumr_tls::{
    TlsConnector, TlsStream, UreqFailure,
    tls::{
        ClientConfig, ClientPolicy, Connection, Error as TlsError, Identity, NamedGroup,
        RootCertStore, ServerConfig, ServerPolicy, Trust,
    },
};
use ureq::{
    Agent, Error, SendBody, Timeout,
    config::ConfigBuilder,
    unversioned::{
        resolver::DefaultResolver,
        transport::{
            Buffers, ConnectProxyConnector, ConnectionDetails, Connector, NextTimeout,
            TcpConnector, Transport,
        },
    },
};

const DEADLINE: Duration = Duration::from_millis(250);
const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

fn config() -> ConfigBuilder<ureq::typestate::AgentScope> {
    Agent::config_builder()
        .proxy(None)
        .timeout_global(Some(patience()))
        .http_status_as_error(false)
}

/// A connector with nothing but these roots.
fn trusting(roots: RootCertStore) -> TlsConnector {
    let config = ClientConfig::builder(ClientPolicy::public(), Trust::roots(roots).unwrap());
    TlsConnector::new(&config.build().unwrap()).unwrap()
}

fn agent(config: ureq::config::Config, tls: TlsConnector) -> Agent {
    Agent::with_parts(
        config,
        ().chain(ConnectProxyConnector::default())
            .chain(TcpConnector::default())
            .chain(tls),
        DefaultResolver::default(),
    )
}

/// What was reported, in order: name, port, key-exchange group and whether there
/// was a retry.
type Seen = Arc<Mutex<Vec<(String, u16, NamedGroup, bool)>>>;

fn observed(tls: TlsConnector) -> (TlsConnector, Seen) {
    let seen = Seen::default();
    let log = Arc::clone(&seen);
    let tls = tls.on_handshake(move |secured| {
        log.lock().unwrap().push((
            secured.server_name.to_string(),
            secured.port,
            secured.handshake.group,
            secured.handshake.retried,
        ));
    });
    (tls, seen)
}

fn accept(listener: &TcpListener) -> Peer {
    Peer::accept_within(listener, patience())
}

fn secure(socket: Peer, config: &ServerConfig) -> io::Result<TlsStream<Peer>> {
    TlsStream::new(socket, Connection::server(config))
}

fn peer(
    serve: impl FnOnce(&TcpListener, &ServerConfig) + Send + 'static,
) -> (String, RootCertStore, Vec<u8>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    let (key, cert, _, roots) = support::identity("p384");
    let der = cert.to_der().to_vec();
    let config = ServerConfig::builder(
        ServerPolicy::public(),
        Identity::new(vec![der.clone()], key).unwrap(),
    )
    .build()
    .unwrap();
    let task = thread::spawn(move || serve(&listener, &config));
    (url, roots, der, task)
}

fn head(io: &mut impl Read) -> String {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        io.read_exact(&mut byte).unwrap();
        bytes.push(byte[0]);
        assert!(bytes.len() <= 8192, "request head too large");
    }
    String::from_utf8(bytes).unwrap()
}

fn header<'a>(head: &'a str, name: &str) -> &'a str {
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .unwrap_or_else(|| panic!("missing {name} in {head:?}"))
        .1
        .trim()
}

fn ok_peer(listener: &TcpListener, config: &ServerConfig) {
    let mut tls = secure(accept(listener), config).unwrap();
    assert!(head(&mut tls).starts_with("GET / HTTP/1.1\r\n"));
    tls.write_all(OK).unwrap();
    tls.close().unwrap();
}

#[test]
fn ureq_bracketed_ipv6_verifies_ip_without_sni() {
    use straumr_tls::{
        tls::SigningKey,
        x509::{Certificate, Time, Validity},
    };
    use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};

    // Exercise URI parsing and TLS independently of host IPv6 support.
    #[derive(Debug)]
    struct Local(std::net::SocketAddr);
    impl Resolver for Local {
        fn resolve(
            &self,
            _: &ureq::http::Uri,
            _: &ureq::config::Config,
            _: NextTimeout,
        ) -> Result<ResolvedSocketAddrs, Error> {
            let mut addresses = self.empty();
            addresses.push(self.0);
            Ok(addresses)
        }
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let local = Local(listener.local_addr().unwrap());
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2044, 1, 1, 0, 0, 0),
    );
    let (cert, key) = Certificate::loopback_server(&validity, &["::1"]).unwrap();
    let mut roots = RootCertStore::new();
    roots.add_der(cert.to_der().to_vec()).unwrap();
    let server = ServerConfig::builder(
        ServerPolicy::public(),
        Identity::new(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key)).unwrap(),
    )
    .build()
    .unwrap();
    let task = thread::spawn(move || {
        let mut tls = secure(accept(&listener), &server).unwrap();
        assert_eq!(tls.connection().peer_server_name(), None);
        assert!(head(&mut tls).starts_with("GET / HTTP/1.1\r\n"));
        tls.write_all(OK).unwrap();
        tls.close().unwrap();
    });
    let (tls, seen) = observed(trusting(roots));
    let client = Agent::with_parts(
        config().build(),
        ().chain(TcpConnector::default()).chain(tls),
        local,
    );
    assert_eq!(client.get("https://[::1]/").call().unwrap().status(), 200);
    task.join().unwrap();
    // The port of the URL, not the one the resolver led to.
    assert_eq!(
        *seen.lock().unwrap(),
        [("::1".to_owned(), 443, NamedGroup::X25519MlKem768, false)]
    );
}

#[test]
fn ureq_projects_json_and_status() {
    let payload = serde_json::json!({"alive":true});
    let sent = payload.to_string();
    let (url, roots, _, task) = peer(move |listener, cfg| {
        let mut tls = secure(accept(listener), cfg).unwrap();
        let request = head(&mut tls);
        assert!(request.starts_with("POST /v1/heartbeat HTTP/1.1\r\n"));
        assert_eq!(header(&request, "content-type"), "application/json");
        assert_eq!(header(&request, "x-request-id"), "heartbeat-1");
        let mut body = vec![0; header(&request, "content-length").parse().unwrap()];
        tls.read_exact(&mut body).unwrap();
        assert_eq!(body, sent.as_bytes());
        tls.write_all(
            b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 2\r\nContent-Length: 2\r\n\r\n{}",
        )
        .unwrap();
        tls.close().unwrap();
    });
    let client = agent(config().build(), trusting(roots));
    // The TLS crate disables ureq default features. Serialize via serde_json.
    let mut response = client
        .post(format!("{url}/v1/heartbeat"))
        .header("content-type", "application/json")
        .header("x-request-id", "heartbeat-1")
        .send(payload.to_string())
        .unwrap();
    assert_eq!(response.status(), 429);
    assert_eq!(response.headers()["retry-after"], "2");
    assert_eq!(
        serde_json::from_reader::<_, serde_json::Value>(response.body_mut().as_reader()).unwrap(),
        serde_json::json!({})
    );
    task.join().unwrap();
}

#[test]
fn ureq_projects_form_and_header_limit() {
    const FORM: &str = "grant_type=client_credentials";
    let (url, roots, _, task) = peer(|listener, cfg| {
        let mut tls = secure(accept(listener), cfg).unwrap();
        let request = head(&mut tls);
        assert!(request.starts_with("POST /token HTTP/1.1\r\n"));
        assert_eq!(
            header(&request, "content-type"),
            "application/x-www-form-urlencoded"
        );
        assert_eq!(header(&request, "accept-encoding"), "identity");
        assert_eq!(header(&request, "content-length"), FORM.len().to_string());
        let mut form = [0; FORM.len()];
        tls.read_exact(&mut form).unwrap();
        assert_eq!(form.as_slice(), FORM.as_bytes());
        tls.write_all(OK).unwrap();

        let request = head(&mut tls);
        assert!(request.starts_with("GET /events?limit=2 HTTP/1.1\r\n"));
        assert_eq!(header(&request, "authorization"), "Bearer loopback-token");
        assert_eq!(header(&request, "user-agent"), "ureq-project-test");
        let response = format!(
            "HTTP/1.1 200 OK\r\nX-Large: {}\r\nContent-Length: 0\r\n\r\n",
            "x".repeat(1024)
        );
        tls.write_all(response.as_bytes()).unwrap();
    });
    let client = agent(
        config()
            .https_only(true)
            .accept_encoding("identity")
            .user_agent("ureq-project-test")
            .max_response_header_size(512)
            .build(),
        trusting(roots),
    );
    let mut response = client
        .post(format!("{url}/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .send(FORM)
        .unwrap();
    assert_eq!(response.body_mut().read_to_string().unwrap(), "ok");
    let error = client
        .get(format!("{url}/events"))
        .query("limit", "2")
        .header("authorization", "Bearer loopback-token")
        .call()
        .unwrap_err();
    assert!(
        matches!(error, Error::LargeResponseHeader(actual, 512) if actual > 512),
        "{error:?}"
    );
    task.join().unwrap();
}

#[test]
fn ureq_projects_streams() {
    const CHUNK: [u8; 4096] = [0x5a; 4096];
    const LENGTH: usize = 4 * CHUNK.len();
    let (url, roots, _, task) = peer(|listener, cfg| {
        let mut tls = secure(accept(listener), cfg).unwrap();
        let request = head(&mut tls);
        assert!(request.starts_with("POST /blob HTTP/1.1\r\n"));
        assert_eq!(header(&request, "content-length"), LENGTH.to_string());
        assert_eq!(header(&request, "expect"), "100-continue");
        assert!(!request.to_ascii_lowercase().contains("transfer-encoding:"));
        // While the client is waiting for 100, it must send no body records.
        let socket = tls.get_mut();
        socket.set_read_timeout(Some(Duration::from_millis(30)));
        let error = socket
            .peek(&mut [0; 1])
            .expect_err("body arrived before 100");
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        socket.set_read_timeout(Some(patience()));
        tls.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").unwrap();
        let mut part = [0; CHUNK.len()];
        for _ in 0..4 {
            tls.read_exact(&mut part).unwrap();
            assert_eq!(part, CHUNK);
        }
        tls.write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
        let request = head(&mut tls);
        assert!(request.starts_with("GET /blob HTTP/1.1\r\n"));
        assert_eq!(header(&request, "range"), format!("bytes=0-{}", LENGTH - 1));
        write!(
            tls,
            "HTTP/1.1 206 Partial Content\r\nTransfer-Encoding: chunked\r\nContent-Range: bytes 0-{}/{LENGTH}\r\nX-Blob-Size: {LENGTH}\r\n\r\n",
            LENGTH - 1,
        )
        .unwrap();
        for _ in 0..4 {
            write!(tls, "{:x}\r\n", CHUNK.len()).unwrap();
            tls.write_all(&CHUNK).unwrap();
            tls.write_all(b"\r\n").unwrap();
        }
        tls.write_all(b"0\r\n\r\n").unwrap();
        tls.close().unwrap();
    });
    let client = agent(
        config()
            .timeout_await_100(Some(Duration::from_secs(1)))
            .build(),
        trusting(roots),
    );
    let mut upload = Cursor::new(CHUNK)
        .chain(Cursor::new(CHUNK))
        .chain(Cursor::new(CHUNK))
        .chain(Cursor::new(CHUNK));
    let response = client
        .post(format!("{url}/blob"))
        .header("content-type", "application/octet-stream")
        .header("content-length", LENGTH.to_string())
        .header("expect", "100-continue")
        .send(SendBody::from_reader(&mut upload))
        .unwrap();
    assert_eq!(response.status(), 201);
    assert!(response.into_body().read_to_vec().unwrap().is_empty());
    let response = client
        .get(format!("{url}/blob"))
        .header("range", format!("bytes=0-{}", LENGTH - 1))
        .call()
        .unwrap();
    assert_eq!(response.status(), 206);
    assert_eq!(
        response.headers()["content-range"],
        format!("bytes 0-{}/{LENGTH}", LENGTH - 1)
    );
    assert_eq!(response.headers()["x-blob-size"], LENGTH.to_string());
    let mut download = response.into_body().into_reader();
    let mut part = [0; CHUNK.len()];
    for _ in 0..4 {
        download.read_exact(&mut part).unwrap();
        assert_eq!(part, CHUNK);
    }
    assert_eq!(download.read(&mut part).unwrap(), 0);
    task.join().unwrap();
}

/// The wait for a `100 Continue` ends with a timeout of a read, after which
/// ureq sends the body and reads the answer over the same connection.
#[test]
fn ureq_projects_upload_without_a_100() {
    let (url, roots, _, task) = peer(|listener, cfg| {
        let mut tls = secure(accept(listener), cfg).unwrap();
        assert_eq!(header(&head(&mut tls), "expect"), "100-continue");
        let mut body = [0; 4];
        tls.read_exact(&mut body).unwrap();
        assert_eq!(&body, b"body");
        tls.write_all(OK).unwrap();
        tls.close().unwrap();
    });
    let client = agent(
        config().timeout_await_100(Some(DEADLINE)).build(),
        trusting(roots),
    );
    let mut response = client
        .post(url)
        .header("expect", "100-continue")
        .send("body")
        .unwrap();
    assert_eq!(response.body_mut().read_to_string().unwrap(), "ok");
    task.join().unwrap();
}

/// How a transport fails to send, once told to.
#[derive(Clone, Copy, Debug)]
enum Stuck {
    Slow,
    /// Under the limit after which ureq would send the body.
    Impatient,
    Broken,
    /// It may have sent some of it.
    Interrupted,
}
type Told = std::sync::Arc<std::sync::Mutex<Option<Stuck>>>;
fn stuck(told: &Told) -> Option<Stuck> {
    *told.lock().unwrap()
}
#[derive(Debug)]
struct Sticky(Told);
#[derive(Debug)]
struct WithSticky<T>(T, Told);

impl<T: Transport> Connector<T> for Sticky {
    type Out = WithSticky<T>;
    fn connect(
        &self,
        _: &ConnectionDetails,
        previous: Option<T>,
    ) -> Result<Option<Self::Out>, Error> {
        let told = std::sync::Arc::clone(&self.0);
        Ok(previous.map(|transport| WithSticky(transport, told)))
    }
}
impl<T: Transport> Transport for WithSticky<T> {
    fn buffers(&mut self) -> &mut dyn Buffers {
        self.0.buffers()
    }
    fn transmit_output(&mut self, n: usize, timeout: NextTimeout) -> Result<(), Error> {
        match stuck(&self.1) {
            None => self.0.transmit_output(n, timeout),
            Some(Stuck::Slow) => Err(Error::Timeout(Timeout::PerWrite)),
            Some(Stuck::Impatient) => Err(Error::Timeout(Timeout::Await100)),
            Some(Stuck::Broken) => Err(io::Error::from(io::ErrorKind::BrokenPipe).into()),
            Some(Stuck::Interrupted) => Err(io::Error::from(io::ErrorKind::Interrupted).into()),
        }
    }
    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, Error> {
        let stuck = stuck(&self.1);
        // That one can be told while a read waits.
        assert!(
            matches!(stuck, None | Some(Stuck::Impatient)),
            "it waits for the answer to {stuck:?}"
        );
        self.0.await_input(timeout)
    }
    fn is_open(&mut self) -> bool {
        self.0.is_open()
    }
}

/// TLS takes the last record whether or not the transport does. That it did
/// not is told while sending, and not under the clock of the answer.
#[test]
fn ureq_projects_hear_of_a_record_that_was_not_sent() {
    for stuck in [
        Stuck::Slow,
        Stuck::Impatient,
        Stuck::Broken,
        Stuck::Interrupted,
    ] {
        let (url, roots, _, task) = peer(|listener, cfg| {
            let mut tls = secure(accept(listener), cfg).unwrap();
            head(&mut tls);
            tls.write_all(OK).unwrap();
            assert!(tls.read(&mut [0; 1]).is_err());
        });
        let told = Told::default();
        let client = Agent::with_parts(
            config().build(),
            ().chain(TcpConnector::default())
                .chain(Sticky(std::sync::Arc::clone(&told)))
                .chain(trusting(roots)),
            DefaultResolver::default(),
        );
        let mut response = client.get(&url).call().unwrap();
        assert_eq!(response.body_mut().read_to_string().unwrap(), "ok");
        *told.lock().unwrap() = Some(stuck);
        // The head goes out by itself. Had its failure been left for the next
        // call, the body would have been read by then.
        let mut body = Cursor::new(b"body");
        let error = client
            .post(&url)
            .send(SendBody::from_reader(&mut body))
            .unwrap_err();
        assert_eq!(body.position(), 0, "{stuck:?}");
        // To ureq only the first is a limit that ran out.
        assert_eq!(
            matches!(error, Error::Timeout(_)),
            matches!(stuck, Stuck::Slow),
            "{error:?}"
        );
        match (stuck, UreqFailure::of(&error)) {
            (Stuck::Slow, Some(UreqFailure::Timeout(Timeout::PerWrite)))
            | (Stuck::Impatient, Some(UreqFailure::Timeout(Timeout::Await100))) => {}
            (Stuck::Broken, Some(UreqFailure::Connection(said))) => {
                assert_eq!(said.kind(), io::ErrorKind::BrokenPipe);
            }
            (Stuck::Interrupted, Some(UreqFailure::Connection(said))) => {
                assert_eq!(said.kind(), io::ErrorKind::Interrupted);
            }
            (_, other) => panic!("{stuck:?}: {other:?}"),
        }
        drop(client);
        task.join().unwrap();
    }
}

/// The end of the wait for a `100 Continue` is no reason to upload if it came while TLS was
/// answering the server, since nothing can be sent any more.
#[test]
fn ureq_sends_no_body_over_a_stream_that_ended_in_the_wait_for_a_100() {
    let told = Told::default();
    let tell = Arc::clone(&told);
    let (url, roots, _, task) = peer(move |listener, cfg| {
        let mut tls = secure(accept(listener), cfg).unwrap();
        head(&mut tls);
        *tell.lock().unwrap() = Some(Stuck::Impatient);
        // The client has to answer this with an update of its own.
        tls.request_key_update().unwrap();
        tls.flush().unwrap();
        assert!(tls.read(&mut [0; 1]).is_err());
    });
    let client = Agent::with_parts(
        config().timeout_await_100(Some(patience())).build(),
        ().chain(TcpConnector::default())
            .chain(Sticky(told))
            .chain(trusting(roots)),
        DefaultResolver::default(),
    );
    let mut body = Cursor::new(b"body");
    let error = client
        .post(&url)
        .header("expect", "100-continue")
        .send(SendBody::from_reader(&mut body))
        .unwrap_err();
    assert_eq!(body.position(), 0);
    assert!(
        matches!(
            UreqFailure::of(&error),
            Some(UreqFailure::Timeout(Timeout::Await100))
        ),
        "{error:?}"
    );
    drop(client);
    task.join().unwrap();
}

#[test]
fn ureq_projects_gzip() {
    // gzip encoding of "hello from gzip". Decoding requires ureq's gzip feature.
    const GZIP: &[u8] = &[
        31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 203, 72, 205, 201, 201, 87, 72, 43, 202, 207, 85, 72,
        175, 202, 44, 0, 0, 100, 170, 142, 181, 15, 0, 0, 0,
    ];
    let (encoding, advertised) = mpsc::channel();
    let (url, roots, _, task) = peer(move |listener, cfg| {
        let mut tls = secure(accept(listener), cfg).unwrap();
        let request = head(&mut tls);
        let accepts_gzip = request
            .lines()
            .filter_map(|line| line.split_once(':'))
            .filter(|(name, _)| name.eq_ignore_ascii_case("accept-encoding"))
            .flat_map(|(_, value)| value.split(','))
            .any(|coding| coding.trim() == "gzip");
        encoding.send(accepts_gzip).unwrap();
        write!(
            tls,
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            GZIP.len()
        )
        .unwrap();
        tls.write_all(GZIP).unwrap();
        tls.close().unwrap();
    });
    let client = agent(config().build(), trusting(roots));
    let response = client.get(&url).call().unwrap();
    let mut bytes = Vec::new();
    response
        .into_body()
        .into_reader()
        .read_to_end(&mut bytes)
        .unwrap();
    let expected: &[u8] = if advertised.recv_timeout(patience()).unwrap() {
        b"hello from gzip"
    } else {
        GZIP
    };
    assert_eq!(bytes, expected);
    task.join().unwrap();
}

#[test]
fn ureq_projects_redirects_and_pooling() {
    for follow in [false, true] {
        for reuse in [false, true] {
            let (url, roots, _, task) = peer(move |listener, cfg| {
                let mut tls = secure(accept(listener), cfg).unwrap();
                assert!(head(&mut tls).starts_with("GET /start HTTP/1.1\r\n"));
                tls.write_all(b"HTTP/1.1 302 Found\r\nLocation: /end\r\nContent-Length: 0\r\n\r\n")
                    .unwrap();
                if !reuse {
                    // Keep the first socket alive while waiting for a second.
                    tls = secure(accept(listener), cfg).unwrap();
                }
                assert!(head(&mut tls).starts_with("GET /end HTTP/1.1\r\n"));
                tls.write_all(OK).unwrap();
                tls.close().unwrap();
            });
            let (tls, seen) = observed(trusting(roots));
            let client = agent(
                config()
                    .max_redirects(if follow { 3 } else { 0 })
                    .max_idle_connections(if reuse { 1 } else { 0 })
                    .build(),
                tls,
            );
            let mut response = client.get(format!("{url}/start")).call().unwrap();
            if !follow {
                assert_eq!(response.status(), 302);
                assert_eq!(response.headers()["location"], "/end");
                assert!(response.body_mut().read_to_vec().unwrap().is_empty());
                response = client.get(format!("{url}/end")).call().unwrap();
            }
            assert_eq!(response.status(), 200);
            assert_eq!(response.body_mut().read_to_string().unwrap(), "ok");
            task.join().unwrap();
            // One for each connection, however many requests it carried.
            assert_eq!(seen.lock().unwrap().len(), if reuse { 1 } else { 2 });
        }
    }
}

/// The response fills ureq's buffer exactly. The rest of the same TLS record
/// is still unread even though the socket and the HTTP buffer are empty.
#[test]
fn ureq_does_not_pool_a_stream_with_unread_plaintext() {
    let (url, roots, _, task) = peer(|listener, cfg| {
        let mut first = secure(accept(listener), cfg).unwrap();
        assert!(head(&mut first).starts_with("GET / HTTP/1.1\r\n"));
        let record = [OK, b"extra"].concat();
        assert_eq!(first.write(&record).unwrap(), record.len());
        first.flush().unwrap();
        ok_peer(listener, cfg);
    });
    let (tls, seen) = observed(trusting(roots));
    let client = agent(config().input_buffer_size(OK.len()).build(), tls);
    for _ in 0..2 {
        let mut response = client.get(&url).call().unwrap();
        assert_eq!(response.body_mut().read_to_string().unwrap(), "ok");
    }
    task.join().unwrap();
    assert_eq!(seen.lock().unwrap().len(), 2);
}

fn was_cut(error: &Error) -> bool {
    cut_off(UreqFailure::of(error))
}
fn cut_off(failure: Option<UreqFailure<'_>>) -> bool {
    matches!(failure, Some(UreqFailure::Connection(io))
        if TlsError::of(io) == Some(&TlsError::Truncated)
            && io.kind() == io::ErrorKind::UnexpectedEof)
}

/// Says that the connection failed where the socket says that it ended.
#[derive(Clone, Copy, Debug)]
struct EndsWith(Option<io::ErrorKind>);
#[derive(Debug)]
struct Ending<T>(T, Option<io::ErrorKind>);

impl<T: Transport> Connector<T> for EndsWith {
    type Out = Ending<T>;
    fn connect(
        &self,
        _: &ConnectionDetails,
        previous: Option<T>,
    ) -> Result<Option<Self::Out>, Error> {
        Ok(previous.map(|transport| Ending(transport, self.0)))
    }
}
impl<T: Transport> Transport for Ending<T> {
    fn buffers(&mut self) -> &mut dyn Buffers {
        self.0.buffers()
    }
    fn transmit_output(&mut self, n: usize, timeout: NextTimeout) -> Result<(), Error> {
        self.0.transmit_output(n, timeout)
    }
    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, Error> {
        match (self.0.await_input(timeout)?, self.1) {
            (false, Some(kind)) => Err(io::Error::from(kind).into()),
            (more, _) => Ok(more),
        }
    }
    fn is_open(&mut self) -> bool {
        self.0.is_open()
    }
}

/// ureq takes some kinds of errors for the end of a body without a length. Whoever cuts the
/// connection could shorten one, and only the server's close_notify says that it is whole.
#[test]
fn ureq_does_not_take_a_cut_for_the_end_of_a_body() {
    let cut = [
        None,
        Some(io::ErrorKind::ConnectionReset),
        Some(io::ErrorKind::ConnectionAborted),
    ];
    for (closed, end) in [(true, None)]
        .into_iter()
        .chain(cut.map(|end| (false, end)))
    {
        for answer in [
            &b"HTTP/1.1 200 OK\r\n\r\npart"[..],
            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\npart",
        ] {
            let (url, roots, _, task) = peer(move |listener, cfg| {
                let mut tls = secure(accept(listener), cfg).unwrap();
                head(&mut tls);
                tls.write_all(answer).unwrap();
                if closed {
                    tls.close().unwrap();
                }
            });
            let client = Agent::with_parts(
                config().build(),
                ().chain(TcpConnector::default())
                    .chain(EndsWith(end))
                    .chain(trusting(roots)),
                DefaultResolver::default(),
            );
            let body = client.get(&url).call().unwrap().body_mut().read_to_string();
            task.join().unwrap();
            let sized = answer.ends_with(b"9\r\n\r\npart");
            if closed {
                assert_eq!(body.ok().as_deref(), (!sized).then_some("part"));
                continue;
            }
            let error = body.expect_err("a part was taken for the whole");
            match (end, UreqFailure::of(&error)) {
                (None, _) => assert!(was_cut(&error), "{error:?}"),
                (Some(kind), Some(UreqFailure::Connection(said))) => {
                    assert_eq!(said.kind(), kind);
                }
                (_, other) => panic!("{other:?}"),
            }
        }
    }
}

/// The whole answer can have come with the `100 Continue`, ahead of the upload. The cut is
/// then all that is ever read after it.
#[test]
fn ureq_does_not_take_a_cut_behind_a_100_for_the_end_of_a_body() {
    let (url, roots, _, task) = peer(|listener, cfg| {
        let mut tls = secure(accept(listener), cfg).unwrap();
        head(&mut tls);
        let early = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\npart";
        assert_eq!(tls.write(early).unwrap(), early.len());
        tls.flush().unwrap();
        let mut body = [0; 4];
        tls.read_exact(&mut body).unwrap();
        assert_eq!(&body, b"body");
    });
    let config = config().timeout_await_100(Some(patience())).build();
    let request = agent(config, trusting(roots))
        .post(&url)
        .header("expect", "100-continue");
    let body = request.send("body").unwrap().body_mut().read_to_string();
    task.join().unwrap();
    let error = body.expect_err("a part was taken for the whole");
    assert!(was_cut(&error), "{error:?}");
}

/// A record that nobody made with the keys of the connection.
fn forge(socket: &mut Peer) {
    let mut record = [0; 5 + 32];
    record[..5].copy_from_slice(&[23, 3, 3, 0, 32]);
    socket.write_all(&record).unwrap();
}
fn forged(failure: Option<UreqFailure<'_>>) -> bool {
    matches!(failure, Some(UreqFailure::Peer(TlsError::BadRecordMac)))
}

/// However far the answer has come, a cut is one of the connection and a forged record is not.
#[test]
fn ureq_tells_a_cut_from_a_forgery_at_every_point() {
    // And whether that is a head for the caller.
    for (answer, whole) in [
        (&b""[..], false),
        (b"HTTP/1.1 200 OK\r\nContent", false),
        (
            b"HTTP/1.1 302 Found\r\nLocation: /\r\nContent-Length: 9\r\n\r\npart",
            false,
        ),
        (b"HTTP/1.1 200 OK\r\n\r\npart", true),
        // A gzip member that has begun.
        (
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n\
              \x1f\x8b\x08\0\0\0\0\0\x02\xff\xcb\x48",
            true,
        ),
    ] {
        for forgery in [false, true] {
            let (url, roots, _, task) = peer(move |listener, cfg| {
                let mut tls = secure(accept(listener), cfg).unwrap();
                head(&mut tls);
                tls.write_all(answer).unwrap();
                if forgery {
                    forge(tls.get_mut());
                }
            });
            let response = agent(config().build(), trusting(roots)).get(&url).call();
            assert_eq!(response.is_ok(), whole, "{response:?}");
            let error = match response {
                Err(error) => error,
                Ok(response) => {
                    // ureq takes it away if it decompresses the body.
                    assert!(!response.headers().contains_key("content-encoding"));
                    let mut reader = response.into_body().into_reader();
                    let error = reader.read_to_end(&mut Vec::new()).unwrap_err();
                    // The reader's own error says it, and so does what ureq makes of it.
                    let read = UreqFailure::of_body(&error);
                    assert_eq!(forged(read), forgery, "{error:?}");
                    assert_eq!(cut_off(read), !forgery, "{error:?}");
                    error.into()
                }
            };
            task.join().unwrap();
            assert_eq!(forged(UreqFailure::of(&error)), forgery, "{error:?}");
            assert_eq!(was_cut(&error), !forgery, "{error:?}");
        }
    }
}

/// These are not about the connection, or nobody can tell.
#[test]
fn ureq_failures_of_others_are_not_the_connections() {
    struct Failing;
    impl Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            // Of some other connection, for all that anybody knows.
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                TlsError::BadRecordMac,
            ))
        }
    }
    let (url, roots, _, task) = peer(|listener, cfg| {
        let mut tls = secure(accept(listener), cfg).unwrap();
        head(&mut tls);
        assert!(tls.read(&mut [0; 1]).is_err());
    });
    let client = agent(config().build(), trusting(roots));
    let mut body = Failing;
    let error = client
        .post(&url)
        .send(SendBody::from_reader(&mut body))
        .unwrap_err();
    task.join().unwrap();
    assert!(
        matches!(UreqFailure::of(&error), Some(UreqFailure::Io(e)) if TlsError::of(e).is_some()),
        "{error:?}"
    );

    // One that is no text, one that does not decompress, and one that the server ends too
    // early but properly.
    for (answer, kind) in [
        (
            &b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n\xff"[..],
            Some(io::ErrorKind::InvalidData),
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\nno",
            None,
        ),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\npart",
            Some(io::ErrorKind::UnexpectedEof),
        ),
    ] {
        let (url, roots, _, task) = peer(move |listener, cfg| {
            let mut tls = secure(accept(listener), cfg).unwrap();
            head(&mut tls);
            tls.write_all(answer).unwrap();
            tls.close().unwrap();
        });
        let client = agent(config().build(), trusting(roots));
        let mut response = client.get(&url).call().unwrap();
        let body = response.body_mut().with_config().read_to_string();
        task.join().unwrap();
        let error = body.unwrap_err();
        let found = match UreqFailure::of(&error) {
            Some(UreqFailure::Io(error)) => Some(error.kind()),
            None => {
                assert!(matches!(error, Error::Decompress("gzip", _)), "{error:?}");
                None
            }
            other => panic!("{other:?}"),
        };
        assert_eq!(found, kind, "{error:?}");
    }
}

/// The TLS of a proxy is under that of the origin, and the connector has judged it.
#[test]
fn ureq_tells_what_failed_below_the_tunnel() {
    for (origin, make) in [
        (false, agent as Make),
        (true, agent),
        (false, own_agent),
        (true, own_agent),
    ] {
        for forgery in [false, true] {
            let (url, roots, _, task) = peer(move |listener, cfg| {
                let mut proxy = secure(accept(listener), cfg).unwrap();
                assert!(head(&mut proxy).starts_with("CONNECT localhost:443 "));
                proxy.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
                if origin {
                    let mut tls = TlsStream::new(proxy, Connection::server(cfg)).unwrap();
                    head(&mut tls);
                    if forgery {
                        forge(tls.get_mut().get_mut());
                    }
                } else {
                    // All of the first hello, so that closing resets nothing.
                    let mut start = [0; 5];
                    proxy.read_exact(&mut start).unwrap();
                    let length = usize::from(u16::from_be_bytes([start[3], start[4]]));
                    proxy.read_exact(&mut vec![0; length]).unwrap();
                    if forgery {
                        forge(proxy.get_mut());
                    }
                }
            });
            let proxy = ureq::Proxy::new(&url).unwrap();
            let client = make(config().proxy(Some(proxy)).build(), trusting(roots));
            let error = client.get("https://localhost/").call().unwrap_err();
            task.join().unwrap();
            assert_eq!(forged(UreqFailure::of(&error)), forgery, "{error:?}");
            assert_eq!(was_cut(&error), !forgery, "{error:?}");
        }
    }
}

/// The port of the URL and a retry are reported as they were.
#[test]
fn ureq_reports_a_retry_on_another_port() {
    let (url, roots, _, task) = peer(|listener, cfg| {
        let policy = ServerPolicy::public().key_exchange_groups(&[NamedGroup::X25519]);
        let classic = ServerConfig::builder(policy, cfg.identity().clone());
        ok_peer(listener, &classic.build().unwrap());
    });
    let (tls, seen) = observed(trusting(roots));
    let response = agent(config().build(), tls).get(&url).call().unwrap();
    assert_eq!(response.status(), 200);
    task.join().unwrap();
    let port = url.rsplit_once(':').unwrap().1.parse().unwrap();
    assert_eq!(
        *seen.lock().unwrap(),
        [("localhost".to_owned(), port, NamedGroup::X25519, true)]
    );
}

#[test]
fn ureq_projects_proxy_connect() {
    for (make, per_request) in [
        (agent as Make, false),
        (own_agent, false),
        (own_agent, true),
    ] {
        let (url, roots, _, task) = peer(|listener, cfg| {
            let mut socket = accept(listener);
            // The tunnel terminates at this same process. No direct TLS listener
            // exists at the requested authority.
            assert!(head(&mut socket).starts_with("CONNECT localhost:443 HTTP/1.1\r\n"));
            socket
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .unwrap();
            serve_tunnel(secure(socket, cfg).unwrap());
        });
        let proxy = Some(proxy("http", &url));
        let (tls, seen) = observed(trusting(roots));
        let request = if per_request {
            let client = make(config().build(), tls);
            let request = client.get("https://localhost/tunnel");
            request.config().proxy(proxy).build()
        } else {
            make(config().proxy(proxy).build(), tls).get("https://localhost/tunnel")
        };
        assert_eq!(
            request.call().unwrap().body_mut().read_to_string().unwrap(),
            "ok"
        );
        task.join().unwrap();
        assert_eq!(
            *seen.lock().unwrap(),
            [(
                "localhost".to_owned(),
                443,
                NamedGroup::X25519MlKem768,
                false
            )]
        );
    }
}

type Make = fn(ureq::config::Config, TlsConnector) -> Agent;

/// The agent that the connector makes itself.
fn own_agent(config: ureq::config::Config, tls: TlsConnector) -> Agent {
    tls.agent(config)
}

/// The proxy of this scheme at the address in `url`.
fn proxy(scheme: &str, url: &str) -> ureq::Proxy {
    let (_, authority) = url.split_once("://").unwrap();
    ureq::Proxy::new(&format!("{scheme}://{authority}")).unwrap()
}

fn serve_tunnel(mut tls: TlsStream<impl Read + Write>) {
    assert!(head(&mut tls).starts_with("GET /tunnel HTTP/1.1\r\n"));
    tls.write_all(OK).unwrap();
    tls.close().unwrap();
}

/// Two handshakes over one socket, and each is told of by its name and port.
#[test]
fn ureq_goes_through_a_proxy_over_tls() {
    use straumr_tls::{
        tls::SigningKey,
        x509::{Certificate, Time, Validity},
    };
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2044, 1, 1, 0, 0, 0),
    );
    // The proxy is 127.0.0.1, which every loopback certificate names.
    let (cert, key) = Certificate::loopback_server(&validity, &[]).unwrap();
    let der = cert.to_der().to_vec();
    let own = Identity::new(vec![der.clone()], SigningKey::Ecdsa(key)).unwrap();
    let own = ServerConfig::builder(ServerPolicy::public(), own);
    let own = own.build().unwrap();
    let (url, mut roots, _, task) = peer(move |listener, cfg| {
        let mut proxy = secure(accept(listener), &own).unwrap();
        assert!(head(&mut proxy).starts_with("CONNECT localhost:443 "));
        proxy.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        serve_tunnel(TlsStream::new(proxy, Connection::server(cfg)).unwrap());
    });
    roots.add_der(der).unwrap();
    let url = url.replace("localhost", "127.0.0.1");
    let (tls, seen) = observed(trusting(roots));
    let client = tls.agent(config().proxy(Some(proxy("https", &url))).build());
    let response = client.get("https://localhost/tunnel").call().unwrap();
    assert_eq!(response.status(), 200);
    task.join().unwrap();
    let port = url.rsplit_once(':').unwrap().1.parse().unwrap();
    let group = NamedGroup::X25519MlKem768;
    assert_eq!(
        *seen.lock().unwrap(),
        [
            ("127.0.0.1".to_owned(), port, group, false),
            ("localhost".to_owned(), 443, group, false)
        ]
    );
}

/// The request of a SOCKS5 client as far as its answer: the kind of the address, the address
/// and the port.
fn socks5_request(socket: &mut Peer) -> (u8, Vec<u8>, u16) {
    let mut greeting = [0; 3];
    socket.read_exact(&mut greeting).unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    socket.write_all(&[5, 0]).unwrap();
    let mut request = [0; 4];
    socket.read_exact(&mut request).unwrap();
    assert_eq!(request[..3], [5, 1, 0]);
    let length = match request[3] {
        1 => 4,
        3 => {
            let mut length = [0];
            socket.read_exact(&mut length).unwrap();
            usize::from(length[0])
        }
        4 => 16,
        other => panic!("address kind {other}"),
    };
    let mut address = vec![0; length];
    socket.read_exact(&mut address).unwrap();
    let mut port = [0; 2];
    socket.read_exact(&mut port).unwrap();
    (request[3], address, u16::from_be_bytes(port))
}

/// ureq looks up the host for some of them, and a chain that does not know SOCKS would go to
/// the server with that, past the proxy.
#[test]
fn ureq_goes_through_a_socks_proxy() {
    for scheme in ["socks5", "socks5h"] {
        let (url, roots, _, task) = peer(move |listener, cfg| {
            let mut socket = accept(listener);
            let (kind, address, port) = socks5_request(&mut socket);
            assert_eq!(port, 443);
            // A name only where the proxy is to look it up.
            assert_eq!(kind == 3, scheme == "socks5h");
            assert_eq!(address == b"localhost", scheme == "socks5h");
            socket.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
            serve_tunnel(secure(socket, cfg).unwrap());
        });
        let client = trusting(roots).agent(config().proxy(Some(proxy(scheme, &url))).build());
        let response = client.get("https://localhost/tunnel").call().unwrap();
        assert_eq!(response.status(), 200);
        task.join().unwrap();
    }
}

/// For a client that is to meet no server, or none that it trusts.
fn trusting_a_stranger() -> TlsConnector {
    let validity = straumr_tls::x509::Validity::new(
        straumr_tls::x509::Time::utc(2024, 1, 1, 0, 0, 0),
        straumr_tls::x509::Time::utc(2044, 1, 1, 0, 0, 0),
    );
    let (root, _) = straumr_tls::x509::Certificate::loopback_server(&validity, &[]).unwrap();
    let mut roots = RootCertStore::new();
    roots.add_der(root.to_der().to_vec()).unwrap();
    trusting(roots)
}

/// A listener that nobody is to come to, and its address.
fn unvisited() -> (TcpListener, std::net::SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}
#[track_caller]
fn assert_unvisited(listener: &TcpListener) {
    let error = listener.accept().expect_err("somebody came");
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
}

#[test]
fn ureq_goes_past_the_proxy_where_it_is_told_to() {
    use ureq::ProxyProtocol;
    for protocol in [
        ProxyProtocol::Http,
        ProxyProtocol::Https,
        ProxyProtocol::Socks5,
        ProxyProtocol::Socks5h,
    ] {
        let (unused, address) = unvisited();
        let proxy = ureq::Proxy::builder(protocol)
            .host("127.0.0.1")
            .port(address.port())
            .no_proxy("localhost")
            .build()
            .unwrap();
        let (url, roots, _, task) = peer(ok_peer);
        let client = trusting(roots).agent(config().proxy(Some(proxy)).build());
        assert_eq!(client.get(&url).call().unwrap().status(), 200);
        task.join().unwrap();
        assert_unvisited(&unused);
    }
}

/// The proxy would look it up, and be told whom this wants to reach.
#[test]
fn ureq_asks_no_proxy_for_a_host_that_cannot_be_verified() {
    for scheme in ["http", "https", "socks5", "socks5h"] {
        let (unused, address) = unvisited();
        let proxy = proxy(scheme, &format!("http://{address}"));
        let client = trusting_a_stranger().agent(config().proxy(Some(proxy)).build());
        for url in ["https://1.2.3/", "https://0x7f000001/"] {
            let error = client.get(url).call().unwrap_err();
            assert!(
                matches!(UreqFailure::of(&error), Some(UreqFailure::ServerName)),
                "{scheme} {url}: {error:?}"
            );
        }
        assert_unvisited(&unused);
    }
}

#[test]
fn ureq_tells_that_the_proxy_could_not_be_reached() {
    let closed = ClosedPort::new();
    let address = closed.address();
    for scheme in ["http", "https", "socks5", "socks5h"] {
        let proxy = proxy(scheme, &format!("http://{address}"));
        let client = trusting_a_stranger().agent(config().proxy(Some(proxy)).build());
        let error = client.get("https://localhost/").call().unwrap_err();
        assert!(
            matches!(UreqFailure::of(&error), Some(UreqFailure::Connection(e))
                if e.kind() == io::ErrorKind::ConnectionRefused && e.raw_os_error().is_some()),
            "{scheme}: {error:?}"
        );
    }
}

/// What the proxy says is not the connection's failure, and neither is its silence.
#[test]
fn ureq_tells_what_a_proxy_answers_from_a_failure_of_the_connection() {
    for answer in [
        &b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n"[..],
        b"HTTP/1.1 200",
        b"",
        b"nonsense\r\n\r\n",
    ] {
        let (url, roots, _, task) = peer(move |listener, _| {
            let mut socket = accept(listener);
            head(&mut socket);
            socket.write_all(answer).unwrap();
        });
        let client = trusting(roots).agent(config().proxy(Some(proxy("http", &url))).build());
        let error = client.get("https://localhost/").call().unwrap_err();
        task.join().unwrap();
        assert!(UreqFailure::of(&error).is_none(), "{error:?}");
        assert_eq!(
            matches!(error, Error::ConnectProxyFailed(_)),
            !answer.starts_with(b"nonsense"),
            "{error:?}"
        );
    }
    for (answer, kind) in [
        (&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0][..], io::ErrorKind::Other),
        (&[5], io::ErrorKind::UnexpectedEof),
    ] {
        let (url, roots, _, task) = peer(move |listener, _| {
            let mut socket = accept(listener);
            socks5_request(&mut socket);
            socket.write_all(answer).unwrap();
        });
        let client = trusting(roots).agent(config().proxy(Some(proxy("socks5h", &url))).build());
        let error = client.get("https://localhost/").call().unwrap_err();
        task.join().unwrap();
        assert!(
            matches!(UreqFailure::of(&error), Some(UreqFailure::Io(e)) if e.kind() == kind),
            "{error:?}"
        );
    }
}

/// The handshake with the server has what the proxy left of the time to connect.
#[test]
fn ureq_has_one_limit_for_the_proxy_and_the_server_behind_it() {
    const LIMIT: Duration = Duration::from_millis(1600);
    const TAKEN: Duration = Duration::from_millis(800);
    let (url, roots, _, task) = peer(|listener, _| {
        let mut socket = accept(listener);
        head(&mut socket);
        thread::sleep(TAKEN);
        socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        // Takes the hello and says nothing, until the client goes away.
        let mut hello = [0; 5];
        socket.read_exact(&mut hello).unwrap();
        assert_eq!(hello[..2], [22, 3]);
        while matches!(socket.read(&mut [0; 4096]), Ok(1..)) {}
    });
    let limited = config().timeout_connect(Some(LIMIT));
    let client = trusting(roots).agent(limited.proxy(Some(proxy("http", &url))).build());
    let start = Instant::now();
    let error = client.get("https://localhost/").call().unwrap_err();
    let took = start.elapsed();
    task.join().unwrap();
    assert!(
        matches!(error, Error::Timeout(Timeout::Connect)),
        "{error:?}"
    );
    // A limit that began anew would end this after both.
    assert!(took < LIMIT + TAKEN, "{took:?}");
}

#[test]
fn ureq_shutdown_ends_the_wait_for_a_proxy() {
    let (asked, waits) = mpsc::channel();
    let (url, roots, _, task) = peer(move |listener, _| {
        let mut socket = accept(listener);
        head(&mut socket);
        asked.send(()).unwrap();
        // However the system ends it, but not by the limit of this read.
        match socket.read(&mut [0; 1]) {
            Ok(read) => assert_eq!(read, 0),
            Err(error) => assert_eq!(error.kind(), io::ErrorKind::ConnectionReset),
        }
    });
    let client = trusting(roots).agent(config().proxy(Some(proxy("http", &url))).build());
    let stopper = client.clone();
    let stop = thread::spawn(move || {
        waits.recv_timeout(patience()).unwrap();
        stopper.shutdown();
    });
    let error = client.get("https://localhost/").call().unwrap_err();
    stop.join().unwrap();
    task.join().unwrap();
    assert!(!matches!(error, Error::Timeout(_)), "{error:?}");
}

fn tls_error(error: &ureq::Error) -> Option<&TlsError> {
    match UreqFailure::of(error) {
        Some(UreqFailure::Peer(error)) => Some(error),
        _ => None,
    }
}

fn reject_peer(listener: &TcpListener, cfg: &ServerConfig) {
    let error = secure(accept(listener), cfg).expect_err("client must reject");
    assert!(
        matches!(
            error.get_ref().and_then(|e| e.downcast_ref::<TlsError>()),
            Some(TlsError::AlertReceived(_))
        ),
        "{error:?}"
    );
}

#[test]
fn ureq_projects_errors_and_trust() {
    use straumr_tls::tls::CertificateReason;
    for wrong_name in [false, true] {
        let (url, roots, _, task) = peer(reject_peer);
        let (url, connector, expected) = if wrong_name {
            (
                url.replace("localhost", "127.0.0.1"),
                trusting(roots),
                CertificateReason::NameMismatch,
            )
        } else {
            (url, trusting_a_stranger(), CertificateReason::SelfSigned)
        };
        let error = agent(config().build(), connector)
            .get(url)
            .call()
            .unwrap_err();
        let error = tls_error(&error).expect("a refusal");
        assert_eq!(error.certificate().unwrap().reason(), &expected);
        task.join().unwrap();
    }

    let (url, _, _, task) = peer(ok_peer);
    let insecure = ClientConfig::builder(
        ClientPolicy::public(),
        Trust::dangerously_accept_invalid_certificates(),
    )
    .build()
    .unwrap();
    let insecure = TlsConnector::new(&insecure).unwrap();
    assert_eq!(
        agent(config().build(), insecure)
            .get(url.replace("localhost", "127.0.0.1"))
            .call()
            .unwrap()
            .status(),
        200
    );
    task.join().unwrap();

    let closed = ClosedPort::new();
    let addr = closed.address();
    let error = agent(config().build(), trusting_a_stranger())
        .get(format!("https://{addr}/"))
        .call()
        .unwrap_err();
    assert!(
        matches!(error, Error::Io(ref e) if e.kind() == io::ErrorKind::ConnectionRefused),
        "{error:?}"
    );
    assert!(matches!(UreqFailure::of(&error), Some(UreqFailure::Io(_))));

    // An agent of the connector's own says that it was the connection, or the lookup.
    let client = trusting_a_stranger().agent(config().build());
    let url = format!("https://{addr}/");
    let error = client.get(&url).call().unwrap_err();
    assert!(
        matches!(UreqFailure::of(&error), Some(UreqFailure::Connection(e))
            if e.kind() == io::ErrorKind::ConnectionRefused),
        "{error:?}"
    );
    let family = config().ip_family(ureq::config::IpFamily::Ipv6Only);
    let elsewhere = trusting_a_stranger().agent(family.build());
    let error = elsewhere.get(&url).call().unwrap_err();
    assert!(
        matches!(UreqFailure::of(&error), Some(UreqFailure::Lookup(None))),
        "{error:?}"
    );
    client.clone().shutdown();
    let error = client.get(&url).call().unwrap_err();
    assert!(
        matches!(UreqFailure::of(&error), Some(UreqFailure::Io(e))
            if e.kind() == io::ErrorKind::NotConnected),
        "{error:?}"
    );
}

#[cfg(all(feature = "system-trust", target_os = "linux"))]
mod trust {
    use straumr_tls::SystemTrust;

    include!("support/trust.rs");
}

#[cfg(all(feature = "system-trust", target_os = "linux"))]
#[test]
fn ureq_projects_linux_roots_with_extra() {
    straumr_test_support::on_test_machine(|| {
        use straumr_tls::SystemTrust;
        let trusted = |system: &SystemTrust| {
            let config = ClientConfig::builder(ClientPolicy::public(), Trust::system(system));
            TlsConnector::new(&config.build().unwrap()).unwrap()
        };
        let (url, _, _, task) = peer(reject_peer);
        let system = trust::test_trust([]);
        let error = agent(config().build(), trusted(&system))
            .get(url)
            .call()
            .unwrap_err();
        let refusal = tls_error(&error).unwrap().certificate().unwrap();
        assert_eq!(
            refusal.reason(),
            &straumr_tls::tls::CertificateReason::SelfSigned
        );
        task.join().unwrap();

        let (url, _, der, task) = peer(ok_peer);
        let system = trust::test_trust([der]);
        let mut response = agent(config().build(), trusted(&system))
            .get(url)
            .call()
            .unwrap();
        assert_eq!(response.body_mut().read_to_string().unwrap(), "ok");
        task.join().unwrap();
    });
}

#[derive(Debug)]
struct IdleTransport;

impl<T: Transport> Connector<T> for IdleTransport {
    type Out = WithIdle<T>;

    fn connect(
        &self,
        _: &ConnectionDetails,
        previous: Option<T>,
    ) -> Result<Option<Self::Out>, Error> {
        Ok(previous.map(WithIdle))
    }
}

#[derive(Debug)]
struct WithIdle<T>(T);

impl<T: Transport> Transport for WithIdle<T> {
    fn buffers(&mut self) -> &mut dyn Buffers {
        self.0.buffers()
    }

    fn transmit_output(&mut self, n: usize, timeout: NextTimeout) -> Result<(), Error> {
        self.0.transmit_output(n, timeout)
    }

    fn await_input(&mut self, mut timeout: NextTimeout) -> Result<bool, Error> {
        timeout = timeout.for_read();
        timeout.per_read = None;
        self.0.await_input(timeout)
    }

    fn is_open(&mut self) -> bool {
        self.0.is_open()
    }
}

#[test]
fn ureq_projects_transport_timeouts() {
    for handshake in [true, false] {
        for reason in [Timeout::Connect, Timeout::PerRead, Timeout::Global] {
            let (release, stalled) = mpsc::channel::<()>();
            let (url, roots, _, task) = peer(move |listener, cfg| {
                let mut socket = accept(listener);
                if handshake {
                    socket.read_exact(&mut [0; 5]).unwrap();
                    let _recv_timeout_result = stalled.recv_timeout(patience());
                } else {
                    let mut tls = secure(socket, cfg).unwrap();
                    head(&mut tls);
                    tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\no")
                        .unwrap();
                    if reason == Timeout::Connect {
                        // A connection deadline must stop applying after TLS setup.
                        thread::sleep(DEADLINE * 2);
                        tls.write_all(b"k").unwrap();
                        tls.close().unwrap();
                    } else {
                        let _recv_timeout_result = stalled.recv_timeout(patience());
                    }
                }
            });
            let cfg = config()
                .max_idle_connections(0)
                .timeout_connect((reason == Timeout::Connect).then_some(DEADLINE))
                .timeout_per_read((reason == Timeout::PerRead).then_some(DEADLINE))
                .timeout_global(Some(if reason == Timeout::Global {
                    DEADLINE
                } else {
                    patience()
                }))
                .build();
            let client = Agent::with_parts(
                cfg,
                ().chain(TcpConnector::default())
                    .chain(IdleTransport)
                    .chain(trusting(roots)),
                DefaultResolver::default(),
            );
            let response = client.get(&url).call();
            if handshake {
                let error = response.unwrap_err();
                assert!(
                    matches!(error, Error::Timeout(actual) if actual == reason),
                    "{error:?}"
                );
            } else {
                let mut response = response.unwrap();
                if reason == Timeout::Connect {
                    assert_eq!(response.body_mut().read_to_string().unwrap(), "ok");
                } else {
                    let mut reader = response.body_mut().as_reader();
                    let mut byte = [0];
                    reader.read_exact(&mut byte).unwrap();
                    assert_eq!(byte, [b'o']);
                    let error = Error::from(reader.read_exact(&mut byte).unwrap_err());
                    assert!(
                        matches!(error, Error::Timeout(actual) if actual == reason),
                        "{error:?}"
                    );
                }
            }
            drop(release);
            task.join().unwrap();
        }
    }
}
