//! These peers script proxy negotiation and relay faults. The family suite checks a fixed route and connection count independently.
//! Real proxies and origins on loopback sockets, on threads.
use std::{
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
        mpsc,
    },
    thread,
    time::Duration,
};
use straumr_base::entropy::{EntropyError, EntropySource, OsRng};
use straumr_dial::TlsPolicy;
use straumr_test_host::{Peer, Server};
use straumr_test_tls::ServerCertificate;
use straumr_tls::{
    TlsStream,
    tls::{Connection, ServerConfig, ServerPolicy},
};

/// A server certificate for localhost and the policy that trusts only it.
pub fn identity(alpn: &[&[u8]]) -> (ServerConfig, TlsPolicy) {
    let (config, own) = certified(alpn);
    (config, TlsPolicy::with_trust(own.trust()))
}
/// The same with the certificate itself.
pub fn certified(alpn: &[&[u8]]) -> (ServerConfig, ServerCertificate) {
    let own = ServerCertificate::localhost();
    let config = ServerConfig::builder(ServerPolicy::public(), own.identity())
        .alpn(alpn.iter().map(|p| p.to_vec()).collect())
        .build()
        .unwrap();
    (config, own)
}

pub type Log = Arc<Mutex<Vec<Vec<u8>>>>;

/// Keep the handle until the clients are gone. Its drop drains the
/// listener and joins every handler, including those that panicked.
pub fn serve(f: impl Fn(Peer) + Send + Sync + 'static) -> Server {
    Server::concurrent(TcpListener::bind("127.0.0.1:0").unwrap(), f)
}

/// Stops halfway through the buffer until it is repaired.
#[derive(Default)]
pub struct Halting(pub AtomicBool);
impl EntropySource for Halting {
    fn try_fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        if self.0.load(SeqCst) {
            return OsRng.try_fill(dest);
        }
        let half = dest.len() / 2;
        dest[..half].fill(7);
        Err(EntropyError::Os(5))
    }
}
/// Answers each head with what `reply` makes of it. When the client has gone, it
/// hands over the heads of that connection, so nothing can follow them. A part of a
/// head counts as one, and a connection that breaks is never handed over.
pub fn until_gone(
    reply: impl Fn(&str) -> String + Send + Sync + 'static,
) -> (Server, mpsc::Receiver<Vec<String>>) {
    let (gone, heads) = mpsc::channel();
    let addr = serve(move |mut s| {
        // Only the client ends it, not the time.
        s.set_read_timeout(straumr_base::time::Timeout::Off);
        let mut seen = Vec::new();
        loop {
            let mut head = Vec::new();
            let mut byte = [0];
            while !head.ends_with(b"\r\n\r\n") && s.read(&mut byte).unwrap() == 1 {
                head.push(byte[0]);
            }
            if head.is_empty() {
                break;
            }
            let head = String::from_utf8(head).unwrap();
            drop(s.write_all(reply(&head).as_bytes()));
            seen.push(head);
        }
        drop(gone.send(seen));
    });
    (addr, heads)
}
pub fn asks(challenge: &str) -> String {
    format!("HTTP/1.1 407 Login\r\nProxy-Authenticate: {challenge}\r\nContent-Length: 0\r\n\r\n")
}

/// Says hello first, then echoes, as mail servers speak before the client.
pub fn greeter() -> Server {
    serve(|mut s| {
        drop(s.write_all(b"hello\n"));
        let mut buf = [0; 4096];
        while let Ok(n @ 1..) = s.read(&mut buf) {
            drop(s.write_all(&buf[..n]));
        }
    })
}

/// TLS keeps the system code on the transport error. Only a socket abort
/// with that evidence is a departure. A cancellation or a terminal timeout
/// can have the same outer kind.
fn disconnected(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::UnexpectedEof
        || straumr_host::failure::departed(straumr_tls::transport_error(error).unwrap_or(error))
}

/// Keep the prefix if the client leaves, on either a plain or a TLS connection.
pub fn head_so_far(stream: &mut impl Read) -> Vec<u8> {
    let head = straumr_test_host::receive_head(stream);
    if head.error.as_ref().is_some_and(disconnected) {
        return head.bytes;
    }
    head.complete().unwrap()
}

fn http(io: &mut (impl Read + Write), log: &Log) {
    loop {
        let request = head_so_far(io);
        if request.is_empty() {
            return;
        }
        log.lock().unwrap().push(request);
        if io
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\norigin")
            .and_then(|()| io.flush())
            .is_err()
        {
            return;
        }
    }
}
pub fn http_origin() -> (Server, Log) {
    let log = Log::default();
    let seen = std::sync::Arc::<_>::clone(&log);
    (serve(move |mut s| http(&mut s, &seen)), log)
}
pub fn https_origin() -> (Server, Log, TlsPolicy) {
    let (config, policy) = identity(&[straumr_dial::HttpProtocol::Http1.alpn()]);
    let (addr, log) = https_origin_as(config);
    (addr, log, policy)
}
pub fn https_origin_as(config: ServerConfig) -> (Server, Log) {
    let log = Log::default();
    let seen = std::sync::Arc::<_>::clone(&log);
    let addr = serve(move |s| {
        if let Ok(mut s) = TlsStream::new(s, Connection::server(&config)) {
            http(&mut s, &seen);
        }
    });
    (addr, log)
}

/// What a proxy does with a login.
#[derive(Clone, Default)]
pub struct Rules {
    /// The exact `Proxy-Authorization` value, or `user\0password` for SOCKS.
    pub login: Option<String>,
    pub tls: Option<ServerConfig>,
    /// The client is testing rejection of this proxy's certificate.
    pub rejects_certificate: bool,
    pub door: Arc<Door>,
}

/// Whether a proxy talks to those who connect. One that listens and hangs up
/// before it says a word is down for a client that waits for its TLS, and
/// comes back without giving up its port. For a client without TLS to the
/// proxy it is up.
#[derive(Default)]
pub struct Door {
    pub shut: AtomicBool,
    /// Connections so far, counted before anything is said.
    pub knocks: AtomicUsize,
}

#[derive(Default)]
struct Peers {
    stopping: AtomicBool,
    failures: Mutex<Vec<(&'static str, io::ErrorKind)>>,
}

impl Peers {
    fn record(&self, operation: &'static str, error: &io::Error) {
        if disconnected(error) {
            return;
        }
        // Never include the handshake bytes or credentials in a failure.
        self.failures
            .lock()
            .unwrap()
            .push((operation, error.kind()));
    }
}

pub struct LoopbackProxy {
    server: Option<straumr_test_host::Server>,
    peers: Arc<Peers>,
}

impl LoopbackProxy {
    pub fn address(&self) -> SocketAddr {
        self.server.as_ref().unwrap().address()
    }

    pub fn port(&self) -> u16 {
        self.address().port()
    }
}

impl std::fmt::Display for LoopbackProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.address().fmt(f)
    }
}

impl Drop for LoopbackProxy {
    #[expect(clippy::print_stderr, reason = "report peer failures while unwinding")]
    fn drop(&mut self) {
        // An idle pooled client can outlive the test on its runtime.
        self.peers.stopping.store(true, SeqCst);
        drop(self.server.take());
        let failures = self.peers.failures.lock().unwrap();
        if !failures.is_empty() {
            if thread::panicking() {
                eprintln!("proxy peer failures: {failures:?}");
            } else {
                panic!("proxy peer failures: {failures:?}");
            }
        }
    }
}

/// A proxy that speaks HTTP and SOCKS 4, 4a and 5, by the first byte. The log
/// holds what clients sent to open tunnels.
pub fn proxy(rules: Rules) -> (LoopbackProxy, Log) {
    use straumr_tls::tls::{AlertDescription, Error};
    let log = Log::default();
    let seen = Arc::clone(&log);
    let peers = Arc::new(Peers::default());
    let workers = Arc::clone(&peers);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let server = straumr_test_host::Server::concurrent(listener, move |s| {
        rules.door.knocks.fetch_add(1, SeqCst);
        if rules.door.shut.load(SeqCst) {
            return;
        }
        match &rules.tls {
            None => relay(s, &rules, &seen, &workers),
            Some(config) => match TlsStream::new(s, Connection::server(config)) {
                Ok(tls) => relay(tls, &rules, &seen, &workers),
                Err(error)
                    if rules.rejects_certificate
                        && matches!(
                            Error::of(&error),
                            Some(Error::AlertReceived(
                                AlertDescription::UnknownCa | AlertDescription::BadCertificate
                            ))
                        ) => {}
                Err(error) => workers.record("proxy TLS", &error),
            },
        }
    });
    (
        LoopbackProxy {
            server: Some(server),
            peers,
        },
        log,
    )
}
/// The servers here listen on 127.0.0.1. Windows puts `::1` first for
/// `localhost` and takes two seconds to find that nobody is there, more than
/// some tests give a proxy for its answer.
fn dial(host: &str, port: u16) -> io::Result<Peer> {
    if host == "localhost" {
        let up = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))?;
        return Ok(Peer::new(up, straumr_test_wait::patience()));
    }
    let mut last = io::ErrorKind::NotFound.into();
    for addr in (host, port).to_socket_addrs()? {
        match TcpStream::connect(addr) {
            Ok(up) => return Ok(Peer::new(up, straumr_test_wait::patience())),
            Err(e) => last = e,
        }
    }
    Err(last)
}
fn take<const N: usize>(io: &mut impl Read, log: &mut Vec<u8>) -> io::Result<[u8; N]> {
    let mut buf = [0; N];
    io.read_exact(&mut buf)?;
    log.extend_from_slice(&buf);
    Ok(buf)
}
fn until_nul(io: &mut impl Read, log: &mut Vec<u8>) -> io::Result<String> {
    let mut out = Vec::new();
    loop {
        match take::<1>(io, log)? {
            [0] => return String::from_utf8(out).map_err(|_| io::ErrorKind::InvalidData.into()),
            [b] => out.push(b),
        }
    }
}
fn counted(io: &mut impl Read, log: &mut Vec<u8>) -> io::Result<String> {
    let [n] = take(io, log)?;
    let mut out = Vec::new();
    for _ in 0..n {
        out.push(take::<1>(io, log)?[0]);
    }
    String::from_utf8(out).map_err(|_| io::ErrorKind::InvalidData.into())
}
/// What one client sent. It is in the log before the client gets the last
/// answer, so whoever has that answer can look.
struct Sent<'a> {
    bytes: Vec<u8>,
    log: Option<&'a Log>,
}
impl Sent<'_> {
    fn keep(&mut self) {
        if let Some(log) = self.log.take() {
            log.lock().unwrap().push(std::mem::take(&mut self.bytes));
        }
    }
    fn answer(&mut self, io: &mut impl Write, last: &[u8]) -> io::Result<()> {
        self.keep();
        io.write_all(last)?;
        io.flush()
    }
}
fn tunnel(io: &mut (impl Read + Write), rules: &Rules, log: &Log) -> io::Result<Option<Peer>> {
    let mut sent = Sent {
        bytes: Vec::new(),
        log: Some(log),
    };
    let result = negotiate(io, rules, &mut sent);
    // One that went away in the middle counts too.
    sent.keep();
    result
}
fn negotiate(
    io: &mut (impl Read + Write),
    rules: &Rules,
    sent: &mut Sent<'_>,
) -> io::Result<Option<Peer>> {
    let log = &mut sent.bytes;
    match take(io, log)? {
        [4] => {
            let [_, p0, p1, a, b, c, d] = take(io, log)?;
            until_nul(io, log)?;
            let host = if [a, b, c] == [0; 3] && d != 0 {
                until_nul(io, log)?
            } else {
                format!("{a}.{b}.{c}.{d}")
            };
            let Ok(up) = dial(&host, u16::from_be_bytes([p0, p1])) else {
                sent.answer(io, &[0, 91, 0, 0, 0, 0, 0, 0])?;
                return Ok(None);
            };
            sent.answer(io, &[0, 90, 1, 2, 3, 4, 5, 6])?;
            Ok(Some(up))
        }
        [5] => {
            let [n] = take(io, log)?;
            let mut offered = Vec::new();
            for _ in 0..n {
                offered.push(take::<1>(io, log)?[0]);
            }
            if let Some(login) = &rules.login {
                if !offered.contains(&2) {
                    sent.answer(io, &[5, 0xff])?;
                    return Ok(None);
                }
                io.write_all(&[5, 2])?;
                take::<1>(io, log)?;
                let given = format!("{}\0{}", counted(io, log)?, counted(io, log)?);
                if given != *login {
                    sent.answer(io, &[1, 1])?;
                    return Ok(None);
                }
                io.write_all(&[1, 0])?;
            } else {
                io.write_all(&[5, 0])?;
            }
            let [_, _, _, kind] = take(io, log)?;
            let host = match kind {
                1 => std::net::Ipv4Addr::from(take::<4>(io, log)?).to_string(),
                4 => std::net::Ipv6Addr::from(take::<16>(io, log)?).to_string(),
                _ => counted(io, log)?,
            };
            let port = u16::from_be_bytes(take(io, log)?);
            let Ok(up) = dial(&host, port) else {
                sent.answer(io, &[5, 5, 0, 1, 0, 0, 0, 0, 0, 0])?;
                return Ok(None);
            };
            sent.answer(io, &[5, 0, 0, 3, 4, b'n', b'a', b'm', b'e', 0, 1])?;
            Ok(Some(up))
        }
        _ => {
            while !log.ends_with(b"\r\n\r\n") {
                take::<1>(io, log)?;
            }
            let text = std::str::from_utf8(log).map_err(|_| io::ErrorKind::InvalidData)?;
            if let Some(login) = &rules.login
                && !text.contains(&format!("\r\nProxy-Authorization: {login}\r\n"))
            {
                sent.answer(
                    io,
                    b"HTTP/1.1 407 No\r\nProxy-Authenticate: Basic realm=\"x\"\r\n\
                    Content-Length: 2\r\n\r\nno",
                )?;
                return Ok(None);
            }
            let place = text.split(' ').nth(1).unwrap_or_default();
            let (host, port) = place.rsplit_once(':').unwrap_or((place, "0"));
            let host = host.trim_matches(['[', ']']);
            let Ok(up) = dial(host, port.parse().unwrap_or(0)) else {
                sent.answer(io, b"HTTP/1.1 502 Bad Gateway\r\n\r\n")?;
                return Ok(None);
            };
            sent.answer(
                io,
                b"HTTP/1.1 200 Connection established\r\nX-Proxy: yes\r\n\r\n",
            )?;
            Ok(Some(up))
        }
    }
}

trait RelayEnd: Read + Write {
    fn poll_reads(&mut self, tick: Duration);
    fn finish(&mut self) -> io::Result<()>;
}

impl RelayEnd for Peer {
    fn poll_reads(&mut self, tick: Duration) {
        self.set_read_timeout(straumr_base::time::Timeout::After(tick));
    }
    fn finish(&mut self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }
}

impl RelayEnd for TlsStream<Peer> {
    fn poll_reads(&mut self, tick: Duration) {
        self.get_mut()
            .set_read_timeout(straumr_base::time::Timeout::After(tick));
    }
    fn finish(&mut self) -> io::Result<()> {
        self.close()
    }
}

/// Keep both halves on the handler thread, including for TLS which cannot be split.
fn relay(mut client: impl RelayEnd, rules: &Rules, log: &Log, peers: &Peers) {
    let mut up = match tunnel(&mut client, rules, log) {
        Ok(Some(up)) => up,
        Ok(None) => return, // The proxy answered with a refusal.
        Err(error) => return peers.record("negotiate tunnel", &error),
    };
    let tick = Duration::from_millis(5);
    client.poll_reads(tick);
    up.set_read_timeout(straumr_base::time::Timeout::After(tick));
    pump(&mut client, &mut up, peers);
}

fn pump(client: &mut impl RelayEnd, up: &mut impl RelayEnd, peers: &Peers) {
    let mut buf = [0; 16384];
    let mut sending = true;
    let mut receiving = true;
    while (sending || receiving) && !peers.stopping.load(SeqCst) {
        if sending {
            sending = transfer(
                client,
                up,
                &mut buf,
                peers,
                ["read client", "write origin", "shutdown origin"],
            );
        }
        if receiving {
            receiving = transfer(
                up,
                client,
                &mut buf,
                peers,
                ["read origin", "write client", "shutdown client"],
            );
        }
    }
}

/// EOF ends just this direction. Pass the half-close on so the other side
/// can still send its last reply.
fn transfer(
    from: &mut impl Read,
    to: &mut impl RelayEnd,
    buf: &mut [u8],
    peers: &Peers,
    [read, write, shutdown]: [&'static str; 3],
) -> bool {
    match from.read(buf) {
        Ok(0) => {}
        Ok(n) => match to.write_all(&buf[..n]) {
            Ok(()) => return true,
            Err(error) => peers.record(write, &error),
        },
        Err(error)
            if error.kind() == io::ErrorKind::Interrupted
                || matches!(
                    straumr_host::stream::after_read(&error),
                    straumr_host::stream::AfterRead::NotReady
                ) =>
        {
            return true;
        }
        Err(error) => peers.record(read, &error),
    }
    if let Err(error) = to.finish() {
        peers.record(shutdown, &error);
    }
    false
}

/// Called from the tunnel suite alone, since this module is shared by several suites.
pub fn relay_failures() -> Vec<(&'static str, io::ErrorKind)> {
    struct Failing(io::ErrorKind);
    impl Read for Failing {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            buf[0] = 1;
            Ok(1)
        }
    }
    impl Write for Failing {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(self.0.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl RelayEnd for Failing {
        fn poll_reads(&mut self, _: Duration) {}
        fn finish(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let peers = Peers::default();
    let mut client = Failing(io::ErrorKind::PermissionDenied);
    let mut origin = Failing(io::ErrorKind::WriteZero);
    pump(&mut client, &mut origin, &peers);
    peers.failures.into_inner().unwrap()
}

#[cfg(test)]
mod tests;
