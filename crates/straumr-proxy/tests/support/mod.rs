//! Real proxies and origins on loopback sockets, on threads.
#![allow(dead_code)]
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
use straumr_proxy::{
    TlsPolicy,
    straumr_crypto::{
        ec::{BoxedEcdsaPrivateKey, CurveId},
        rng::{EntropySource, OsRng, RngError},
    },
    straumr_tls::{
        TlsStream,
        tls::{Connection, Identity, RootCertStore, ServerConfig, ServerPolicy, SigningKey},
        x509::{CertSigner, Certificate, DistinguishedName, Time, Validity},
    },
};
use straumr_test_support::Peer;

pub const LIMIT: Duration = Duration::from_secs(20);

/// A server certificate for localhost and the policy that trusts only it.
pub fn identity(alpn: &[&[u8]]) -> (ServerConfig, TlsPolicy) {
    let (config, cert) = certified(alpn);
    let mut roots = RootCertStore::new();
    roots.add_der(cert.to_der().to_vec()).unwrap();
    (
        config,
        TlsPolicy::with_trust(straumr_tls::tls::Trust::roots(roots).unwrap()),
    )
}
/// The same with the certificate itself.
pub fn certified(alpn: &[&[u8]]) -> (ServerConfig, Certificate) {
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
    let config = ServerConfig::builder(
        ServerPolicy::public(),
        Identity::new(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key)).unwrap(),
    )
    .alpn(alpn.iter().map(|p| p.to_vec()).collect())
    .build()
    .unwrap();
    (config, cert)
}

pub type Log = Arc<Mutex<Vec<Vec<u8>>>>;

/// Serve every connection on its own thread.
pub fn serve(f: impl Fn(Peer) + Send + Sync + 'static) -> SocketAddr {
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
pub fn head(io: &mut impl Read) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        if io.read(&mut byte).unwrap_or(0) == 0 {
            return head;
        }
        head.push(byte[0]);
    }
    head
}

/// Stops halfway through the buffer until it is repaired.
#[derive(Default)]
pub struct Halting(pub AtomicBool);
impl EntropySource for Halting {
    fn try_fill(&self, dest: &mut [u8]) -> Result<(), RngError> {
        if self.0.load(SeqCst) {
            return OsRng.try_fill(dest);
        }
        let half = dest.len() / 2;
        dest[..half].fill(7);
        Err(RngError::Os(5))
    }
}
/// Answers each head with what `reply` makes of it. When the client has gone, it
/// hands over the heads of that connection, so nothing can follow them. A part of a
/// head counts as one, and a connection that breaks is never handed over.
pub fn until_gone(
    reply: impl Fn(&str) -> String + Send + Sync + 'static,
) -> (SocketAddr, mpsc::Receiver<Vec<String>>) {
    let (gone, heads) = mpsc::channel();
    let addr = serve(move |mut s| {
        // Only the client ends it, not the time.
        s.set_read_timeout(None);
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
pub fn greeter() -> SocketAddr {
    serve(|mut s| {
        drop(s.write_all(b"hello\n"));
        let mut buf = [0; 4096];
        while let Ok(n @ 1..) = s.read(&mut buf) {
            drop(s.write_all(&buf[..n]));
        }
    })
}
fn http(io: &mut (impl Read + Write), log: &Log) {
    loop {
        let request = head(io);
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
pub fn http_origin() -> (SocketAddr, Log) {
    let log = Log::default();
    let seen = std::sync::Arc::<_>::clone(&log);
    (serve(move |mut s| http(&mut s, &seen)), log)
}
pub fn https_origin() -> (SocketAddr, Log, TlsPolicy) {
    let (config, policy) = identity(&[b"http/1.1"]);
    let (addr, log) = https_origin_as(config);
    (addr, log, policy)
}
pub fn https_origin_as(config: ServerConfig) -> (SocketAddr, Log) {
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

/// A proxy that speaks HTTP and SOCKS 4, 4a and 5, by the first byte. The log
/// holds what clients sent to open tunnels.
pub fn proxy(rules: Rules) -> (SocketAddr, Log) {
    let log = Log::default();
    let seen = std::sync::Arc::<_>::clone(&log);
    let addr = serve(move |s| {
        rules.door.knocks.fetch_add(1, SeqCst);
        if rules.door.shut.load(SeqCst) {
            return;
        }
        drop(match &rules.tls {
            None => {
                let mut client = s.try_clone().unwrap();
                tunnel(&mut client, &rules, &seen).map(|up| splice(s, up))
            }
            Some(config) => TlsStream::new(s, Connection::server(config))
                .and_then(|mut tls| tunnel(&mut tls, &rules, &seen).map(|up| relay(tls, up))),
        });
    });
    (addr, log)
}
/// The servers here listen on 127.0.0.1. Windows puts `::1` first for
/// `localhost` and takes two seconds to find that nobody is there, more than
/// some tests give a proxy for its answer.
fn dial(host: &str, port: u16) -> io::Result<Peer> {
    if host == "localhost" {
        let up = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))?;
        return Ok(Peer::new(up, None));
    }
    let mut last = io::ErrorKind::NotFound.into();
    for addr in (host, port).to_socket_addrs()? {
        match TcpStream::connect(addr) {
            Ok(up) => return Ok(Peer::new(up, None)),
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
#[expect(
    clippy::unwrap_in_result,
    reason = "The fixture sends ASCII strings and invalid UTF-8 must fail the fixture"
)]
fn until_nul(io: &mut impl Read, log: &mut Vec<u8>) -> io::Result<String> {
    let mut out = Vec::new();
    loop {
        match take::<1>(io, log)? {
            [0] => return Ok(String::from_utf8(out).unwrap()),
            [b] => out.push(b),
        }
    }
}
#[expect(
    clippy::unwrap_in_result,
    reason = "The fixture sends ASCII credentials and invalid UTF-8 must fail the fixture"
)]
fn counted(io: &mut impl Read, log: &mut Vec<u8>) -> io::Result<String> {
    let [n] = take(io, log)?;
    let mut out = Vec::new();
    for _ in 0..n {
        out.push(take::<1>(io, log)?[0]);
    }
    Ok(String::from_utf8(out).unwrap())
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
fn tunnel(io: &mut (impl Read + Write), rules: &Rules, log: &Log) -> io::Result<Peer> {
    let mut sent = Sent {
        bytes: Vec::new(),
        log: Some(log),
    };
    let result = negotiate(io, rules, &mut sent);
    // One that went away in the middle counts too.
    sent.keep();
    result
}
#[expect(
    clippy::unwrap_in_result,
    reason = "The test peer expects the recorded handshake to be ASCII"
)]
fn negotiate(io: &mut (impl Read + Write), rules: &Rules, sent: &mut Sent<'_>) -> io::Result<Peer> {
    let log = &mut sent.bytes;
    let refuse = || Err(io::Error::other("refused"));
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
                return refuse();
            };
            sent.answer(io, &[0, 90, 1, 2, 3, 4, 5, 6])?;
            Ok(up)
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
                    return refuse();
                }
                io.write_all(&[5, 2])?;
                take::<1>(io, log)?;
                let given = format!("{}\0{}", counted(io, log)?, counted(io, log)?);
                if given != *login {
                    sent.answer(io, &[1, 1])?;
                    return refuse();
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
                return refuse();
            };
            sent.answer(io, &[5, 0, 0, 3, 4, b'n', b'a', b'm', b'e', 0, 1])?;
            Ok(up)
        }
        _ => {
            log.extend(head(io));
            let text = String::from_utf8(log.clone()).unwrap();
            if let Some(login) = &rules.login
                && !text.contains(&format!("\r\nProxy-Authorization: {login}\r\n"))
            {
                sent.answer(
                    io,
                    b"HTTP/1.1 407 No\r\nProxy-Authenticate: Basic realm=\"x\"\r\n\
                    Content-Length: 2\r\n\r\nno",
                )?;
                return refuse();
            }
            let place = text.split(' ').nth(1).unwrap_or_default();
            let (host, port) = place.rsplit_once(':').unwrap_or((place, "0"));
            let host = host.trim_matches(['[', ']']);
            let Ok(up) = dial(host, port.parse().unwrap_or(0)) else {
                sent.answer(io, b"HTTP/1.1 502 Bad Gateway\r\n\r\n")?;
                return refuse();
            };
            sent.answer(
                io,
                b"HTTP/1.1 200 Connection established\r\nX-Proxy: yes\r\n\r\n",
            )?;
            Ok(up)
        }
    }
}
fn splice(client: Peer, up: Peer) {
    let copy = |mut from: Peer, mut to: Peer| {
        drop(io::copy(&mut from, &mut to));
        drop(to.shutdown(Shutdown::Write));
    };
    let pair = (client.try_clone().unwrap(), up.try_clone().unwrap());
    thread::spawn(move || copy(pair.0, pair.1));
    copy(up, client);
}
/// One thread for both ways, since a TLS session cannot be split.
fn relay(mut tls: TlsStream<Peer>, mut up: Peer) {
    let tick = Some(Duration::from_millis(5));
    tls.get_mut().set_read_timeout(tick);
    up.set_read_timeout(tick);
    let mut buf = [0; 16384];
    let idle = |e: &io::Error| {
        matches!(
            e.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        )
    };
    loop {
        match tls.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => up.write_all(&buf[..n]).unwrap(),
            Err(e) if idle(&e) => {}
            Err(_) => return,
        }
        match up.read(&mut buf) {
            Ok(0) => {
                drop(tls.close());
                return;
            }
            Ok(n) => {
                if tls.write_all(&buf[..n]).is_err() {
                    return;
                }
            }
            Err(e) if idle(&e) => {}
            Err(_) => return,
        }
    }
}
