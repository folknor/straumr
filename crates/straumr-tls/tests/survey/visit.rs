//! Limits for the opt-in live interoperability tests.
use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::{IpAddr, TcpStream, ToSocketAddrs},
    time::Duration,
};
use straumr_base::time::{Deadline, Reading, Remaining};
use straumr_pki::ReferenceName;
use straumr_tls::tls::Error;

const VISIT_TIMEOUT: Duration = Duration::from_secs(10);
const LIST_BYTES: usize = 256 * 1024;
const TARGETS: usize = 1024;
const LINE: usize = 512;
const REPLY: usize = 16 * 1024;

pub(super) struct Target {
    pub host: String,
    port: u16,
    smtp: bool,
}

fn parse(entry: &str) -> Option<Target> {
    if entry.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let address = entry.strip_suffix("/smtp");
    let (host, port) = address.unwrap_or(entry).rsplit_once(':')?;
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port.parse().ok()?;
    let host = if let Some(ip) = host.strip_prefix('[') {
        let ip = ip.strip_suffix(']')?;
        if !matches!(ip.parse::<IpAddr>(), Ok(IpAddr::V6(_))) {
            return None;
        }
        ip
    } else if host.contains(':') {
        return None;
    } else {
        host
    };
    ReferenceName::parse(host).ok()?;
    (port != 0).then(|| Target {
        host: host.to_owned(),
        port,
        smtp: address.is_some(),
    })
}

pub(super) fn list(mut input: impl Read) -> io::Result<Vec<Target>> {
    let mut text = String::new();
    input
        .by_ref()
        .take((LIST_BYTES + 1) as u64)
        .read_to_string(&mut text)?;
    if text.len() > LIST_BYTES {
        return Err(io::Error::other("survey list too long"));
    }
    let mut targets = Vec::new();
    for (index, entry) in text.lines().enumerate() {
        if entry.is_empty() {
            continue;
        }
        if targets.len() == TARGETS {
            return Err(io::Error::other("too many survey targets"));
        }
        targets.push(
            parse(entry)
                .ok_or_else(|| io::Error::other(format!("invalid survey line {}", index + 1)))?,
        );
    }
    if targets.is_empty() {
        return Err(io::Error::other("empty survey list"));
    }
    Ok(targets)
}

pub(super) fn paced<T>(
    cases: Vec<T>,
    mut wait: impl FnMut(Duration),
    mut visit: impl FnMut(usize, T),
) {
    for (index, case) in cases.into_iter().enumerate() {
        if index != 0 {
            wait(Duration::from_secs(1));
        }
        visit(index + 1, case);
    }
}

fn reply(from: &mut impl BufRead, code: &[u8; 3], phase: &'static str) -> io::Result<()> {
    let mut left = REPLY;
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = from.take((LINE + 1) as u64).read_until(b'\n', &mut line)?;
        if n > LINE || n > left || !line.ends_with(b"\r\n") || !line.starts_with(code) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, phase));
        }
        left -= n;
        match line.get(3) {
            Some(b' ') => return Ok(()),
            Some(b'-') => (),
            _ => return Err(io::Error::new(io::ErrorKind::InvalidData, phase)),
        }
    }
}

pub(super) struct Socket(straumr_host::socket::TimedSocket<TcpStream>, Reading);

fn remaining(end: Reading, now: Reading) -> io::Result<Remaining> {
    let left = Deadline::At(end).left(now).expect("one system clock");
    if left.is_zero() {
        Err(io::ErrorKind::TimedOut.into())
    } else {
        Ok(left)
    }
}

impl Read for Socket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // real-time: one deadline for all socket operations of the live visit.
        self.0
            .set_read_timeout(remaining(self.1, Reading::system())?.timeout());
        self.0.read(buf)
    }
}
impl Write for Socket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // real-time: writes share the read deadline.
        self.0
            .set_write_timeout(remaining(self.1, Reading::system())?.timeout());
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl Target {
    pub fn https(host: &str) -> Self {
        Self {
            host: host.to_owned(),
            port: 443,
            smtp: false,
        }
    }

    /// The outer deadline also bounds a blocking resolver and handshake
    /// work between system calls. Stop on a hung worker instead of building
    /// up more workers that cannot be joined.
    pub fn handshake(
        self,
        connection: straumr_tls::tls::Connection,
    ) -> io::Result<straumr_tls::TlsStream<Socket>> {
        // real-time: a live peer has one allowance for the whole visit.
        let end = Reading::system() + VISIT_TIMEOUT;
        let worker = std::thread::spawn(move || {
            let socket = self.connect(end)?;
            straumr_tls::TlsStream::new(socket, connection)
                .map_err(straumr_tls::StreamError::into_io)
        });
        straumr_test_support::joined(
            "public handshake",
            end.saturating_duration_since(Reading::system())
                .expect("one system clock"),
            worker,
        )
    }

    fn connect(&self, end: Reading) -> io::Result<Socket> {
        let addresses = (self.host.as_str(), self.port).to_socket_addrs()?;
        let mut last = io::ErrorKind::NotFound.into();
        for address in addresses {
            let left = remaining(end, Reading::system())?;
            match TcpStream::connect_timeout(&address, left.timeout().expect("finite visit")) {
                Ok(tcp) => {
                    let mut socket = Socket(straumr_host::socket::TimedSocket::new(tcp)?, end);
                    if self.smtp {
                        let mut lines = BufReader::new(&mut socket);
                        reply(&mut lines, b"220", "SMTP greeting")?;
                        lines.get_mut().write_all(b"EHLO localhost\r\n")?;
                        reply(&mut lines, b"250", "SMTP EHLO")?;
                        lines.get_mut().write_all(b"STARTTLS\r\n")?;
                        reply(&mut lines, b"220", "SMTP STARTTLS")?;
                        if !lines.buffer().is_empty() {
                            return Err(io::Error::other("unexpected data before TLS"));
                        }
                    }
                    return Ok(socket);
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }
}

pub(super) fn report(id: usize, host: Option<&str>, result: Result<&str, &io::Error>) -> String {
    let label = host.map_or_else(
        || format!("case {id}"),
        |h| format!("case {id} {}", h.escape_default()),
    );
    match result {
        Ok(details) => format!("{label} accepted {details}"),
        Err(error) => match Error::of(error).and_then(Error::certificate) {
            Some(reason) => format!(
                "{label} refused {:?} certificate {:?} OCSP {:?}",
                reason.reason(),
                reason.position(),
                reason.ocsp_position()
            ),
            None if host.is_some() => format!(
                "{label} failed {}",
                straumr_tls::WithCauses(error).to_string().escape_default()
            ),
            None => format!("{label} failed {:?}", error.kind()),
        },
    }
}

pub(super) fn groups(names: &str) -> Option<Vec<straumr_tls::tls::NamedGroup>> {
    names
        .split(',')
        .map(straumr_tls::tls::NamedGroup::from_name)
        .collect()
}

#[test]
fn survey_starttls() {
    use straumr_test_host::Peer;
    use straumr_test_support::{joined, patience};
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let target = parse(&format!("{}/smtp", listener.local_addr().unwrap())).unwrap();
    let peer = std::thread::spawn(move || {
        let mut io = Peer::accept_within(&listener, patience());
        io.write_all(b"220 greeting\r\n").unwrap();
        let mut ehlo = [0; b"EHLO localhost\r\n".len()];
        io.read_exact(&mut ehlo).unwrap();
        assert_eq!(&ehlo, b"EHLO localhost\r\n");
        io.write_all(b"250-localhost\r\n250 STARTTLS\r\n").unwrap();
        let mut start = [0; b"STARTTLS\r\n".len()];
        io.read_exact(&mut start).unwrap();
        assert_eq!(&start, b"STARTTLS\r\n");
        io.write_all(b"220 ready\r\n").unwrap();
    });
    // real-time: the loopback peer uses a real TCP socket.
    drop(target.connect(Reading::system() + patience()).unwrap());
    joined("SMTP peer", patience(), peer);
}

#[test]
fn survey_limits() {
    assert!(groups("unknown").is_none());
    assert!(groups("").is_none());
    let cases = list(&b"[::1]:443\nexample.com:25/smtp\n"[..]).unwrap();
    assert_eq!(cases[0].host, "::1");
    assert!(cases[1].smtp);
    for bad in [
        "",
        "host",
        " host:1",
        "a:0",
        "a:65536",
        "::1:443",
        "[host]:1",
        "host:1/foo",
        "a:1\nbad",
    ] {
        assert!(list(bad.as_bytes()).is_err());
    }
    assert!(list(io::repeat(b'a')).is_err());
    let mut waits = Vec::new();
    paced(cases, |delay| waits.push(delay), |_, _| ());
    assert_eq!(waits, [Duration::from_secs(1)]);
    let smtp = |mut input: &[u8]| reply(&mut input, b"220", "test");
    smtp(b"220-first\r\n220 done\r\n").unwrap();
    for bad in ["220x\r\n", "220 text\n", "220-a\r\n", "250 bad\r\n"] {
        assert!(smtp(bad.as_bytes()).is_err());
    }
    assert!(smtp(format!("220 {}\r\n", "x".repeat(LINE)).as_bytes()).is_err());
    assert!(smtp(format!("{}220 done\r\n", "220-a\r\n".repeat(REPLY / 7 + 1)).as_bytes()).is_err());
    // real-time: origin only, time advances by arithmetic.
    let now = Reading::system();
    let end = now + VISIT_TIMEOUT;
    assert_eq!(
        remaining(end, now + VISIT_TIMEOUT / 2).unwrap(),
        Remaining::For(VISIT_TIMEOUT / 2)
    );
    assert_eq!(
        remaining(end, end).unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    let error = io::Error::other("private.example\n");
    let failure = Err(&error);
    assert_eq!(report(7, None, failure), "case 7 failed Other");
    assert!(!report(7, Some("public\n"), failure).contains('\n'));
}
