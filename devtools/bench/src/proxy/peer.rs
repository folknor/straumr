//! `proxy-peer --dns-ms N`: the proxies and origins that the workloads use, in
//! a process of its own, so that none of their work lands in the client's.
//!
//! It prints its ports on one line and then answers each line on its stdin with
//! its counts so far, until its stdin ends. The listeners, all on 127.0.0.1:
//!
//! * `proxy`: takes SOCKS 4 or 5, `CONNECT` and requests in absolute form. What
//!   a tunnel leads to is served on the same connection, as by an origin right
//!   behind the proxy, so no relaying is in any figure.
//! * `origin`, `warm`: take requests in origin form and nothing else. `warm` is
//!   for whatever has to be ready before the measured origin is used.
//! * `silent`: its queue is full and nobody takes from it, so the kernel drops
//!   every connection request, as a host that is gone does.
//! * `mute`: accepts, reads and never says a word. It counts the `CONNECT`s that
//!   it was sent whole.
//! * `pair`: silent on 127.0.0.1, and on `::1` a proxy and an origin, on the same
//!   port.
//!
//! Requests are counted by the route that they came by, a tunnel's by that of
//! the tunnel. One that is not what a client should have sent counts as `bad`
//! and is answered 500, which fails the workload.
//!
//! With `--dns-ms` other than 0 it is a name server too: every name below
//! `bench.test` is 127.0.0.1. Each answer is sent that long after its question
//! came in, however many are waiting, and an outstanding name counts from its
//! first question until none of its questions is open.

use crate::common::{Args, Failure, Outcome};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead as _, BufReader, Read as _, Write as _};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::{Duration, Instant};

/// Below it, every name is this host.
pub const ZONE: &str = "bench.test";
/// The body every request is answered with.
pub const ANSWER: &[u8] = b"ok";
/// Paths below it are answered on a connection that stays open.
pub const KEEP: &str = "/keep/";
/// Paths below it are answered with `connection: close`.
pub const CLOSE: &str = "/close/";

/// The ways a request can come, as they are counted.
pub const ROUTES: [&str; 5] = ["direct", "connect", "forward", "socks4", "socks5"];
const DIRECT: usize = 0;
const CONNECT: usize = 1;
const FORWARD: usize = 2;
const SOCKS4: usize = 3;
const SOCKS5: usize = 4;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn io_text(what: &'static str) -> impl Fn(io::Error) -> Failure {
    move |e| format!("{what}: {e}")
}

#[derive(Default)]
struct Counts {
    /// Connections accepted by the proxy and the measured origins.
    accepted: AtomicU64,
    served: [AtomicU64; 5],
    warm: [AtomicU64; 5],
    mute: AtomicU64,
    bad: AtomicU64,
    /// The numbers at the end of the paths asked for, at the measured origins.
    paths: Mutex<BTreeSet<u64>>,
    dns: Mutex<Dns>,
}

#[derive(Default)]
struct Dns {
    a: u64,
    aaaa: u64,
    other: u64,
    names: BTreeSet<String>,
    open: BTreeMap<String, u64>,
    most: usize,
}

impl Counts {
    fn show(&self) -> String {
        let mut out = String::new();
        let mut put = |name: &str, value: u64| {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(name);
            out.push('=');
            out.push_str(&value.to_string());
        };
        put("accepted", self.accepted.load(Relaxed));
        for (i, route) in ROUTES.iter().enumerate() {
            put(route, self.served[i].load(Relaxed));
            put(&format!("warm_{route}"), self.warm[i].load(Relaxed));
        }
        put("mute", self.mute.load(Relaxed));
        put("bad", self.bad.load(Relaxed));
        put("paths", lock(&self.paths).len() as u64);
        let dns = lock(&self.dns);
        put("dns_a", dns.a);
        put("dns_aaaa", dns.aaaa);
        put("dns_other", dns.other);
        put("dns_names", dns.names.len() as u64);
        put("dns_most", dns.most as u64);
        out
    }
}

/// The ports of the peer.
#[derive(Clone, Copy)]
pub struct Ports {
    pub proxy: u16,
    pub origin: u16,
    pub warm: u16,
    pub silent: u16,
    pub mute: u16,
    pub pair: u16,
}

/// What a listener is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Proxy,
    Origin,
    Either,
}

const PORTS: [&str; 6] = ["proxy", "origin", "warm", "silent", "mute", "pair"];

/// The peer as the instrument sees it.
pub struct Peer {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    pub ports: Ports,
}

const SCALARS: &[&str] = &[
    "accepted",
    "direct",
    "connect",
    "forward",
    "socks4",
    "socks5",
    "warm_direct",
    "warm_connect",
    "warm_forward",
    "warm_socks4",
    "warm_socks5",
    "mute",
    "bad",
    "paths",
    "dns_a",
    "dns_aaaa",
    "dns_other",
    "dns_names",
    "dns_most",
];

/// One answer to a question for the counts.
pub struct Reading(BTreeMap<String, u64>);

impl Reading {
    pub fn get(&self, name: &str) -> u64 {
        *self.0.get(name).expect("validated peer scalar")
    }
    /// How much `name` has grown since `earlier`.
    pub fn since(&self, earlier: &Self, name: &str) -> Result<u64, Failure> {
        if name == "dns_most" {
            return Err("dns_most is a resettable maximum".to_owned());
        }
        self.get(name)
            .checked_sub(earlier.get(name))
            .ok_or_else(|| format!("peer counter {name} decreased"))
    }
    /// Fails unless `requests` were served since `earlier`, all by `route`.
    pub fn all_by(&self, earlier: &Self, route: &str, requests: u64) -> Outcome {
        for other in ROUTES {
            let served = self.since(earlier, other)?;
            let expected = if other == route { requests } else { 0 };
            if served != expected {
                return Err(format!("{served} requests came by {other}, not {expected}"));
            }
        }
        if self.get("bad") > 0 {
            return Err(format!("{} requests were wrong", self.get("bad")));
        }
        Ok(())
    }
}

impl Peer {
    pub fn start(dns: Duration) -> Result<Self, Failure> {
        let exe = std::env::current_exe().map_err(|e| format!("cannot find this binary: {e}"))?;
        let mut child = Command::new(exe)
            .args(["proxy-peer", "--dns-ms", &dns.as_millis().to_string()])
            // The marker FIFO is the measured child's alone.
            .env_remove("BROKKR_MARKER_FIFO")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| format!("cannot start the peer: {e}"))?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().ok_or("the peer has no stdout")?;
        let mut peer = Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            ports: Ports {
                proxy: 0,
                origin: 0,
                warm: 0,
                silent: 0,
                mute: 0,
                pair: 0,
            },
        };
        let said = peer.line(&PORTS)?;
        let port = |name| {
            let port = u16::try_from(said.get(name)).unwrap_or_default();
            (port != 0)
                .then_some(port)
                .ok_or_else(|| format!("the peer has no port for {name}"))
        };
        peer.ports = Ports {
            proxy: port("proxy")?,
            origin: port("origin")?,
            warm: port("warm")?,
            silent: port("silent")?,
            mute: port("mute")?,
            pair: port("pair")?,
        };
        Ok(peer)
    }

    fn line(&mut self, required: &[&str]) -> Result<Reading, Failure> {
        let mut line = String::new();
        self.stdout
            .read_line(&mut line)
            .map_err(io_text("reading from the peer"))?;
        if !line.ends_with('\n') {
            return Err("truncated proxy peer record".to_owned());
        }
        crate::common::counters(&line, required, &[]).map(Reading)
    }

    /// What it has counted so far.
    pub fn counts(&mut self) -> Result<Reading, Failure> {
        self.ask("counts\n")
    }

    /// The same, and `dns_most` starts over.
    pub fn restart(&mut self) -> Result<Reading, Failure> {
        self.ask("restart\n")
    }

    fn ask(&mut self, what: &str) -> Result<Reading, Failure> {
        let stdin = self.stdin.as_mut().ok_or("the peer is over")?;
        stdin
            .write_all(what.as_bytes())
            .map_err(io_text("asking the peer"))?;
        self.line(SCALARS)
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        drop(self.stdin.take());
        if let Err(e) = self.child.wait() {
            eprintln!("note: the peer could not be reaped: {e}");
        }
    }
}

/// A listener whose queue is full, which the kernel has drop what else comes.
struct Silent {
    _listener: socket2::Socket,
    _filler: TcpStream,
    port: u16,
}

impl Silent {
    fn new() -> io::Result<Self> {
        let listener = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        listener.bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())?;
        // Room for one, which the filler takes.
        listener.listen(0)?;
        let address = listener
            .local_addr()?
            .as_socket()
            .ok_or(io::ErrorKind::InvalidData)?;
        let filler = TcpStream::connect(address)?;
        Ok(Self {
            _listener: listener,
            _filler: filler,
            port: address.port(),
        })
    }
}

/// How often a full queue has dropped a connection request in this network
/// namespace, which nobody else uses.
pub fn dropped() -> Result<u64, Failure> {
    let text =
        std::fs::read_to_string("/proc/net/netstat").map_err(io_text("/proc/net/netstat"))?;
    let mut lines = text.lines().filter(|line| line.starts_with("TcpExt:"));
    let (names, values) = (lines.next(), lines.next());
    names
        .zip(values)
        .and_then(|(names, values)| {
            let mut pairs = names.split_whitespace().zip(values.split_whitespace());
            pairs.find(|(name, _)| *name == "ListenOverflows")
        })
        .and_then(|(_, value)| value.parse().ok())
        .ok_or_else(|| "no ListenOverflows in /proc/net/netstat".to_owned())
}

/// Fails unless a connection to this port of 127.0.0.1 gets no answer.
pub fn is_silent(port: u16) -> Outcome {
    let before = dropped()?;
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    match TcpStream::connect_timeout(&address, Duration::from_millis(50)) {
        Err(e) if e.kind() == io::ErrorKind::TimedOut && dropped()? > before => Ok(()),
        Err(e) => Err(format!("the silent listener is not silent: {e}")),
        Ok(_) => Err("the silent listener answers".to_owned()),
    }
}

/// Serves until stdin ends.
pub fn run(args: &mut Args) -> Outcome {
    let dns = Duration::from_millis(args.u64("dns-ms")?);
    let counts = Arc::new(Counts::default());
    let local = || TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(io_text("bind"));
    let (proxy, origin, warm, mute) = (local()?, local()?, local()?, local()?);
    let silent = Silent::new().map_err(io_text("the silent listener"))?;
    let half = Silent::new().map_err(io_text("the silent listener"))?;
    let live = TcpListener::bind((Ipv6Addr::LOCALHOST, half.port))
        .map_err(io_text("the pair needs ::1"))?;
    let port = |listener: &TcpListener| {
        let address = listener.local_addr().map_err(io_text("local_addr"));
        address.map(|address| address.port())
    };
    let warm_port = port(&warm)?;
    let ports = [
        port(&proxy)?,
        port(&origin)?,
        warm_port,
        silent.port,
        port(&mute)?,
        half.port,
    ];
    if !dns.is_zero() {
        name_server(dns, Arc::clone(&counts))?;
    }
    for (listener, place, counted) in [
        (proxy, Place::Proxy, true),
        (origin, Place::Origin, true),
        (live, Place::Either, true),
        (warm, Place::Origin, false),
    ] {
        let counts = Arc::clone(&counts);
        accept(listener, move |stream| {
            if counted {
                counts.accepted.fetch_add(1, Relaxed);
            }
            let counts = Arc::clone(&counts);
            move || serve(stream, place, warm_port, &counts)
        })?;
    }
    let silence = Arc::clone(&counts);
    accept(mute, move |stream| {
        let counts = Arc::clone(&silence);
        move || listen(stream, &counts)
    })?;

    let said: Vec<_> = PORTS
        .iter()
        .zip(ports)
        .map(|(name, port)| format!("{name}={port}"))
        .collect();
    let mut out = io::stdout().lock();
    let mut say = |line: &str| {
        writeln!(out, "{line}").map_err(io_text("stdout"))?;
        out.flush().map_err(io_text("stdout"))
    };
    say(&said.join(" "))?;
    for line in io::stdin().lines() {
        let line = line.map_err(io_text("stdin"))?;
        if !matches!(line.as_str(), "counts" | "restart") {
            return Err(format!("unknown proxy peer command {line:?}"));
        }
        let shown = counts.show();
        if line == "restart" {
            let mut dns = lock(&counts.dns);
            dns.most = dns.open.len();
        }
        say(&shown)?;
    }
    Ok(())
}

/// Has every connection served on a thread of its own.
fn accept<F: FnOnce() + Send + 'static>(
    listener: TcpListener,
    mut begin: impl FnMut(TcpStream) -> F + Send + 'static,
) -> Outcome {
    let take = move || {
        for stream in listener.incoming() {
            let spawned = stream.and_then(|stream| {
                #[expect(clippy::disallowed_methods, reason = "Linux takes it either way")]
                stream.set_nodelay(true)?;
                std::thread::Builder::new()
                    .name("peer-conn".into())
                    .spawn(begin(stream))
            });
            if let Err(e) = spawned {
                eprintln!("error: the peer cannot serve a connection: {e}");
                std::process::exit(1);
            }
        }
    };
    std::thread::Builder::new()
        .name("peer-accept".into())
        .spawn(take)
        .map(drop)
        .map_err(io_text("starting a thread"))
}

type Wire = BufReader<TcpStream>;

/// Hears a `CONNECT` and then waits for the client to go.
fn listen(stream: TcpStream, counts: &Counts) {
    let mut wire = BufReader::new(stream);
    let mut line = String::new();
    let asked = take_line(&mut wire, &mut line).is_ok()
        && line.starts_with("CONNECT ")
        && head(&mut wire, &mut line).is_ok();
    if asked {
        counts.mute.fetch_add(1, Relaxed);
    }
    drop(io::copy(&mut wire, &mut io::sink()));
}

/// One connection. That its client has gone is no failure.
fn serve(stream: TcpStream, place: Place, warm: u16, counts: &Counts) {
    let mut wire = BufReader::with_capacity(64 * 1024, stream);
    let mut route = None;
    match converse(&mut wire, place, warm, counts, &mut route) {
        Ok(()) | Err(Trouble::Gone) => {}
        Err(Trouble::Bad(why)) => {
            counts.bad.fetch_add(1, Relaxed);
            eprintln!("note: the peer was sent {why}");
            let reply = b"HTTP/1.1 500 Bad\r\nconnection: close\r\ncontent-length: 0\r\n\r\n";
            drop(wire.get_mut().write_all(reply));
        }
    }
}

enum Trouble {
    Gone,
    Bad(String),
}
impl From<io::Error> for Trouble {
    fn from(_: io::Error) -> Self {
        Self::Gone
    }
}
fn bad<T>(what: impl Into<String>) -> Result<T, Trouble> {
    Err(Trouble::Bad(what.into()))
}

/// A tunnel: how it was asked for, and the port it leads to.
type Tunnel = (usize, u16);

fn converse(
    wire: &mut Wire,
    place: Place,
    warm: u16,
    counts: &Counts,
    tunnel: &mut Option<Tunnel>,
) -> Result<(), Trouble> {
    let mut line = String::new();
    loop {
        let Some(first) = wire.fill_buf()?.first().copied() else {
            return Ok(());
        };
        if matches!(first, 4 | 5) {
            if tunnel.is_some() || place == Place::Origin {
                return bad("a handshake where no proxy is");
            }
            *tunnel = Some(if first == 4 {
                (SOCKS4, socks4(wire)?)
            } else {
                (SOCKS5, socks5(wire)?)
            });
            continue;
        }
        take_line(wire, &mut line)?;
        let mut words = line.split(' ').map(str::to_owned);
        let (Some(method), Some(target), end) = (words.next(), words.next(), words.next()) else {
            return bad(format!("{line:?}"));
        };
        if matches!(&*method, "DOWN" | "UP") {
            let count = target.parse().map_err(|_| Trouble::Bad(line.clone()))?;
            let route = match &*tunnel {
                Some((route, _)) => *route,
                None if place == Place::Proxy => return bad("bytes for a proxy itself"),
                None => DIRECT,
            };
            counts.served[route].fetch_add(1, Relaxed);
            bulk(wire, method == "DOWN", count)?;
            continue;
        }
        if end.as_deref() != Some("HTTP/1.1") {
            return bad(format!("{line:?}"));
        }
        let host = head(wire, &mut line)?;
        if method == "CONNECT" {
            if tunnel.is_some() || place == Place::Origin {
                return bad("a CONNECT where no proxy is");
            }
            *tunnel = Some((CONNECT, port_of(&target)?));
            wire.get_mut().write_all(b"HTTP/1.1 200 OK\r\n\r\n")?;
            continue;
        }
        let port = port_of(&host)?;
        let (route, path) = match (&*tunnel, target.strip_prefix("http://")) {
            (None, Some(rest)) if place != Place::Origin => {
                let at = rest.find('/').unwrap_or(rest.len());
                let (authority, path) = rest.split_at(at);
                if authority != host {
                    return bad(format!("{authority} for the host {host}"));
                }
                (FORWARD, path)
            }
            (None, None) if place != Place::Proxy => (DIRECT, &*target),
            (Some((route, to)), None) if *to == port => (*route, &*target),
            _ => return bad(format!("{target} of {host}, which is not for here")),
        };
        let number = |prefix| -> Option<u64> { path.strip_prefix(prefix)?.parse().ok() };
        let (number, close) = match (number(KEEP), number(CLOSE)) {
            (Some(n), _) => (n, false),
            (_, Some(n)) => (n, true),
            _ => return bad(format!("the path {path}")),
        };
        if port == warm {
            counts.warm[route].fetch_add(1, Relaxed);
        } else {
            counts.served[route].fetch_add(1, Relaxed);
            lock(&counts.paths).insert(number);
        }
        // One write each.
        let reply: &[u8] = if close {
            b"HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 2\r\n\r\nok"
        } else {
            b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"
        };
        wire.get_mut().write_all(reply)?;
        if close {
            return Ok(());
        }
    }
}

fn take_line(wire: &mut Wire, line: &mut String) -> Result<(), Trouble> {
    line.clear();
    // Not for ever, whoever writes.
    let n = wire.by_ref().take(16 * 1024).read_line(line)?;
    if n == 0 {
        return Err(Trouble::Gone);
    }
    match line.strip_suffix("\r\n").map(str::len) {
        Some(length) => {
            line.truncate(length);
            Ok(())
        }
        None => bad("half a line"),
    }
}

/// The rest of a request's head. Returns its host.
fn head(wire: &mut Wire, line: &mut String) -> Result<String, Trouble> {
    let mut host = None;
    loop {
        take_line(wire, line)?;
        if line.is_empty() {
            return host.map_or_else(|| bad("a request without a host"), Ok);
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("host")
        {
            host = Some(value.trim().to_owned());
        }
    }
}

fn port_of(authority: &str) -> Result<u16, Trouble> {
    let port = authority.rsplit(':').next().and_then(|p| p.parse().ok());
    port.map_or_else(|| bad(format!("the authority {authority}")), Ok)
}

/// `CONNECT` of version 4, to an address or as 4a to a name.
fn socks4(wire: &mut Wire) -> Result<u16, Trouble> {
    let mut fixed = [0; 8];
    wire.read_exact(&mut fixed)?;
    let [_, 1, high, low, a, b, c, d] = fixed else {
        return bad("no CONNECT of SOCKS 4");
    };
    let mut text = Vec::new();
    wire.read_until(0, &mut text)?;
    if [a, b, c] == [0; 3] && d != 0 {
        wire.read_until(0, &mut text)?;
    }
    wire.get_mut().write_all(&[0, 90, 0, 0, 0, 0, 0, 0])?;
    Ok(u16::from_be_bytes([high, low]))
}

fn socks5(wire: &mut Wire) -> Result<u16, Trouble> {
    let mut two = [0; 2];
    wire.read_exact(&mut two)?;
    let mut methods = vec![0; usize::from(two[1])];
    wire.read_exact(&mut methods)?;
    if !methods.contains(&0) {
        return bad("no way in without a login");
    }
    wire.get_mut().write_all(&[5, 0])?;
    let mut start = [0; 4];
    wire.read_exact(&mut start)?;
    let [5, 1, 0, kind] = start else {
        return bad("no CONNECT of SOCKS 5");
    };
    let length = match kind {
        1 => 4,
        4 => 16,
        3 => {
            let mut length = [0];
            wire.read_exact(&mut length)?;
            usize::from(length[0])
        }
        _ => return bad("an address of another kind"),
    };
    let mut address = vec![0; length];
    wire.read_exact(&mut address)?;
    let mut port = [0; 2];
    wire.read_exact(&mut port)?;
    wire.get_mut().write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
    Ok(u16::from_be_bytes(port))
}

/// `DOWN n` sends that many bytes, and `UP n` takes them and says how many
/// there were, in eight bytes.
fn bulk(wire: &mut Wire, down: bool, count: u64) -> Result<(), Trouble> {
    let mut block = vec![b'x'; 256 * 1024];
    if down {
        let mut left = count;
        while left > 0 {
            let now = usize::try_from(left).unwrap_or(usize::MAX).min(block.len());
            wire.get_mut().write_all(&block[..now])?;
            left -= now as u64;
        }
        return Ok(());
    }
    let mut got = 0;
    while got < count {
        let n = wire.read(&mut block)?;
        if n == 0 {
            return Err(Trouble::Gone);
        }
        got += n as u64;
    }
    wire.get_mut().write_all(&got.to_be_bytes())?;
    Ok(())
}

/// Answers from two threads: one takes questions, and one gives each answer when
/// it is due, which is in the order that they came.
fn name_server(delay: Duration, counts: Arc<Counts>) -> Outcome {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 53)).map_err(io_text("the name server"))?;
    let answers = socket.try_clone().map_err(io_text("the name server"))?;
    let (tx, rx) = mpsc::channel::<(Instant, SocketAddr, Vec<u8>, String)>();
    let open = Arc::clone(&counts);
    let spawn = |name: &str, run: Box<dyn FnOnce() + Send>| {
        let started = std::thread::Builder::new().name(name.into()).spawn(run);
        started.map(drop).map_err(io_text("starting a thread"))
    };
    spawn(
        "peer-dns-answer",
        Box::new(move || {
            for (due, to, answer, name) in rx {
                std::thread::sleep(due.saturating_duration_since(Instant::now()));
                let mut dns = lock(&open.dns);
                if let Some(left) = dns.open.get_mut(&name) {
                    *left -= 1;
                    if *left == 0 {
                        dns.open.remove(&name);
                    }
                }
                drop(dns);
                if let Err(e) = answers.send_to(&answer, to) {
                    eprintln!("note: a name server's answer was lost: {e}");
                }
            }
        }),
    )?;
    spawn(
        "peer-dns",
        Box::new(move || {
            let mut packet = [0; 1500];
            while let Ok((n, from)) = socket.recv_from(&mut packet) {
                let due = Instant::now() + delay;
                let Some((name, kind, answer)) = resolve(&packet[..n]) else {
                    lock(&counts.dns).other += 1;
                    continue;
                };
                let mut dns = lock(&counts.dns);
                match kind {
                    1 => dns.a += 1,
                    28 => dns.aaaa += 1,
                    _ => dns.other += 1,
                }
                dns.names.insert(name.clone());
                *dns.open.entry(name.clone()).or_default() += 1;
                dns.most = dns.most.max(dns.open.len());
                drop(dns);
                if tx.send((due, from, answer, name)).is_err() {
                    return;
                }
            }
        }),
    )
}

/// The name and type that a question is for, and the answer to it.
fn resolve(question: &[u8]) -> Option<(String, u16, Vec<u8>)> {
    let mut at = 12;
    let mut name = String::new();
    loop {
        let length = usize::from(*question.get(at)?);
        at += 1;
        if length == 0 {
            break;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(std::str::from_utf8(question.get(at..at + length)?).ok()?);
        at += length;
    }
    let kind = u16::from_be_bytes([*question.get(at)?, *question.get(at + 1)?]);
    let asked = question.get(12..at + 4)?;
    let known = name.ends_with(ZONE);
    let mut answer = question.get(..2)?.to_vec();
    // An answer with authority, and "no such name" for any other.
    answer.extend([0x85, if known { 0x80 } else { 0x83 }, 0, 1]);
    answer.extend([0, u8::from(known && kind == 1), 0, 0, 0, 0]);
    answer.extend(asked);
    if known && kind == 1 {
        // The name above, A, IN, not to be kept, four bytes.
        answer.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4]);
        answer.extend(Ipv4Addr::LOCALHOST.octets());
    }
    Some((name, kind, answer))
}

#[test]
fn peer_record_requires_even_zero_counters() {
    let line = Counts::default().show();
    let parse = |text: &str| crate::common::counters(text, SCALARS, &[]).map(Reading);
    let zero = parse(&line).unwrap();
    assert!(parse(&line.replace(" bad=0", "")).is_err());
    assert!(parse(&format!("{line} bad=1")).is_err());
    let earlier = parse(&line.replace("bad=0", "bad=1")).unwrap();
    assert!(zero.since(&earlier, "bad").is_err());
    assert!(zero.since(&earlier, "dns_most").is_err());
}
