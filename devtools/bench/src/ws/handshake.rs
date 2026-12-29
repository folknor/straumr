//! `ws-handshake`: a fixed number of opening handshakes, one after another over
//! one stream. A `WebSocket` gives its stream back, so no handshake needs a
//! connection of its own: neither the ports of the machine nor its way to
//! connect, accept and close are in the figure.
//!
//! * A measured server reads a request as a browser sends it, with the headers
//!   it always has, decides by its policy and answers. `--entries` is the length
//!   of the lists of the policy: that many hosts, origins and subprotocols, of
//!   which the last one matches. With none the policy is the default, and the
//!   request is the same.
//! * A measured client makes a handshake with a fresh nonce, an origin, a
//!   header and its subprotocols, writes it and verifies the answer.
//!
//! `--offers` is the number of subprotocols that the client offers, of which the
//! last one is known to the server.
//!
//! Over `--transport tcp` the other end is a process with a request or an answer
//! made in advance, except for the key of the answer. In memory a measured
//! client takes its nonce from a constant instead of the system, so that the
//! answer can be made in advance as a whole. Its masking keys still come from
//! the system, as they do for every client that opens a connection.
//!
//! The blocking server takes nothing but a socket, or TLS over one, so there is no
//! `--transport memory` for it. Tokio's runs the same opening in memory.

use super::peer::{self, Peer};
use super::shape::Side;
use crate::common::{Args, Failure, Markers, Outcome, Phases, Report};
use std::io::{self, ErrorKind, Read, Write};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use straumr_crypto::rng::entropy_source;
use straumr_ws::blocking::TimedSocket;
use straumr_ws::{
    AcceptPolicy, ClientHandshake, Deadline, OriginPolicy, accept_key, blocking, tokio as ws,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const HOST: &str = "chat.example.com";
const ORIGIN: &str = "https://chat.example.com";
const PATH: &str = "/api/v1/stream?room=4711";
/// The subprotocol that both ends know.
const KNOWN: &str = "chat.v2";
/// The key of RFC 6455 section 1.3 and what it is answered with.
const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

const MAX_ENTRIES: u64 = 1024;
/// The most a client may offer.
const MAX_OFFERS: u64 = 64;

#[derive(Clone, Copy)]
struct Plan {
    side: Side,
    entries: u64,
    offers: u64,
    handshakes: u64,
}

impl Plan {
    fn parse(args: &mut Args) -> Result<Self, Failure> {
        let plan = Self {
            side: Side::parse(args)?,
            entries: args.u64("entries")?,
            offers: args.u64("offers")?,
            handshakes: args.u64("handshakes")?,
        };
        if plan.entries > MAX_ENTRIES || plan.offers > MAX_OFFERS {
            return Err(args.reject(format!(
                "at most {MAX_ENTRIES} --entries and {MAX_OFFERS} --offers"
            )));
        }
        if plan.side == Side::Client && plan.entries > 0 {
            return Err(args.reject("--entries is for a server: a client has no such lists"));
        }
        crate::common::sample_budget::<Duration>(args, plan.handshakes, 1)?;
        if plan.handshakes == 0 {
            return Err(args.reject("--handshakes must be positive"));
        }
        Ok(plan)
    }

    fn args(self) -> Vec<String> {
        let mut args = vec!["--side".to_owned(), self.side.name().to_owned()];
        for (name, value) in [
            ("--entries", self.entries),
            ("--offers", self.offers),
            ("--handshakes", self.handshakes),
        ] {
            args.extend([name.to_owned(), value.to_string()]);
        }
        args
    }

    fn warmup(self) -> u64 {
        (self.handshakes / 20).clamp(1, 1000)
    }

    /// The subprotocol that has to come out of it.
    fn selected(self) -> Option<&'static str> {
        let known = self.side == Side::Client || self.entries > 0;
        (known && self.offers > 0).then_some(KNOWN)
    }

    fn offered(self) -> Vec<String> {
        list(self.offers, "offer-", "", KNOWN)
    }

    fn policy(self) -> Result<AcceptPolicy, Failure> {
        if self.entries == 0 {
            return Ok(AcceptPolicy::new());
        }
        let hosts = list(self.entries, "host-", ".example.net", HOST);
        let origins = list(self.entries, "https://host-", ".example.net", ORIGIN);
        let protocols = list(self.entries, "protocol-", "", KNOWN);
        let origins = OriginPolicy::allow(&strs(&origins)).map_err(|e| e.to_string())?;
        AcceptPolicy::new()
            .with_origins(origins)
            .with_hosts(&strs(&hosts))
            .and_then(|policy| policy.with_protocols(&strs(&protocols)))
            .map_err(|e| e.to_string())
    }

    /// What a browser sends.
    fn request(self) -> Vec<u8> {
        let mut request = format!(
            "GET {PATH} HTTP/1.1\r\nHost: {HOST}\r\nConnection: Upgrade\r\nPragma: no-cache\r\n\
             Cache-Control: no-cache\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) \
             AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36\r\n\
             Upgrade: websocket\r\nOrigin: {ORIGIN}\r\nSec-WebSocket-Version: 13\r\n\
             Accept-Encoding: gzip, deflate, br, zstd\r\nAccept-Language: nb-NO,nb;q=0.9,en;q=0.8\r\n\
             Cookie: session=0123456789abcdef0123456789abcdef; theme=dark\r\n\
             Sec-WebSocket-Key: {KEY}\r\n\
             Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n"
        );
        if self.offers > 0 {
            request += &format!("Sec-WebSocket-Protocol: {}\r\n", self.offered().join(", "));
        }
        request += "\r\n";
        request.into_bytes()
    }

    /// The answer to the client whose key is answered with `accept`.
    fn response(self, accept: &str) -> Vec<u8> {
        let mut response = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n"
        );
        if let Some(protocol) = self.selected() {
            response += &format!("Sec-WebSocket-Protocol: {protocol}\r\n");
        }
        response += "\r\n";
        response.into_bytes()
    }

    /// Checks what the measured side wrote: the answer to [`request`](Self::request),
    /// or a request that offers what it should. Gives the key of a request.
    fn check(self, head: &[u8]) -> Result<String, Failure> {
        let head = std::str::from_utf8(head).map_err(|e| e.to_string())?;
        let field = |wanted: &str| {
            head.lines()
                .filter_map(|line| line.split_once(": "))
                .find(|(name, _)| name.eq_ignore_ascii_case(wanted))
                .map(|(_, value)| value.to_owned())
        };
        let protocols = field("sec-websocket-protocol");
        let (begins, wanted) = if self.side == Side::Server {
            let accept = field("sec-websocket-accept");
            if accept.as_deref() != Some(ACCEPT) {
                return Err(format!("the server answered the key with {accept:?}"));
            }
            ("HTTP/1.1 101 ", self.selected().map(str::to_owned))
        } else {
            let offered = (self.offers > 0).then(|| self.offered().join(", "));
            ("GET ", offered)
        };
        if !head.starts_with(begins) || protocols != wanted {
            return Err(format!("the measured side wrote {head:?}"));
        }
        Ok(field("sec-websocket-key").unwrap_or_default())
    }

    fn client(offers: &[&str], nonce: Nonce) -> Result<straumr_ws::ClientOptions, Failure> {
        let handshake = match nonce {
            Nonce::System => ClientHandshake::template(),
            Nonce::Fixed => ClientHandshake::template().with_entropy(entropy_source(|bytes| {
                bytes.fill(7);
                Ok(())
            })),
        };
        handshake
            .with_origin(ORIGIN)
            .and_then(|handshake| handshake.with_protocols(offers))
            .and_then(|handshake| {
                handshake.with_header("authorization", b"Bearer 0123456789abcdef")
            })
            .map_err(|e| e.to_string())
    }
}

#[derive(Clone, Copy)]
enum Nonce {
    System,
    Fixed,
}

/// `count` names, the last of which is `known`.
fn list(count: u64, before: &str, after: &str, known: &str) -> Vec<String> {
    let mut names: Vec<_> = (1..count).map(|i| format!("{before}{i}{after}")).collect();
    if count > 0 {
        names.push(known.to_owned());
    }
    names
}

fn strs(names: &[String]) -> Vec<&str> {
    names.iter().map(String::as_str).collect()
}

const END: &[u8] = b"\r\n\r\n";

/// The other end in memory: gives its head for each complete one it gets.
struct Memory {
    plan: Plan,
    input: Vec<u8>,
    /// Where the next read begins. At the end nothing is there.
    at: usize,
    got: Vec<u8>,
    /// The first head from the measured side. The others have to be the same.
    first: Vec<u8>,
}

impl Memory {
    fn new(plan: Plan) -> Result<Self, Failure> {
        let (input, at) = if plan.side == Side::Server {
            (plan.request(), 0)
        } else {
            let handshake = ClientHandshake::with_nonce([7; 16]);
            let key = handshake.key();
            let input = plan.response(accept_key(key.as_bytes()).as_str());
            let at = input.len();
            (input, at)
        };
        Ok(Self {
            plan,
            input,
            at,
            got: Vec::new(),
            first: Vec::new(),
        })
    }

    fn give(&mut self, room: usize) -> Option<&[u8]> {
        let from = self.at;
        let n = room.min(self.input.len() - from);
        self.at += n;
        self.input
            .get(from..from + n)
            .filter(|given| !given.is_empty())
    }

    fn accept(&mut self, data: &[u8]) -> io::Result<usize> {
        self.got.extend_from_slice(data);
        if self.got.ends_with(END) {
            if self.first.is_empty() {
                self.plan.check(&self.got).map_err(io::Error::other)?;
                self.first = self.got.clone();
            } else if self.first != self.got {
                return Err(io::Error::other("a head differs from the first"));
            }
            self.got.clear();
            self.at = 0;
        }
        Ok(data.len())
    }
}

impl Read for Memory {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let given = self.give(buf.len()).ok_or(ErrorKind::WouldBlock)?;
        buf[..given.len()].copy_from_slice(given);
        Ok(given.len())
    }
}

impl Write for Memory {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.accept(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// One task alternates between both directions, so a read with nothing there
/// would wait for ever, and is an error here too.
impl AsyncRead for Memory {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let given = self.give(buf.remaining()).ok_or(ErrorKind::WouldBlock)?;
        buf.put_slice(given);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Memory {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(self.accept(data))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

pub fn run(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let plan = Plan::parse(args)?;
    let driver = args.choice("driver", &["blocking", "tokio"])?;
    let transport = args.choice("transport", &["tcp", "memory"])?;
    args.finish()?;
    if transport == "tcp" {
        crate::network::own(report)?;
    }

    if plan.side == Side::Server && driver == "blocking" && transport == "memory" {
        return Err(
            args.reject("the blocking server accepts on a socket only: use --transport tcp")
        );
    }

    let mut phases = Phases::start(markers);
    let work = Work {
        plan,
        policy: plan.policy()?,
        nonce: if transport == "tcp" {
            Nonce::System
        } else {
            Nonce::Fixed
        },
    };
    let peer = if transport == "tcp" {
        Some(Peer::start("ws-opening-peer", &plan.args())?)
    } else {
        None
    };
    let took = if driver == "blocking" {
        if let Some(peer) = &peer {
            let socket = peer::timed(peer.dial()?).map_err(|e| e.to_string())?;
            if plan.side == Side::Server {
                work.blocking(socket, &mut phases, Work::accept)?
            } else {
                work.blocking(socket, &mut phases, Work::connect)?
            }
        } else {
            work.blocking(Memory::new(plan)?, &mut phases, Work::connect_over)?
        }
    } else {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        runtime.block_on(async {
            if let Some(peer) = &peer {
                let socket = peer.dial()?;
                socket.set_nonblocking(true).map_err(|e| e.to_string())?;
                let socket = tokio::net::TcpStream::from_std(socket).map_err(|e| e.to_string())?;
                work.tokio(socket, &mut phases).await
            } else {
                work.tokio(Memory::new(plan)?, &mut phases).await
            }
        })?
    };
    if let Some(peer) = peer {
        peer.finish(report)?;
    }
    phases.finish(report);
    report.put("driver", driver);
    report.put("transport", transport);
    report.put("side", plan.side.name());
    report.put("entries", plan.entries);
    report.put("offers", plan.offers);
    report.put("handshakes", plan.handshakes);
    report.put("warmup_handshakes", plan.warmup());
    report.put("selected", plan.selected().unwrap_or("none"));
    let seconds = took.as_secs_f64();
    let count = plan.handshakes as f64;
    report.put("us_per_handshake", format!("{:.3}", seconds * 1e6 / count));
    report.put("handshakes_per_s", format!("{:.0}", count / seconds));
    Ok(())
}

/// What a measured side needs for each handshake.
struct Work {
    plan: Plan,
    policy: AcceptPolicy,
    nonce: Nonce,
}

impl Work {
    fn accept<S: blocking::Punctual>(
        &self,
        stream: S,
        _: &[&str],
    ) -> Result<blocking::WebSocket<S>, Failure> {
        let (ws, request) = blocking::accept_with(stream, &self.policy)
            .map_err(|e| format!("accepting a WebSocket: {}", straumr_proxy::WithCauses(&e)))?;
        self.asked(request.target())?;
        Ok(ws)
    }

    fn connect<S: blocking::Punctual>(
        &self,
        stream: S,
        offers: &[&str],
    ) -> Result<blocking::WebSocket<S>, Failure> {
        let handshake = Plan::client(offers, self.nonce)?;
        let (ws, protocol) = blocking::connect_with(stream, HOST, PATH, &handshake)
            .map_err(|e| format!("opening a WebSocket: {}", straumr_proxy::WithCauses(&e)))?;
        self.selected(protocol.as_deref())?;
        Ok(ws)
    }

    /// The same for the memory, which nothing can hold to its time, and nothing has to.
    fn connect_over<S: Read + Write>(
        &self,
        stream: S,
        offers: &[&str],
    ) -> Result<blocking::WebSocket<S>, Failure> {
        let handshake = Plan::client(offers, self.nonce)?;
        let deadline = Deadline::after(Instant::now(), straumr_ws::OPENING_TIMEOUT);
        let (ws, protocol) = blocking::connect_over(stream, HOST, PATH, &handshake, deadline)
            .map_err(|e| e.to_string())?;
        self.selected(protocol.as_deref())?;
        Ok(ws)
    }

    fn blocking<S: Read + Write>(
        &self,
        mut stream: S,
        phases: &mut Phases<'_>,
        open: impl Fn(&Self, S, &[&str]) -> Result<blocking::WebSocket<S>, Failure>,
    ) -> Result<Duration, Failure> {
        let warmup = self.plan.warmup();
        let offers = self.plan.offered();
        let offers = strs(&offers);
        for i in 0..warmup + self.plan.handshakes {
            if i == warmup {
                phases.open_window();
            }
            stream = open(self, stream, &offers)?.into_inner();
        }
        Ok(phases.close_window())
    }

    async fn tokio<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut stream: S,
        phases: &mut Phases<'_>,
    ) -> Result<Duration, Failure> {
        let warmup = self.plan.warmup();
        let offers = self.plan.offered();
        let offers = strs(&offers);
        for i in 0..warmup + self.plan.handshakes {
            if i == warmup {
                phases.open_window();
            }
            let ws = if self.plan.side == Side::Server {
                let (ws, request) = ws::accept_with(stream, &self.policy).await.map_err(|e| {
                    format!("accepting a WebSocket: {}", straumr_proxy::WithCauses(&e))
                })?;
                self.asked(request.target())?;
                ws
            } else {
                let handshake = Plan::client(&offers, self.nonce)?;
                let (ws, protocol) = ws::connect_with(stream, HOST, PATH, &handshake)
                    .await
                    .map_err(|e| {
                        format!("opening a WebSocket: {}", straumr_proxy::WithCauses(&e))
                    })?;
                self.selected(protocol.as_deref())?;
                ws
            };
            stream = ws.into_inner();
        }
        Ok(phases.close_window())
    }

    fn asked(&self, target: &str) -> Outcome {
        if target == PATH {
            Ok(())
        } else {
            Err(format!("the request was for {target:?}"))
        }
    }

    fn selected(&self, protocol: Option<&str>) -> Outcome {
        if protocol == self.plan.selected() {
            Ok(())
        } else {
            Err(format!("the subprotocol is {protocol:?}"))
        }
    }
}

/// `ws-opening-peer`: the other end over TCP.
pub fn peer(args: &mut Args) -> Outcome {
    let plan = Plan::parse(args)?;
    args.finish()?;
    let mut socket = peer::accept_one().map_err(|e| format!("the peer: {e}"))?;
    let request = plan.request();
    let total = plan.warmup() + plan.handshakes;
    let mut times = Vec::new();
    let mut head = Vec::new();
    for i in 0..total {
        let start = Instant::now();
        if plan.side == Side::Server {
            send(&mut socket, &request)?;
            read_head(&mut socket, &mut head)?;
            if i >= plan.warmup() {
                times.push(start.elapsed());
            }
            plan.check(&head)?;
        } else {
            read_head(&mut socket, &mut head)?;
            let key = plan.check(&head)?;
            send(
                &mut socket,
                &plan.response(accept_key(key.as_bytes()).as_str()),
            )?;
        }
    }
    // A client writes first, so the time that it takes is not to be seen here.
    peer::percentiles("round", &mut times);
    println!("peer_checked={total}");
    Ok(())
}

fn send(socket: &mut TimedSocket, bytes: &[u8]) -> Outcome {
    socket
        .write_all(bytes)
        .map_err(|e| format!("the peer writes: {e}"))
}

/// Reads one head. Nothing follows it before it is answered.
fn read_head(socket: &mut TimedSocket, head: &mut Vec<u8>) -> Outcome {
    head.clear();
    let mut chunk = [0; 4096];
    while !head.ends_with(END) {
        match socket.read(&mut chunk) {
            Ok(0) => return Err("the measured side closed the connection".to_owned()),
            Ok(n) => head.extend_from_slice(&chunk[..n]),
            Err(e) => return Err(format!("the peer reads: {e}")),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_agree_on_the_subprotocol() {
        for (side, entries, offers, selected) in [
            (Side::Server, 0, 0, None),
            (Side::Server, 0, 3, None),
            (Side::Server, 5, 0, None),
            (Side::Server, 5, 3, Some(KNOWN)),
            (Side::Client, 0, 3, Some(KNOWN)),
            (Side::Client, 0, 0, None),
        ] {
            let plan = Plan {
                side,
                entries,
                offers,
                handshakes: 1,
            };
            assert_eq!(plan.selected(), selected);
            let work = Work {
                plan,
                policy: plan.policy().unwrap(),
                nonce: Nonce::Fixed,
            };
            // The memory checks each head, and the work what comes of it.
            let markers = Markers::open();
            let mut phases = Phases::start(&markers);
            let memory = Memory::new(plan).unwrap();
            if side == Side::Client {
                work.blocking(memory, &mut phases, Work::connect_over)
                    .unwrap();
            } else {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_time()
                    .build()
                    .unwrap();
                runtime.block_on(work.tokio(memory, &mut phases)).unwrap();
            }
        }
    }
}

#[test]
fn excessive_lists_are_usage() {
    for (entries, offers) in [(MAX_ENTRIES + 1, 0), (0, MAX_OFFERS + 1)] {
        let mut args = Args::parse(&[
            "--side".into(),
            "server".into(),
            "--entries".into(),
            entries.to_string().into(),
            "--offers".into(),
            offers.to_string().into(),
            "--handshakes".into(),
            "1".into(),
        ])
        .unwrap();
        assert!(Plan::parse(&mut args).is_err());
        assert_eq!(args.failure_code(), 2.into());
    }
}
