//! `http-reply --driver blocking|tokio --reply KIND --depth N --requests N`: a
//! fixed number of requests to a web server over one loopback connection,
//! `--depth` of them at a time. The window opens once the connection is warm
//! and closes with the last byte of the last reply.
//!
//! The server and its client are one process, so the sidecar's figures are for
//! both. The client writes prepared bytes and checks every reply whole: status,
//! framing and content.
//!
//! * `buffered`: two bytes the handler has.
//! * `reader`: the same from a synchronous reader, with their length.
//! * `writer`: the same from a closure, without.
//! * `pieces`: 64 KiB from a reader that gives 64 bytes at a time, with their
//!   length. `chunked-pieces` is the same without.
//! * `flushes`: 64 KiB from a closure that flushes every 64 bytes.
//!
//! The Tokio server moves all but `buffered` to a worker, whose way of handing
//! over a body the last three are about. It joins the pieces of a reader that
//! the connection has not taken yet, so how many chunks they make depends on
//! timing there, and `chunks_per_reply` reports it. Everything else has one
//! chunk for each piece, which is checked.

use super::choice_or;
use crate::common::{Args, Failure, Markers, Outcome, Phases, Report};
use std::io::{self, BufRead as _, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread::JoinHandle;
use std::time::Duration;
use straumr_server::web::{App, Reply, blocking, runtime};
use straumr_server::{BodyLimit, FinalStatus, Method, Response};

/// Under a minute for the slowest kind. The two-byte ones want more.
const DEFAULT_REQUESTS: u64 = 20_000;
/// The most `--depth` takes. More could fill both directions, with the client
/// still writing.
const MAX_DEPTH: u64 = 64;
const PIECE: usize = 64;
const LARGE: usize = 64 * 1024;
const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\nAccept: */*\r\n\r\n";
/// Bodies are made of it.
static CONTENT: [u8; LARGE] = [b'x'; LARGE];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Buffered,
    Reader,
    Writer,
    Pieces,
    ChunkedPieces,
    Flushes,
}

const KINDS: &[(&str, Kind)] = &[
    ("buffered", Kind::Buffered),
    ("reader", Kind::Reader),
    ("writer", Kind::Writer),
    ("pieces", Kind::Pieces),
    ("chunked-pieces", Kind::ChunkedPieces),
    ("flushes", Kind::Flushes),
];

/// Gives a [`PIECE`] for every read, and this many bytes in all.
struct Pieces(usize);
impl Read for Pieces {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.0.min(PIECE).min(buf.len());
        self.0 -= n;
        buf.iter_mut().take(n).for_each(|byte| *byte = b'x');
        Ok(n)
    }
}

impl Kind {
    fn length(self) -> usize {
        match self {
            Self::Buffered | Self::Reader | Self::Writer => 2,
            Self::Pieces | Self::ChunkedPieces | Self::Flushes => LARGE,
        }
    }
    fn chunked(self) -> bool {
        matches!(self, Self::Writer | Self::ChunkedPieces | Self::Flushes)
    }
    /// The chunks of a body, unless that is a matter of timing.
    fn chunks(self, tokio: bool) -> Option<u64> {
        match self {
            Self::Writer => Some(1),
            Self::ChunkedPieces if tokio => None,
            Self::ChunkedPieces | Self::Flushes => Some((LARGE / PIECE) as u64),
            Self::Buffered | Self::Reader | Self::Pieces => Some(0),
        }
    }
    fn framing(self) -> String {
        if self.chunked() {
            "transfer-encoding: chunked".to_owned()
        } else {
            format!("content-length: {}", self.length())
        }
    }
    fn reply(self) -> Reply {
        let ok = Response::new(FinalStatus::OK);
        let known = (!self.chunked()).then_some(self.length() as u64);
        match self {
            Self::Buffered => ok.body(&b"xx"[..]).into(),
            Self::Reader => Reply::reader(ok, known, &b"xx"[..]),
            Self::Writer => Reply::writer(ok, known, |out| out.write_all(b"xx")),
            Self::Pieces | Self::ChunkedPieces => Reply::reader(ok, known, Pieces(LARGE)),
            Self::Flushes => Reply::writer(ok, known, |out| {
                CONTENT.chunks(PIECE).try_for_each(|piece| {
                    out.write_all(piece)?;
                    out.flush()
                })
            }),
        }
    }
}

/// A server on a thread of its own, and how to end it.
struct Running {
    address: SocketAddr,
    stop: Box<dyn FnOnce()>,
    thread: JoinHandle<io::Result<()>>,
}

impl Running {
    fn start(tokio: bool, kind: Kind) -> io::Result<Self> {
        let mut app = App::default();
        app.route(Method::GET, "/", BodyLimit(0), move |_| async move {
            kind.reply()
        });
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let name = std::thread::Builder::new().name("reply-server".into());
        let (stop, thread): (Box<dyn FnOnce()>, _) = if tokio {
            listener.set_nonblocking(true)?;
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let serve = async move {
                let listener = tokio::net::TcpListener::from_std(listener)?;
                let stopped = async { drop(rx.await) };
                runtime::Server::new(app).tcp(listener, stopped).await
            };
            (
                Box::new(|| drop(tx)),
                name.spawn(move || runtime.block_on(serve))?,
            )
        } else {
            let server = blocking::Server::new(app).tcp(listener);
            let handle = server.shutdown_handle();
            (
                Box::new(move || handle.shutdown()),
                name.spawn(move || server.serve().map(drop))?,
            )
        };
        Ok(Self {
            address,
            stop,
            thread,
        })
    }

    fn finish(self) -> Outcome {
        (self.stop)();
        self.thread
            .join()
            .map_err(|_| "the server panicked".to_owned())?
            .map_err(|e| format!("the server: {e}"))
    }
}

struct Client {
    peer: BufReader<TcpStream>,
    kind: Kind,
    /// The one line about framing there may be, and the chunks expected.
    framing: String,
    each: Option<u64>,
    /// As many requests as are sent at a time.
    batch: Vec<u8>,
    line: Vec<u8>,
    body: Vec<u8>,
    chunks: u64,
}

impl Client {
    fn line(&mut self) -> Result<&[u8], Failure> {
        self.line.clear();
        self.peer
            .read_until(b'\n', &mut self.line)
            .map_err(|e| format!("reading a reply: {e}"))?;
        self.line
            .strip_suffix(b"\r\n")
            .ok_or_else(|| "a reply broke off".to_owned())
    }

    /// Reads `n` bytes of content.
    fn content(&mut self, n: usize) -> Outcome {
        let part = self
            .body
            .get_mut(..n)
            .ok_or_else(|| format!("{n} bytes are too many"))?;
        self.peer
            .read_exact(part)
            .map_err(|e| format!("reading a body: {e}"))?;
        if CONTENT.get(..n) != Some(&*part) {
            return Err("a body has other content".to_owned());
        }
        Ok(())
    }

    fn reply(&mut self) -> Outcome {
        if self.line()? != b"HTTP/1.1 200 OK" {
            return Err("the server did not answer 200".to_owned());
        }
        let mut framed = 0;
        loop {
            self.line()?;
            if self.line == b"\r\n" {
                break;
            }
            let expected = self.line.strip_suffix(b"\r\n") == Some(self.framing.as_bytes());
            let about = [&b"content-length:"[..], b"transfer-encoding:"]
                .iter()
                .any(|name| {
                    let start = self.line.get(..name.len());
                    start.is_some_and(|start| start.eq_ignore_ascii_case(name))
                });
            if about && !expected {
                return Err("a reply has other framing".to_owned());
            }
            framed += u32::from(expected);
        }
        if framed != 1 {
            return Err(format!("{framed} lines of framing in a reply"));
        }
        if !self.kind.chunked() {
            return self.content(self.kind.length());
        }
        let (mut total, mut chunks) = (0, 0);
        loop {
            let size = std::str::from_utf8(self.line()?)
                .ok()
                .and_then(|size| usize::from_str_radix(size, 16).ok())
                .ok_or("a chunk has no size")?;
            self.content(size)?;
            if !self.line()?.is_empty() {
                return Err("a chunk does not end".to_owned());
            }
            if size == 0 {
                break;
            }
            chunks += 1;
            total += size;
        }
        if total != self.kind.length() {
            return Err(format!("a body of {total} bytes"));
        }
        if self.each.is_some_and(|each| each != chunks) {
            return Err(format!("a body in {chunks} chunks"));
        }
        self.chunks += chunks;
        Ok(())
    }

    fn run(&mut self, requests: u64, depth: u64) -> Outcome {
        let mut left = requests;
        while left > 0 {
            let now = left.min(depth);
            let bytes = usize::try_from(now).map_err(|e| e.to_string())? * GET.len();
            self.peer
                .get_mut()
                .write_all(self.batch.get(..bytes).ok_or("a batch too large")?)
                .map_err(|e| format!("sending: {e}"))?;
            for _ in 0..now {
                self.reply()?;
            }
            left -= now;
        }
        Ok(())
    }
}

pub fn run(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let driver = choice_or(args, "driver", &["blocking", "tokio"], "blocking")?;
    let name = args
        .optional("reply")
        .unwrap_or_else(|| "buffered".to_owned());
    let kind = KINDS
        .iter()
        .find_map(|(known, kind)| (*known == name).then_some(*kind))
        .ok_or_else(|| format!("--reply {name:?}: no such kind"))?;
    let depth = args.u64_or("depth", 1)?;
    if !(1..=MAX_DEPTH).contains(&depth) {
        return Err(format!("--depth {depth}: 1 to {MAX_DEPTH}"));
    }
    let requests = args.u64_or("requests", DEFAULT_REQUESTS)?;
    if requests == 0 {
        return Err("--requests must be positive".to_owned());
    }

    let mut phases = Phases::start(markers);
    let server = Running::start(driver == "tokio", kind).map_err(|e| format!("starting: {e}"))?;
    let peer = TcpStream::connect(server.address)
        .and_then(|peer| {
            #[expect(clippy::disallowed_methods, reason = "the server here keeps it open")]
            peer.set_nodelay(true)?;
            // Not for ever, should a reply not end.
            #[expect(clippy::disallowed_methods, reason = "the server here keeps it open")]
            peer.set_read_timeout(Some(Duration::from_secs(30)))?; // held-peer
            Ok(peer)
        })
        .map_err(|e| format!("connecting: {e}"))?;
    let batch = GET.repeat(usize::try_from(depth).map_err(|e| e.to_string())?);
    let mut client = Client {
        peer: BufReader::with_capacity(LARGE, peer),
        kind,
        framing: kind.framing(),
        each: kind.chunks(driver == "tokio"),
        batch,
        line: Vec::new(),
        body: vec![0; LARGE],
        chunks: 0,
    };
    let warmup = (requests / 20).clamp(1, 1000);
    client.run(warmup, depth)?;
    client.chunks = 0;

    phases.open_window();
    client.run(requests, depth)?;
    let window = phases.close_window();

    let chunks = client.chunks;
    drop(client);
    server.finish()?;
    phases.finish(report);
    report.put("driver", driver);
    report.put("reply", name);
    report.put("depth", depth);
    report.put("requests", requests);
    report.put("warmup_requests", warmup);
    report.put("body_bytes", kind.length());
    if kind.chunked() {
        report.put(
            "chunks_per_reply",
            format!("{:.2}", chunks as f64 / requests as f64),
        );
    }
    report.put(
        "us_per_request",
        format!("{:.3}", window.as_secs_f64() * 1e6 / requests as f64),
    );
    Ok(())
}
