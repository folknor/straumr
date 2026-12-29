//! `http-reply --driver blocking|tokio --reply KIND --depth N --requests N
//! [--bytes N] [--headers N] [--fields N]`: a
//! fixed number of requests to a web server over one loopback connection,
//! `--depth` of them at a time. The window opens once the connection is warm
//! and closes with the last byte of the last reply.
//!
//! The server and its client are one process, so the sidecar's figures are for
//! both. The client writes prepared bytes and checks every reply whole: status,
//! framing, the application's headers and content.
//!
//! * `buffered`: bytes that are part of the program, two unless `--bytes` says
//!   otherwise.
//! * `shared`: 64 KiB that the application holds for all replies, as `Bytes`
//!   around an `Arc<[u8]>`.
//! * `reader`: two bytes from a synchronous reader, with their length.
//! * `writer`: the same from a closure, without.
//! * `async`: the same from an asynchronous reader, with their length.
//! * `pieces`: 64 KiB from a reader that gives 64 bytes at a time, with their
//!   length. `chunked-pieces` is the same without.
//! * `async-pieces`, `async-chunked-pieces`: the same from a stream of pieces,
//!   which are all there.
//! * `flushes`: 64 KiB from a closure that flushes every 64 bytes.
//!
//! The Tokio server moves the synchronous sources to a worker, whose way of handing
//! over a body the pieces and flushes are about. It joins the pieces of a reader that
//! the connection has not taken yet, so how many chunks they make depends on
//! timing there, and `chunks_per_reply` reports it. Either server joins the pieces of a
//! stream that are there, into blocks of 16 KiB, or less if it is held up over one. That is
//! reported as well. Everything else has one chunk for each piece, which is checked.
//!
//! `--headers` puts so many fields of the application's on each reply, and
//! `--fields` so many more on each request, which the handler checks.

use crate::common::{Args, Failure, Markers, Outcome, Phases, Report};
use futures_lite::io::Cursor;
use std::io::{self, BufRead as _, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;
use straumr_server::web::{App, Reply, Request, blocking, runtime};
use straumr_server::{BLOCK, BodyLimit, Bytes, FinalStatus, Method, Response};

const MAX_DEPTH: u64 = 64;
const MAX_FIELDS: u64 = 64;
/// A batch is written before a reply is read, and a server that waits for a large
/// reply to be read reads no more requests. So a batch has to fit into what the
/// system holds for the connection. A request is no longer than 64 bytes for each
/// field and 64 more, which makes this 32 KiB.
const MAX_BATCH_FIELDS: u64 = 512;
const MAX_BYTES: u64 = 16 * 1024 * 1024;
const PIECE: usize = 64;
const LARGE: usize = 64 * 1024;
const REQUEST: &str = "GET / HTTP/1.1\r\nHost: localhost\r\nAccept: */*\r\n";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Buffered,
    Shared,
    Reader,
    Writer,
    Async,
    Pieces,
    ChunkedPieces,
    AsyncPieces,
    AsyncChunkedPieces,
    Flushes,
}

const KINDS: &[(&str, Kind)] = &[
    ("buffered", Kind::Buffered),
    ("shared", Kind::Shared),
    ("reader", Kind::Reader),
    ("writer", Kind::Writer),
    ("async", Kind::Async),
    ("pieces", Kind::Pieces),
    ("chunked-pieces", Kind::ChunkedPieces),
    ("async-pieces", Kind::AsyncPieces),
    ("async-chunked-pieces", Kind::AsyncChunkedPieces),
    ("flushes", Kind::Flushes),
];

/// Gives a [`PIECE`] for every read.
struct Pieces(&'static [u8]);
impl Read for Pieces {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.0.len().min(PIECE).min(buf.len());
        let (piece, rest) = self.0.split_at(n);
        self.0 = rest;
        buf.iter_mut().zip(piece).for_each(|(to, from)| *to = *from);
        Ok(n)
    }
}

type Fields = Vec<(String, String)>;

/// So many fields, called `x-bench-KIND-NN`.
fn fields(kind: &str, count: u64) -> Fields {
    let field = |i| {
        (
            format!("x-bench-{kind}-{i:02}"),
            format!("value-{i:02}-0123456789abcdef"),
        )
    };
    (0..count).map(field).collect()
}

impl Kind {
    fn natural_length(self) -> usize {
        match self {
            Self::Buffered | Self::Reader | Self::Writer | Self::Async => 2,
            Self::Shared
            | Self::Pieces
            | Self::ChunkedPieces
            | Self::AsyncPieces
            | Self::AsyncChunkedPieces
            | Self::Flushes => LARGE,
        }
    }
    fn chunked(self) -> bool {
        matches!(
            self,
            Self::Writer | Self::ChunkedPieces | Self::AsyncChunkedPieces | Self::Flushes
        )
    }
}

/// What the server answers with.
struct Work {
    kind: Kind,
    /// Each byte depends on its place, so that lost or repeated ones show.
    content: &'static [u8],
    shared: Bytes,
    /// The application's fields on a reply, and those a request has.
    headers: Fields,
    fields: Fields,
}

impl Work {
    /// The chunks of a body, unless that is a matter of timing.
    fn chunks(&self, tokio: bool) -> Option<u64> {
        let of = |piece| Some(self.content.len().div_ceil(piece) as u64);
        match self.kind {
            Kind::Writer => of(BLOCK),
            Kind::ChunkedPieces if tokio => None,
            Kind::AsyncChunkedPieces => None,
            Kind::ChunkedPieces | Kind::Flushes => of(PIECE),
            _ => Some(0),
        }
    }
    fn framing(&self) -> String {
        if self.kind.chunked() {
            "transfer-encoding: chunked".to_owned()
        } else {
            format!("content-length: {}", self.content.len())
        }
    }
    /// Whether the request has come with all of its fields and no others of ours.
    fn complete(&self, request: &Request) -> bool {
        if self.fields.is_empty() {
            return true;
        }
        let head = request.head.view();
        let ours = head
            .headers()
            .filter(|(name, _)| name.starts_with("x-bench-"));
        let sent = self.fields.iter();
        ours.eq(sent.map(|(name, value)| (name.as_str(), value.as_bytes())))
    }
    fn reply(&self, request: &Request) -> Reply {
        if !self.complete(request) {
            return Response::new(FinalStatus::BAD_REQUEST).into();
        }
        let ok = self
            .headers
            .iter()
            .fold(Response::new(FinalStatus::OK), |head, (name, value)| {
                head.header(name, value)
            });
        let content = self.content;
        let known = (!self.kind.chunked()).then_some(content.len() as u64);
        let pieces = || futures_lite::stream::iter(content.chunks(PIECE).map(io::Result::Ok));
        match self.kind {
            Kind::Buffered => ok.body(content).into(),
            Kind::Shared => ok.body(self.shared.clone()).into(),
            Kind::Reader => Reply::reader(ok, known, content),
            Kind::Writer => Reply::writer(ok, known, move |out| out.write_all(content)),
            Kind::Async => Reply::stream(ok, known, Cursor::new(content)),
            Kind::Pieces | Kind::ChunkedPieces => Reply::reader(ok, known, Pieces(content)),
            Kind::AsyncPieces | Kind::AsyncChunkedPieces => Reply::chunks(ok, known, pieces()),
            Kind::Flushes => Reply::writer(ok, known, move |out| {
                content.chunks(PIECE).try_for_each(|piece| {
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
    thread: JoinHandle<io::Result<straumr_server::DrainReport>>,
}

impl Running {
    fn start(tokio: bool, work: Arc<Work>) -> io::Result<Self> {
        let mut app = App::default();
        app.route(Method::GET, "/", BodyLimit(0), move |request| {
            let reply = work.reply(&request);
            async { reply }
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
                name.spawn(move || server.serve())?,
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
            .and_then(|report| match report.survivors {
                0 => Ok(()),
                n => Err(format!("{n} server connections survived shutdown")),
            })
    }
}

struct Client {
    peer: BufReader<TcpStream>,
    work: Arc<Work>,
    /// The one line about framing there may be, and the chunks expected.
    framing: String,
    each: Option<u64>,
    /// The lines of the application's fields, in order.
    headers: Vec<Vec<u8>>,
    /// One request, and as many as are sent at a time.
    request: usize,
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

    /// Reads the `n` bytes of content that begin at `at`.
    fn content(&mut self, at: usize, n: usize) -> Outcome {
        let expected = at
            .checked_add(n)
            .and_then(|end| self.work.content.get(at..end))
            .ok_or_else(|| format!("{n} bytes at {at} are too many"))?;
        let part = self.body.get_mut(..n).ok_or("no room")?;
        self.peer
            .read_exact(part)
            .map_err(|e| format!("reading a body: {e}"))?;
        if expected != part {
            return Err("a body has other content".to_owned());
        }
        Ok(())
    }

    fn reply(&mut self) -> Outcome {
        if self.line()? != b"HTTP/1.1 200 OK" {
            return Err("the server did not answer 200".to_owned());
        }
        let (mut framed, mut ours) = (0, 0);
        loop {
            self.line()?;
            if self.line == b"\r\n" {
                break;
            }
            if self.line.starts_with(b"x-bench-") {
                if self.headers.get(ours) != Some(&self.line) {
                    return Err("a reply has other headers".to_owned());
                }
                ours += 1;
                continue;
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
        if ours != self.headers.len() {
            return Err(format!("{ours} headers of the application's in a reply"));
        }
        let length = self.work.content.len();
        if !self.work.kind.chunked() {
            return self.content(0, length);
        }
        let (mut total, mut chunks) = (0, 0);
        loop {
            let size = std::str::from_utf8(self.line()?)
                .ok()
                .and_then(|size| usize::from_str_radix(size, 16).ok())
                .ok_or("a chunk has no size")?;
            self.content(total, size)?;
            if !self.line()?.is_empty() {
                return Err("a chunk does not end".to_owned());
            }
            if size == 0 {
                break;
            }
            chunks += 1;
            total += size;
        }
        if total != length {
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
            let bytes = usize::try_from(now).map_err(|e| e.to_string())? * self.request;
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

/// An optional count, `otherwise` if it is not given.
fn count(
    args: &mut Args,
    name: &str,
    otherwise: u64,
    allowed: std::ops::RangeInclusive<u64>,
) -> Result<u64, Failure> {
    let Some(value) = args.optional_u64(name)? else {
        return Ok(otherwise);
    };
    if allowed.contains(&value) {
        Ok(value)
    } else {
        Err(args.reject(format!("--{name} {value}: not in {allowed:?}")))
    }
}

pub fn run(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let driver = args.choice("driver", &["blocking", "tokio"])?;
    let tokio = driver == "tokio";
    let name = args.string("reply")?;
    let kind = KINDS
        .iter()
        .find_map(|(known, kind)| (*known == name).then_some(*kind))
        .ok_or_else(|| args.reject(format!("--reply {name:?}: no such kind")))?;
    let depth = args.u64("depth")?;
    if !(1..=MAX_DEPTH).contains(&depth) {
        return Err(args.reject(format!("--depth {depth}: 1 to {MAX_DEPTH}")));
    }
    let requests = args.u64("requests")?;
    if requests == 0 {
        return Err(args.reject("--requests must be positive"));
    }
    let bytes = count(args, "bytes", kind.natural_length() as u64, 1..=MAX_BYTES)?;
    let length = usize::try_from(bytes).map_err(|e| e.to_string())?;
    let header_count = count(args, "headers", 0, 0..=MAX_FIELDS)?;
    let field_count = count(args, "fields", 0, 0..=MAX_FIELDS)?;
    args.finish()?;
    crate::network::own(report)?;
    if depth * (field_count + 1) > MAX_BATCH_FIELDS {
        return Err(args.reject(format!(
            "--depth {depth} --fields {field_count}: the requests sent at a time are too long"
        )));
    }

    let mut phases = Phases::start(markers);
    // A period that is no power of two, unlike every block and piece.
    let content: Vec<u8> = (0..=250).cycle().take(length).collect();
    let work = Arc::new(Work {
        kind,
        shared: Bytes::from_owner(Arc::<[u8]>::from(content.as_slice())),
        content: Vec::leak(content),
        headers: fields("header", header_count),
        fields: fields("field", field_count),
    });
    let server = Running::start(tokio, Arc::clone(&work)).map_err(|e| format!("starting: {e}"))?;
    let peer = TcpStream::connect(server.address)
        .and_then(|peer| {
            #[expect(clippy::disallowed_methods, reason = "the server here keeps it open")]
            peer.set_nodelay(true)?;
            // Not for ever, should a reply not end.
            let limit = Some(Duration::from_secs(30));
            #[expect(clippy::disallowed_methods, reason = "the server here keeps it open")]
            peer.set_read_timeout(limit)?; // held-peer
            #[expect(clippy::disallowed_methods, reason = "the server here keeps it open")]
            peer.set_write_timeout(limit)?; // held-peer
            Ok(peer)
        })
        .map_err(|e| format!("connecting: {e}"))?;
    let line = |(name, value): &(String, String)| format!("{name}: {value}\r\n");
    let more: String = work.fields.iter().map(line).collect();
    let request = format!("{REQUEST}{more}\r\n");
    let batch = request.repeat(usize::try_from(depth).map_err(|e| e.to_string())?);
    let mut client = Client {
        peer: BufReader::with_capacity(LARGE, peer),
        framing: work.framing(),
        each: work.chunks(tokio),
        headers: work.headers.iter().map(|h| line(h).into_bytes()).collect(),
        request: request.len(),
        batch: batch.into_bytes(),
        line: Vec::new(),
        body: vec![0; length],
        chunks: 0,
        work,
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
    report.put("body_bytes", length);
    report.put("reply_headers", header_count);
    report.put("request_fields", field_count);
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
