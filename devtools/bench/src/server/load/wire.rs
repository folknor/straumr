//! What the generator's two versions of HTTP share: a connection, its input, and
//! the bytes of a request.

use super::stats::{Count, Histogram};
use super::{Sends, Shape, Wants, h1::H1, h2::H2};
use crate::common::Failure;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::LazyLock;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, Instant};
use straumr_tls::TlsStream;
use straumr_tls::tls::{ClientTarget, Connection};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpSocket;
use tokio::sync::watch;

/// Content is made of it.
pub const FILL: u8 = b'x';
static BLOCK: [u8; 16 * 1024] = [FILL; 16 * 1024];
const BOUNDARY: &str = "straumr-bench-boundary";

/// Every read of every connection, to notice when nothing moves any more.
pub static MOVED: LazyLock<Count> = LazyLock::new(Count::default);

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<S: AsyncRead + AsyncWrite + Unpin + Send> Io for S {}

/// What one connection has had of its work.
#[derive(Default)]
pub struct Got {
    pub times: Histogram,
    /// When the last of its requests was over.
    pub done: Option<Instant>,
}

/// Input that was read and not used yet.
pub struct Input {
    buf: Vec<u8>,
    at: usize,
    end: usize,
}

impl Input {
    /// Room for two of the largest frames a server may send, and more.
    const ROOM: usize = 64 * 1024;
    pub fn new() -> Self {
        Self {
            buf: vec![0; Self::ROOM],
            at: 0,
            end: 0,
        }
    }
    /// In the place of one that is lent.
    pub fn none() -> Self {
        Self {
            buf: Vec::new(),
            at: 0,
            end: 0,
        }
    }
    pub fn rest(&self) -> &[u8] {
        self.buf.get(self.at..self.end).unwrap_or_default()
    }
    pub fn take(&mut self, n: usize) {
        self.at = (self.at + n).min(self.end);
    }
    /// Where the next read goes.
    pub fn room(&mut self) -> &mut [u8] {
        if self.at == self.end {
            (self.at, self.end) = (0, 0);
        } else if self.buf.len() - self.end < Self::ROOM / 2 {
            self.buf.copy_within(self.at..self.end, 0);
            (self.at, self.end) = (0, self.end - self.at);
        }
        self.buf.get_mut(self.end..).unwrap_or_default()
    }
    pub fn put(&mut self, n: usize) {
        MOVED.add();
        self.end = (self.end + n).min(self.buf.len());
    }
    /// Read once more. False at the end of the input.
    pub async fn more(&mut self, io: &mut dyn Io) -> std::io::Result<bool> {
        let n = io.read(self.room()).await?;
        self.put(n);
        Ok(n > 0)
    }
}

/// Checks the content of a reply as it comes.
#[derive(Clone)]
pub struct Expected {
    pub len: usize,
    pub sized: bool,
    /// The content, unless it is all fill.
    text: Option<String>,
}

impl Expected {
    fn new(shape: &Shape) -> Self {
        let text = match shape.wants {
            Wants::Fill => None,
            Wants::Count => Some(shape.sent.to_string()),
        };
        Self {
            len: text.as_ref().map_or(shape.wanted, String::len),
            sized: shape.wanted_sized,
            text,
        }
    }
    /// Whether these are the bytes at `at`.
    pub fn holds(&self, at: usize, bytes: &[u8]) -> bool {
        match &self.text {
            Some(text) => text.as_bytes().get(at..at + bytes.len()) == Some(bytes),
            None => {
                at + bytes.len() <= self.len
                    && bytes
                        .chunks(BLOCK.len())
                        .all(|part| BLOCK.get(..part.len()) == Some(part))
            }
        }
    }
}

/// A request, ready to send in either version.
pub struct Prepared {
    pub shape: Shape,
    pub tls: bool,
    /// All of it for HTTP/1.1.
    pub h1: Vec<u8>,
    /// The body alone, for HTTP/2.
    pub body: Vec<u8>,
    pub form: Option<String>,
    pub expected: Expected,
}

impl Prepared {
    pub fn new(shape: Shape, tls: bool) -> Self {
        let fill = vec![FILL; shape.sent];
        let (body, form) = match shape.sends {
            Sends::Nothing => (Vec::new(), None),
            Sends::Fill => (fill, None),
            Sends::Form => {
                let head = format!(
                    "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; \
                     filename=\"fill\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                );
                let tail = format!("\r\n--{BOUNDARY}--\r\n");
                let body = [head.as_bytes(), &fill, tail.as_bytes()].concat();
                let form = format!("multipart/form-data; boundary={BOUNDARY}");
                (body, Some(form))
            }
        };
        let method = if shape.sends == Sends::Nothing {
            "GET"
        } else {
            "POST"
        };
        let mut head = format!(
            "{method} {} HTTP/1.1\r\nHost: localhost\r\nAccept: */*\r\n",
            shape.path
        );
        if let Some(form) = &form {
            head.push_str(&format!("Content-Type: {form}\r\n"));
        }
        if shape.close {
            head.push_str("Connection: close\r\n");
        }
        let mut h1;
        if shape.sends == Sends::Nothing {
            h1 = (head + "\r\n").into_bytes();
        } else if shape.sized {
            h1 = format!("{head}Content-Length: {}\r\n\r\n", body.len()).into_bytes();
            h1.extend_from_slice(&body);
        } else {
            h1 = (head + "Transfer-Encoding: chunked\r\n\r\n").into_bytes();
            for chunk in body.chunks(BLOCK.len()) {
                h1.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
                h1.extend_from_slice(chunk);
                h1.extend_from_slice(b"\r\n");
            }
            h1.extend_from_slice(b"0\r\n\r\n");
        }
        Self {
            expected: Expected::new(&shape),
            shape,
            tls,
            h1,
            body,
            form,
        }
    }
}

/// Where to connect to, and how.
#[derive(Clone)]
pub struct Target {
    pub address: SocketAddr,
    pub h2: bool,
    /// Offers one protocol, that of the run.
    pub tls: Option<ClientTarget>,
}

/// How long the parts of a dial took.
pub struct Dialed {
    pub io: Box<dyn Io>,
    pub connect: Duration,
    pub handshake: Duration,
}

impl Target {
    /// `source` is an address of the loopback net, for a run that would use up the
    /// ports of one.
    pub async fn dial(&self, source: Option<Ipv4Addr>) -> Result<Dialed, Failure> {
        let start = Instant::now();
        let failed = |what: &'static str| move |e: std::io::Error| format!("{what}: {e}");
        let socket = TcpSocket::new_v4().map_err(failed("a socket"))?;
        if let Some(source) = source {
            socket
                .bind((source, 0).into())
                .map_err(failed("binding a source"))?;
        }
        let stream = socket
            .connect(self.address)
            .await
            .map_err(failed("connecting"))?;
        #[expect(clippy::disallowed_methods, reason = "a dead connection fails the run")]
        stream.set_nodelay(true).map_err(failed("TCP_NODELAY"))?;
        let connect = start.elapsed();
        let Some(config) = &self.tls else {
            return Ok(Dialed {
                io: Box::new(stream),
                connect,
                handshake: Duration::ZERO,
            });
        };
        let client = Connection::client(config).map_err(|e| format!("a TLS client: {e:?}"))?;
        let stream = TlsStream::new_async(stream, client)
            .await
            .map_err(straumr_tls::StreamError::into_io)
            .map_err(failed("the TLS handshake"))?;
        let agreed = stream.connection().alpn_selected();
        if agreed != Some(alpn(self.h2)) {
            return Err(format!("the server chose the protocol {agreed:?}"));
        }
        Ok(Dialed {
            io: Box::new(stream),
            connect,
            handshake: start.elapsed() - connect,
        })
    }
}

pub fn alpn(h2: bool) -> &'static [u8] {
    use straumr_http_core::HttpProtocol;
    if h2 {
        HttpProtocol::Http2.alpn()
    } else {
        HttpProtocol::Http1.alpn()
    }
}

/// A connection in the version of the run.
pub enum Conn {
    H1(Box<H1>),
    H2(Box<H2>),
}

impl Conn {
    pub fn new(io: Box<dyn Io>, h2: bool) -> Self {
        if h2 {
            Self::H2(Box::new(H2::new(io)))
        } else {
            Self::H1(Box::new(H1::new(io)))
        }
    }
    /// The server may be sent as many requests at once.
    pub async fn ready(&mut self, depth: usize) -> Result<(), Failure> {
        match self {
            Self::H1(_) => Ok(()),
            Self::H2(conn) => conn.ready(depth).await,
        }
    }
    /// Send `quota` requests, `depth` at a time, and check their replies.
    pub async fn run(
        &mut self,
        what: &Prepared,
        quota: u64,
        depth: usize,
        got: &mut Got,
    ) -> Result<(), Failure> {
        match self {
            Self::H1(conn) => conn.run(what, quota, depth, got).await,
            Self::H2(conn) => conn.run(what, quota, depth, got, None).await,
        }
    }
    /// Send `depth` uploads, but not the last byte of each before `release`.
    pub async fn hold(
        &mut self,
        what: &Prepared,
        depth: usize,
        progress: &Progress,
        release: watch::Receiver<bool>,
    ) -> Result<(), Failure> {
        let held = Held { progress, release };
        match self {
            Self::H1(conn) => conn.hold(what, held).await,
            Self::H2(conn) => {
                conn.forget_request();
                let quota = depth as u64;
                let mut got = Got::default();
                conn.run(what, quota, depth, &mut got, Some(held)).await
            }
        }
    }
    /// Wait for the server to close it. How it does that is not judged.
    pub async fn ended(&mut self) -> Result<(), Failure> {
        match self {
            Self::H1(conn) => conn.ended().await,
            Self::H2(conn) => conn.ended().await,
        }
    }
    /// Say goodbye, and wait for the server's.
    pub async fn close(&mut self) -> Result<(), Failure> {
        self.goodbye().await;
        self.ended().await
    }
    /// Say goodbye and go. The answer of a TLS server finds nobody.
    pub async fn leave(mut self) {
        self.goodbye().await;
    }
    async fn goodbye(&mut self) {
        let io = match self {
            Self::H1(conn) => conn.io(),
            Self::H2(conn) => conn.io(),
        };
        // The server may have been first.
        drop(io.shutdown().await);
    }
}

/// How far the uploads of `server-bodies` are, over all connections.
#[derive(Default)]
pub struct Progress {
    pub heads: Count,
    /// All but the last byte is out.
    pub complete: Count,
    /// Bodies' bytes that the connections have taken.
    pub sent: AtomicU64,
    /// Flow control credit the server has given beyond its first, HTTP/2 only: of
    /// the connections, and of the streams.
    pub credit: [AtomicU64; 2],
    pub answered: Count,
    pub refused: Count,
    /// The server has waited too long for the rest of it.
    pub late: Count,
}

impl Progress {
    /// Count what an upload has come to. False if it is none of the ends it may have.
    pub fn over(&self, status: u16) -> bool {
        match status {
            200 => self.answered.add(),
            503 => self.refused.add(),
            408 => self.late.add(),
            _ => return false,
        }
        true
    }
}

pub struct Held<'a> {
    pub progress: &'a Progress,
    pub release: watch::Receiver<bool>,
}
