//! Both drivers over a stream whose every answer comes from the input: short
//! reads and writes, "not now", `Interrupted`. What they deliver must be what
//! the engine alone finds in the same bytes, and what they write must be the
//! same frames.

use std::{
    io::{self, Read, Write},
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};

use straumr_fuzz_engine::{Marks, Seed};
use straumr_ws::{
    Connection, Error, Message, WsError, blocking,
    frame::{FrameHeader, Opcode},
    tokio as ws,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Clone)]
struct Stream {
    /// One byte for each call, round and round.
    answers: Vec<u8>,
    next: usize,
    refused: [u8; 3],
    input: Vec<u8>,
    at: usize,
    output: Vec<u8>,
}

impl Stream {
    /// `call` is which of the stream's operations asks. Each refuses at most
    /// three times in a row, or nothing ever ends.
    fn answer(&mut self, call: usize, size: usize) -> io::Result<usize> {
        let byte = self.answers[self.next % self.answers.len()];
        self.next += 1;
        let kind = match byte {
            0..=39 => io::ErrorKind::WouldBlock,
            40..=59 => io::ErrorKind::Interrupted,
            60..=159 => {
                self.refused[call] = 0;
                return Ok(size.min(1 + usize::from(byte % 16)));
            }
            _ => {
                self.refused[call] = 0;
                return Ok(size);
            }
        };
        self.refused[call] = (self.refused[call] + 1) % 4;
        if self.refused[call] == 0 {
            return Ok(size);
        }
        Err(kind.into())
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.answer(0, buf.len().min(self.input.len() - self.at))?;
        buf[..n].copy_from_slice(&self.input[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

impl Write for Stream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = self.answer(1, bytes.len())?;
        self.output.extend_from_slice(&bytes[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.answer(2, 0).map(drop)
    }
}

fn poll<T>(cx: &Context<'_>, result: io::Result<T>) -> Poll<io::Result<T>> {
    match result {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
        result => Poll::Ready(result),
    }
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut piece = [0; 512];
        let size = buf.remaining().min(piece.len());
        let result = self.read(&mut piece[..size]);
        poll(cx, result.map(|n| buf.put_slice(&piece[..n])))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = self.write(bytes);
        poll(cx, result)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = self.flush();
        poll(cx, result)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = self.flush();
        poll(cx, result)
    }
}

/// What a connection ended with.
type End = Option<WsError>;
type Frames = Vec<(Opcode, Vec<u8>)>;

/// The engine alone: every message, the end, and what it wrote but for Pongs,
/// of which the drivers may drop all but the latest.
fn reference(input: &[u8]) -> (Vec<Message>, End, Frames) {
    let mut conn = Connection::server();
    conn.feed_all(input);
    conn.feed_eof();
    let mut messages = Vec::new();
    let end = loop {
        match conn.poll() {
            Ok(event) => match event.to_message() {
                Some(m) => messages.push(m),
                None => break None,
            },
            Err(e) => break Some(e),
        }
    };
    let output = conn.output().to_vec();
    (messages, end, frames(&output))
}

fn frames(mut bytes: &[u8]) -> Frames {
    let mut all = Vec::new();
    while !bytes.is_empty() {
        let (h, n) = FrameHeader::decode(bytes).unwrap().expect("whole frames");
        let end = n + usize::try_from(h.payload_len).expect("a payload in memory fits usize");
        if h.opcode != Opcode::Pong {
            all.push((h.opcode, bytes[n..end].to_vec()));
        }
        bytes = &bytes[end..];
    }
    all
}

fn stream(data: &[u8]) -> Option<Stream> {
    let (&count, rest) = data.split_first()?;
    let (answers, input) = rest.split_at_checked(usize::from(count % 32) + 1)?;
    Some(Stream {
        answers: answers.to_vec(),
        next: 0,
        refused: [0; 3],
        input: input.to_vec(),
        at: 0,
        output: Vec::new(),
    })
}

fn check(input: &[u8], messages: &[Message], end: End, output: &[u8], marks: &mut Marks) {
    let (want, want_end, want_frames) = reference(input);
    assert_eq!(messages, want);
    assert_eq!(end, want_end);
    assert_eq!(frames(output), want_frames);
    let content = |message: &Message| matches!(message, Message::Text(_) | Message::Binary(_));
    if messages.iter().any(content) {
        marks.reached("message");
    }
}

/// A message, with all the kinds of answers before it.
pub fn seeds() -> Vec<Seed> {
    let input = b"\x03\x10\x80\x30\xff\x81\x81\0\0\0\0a";
    vec![Seed::new("text", input, &["message"])]
}

pub fn blocking(data: &[u8], marks: &mut Marks) {
    let Some(stream) = stream(data) else { return };
    dialled(stream.clone());
    let input = stream.input.clone();
    let mut ws = blocking::WebSocket::from_upgraded(stream, &[], Connection::server());
    let mut messages = Vec::new();
    let mut end = None;
    for _ in 0..200_000 {
        match ws.read() {
            Ok(m) => messages.push(m),
            Err(e) if e.is_timeout() => {}
            Err(Error::Closed) => {
                drop(ws.flush());
                return check(&input, &messages, end, &ws.into_inner().output, marks);
            }
            Err(Error::Protocol(e)) => assert_eq!(end.replace(e), None),
            Err(e) => panic!("{e}"),
        }
    }
    panic!("no end");
}

pub fn async_driver(data: &[u8], marks: &mut Marks) {
    thread_local! {
        static RUNTIME: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
    }
    let Some(stream) = stream(data) else { return };
    let input = stream.input.clone();
    RUNTIME.with(|runtime| {
        let _guard = runtime.enter();
        let mut ws = ws::WebSocket::from_upgraded(stream, &[], Connection::server());
        let mut cx = Context::from_waker(Waker::noop());
        let mut messages = Vec::new();
        let mut end = None;
        for _ in 0..200_000 {
            let polled = pin!(ws.recv()).poll(&mut cx);
            match polled {
                Poll::Pending => {}
                Poll::Ready(Some(Ok(m))) => messages.push(m),
                Poll::Ready(Some(Err(Error::Protocol(e)))) => assert_eq!(end.replace(e), None),
                Poll::Ready(Some(Err(e))) => panic!("{e}"),
                Poll::Ready(None) => {
                    return check(&input, &messages, end, &ws.into_inner().output, marks);
                }
            }
        }
        panic!("no end");
    });
}

/// Route through the real dialer without DNS or a socket. For the driver
/// target the connector also takes the opening and supplies the fuzz stream.
struct Local {
    host: String,
    stream: Option<Stream>,
}

impl straumr_ws::Connector for Local {
    fn connect(&self, target: straumr_http::Target) -> straumr_http::Connect<'_> {
        assert!(target.origin.dial_host().eq_ignore_ascii_case(&self.host));
        let peer = Peer {
            request: Vec::new(),
            reply: io::Cursor::new(Vec::new()),
            stream: self.stream.clone(),
        };
        Box::pin(async move {
            Ok(straumr_http::Transport::origin(
                peer,
                target.preferred_protocol,
            ))
        })
    }
}

struct Peer {
    request: Vec<u8>,
    reply: io::Cursor<Vec<u8>>,
    stream: Option<Stream>,
}

impl futures_lite::AsyncRead for Peer {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if self.reply.position() < self.reply.get_ref().len() as u64 {
            return Poll::Ready(self.reply.read(buf));
        }
        match &mut self.stream {
            Some(stream) => poll(cx, stream.read(buf)),
            None => Poll::Ready(Ok(0)),
        }
    }
}

impl futures_lite::AsyncWrite for Peer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.reply.get_ref().is_empty() {
            self.request.extend_from_slice(bytes);
            if let Ok(Some(accepted)) = straumr_ws::accept(&self.request) {
                self.reply = io::Cursor::new(accepted.response);
            }
            return Poll::Ready(Ok(bytes.len()));
        }
        match &mut self.stream {
            Some(stream) => poll(cx, stream.write(bytes)),
            None => Poll::Ready(Ok(bytes.len())),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.stream {
            Some(stream) => poll(cx, stream.flush()),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn local(host: &str, stream: Option<Stream>) -> straumr_ws::Dialer {
    straumr_ws::Dialer::new()
        .with_entropy(straumr_ws::straumr_crypto::rng::entropy_source(|bytes| {
            bytes.fill(0);
            Ok(())
        }))
        .with_connector(std::sync::Arc::new(Local {
            host: host.to_owned(),
            stream,
        }))
}

pub fn route(url: &str) {
    // With `dial` enabled, parsing already builds the connector origin.
    // Even a name like `xn--a` must fail here, never first at dial time.
    let parsed = straumr_ws::WsUrl::parse(url).unwrap();
    let dialer = local(parsed.host(), None);
    let result = blocking::dial(url, &straumr_ws::ClientHandshake::template(), &dialer);
    if let Err(straumr_ws::DialError::Url(error)) = result {
        panic!("{url} parsed before: {error}");
    }
}

/// Only a name that the URL parser refuses, such as `xn--a`, or makes another
/// host of, may be refused for the connector.
pub fn refused(url: &str) {
    use straumr_http_core::Authority;
    let (_, rest) = url.split_once("://").unwrap();
    let authority = rest.split(['/', '?']).next().unwrap();
    let given = Authority::parse(authority).unwrap().endpoint().host;
    let Ok(parsed) = straumr_http::Url::parse(&format!("http://{authority}/")) else {
        return;
    };
    let host = Authority::parse(parsed.host_str().unwrap()).map(|a| a.endpoint().host);
    assert!(
        !host.is_some_and(|host| given.eq_ignore_ascii_case(&host)),
        "{url}"
    );
}

fn dialled(stream: Stream) {
    let (mut ws, _) = blocking::dial(
        "ws://peer.invalid/",
        &straumr_ws::ClientHandshake::template(),
        &local("peer.invalid", Some(stream)),
    )
    .unwrap();
    ws.get_mut()
        .set_read_timeout(Some(std::time::Duration::ZERO));
    ws.get_mut()
        .set_write_timeout(Some(std::time::Duration::ZERO));
    for _ in 0..128 {
        match ws.read() {
            Ok(_) => {}
            Err(e) if e.is_timeout() => {}
            Err(_) => break,
        }
    }
    let _outcome = ws.get_mut().shutdown();
}
