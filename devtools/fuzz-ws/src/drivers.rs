//! Both drivers over a stream whose every answer comes from the input: short
//! reads and writes, "not now", `Interrupted`. What they deliver must be what
//! the engine alone finds in the same bytes, and what they write must be the
//! same frames.

use std::{
    io::{self, Read, Write},
    pin::{Pin, pin},
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Duration,
};

use futures_lite::{AsyncRead, AsyncWrite};
use straumr_fuzz_engine::{
    Marks, Seed, Target,
    wire::{End as Over, Wire},
};
use straumr_ws::{
    Clock, Connection, ConnectionOptions, Error, Keepalive, Message, WsError, blocking,
    frame::{FrameHeader, Opcode},
    tokio as ws,
};

use crate::{
    frames,
    line::{Line, Virtual},
};

/// For the blocking driver, which hears of "not now" as an error and asks again.
struct Direct(Line);

impl Direct {
    fn now<T>(
        &mut self,
        poll: impl FnOnce(Pin<&mut Line>, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> io::Result<T> {
        match poll(
            Pin::new(&mut self.0),
            &mut Context::from_waker(Waker::noop()),
        ) {
            Poll::Ready(done) => done,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

impl Read for Direct {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.now(|line, cx| line.poll_read(cx, buf))
    }
}

impl Write for Direct {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.now(|line, cx| line.poll_write(cx, bytes))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.now(AsyncWrite::poll_flush)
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
        straumr_fuzz_engine::turn();
        match conn.poll() {
            Ok(event) => match event.to_message().unwrap() {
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
        straumr_fuzz_engine::turn();
        let (h, n) = FrameHeader::decode(bytes).unwrap().expect("whole frames");
        let end = n + usize::try_from(h.payload_len()).expect("a payload in memory fits usize");
        if h.opcode() != Opcode::Pong {
            all.push((h.opcode(), bytes[n..end].to_vec()));
        }
        bytes = &bytes[end..];
    }
    all
}

/// The answers of the stream, and what comes over it at once.
fn stream(data: &[u8]) -> Option<(Line, &[u8])> {
    let (&count, rest) = data.split_first()?;
    let (answers, input) = rest.split_at_checked(usize::from(count % 32) + 1)?;
    let mut wire = Wire::new(answers);
    wire.push(Duration::ZERO, input);
    wire.end(Duration::ZERO, Over::Eof);
    Some((
        Line::new(
            wire,
            Virtual::new(false, straumr_fuzz_engine::turn),
            Duration::ZERO,
        ),
        input,
    ))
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
fn seeds() -> Vec<Seed> {
    use straumr_fuzz_engine::wire::{Cue, code};
    const ANSWERS: &[u8] = &[
        code(16, Cue::Yielded),
        code(128, Cue::Take(1)),
        code(48, Cue::Interrupted),
        code(255, Cue::Take(usize::MAX)),
    ];
    let input = [
        &[u8::try_from(ANSWERS.len() - 1).unwrap()][..],
        ANSWERS,
        b"\x81\x81\0\0\0\0a",
    ]
    .concat();
    vec![Seed::new("text", input, &["message"])]
}

fn blocking(data: &[u8], marks: &mut Marks) {
    let Some((line, input)) = stream(data) else {
        return;
    };
    dialled(stream(data).unwrap().0);
    let direct = Direct(line.clone());
    let mut ws =
        blocking::WebSocket::from_upgraded(blocking::Untimed(direct), &[], Connection::server());
    let mut messages = Vec::new();
    let mut end = None;
    loop {
        straumr_fuzz_engine::turn();
        match ws.read() {
            Ok(m) => messages.push(m),
            Err(e) if e.is_timeout() => {}
            Err(Error::Closed) => {
                drop(ws.flush());
                return check(input, &messages, end, &line.output(), marks);
            }
            Err(Error::Protocol(e)) => assert_eq!(end.replace(e), None),
            Err(e) => panic!("{e}"),
        }
    }
}

// Poll again even after Pending. This compares delivered messages under
// repeated polls. The turn limit detects a stall here. The split asynchronous
// loss check drives woken tasks and checks the wake on loss.
fn async_driver(data: &[u8], marks: &mut Marks) {
    thread_local! {
        static RUNTIME: tokio::runtime::Runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
    }
    let Some((line, input)) = stream(data) else {
        return;
    };
    RUNTIME.with(|runtime| {
        let _guard = runtime.enter();
        let mut ws = ws::WebSocket::from_upgraded(line.clone(), &[], Connection::server()).unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        let mut messages = Vec::new();
        let mut end = None;
        loop {
            straumr_fuzz_engine::turn();
            let polled = pin!(ws.recv()).poll(&mut cx);
            match polled {
                Poll::Pending => {}
                Poll::Ready(Some(Ok(m))) => messages.push(m),
                Poll::Ready(Some(Err(Error::Protocol(e)))) => assert_eq!(end.replace(e), None),
                Poll::Ready(Some(Err(e))) => panic!("{e}"),
                Poll::Ready(None) => {
                    return check(input, &messages, end, &line.output(), marks);
                }
            }
        }
    });
}

/// Route through the real dialer without DNS or a socket.
struct Local {
    host: String,
    line: Option<Line>,
    /// The connector takes the opening, and only what comes behind goes over the line.
    opens: bool,
}

impl straumr_dial::Connector for Local {
    fn connect(&self, target: straumr_dial::Target) -> straumr_dial::Connect<'_> {
        assert!(target.origin.dial_host().eq_ignore_ascii_case(&self.host));
        let line = self.line.clone();
        Box::pin(async move {
            let protocol = target.preferred_protocol;
            Ok(match line {
                Some(line) if !self.opens => straumr_dial::Transport::origin(line, protocol),
                line => straumr_dial::Transport::origin(
                    Peer {
                        request: Vec::new(),
                        reply: io::Cursor::new(Vec::new()),
                        line,
                    },
                    protocol,
                ),
            })
        })
    }
}

struct Peer {
    request: Vec<u8>,
    reply: io::Cursor<Vec<u8>>,
    line: Option<Line>,
}

impl Peer {
    /// The line, once the opening is through.
    fn line(&mut self) -> Option<Pin<&mut Line>> {
        let reply = self.reply.get_ref();
        let through = !reply.is_empty() && self.reply.position() == reply.len() as u64;
        self.line.as_mut().filter(|_| through).map(Pin::new)
    }
}

impl AsyncRead for Peer {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        match self.line() {
            Some(line) => line.poll_read(cx, buf),
            None => Poll::Ready(self.reply.read(buf)),
        }
    }
}

impl AsyncWrite for Peer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(line) = self.line() {
            return line.poll_write(cx, bytes);
        }
        self.request.extend_from_slice(bytes);
        if let Ok(straumr_ws::Fed::Done(request)) =
            straumr_ws::ServerOpening::new().feed(&self.request)
            && let Ok(accepted) = request.accept(&straumr_ws::AcceptPolicy::new())
        {
            self.reply = io::Cursor::new(accepted.response);
        }
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.line()
            .map_or(Poll::Ready(Ok(())), |line| line.poll_flush(cx))
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.line()
            .map_or(Poll::Ready(Ok(())), |line| line.poll_close(cx))
    }
}

fn local(host: &str, line: Option<Line>, opens: bool) -> straumr_ws::Dialer {
    straumr_ws::Dialer::new()
        .with_entropy(straumr_ws::entropy::entropy_source(|bytes| {
            bytes.fill(0);
            Ok(())
        }))
        .with_connector(Arc::new(Local {
            host: host.to_owned(),
            line,
            opens,
        }))
}

/// To [`URL`], with a nonce and masks of zeros.
pub fn dialer(line: Line, opens: bool, clock: Arc<dyn Clock>) -> straumr_ws::Dialer {
    local("peer.invalid", Some(line), opens).with_clock(straumr_base::Shared::new(clock))
}

pub const URL: &str = "ws://peer.invalid/";

/// A connection of the blocking dialer. The first call of `line` comes behind the opening.
pub fn open(
    line: Line,
    clock: Arc<dyn Clock>,
    keepalive: Keepalive,
) -> blocking::WebSocket<blocking::Blocking<blocking::Dialled>> {
    let handshake = straumr_ws::ClientHandshake::template()
        .with_connection(ConnectionOptions::new().with_keepalive(keepalive));
    let opened = blocking::dial(URL, &handshake, &dialer(line, true, clock));
    opened.unwrap().0
}

pub fn route(url: &str, host: &str) -> Result<(), straumr_ws::UrlError> {
    // That of the system keeps its timers on a thread, and a target has only its own.
    let dialer = local(host, None, true).with_clock(straumr_base::Shared::new(Virtual::new(
        true,
        straumr_fuzz_engine::turn,
    )));
    match blocking::dial(url, &straumr_ws::ClientHandshake::template(), &dialer) {
        Err(e) => match e.reason {
            straumr_ws::DialError::Url(error) => Err(error),
            _ => Ok(()),
        },
        Ok(_) => Ok(()),
    }
}

/// Only a name that the URL parser refuses, such as `xn--a`, or makes another host of, may be
/// refused for the connector.
pub fn refused(url: &str) {
    use straumr_http_core::Authority;
    let (_, rest) = url.split_once("://").unwrap();
    let authority = rest.split(['/', '?']).next().unwrap();
    let given = Authority::parse(authority).unwrap().endpoint().host;
    let Ok(parsed) = straumr_dial::Url::parse(&format!("http://{authority}/")) else {
        return;
    };
    let host = Authority::parse(parsed.host_str().unwrap()).map(|a| a.endpoint().host);
    assert!(
        !host.is_some_and(|host| given.eq_ignore_ascii_case(&host)),
        "{url}"
    );
}

fn dialled(line: Line) {
    let clock = Virtual::new(false, straumr_fuzz_engine::turn);
    let mut ws = open(line, clock, Keepalive::new());
    ws.get_mut()
        .set_read_timeout(straumr_base::time::Timeout::After(Duration::ZERO));
    ws.get_mut()
        .set_write_timeout(straumr_base::time::Timeout::After(Duration::ZERO));
    for _ in 0..128 {
        match ws.read() {
            Ok(_) => {}
            Err(e) if e.is_timeout() => {}
            Err(_) => break,
        }
    }
    let _outcome = ws
        .get_mut()
        .shutdown(straumr_host::stream::Confirmation::Wait);
}

pub const TARGETS: &[Target] = &[
    Target {
        name: "blocking_driver",
        run: blocking,
        words: frames::WORDS,
        seeds,
        mutate: None,
    },
    Target {
        name: "async_driver",
        run: async_driver,
        words: frames::WORDS,
        seeds,
        mutate: None,
    },
];
