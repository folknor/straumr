//! The tokio driver: both roles over real and in-memory streams, the two
//! halves against each other, cancellation, the end of a connection, timers
//! on a paused clock, and peers that misbehave.

#![cfg(feature = "tokio")]

mod common;

use std::{
    future::{Future, poll_fn},
    io,
    panic::{AssertUnwindSafe, catch_unwind, panic_any},
    pin::{Pin, pin},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};

use common::{client_frame, close_payload, raw, server_frame};
use futures_util::{SinkExt, StreamExt, stream};
use straumr_time::{Clock, Sleep};
use straumr_ws::frame::ControlPayload;
use straumr_ws::{
    AcceptPolicy, ClientHandshake, CloseCode, Connection, Error, Keepalive, Limits, Message,
    OwnedCloseFrame, PreparedMessage, RequestRefusal, WsError,
    tokio::{self as ws, RecvHalf, SendHalf, WebSocket},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex},
    net::{TcpListener, TcpStream},
    time::{Instant, sleep, timeout},
};

fn server(stream: DuplexStream) -> WebSocket<DuplexStream> {
    WebSocket::from_upgraded(stream, &[], Connection::server())
}

fn client(stream: DuplexStream) -> WebSocket<DuplexStream> {
    WebSocket::from_upgraded(stream, &[], Connection::try_client().unwrap())
}

fn normal() -> Message {
    Message::Close(Some(OwnedCloseFrame {
        code: CloseCode::NORMAL,
        reason: String::new(),
    }))
}

async fn next<S: AsyncRead + AsyncWrite + Unpin>(ws: &mut WebSocket<S>) -> Message {
    ws.recv().await.expect("open").expect("no error")
}

/// Polls `future` once.
async fn once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    let mut future = Some(future);
    poll_fn(|cx| Poll::Ready(future.take().unwrap().poll(cx))).await
}

#[tokio::test]
async fn test_async_tcp_echo_and_close_both_roles() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let policy = AcceptPolicy::new().with_protocols(&["jmap"]).unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (mut ws, request) = ws::accept_with(stream, &policy).await.unwrap();
        let mut control = Vec::new();
        while let Some(message) = ws.recv().await {
            let message = message.unwrap();
            if message.is_data() {
                ws.send(message).await.unwrap();
            } else {
                control.push(message);
            }
        }
        ws.finish().await.unwrap();
        (request.target().to_owned(), control)
    });
    let offer = ClientHandshake::try_new()
        .unwrap()
        .with_protocols(&["jmap"])
        .unwrap()
        .with_header("authorization", b"Bearer t")
        .unwrap();
    let stream = TcpStream::connect(&addr).await.unwrap();
    let (mut ws, protocol) = ws::connect_with(stream, &addr, "/ws?x=1", &offer)
        .await
        .unwrap();
    assert_eq!(protocol.as_deref(), Some("jmap"));
    for len in [0, 1, 125, 126, 65_535, 65_536, 3_000_000] {
        let text = "x".repeat(len);
        ws.send(text.as_str()).await.unwrap();
        assert_eq!(next(&mut ws).await, Message::Text(text));
        ws.send(vec![7u8; len]).await.unwrap();
        assert_eq!(next(&mut ws).await, Message::Binary(vec![7; len]));
    }
    ws.send(Message::Ping(ControlPayload::new(b"p").unwrap()))
        .await
        .unwrap();
    assert_eq!(
        next(&mut ws).await,
        Message::Pong(ControlPayload::new(b"p").unwrap())
    );
    ws.close(CloseCode::NORMAL, "done").await.unwrap();
    assert!(matches!(ws.send("late").await, Err(Error::Closed)));
    assert_eq!(next(&mut ws).await, normal());
    assert!(ws.recv().await.is_none());
    ws.finish().await.unwrap();
    let (target, control) = server.await.unwrap();
    assert_eq!(target, "/ws?x=1");
    assert_eq!(
        control,
        [
            Message::Ping(ControlPayload::new(b"p").unwrap()),
            Message::Close(Some(OwnedCloseFrame {
                code: CloseCode::NORMAL,
                reason: "done".into()
            }))
        ]
    );
}

#[tokio::test]
async fn test_async_refusals_reach_both_ends() {
    let (a, b) = duplex(4096);
    let hs = ClientHandshake::try_new()
        .unwrap()
        .with_origin("https://evil.example")
        .unwrap();
    let (s, c) = tokio::join!(ws::accept(a), ws::connect_with(b, "a.example", "/", &hs));
    assert!(matches!(
        s.unwrap_err(),
        Error::Request(RequestRefusal::Policy(straumr_ws::PolicyRefusal::Origin))
    ));
    assert!(matches!(
        c.unwrap_err(),
        Error::Refused(ref reply) if reply.status() == 403
    ));
    // A client that refreshes its token needs the status.
    let (mut a, b) = duplex(4096);
    let refuse = async {
        let mut head = [0; 64];
        let _ = a.read(&mut head).await.unwrap();
        a.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    };
    let ((), c) = tokio::join!(refuse, ws::connect(b, "a.example", "/"));
    assert!(matches!(
        c.unwrap_err(),
        Error::Refused(ref reply) if reply.status() == 401
    ));
    let (a, b) = duplex(4096);
    drop(a);
    assert!(matches!(ws::connect(b, "a", "/").await, Err(Error::Io(_))));
}

type Frame = fn(u8, bool, &[u8]) -> Vec<u8>;

/// Messages of every kind, as one peer writes them.
fn transcript(frame: Frame) -> (Vec<u8>, Vec<Message>) {
    let wire = [
        frame(0x1, true, "κόσμε".as_bytes()),
        frame(0x9, true, b"ping"),
        frame(0x2, false, &[1, 2, 3]),
        frame(0xA, true, b""),
        frame(0x0, true, &[4]),
        frame(0x1, true, &[b'a'; 200]),
        frame(0x8, true, &close_payload(1000, "bye")),
    ]
    .concat();
    let messages = vec![
        Message::text("κόσμε"),
        Message::Ping(ControlPayload::new(b"ping").unwrap()),
        Message::Pong(ControlPayload::default()),
        Message::Binary(vec![1, 2, 3, 4]),
        Message::Text("a".repeat(200)),
        Message::Close(Some(OwnedCloseFrame {
            code: CloseCode::NORMAL,
            reason: "bye".into(),
        })),
    ];
    (wire, messages)
}

/// Every cut of the transcript, for both roles, first part as the bytes an
/// HTTP server read past the head and the rest from the stream.
#[tokio::test]
async fn test_async_every_cut_of_a_transcript() {
    let frames: [Frame; 2] = [client_frame, server_frame];
    for (role, frame) in frames.into_iter().enumerate() {
        let (wire, expected) = transcript(frame);
        for cut in 0..=wire.len() {
            for leftover in [true, false] {
                let (stream, mut peer) = duplex(wire.len() + 1024);
                let conn = if role == 0 {
                    Connection::server()
                } else {
                    common::masks::client([9; 32])
                };
                let (first, second) = wire.split_at(cut);
                let mut ws = if leftover {
                    WebSocket::from_upgraded(stream, first, conn)
                } else {
                    let ws = WebSocket::from_upgraded(stream, &[], conn);
                    peer.write_all(first).await.unwrap();
                    ws
                };
                let mut got = Vec::new();
                // Read what the first part holds before the rest is there.
                while let Poll::Ready(Some(m)) = once(pin!(ws.recv())).await {
                    got.push(m.unwrap());
                }
                peer.write_all(second).await.unwrap();
                while let Some(m) = ws.recv().await {
                    got.push(m.unwrap());
                }
                assert_eq!(got, expected, "role {role} cut {cut}");
            }
        }
    }
}

/// The opening request and the response one byte at a time.
#[tokio::test]
async fn test_async_handshake_bytewise() {
    let (mut outer, inner) = duplex(1);
    let (mut server_side, server) = duplex(1);
    let pump = tokio::spawn(async move {
        tokio::io::copy_bidirectional_with_sizes(&mut outer, &mut server_side, 1, 1)
            .await
            .unwrap();
    });
    let (s, c) = tokio::join!(ws::accept(server), ws::connect(inner, "a.example", "/"));
    let (mut s, mut c) = (s.unwrap(), c.unwrap());
    let (sent, got) = tokio::join!(c.send("hello"), next(&mut s));
    sent.unwrap();
    assert_eq!(got, Message::text("hello"));
    let (a, b) = tokio::join!(c.finish(), s.finish());
    a.unwrap();
    b.unwrap();
    drop((s, c));
    pump.await.unwrap();
}

/// Both ends write more than the pipe holds, and receive at the same time.
// Paused time goes on only when every task waits, so none is cut short.
#[tokio::test(start_paused = true)]
async fn test_async_split_both_ways_through_a_small_pipe() {
    async fn run(
        mut recv: RecvHalf<DuplexStream>,
        mut send: SendHalf<DuplexStream>,
    ) -> Vec<Message> {
        let sender = tokio::spawn(async move {
            for i in 0..100usize {
                send.send(Message::Ping(
                    ControlPayload::new(&[u8::try_from(i).unwrap()]).unwrap(),
                ))
                .await
                .unwrap();
                send.send("x".repeat(i * 37)).await.unwrap();
            }
            send
        });
        let mut got = Vec::new();
        while got.len() < 100 {
            let message = recv.recv().await.unwrap().unwrap();
            if message.is_data() {
                got.push(message);
            }
        }
        drop(sender.await.unwrap());
        // Keep answering until the other end has all of it too.
        drop(timeout(Duration::from_millis(50), recv.recv()).await);
        got
    }
    let (a, b) = duplex(7);
    let (ar, aw) = client(a).split();
    let (br, bw) = server(b).split();
    let both = async { tokio::join!(run(ar, aw), run(br, bw)) };
    let (a, b) = timeout(Duration::from_secs(10), both)
        .await
        .expect("a wakeup was lost");
    for got in [a, b] {
        for (i, m) in got.iter().enumerate() {
            assert_eq!(m.as_text().unwrap().len(), i * 37);
        }
    }
}

/// The waker trap: the sending half waits for room, then the receiving half
/// polls the stream's write side for a Pong. A stream keeps the last waker
/// only, so the sender must be woken through it.
#[tokio::test(start_paused = true)]
async fn test_async_reader_writing_a_pong_does_not_strand_the_sender() {
    let (stream, mut peer) = duplex(64);
    let (mut recv, mut send) = server(stream).split();
    let sender = tokio::spawn(async move { send.send("x".repeat(100_000)).await });
    tokio::task::yield_now().await;
    // The sender is parked on a full pipe. Now the reader takes over the
    // stream's write waker.
    peer.write_all(&client_frame(0x9, true, b"p"))
        .await
        .unwrap();
    let reader = tokio::spawn(async move {
        assert_eq!(
            recv.recv().await.unwrap().unwrap(),
            Message::Ping(ControlPayload::new(b"p").unwrap())
        );
        // Dropped while the sender still waits.
        drop(recv);
    });
    tokio::task::yield_now().await;
    let mut all = vec![0; 100_000 + 10 + 3];
    timeout(Duration::from_secs(5), peer.read_exact(&mut all))
        .await
        .expect("the sender sleeps on a writable stream")
        .unwrap();
    assert_eq!(&all[100_010..], [0x8A, 1, b'p']);
    reader.await.unwrap();
    sender.await.unwrap().unwrap();
}

/// A stream over shared buffers that wakes whoever polls it from inside the
/// poll, which a transport may do.
#[derive(Clone, Default)]
struct Eager(Arc<Mutex<EagerState>>);

#[derive(Default)]
struct EagerState {
    on_read: Option<Box<dyn FnOnce() + Send>>,
    input: Vec<u8>,
    output: Vec<u8>,
    write_at_most: usize,
    /// No limit when 0.
    read_at_most: usize,
    written_calls: usize,
    interrupted_reads: bool,
    fail_read: bool,
    /// Reads that fail with `Interrupted` first.
    read_interrupts: usize,
    /// Every read says "later", and wakes at once.
    yielding_reads: bool,
    /// The same for writes.
    yielding_writes: bool,
    put_off: usize,
    /// Flushes and shutdowns that fail with `Interrupted` first.
    interrupts: usize,
    /// Writes, then flushes, that succeed before the next one sticks.
    writes_left: Option<usize>,
    /// No wake from a successful write.
    quiet: bool,
    /// Given again and again once `input` is empty.
    endless: Vec<u8>,
    fail_shutdown: Option<io::ErrorKind>,
    stuck_write: bool,
    stuck_flush: bool,
    /// The next flush is the last that does not stick.
    stick_after_flush: bool,
    stuck_shutdown: bool,
    fail_write: bool,
    /// Writes that take nothing.
    zero_write: bool,
    fail_flush: bool,
    panicking_writes: bool,
    shutdowns: usize,
    eof: bool,
    waker: Option<Waker>,
}

impl Eager {
    fn set(&self, change: impl FnOnce(&mut EagerState)) {
        let waker = {
            let mut s = self.0.lock().unwrap();
            change(&mut s);
            s.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    fn output(&self) -> Vec<u8> {
        self.0.lock().unwrap().output.clone()
    }
}

impl AsyncRead for Eager {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut s = self.0.lock().unwrap();
        if let Some(callback) = s.on_read.take() {
            drop(s);
            callback();
            s = self.0.lock().unwrap();
        }
        if s.fail_read {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        if s.interrupted_reads {
            return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
        }
        if s.read_interrupts > 0 {
            s.read_interrupts -= 1;
            return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
        }
        if s.yielding_reads {
            s.put_off += 1;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        if s.input.is_empty() && !s.endless.is_empty() {
            s.input = s.endless.clone();
        }
        if s.input.is_empty() && !s.eof {
            s.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let most = if s.read_at_most == 0 {
            usize::MAX
        } else {
            s.read_at_most
        };
        let n = s.input.len().min(buf.remaining()).min(most);
        let bytes: Vec<u8> = s.input.drain(..n).collect();
        buf.put_slice(&bytes);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Eager {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut s = self.0.lock().unwrap();
        if s.fail_write {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if s.zero_write {
            return Poll::Ready(Ok(0));
        }
        if s.panicking_writes {
            drop(s);
            panic_any("the stream");
        }
        if s.yielding_writes {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        if s.stuck_write || s.writes_left == Some(0) {
            s.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        if let Some(left) = &mut s.writes_left {
            *left -= 1;
        }
        if !s.quiet {
            cx.waker().wake_by_ref();
        }
        s.written_calls += 1;
        let n = bytes.len().min(s.write_at_most.max(1));
        s.output.extend_from_slice(&bytes[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut s = self.0.lock().unwrap();
        if s.interrupts > 0 {
            s.interrupts -= 1;
            return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
        }
        if s.fail_flush {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if s.stuck_flush || s.writes_left == Some(0) {
            s.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        s.stuck_flush = s.stick_after_flush;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut s = self.0.lock().unwrap();
        if s.interrupts > 0 {
            s.interrupts -= 1;
            return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
        }
        s.shutdowns += 1;
        if let Some(kind) = s.fail_shutdown {
            return Poll::Ready(Err(kind.into()));
        }
        if s.stuck_shutdown {
            s.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }
}

/// A waker that polls the other half on the spot, as an executor that runs
/// woken tasks inline does.
struct Inline {
    half: Mutex<Option<RecvHalf<Eager>>>,
    polls: AtomicUsize,
}

impl Wake for Inline {
    fn wake(self: Arc<Self>) {
        let _ = self.polls.fetch_add(1, Ordering::SeqCst);
        // Taken out, so that a wake from within this poll does not come here
        // again.
        let half = self.half.lock().unwrap().take();
        if let Some(mut half) = half {
            let mut cx = Context::from_waker(Waker::noop());
            drop(pin!(half.recv()).poll(&mut cx));
            *self.half.lock().unwrap() = Some(half);
        }
    }
}

#[tokio::test]
async fn test_async_waker_that_polls_inline_does_not_deadlock() {
    let stream = Eager::default();
    stream.set(|s| s.write_at_most = 3);
    let ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server());
    let (recv, mut send) = ws.split();
    let inline = Arc::new(Inline {
        half: Mutex::new(Some(recv)),
        polls: AtomicUsize::new(0),
    });
    let done = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let waker = Waker::from(Arc::clone(&inline));
            // The receiving half registers the inline waker.
            let mut half = inline.half.lock().unwrap().take().unwrap();
            let mut cx = Context::from_waker(&waker);
            assert!(pin!(half.recv()).poll(&mut cx).is_pending());
            *inline.half.lock().unwrap() = Some(half);
            // Every write wakes it from inside the poll.
            send.send("hello").await.unwrap();
            inline.polls.load(Ordering::SeqCst)
        })
    });
    let polls = tokio::task::spawn_blocking(move || {
        for _ in 0..500 {
            if done.is_finished() {
                return done.join().unwrap();
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("deadlock");
    })
    .await
    .unwrap();
    assert!(polls > 0);
    assert_eq!(stream.output(), server_frame(0x1, true, b"hello"));
}

struct Count(AtomicUsize);

impl Wake for Count {
    fn wake(self: Arc<Self>) {
        let _ = self.0.fetch_add(1, Ordering::SeqCst);
    }
}

#[derive(Clone)]
struct ManualClock(Arc<Mutex<Time>>);

struct Time {
    now: std::time::Instant,
    alarm: Option<(std::time::Instant, Waker)>,
}

impl ManualClock {
    fn advance_to(&self, now: std::time::Instant) {
        let mut time = self.0.lock().unwrap();
        assert!(now >= time.now);
        time.now = now;
        if let Some((_, wake)) = time.alarm.take_if(|(at, _)| *at <= now) {
            drop(time);
            wake.wake();
        }
    }
}

impl Clock for ManualClock {
    fn now(&self) -> std::time::Instant {
        self.0.lock().unwrap().now
    }

    fn sleep_until(&self, at: std::time::Instant) -> Sleep {
        let clock = self.clone();
        Box::pin(poll_fn(move |cx| {
            let mut time = clock.0.lock().unwrap();
            if time.now >= at {
                Poll::Ready(())
            } else {
                time.alarm = Some((at, cx.waker().clone()));
                Poll::Pending
            }
        }))
    }
}

/// A clock that stands still until it breaks, and then panics whenever it is asked.
/// Its sleeps never end, and may panic when they are dropped.
#[derive(Clone)]
struct Brittle {
    now: std::time::Instant,
    broken: Arc<AtomicBool>,
    sleeps_break: bool,
}

impl Brittle {
    fn new(sleeps_break: bool) -> Self {
        Self {
            now: std::time::Instant::now(),
            broken: Arc::default(),
            sleeps_break,
        }
    }

    fn split(&self, stream: &Eager, conn: Connection) -> (RecvHalf<Eager>, SendHalf<Eager>) {
        let clock = Arc::new(self.clone());
        WebSocket::from_upgraded_with_clock(stream.clone(), &[], conn, clock).split()
    }
}

impl Clock for Brittle {
    fn now(&self) -> std::time::Instant {
        if self.broken.load(Ordering::SeqCst) {
            panic_any("the clock");
        }
        self.now
    }

    fn sleep_until(&self, _: std::time::Instant) -> Sleep {
        struct Bomb(bool);
        impl Drop for Bomb {
            fn drop(&mut self) {
                if self.0 && !std::thread::panicking() {
                    panic_any("the sleep");
                }
            }
        }
        let bomb = Bomb(self.sleeps_break);
        Box::pin(poll_fn(move |_| {
            let _held = &bomb;
            Poll::Pending
        }))
    }
}

/// What a poll panics with.
fn panic_of<T>(poll: impl FnOnce() -> Poll<T>) -> &'static str {
    let panic = catch_unwind(AssertUnwindSafe(poll))
        .err()
        .expect("no panic");
    panic.downcast_ref().copied().expect("another panic")
}

#[track_caller]
fn assert_io<T: std::fmt::Debug>(polled: Poll<Result<T, Error>>) {
    match polled {
        Poll::Ready(Err(Error::Io(e))) => assert_eq!(e.kind(), io::ErrorKind::Other),
        other => panic!("{other:?}"),
    }
}

/// The half that waits in another task hears of it, and neither the stream nor the
/// clock is asked for anything again.
#[test]
fn test_async_a_panic_in_one_half_ends_the_wait_of_the_other() {
    for culprit in ["the stream", "the clock"] {
        let stream = Eager::default();
        let clock = Brittle::new(false);
        let (mut recv, mut send) = clock.split(&stream, Connection::server());
        let woken = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&woken));
        let mut cx = Context::from_waker(Waker::noop());
        stream.set(|s| s.panicking_writes = culprit == "the stream");
        assert!(
            pin!(recv.recv())
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        clock.broken.store(culprit == "the clock", Ordering::SeqCst);
        let sent = panic_of(|| pin!(send.send("x")).poll(&mut cx));
        assert_eq!(sent, culprit);
        assert_eq!(woken.0.load(Ordering::SeqCst), 1);

        // A crash is not taken for an end.
        let told = pin!(recv.recv()).poll(&mut cx);
        assert_io(told.map(|told| told.expect("the failure comes first")));
        assert!(matches!(pin!(recv.recv()).poll(&mut cx), Poll::Ready(None)));
        assert_io(pin!(send.send("y")).poll(&mut cx));
        assert_io(pin!(send.close(CloseCode::NORMAL, "")).poll(&mut cx));
        assert_io(Poll::Ready(send.start_send_unpin(Message::text("z"))));
        assert!(matches!(
            pin!(recv.finish()).poll(&mut cx),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(stream.0.lock().unwrap().shutdowns, 0);
    }
}

/// The closing handshake is done, and only the end of the stream is waited for. A
/// server has shut its side down by then.
#[test]
fn test_async_a_panic_fails_a_finish_that_waits() {
    let payload = close_payload(1000, "");
    let client = Connection::try_client().unwrap();
    cut_finish_short(client, server_frame(0x8, true, &payload), 0);
    cut_finish_short(Connection::server(), client_frame(0x8, true, &payload), 1);
}

fn cut_finish_short(conn: Connection, close: Vec<u8>, shutdowns: usize) {
    let stream = Eager::default();
    stream.set(|s| {
        s.write_at_most = usize::MAX;
        s.input = close;
    });
    let clock = Brittle::new(false);
    let (mut recv, mut send) = clock.split(&stream, conn);
    let woken = Arc::new(Count(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&woken));
    let mut cx = Context::from_waker(Waker::noop());
    let Poll::Ready(Some(Ok(close))) = pin!(recv.recv()).poll(&mut cx) else {
        panic!("no Close");
    };
    assert_eq!(close, normal());
    {
        let mut finish = pin!(recv.finish());
        let polled = finish.as_mut().poll(&mut Context::from_waker(&waker));
        assert!(polled.is_pending());
        clock.broken.store(true, Ordering::SeqCst);
        let flushed = panic_of(|| pin!(send.flush()).poll(&mut cx));
        assert_eq!(flushed, "the clock");
        assert_eq!(woken.0.load(Ordering::SeqCst), 1);
        assert_io(finish.poll(&mut cx));
    }
    // What was received stays so, and the failure is told once.
    assert!(matches!(pin!(recv.recv()).poll(&mut cx), Poll::Ready(None)));
    assert!(matches!(
        pin!(recv.finish()).poll(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(stream.0.lock().unwrap().shutdowns, shutdowns);
}

/// A shutdown is waited for, after a failure that was told: of a read, or of a write that
/// brought nothing out.
#[test]
fn test_async_a_panic_fails_a_finish_that_shuts_down_after_a_failure() {
    let mut cx = Context::from_waker(Waker::noop());
    let kind = |polled: Poll<Result<(), Error>>| match polled {
        Poll::Ready(Err(Error::Io(e))) => e.kind(),
        other => panic!("{other:?}"),
    };
    for before in ["read", "write"] {
        let stream = Eager::default();
        let clock = Brittle::new(false);
        let (mut recv, mut send) = clock.split(&stream, Connection::server());
        stream.set(|s| {
            if before == "read" {
                s.fail_read = true;
            } else {
                s.fail_write = true;
                s.eof = true;
            }
        });
        if before == "write" {
            let sent = pin!(send.send("x")).poll(&mut cx);
            assert_eq!(kind(sent), io::ErrorKind::BrokenPipe);
        }
        let told = pin!(recv.recv()).poll(&mut cx);
        let told = kind(told.map(|told| told.expect("the failure").map(drop)));
        assert_ne!(told, io::ErrorKind::Other, "{before}");
        stream.set(|s| s.stuck_shutdown = true);
        {
            let mut finish = pin!(recv.finish());
            assert!(finish.as_mut().poll(&mut cx).is_pending(), "{before}");
            clock.broken.store(true, Ordering::SeqCst);
            let flushed = panic_of(|| pin!(send.flush()).poll(&mut cx));
            assert_eq!(flushed, "the clock");
            assert_eq!(kind(finish.poll(&mut cx)), io::ErrorKind::Other);
        }
        assert!(matches!(
            pin!(recv.finish()).poll(&mut cx),
            Poll::Ready(Ok(()))
        ));
    }
}

/// Once `finish` has said that all is over, nothing is left that could fail. Nor is there
/// once it has told why the stream could not be ended, or what the peer did wrong.
#[test]
fn test_async_a_panic_after_the_end_fails_no_finish() {
    for before in ["nothing", "shutdown", "violation"] {
        let stream = Eager::default();
        stream.set(|s| {
            s.write_at_most = usize::MAX;
            s.input = if before == "violation" {
                server_frame(0x1, true, b"no")
            } else {
                client_frame(0x8, true, &close_payload(1000, ""))
            };
            s.eof = true;
            s.fail_shutdown = (before == "shutdown").then_some(io::ErrorKind::ConnectionAborted);
        });
        let clock = Brittle::new(false);
        let (mut recv, mut send) = clock.split(&stream, Connection::server());
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(told) = pin!(recv.finish()).poll(&mut cx) else {
            panic!("{before}: it waits");
        };
        assert_eq!(told.is_ok(), before == "nothing", "{told:?}");
        clock.broken.store(true, Ordering::SeqCst);
        let flushed = panic_of(|| pin!(send.flush()).poll(&mut cx));
        assert_eq!(flushed, "the clock");
        assert!(matches!(
            pin!(recv.finish()).poll(&mut cx),
            Poll::Ready(Ok(()))
        ));
    }
}

/// What the receiver holds back until its Close is written: the peer's Close, which
/// the failure follows, or an error, which stands for it.
#[test]
fn test_async_a_panic_leaves_what_is_held_for_the_receiver() {
    for violation in [false, true] {
        let stream = Eager::default();
        stream.set(|s| {
            s.stuck_write = true;
            s.input = if violation {
                // The peer has to mask what it sends.
                server_frame(0x1, true, b"x")
            } else {
                client_frame(0x8, true, &close_payload(1000, ""))
            };
        });
        let clock = Brittle::new(false);
        let (mut recv, mut send) = clock.split(&stream, Connection::server());
        let mut cx = Context::from_waker(Waker::noop());
        assert!(pin!(recv.recv()).poll(&mut cx).is_pending());
        clock.broken.store(true, Ordering::SeqCst);
        let flushed = panic_of(|| pin!(send.flush()).poll(&mut cx));
        assert_eq!(flushed, "the clock");
        let mut next = || pin!(recv.recv()).poll(&mut cx);
        if violation {
            let held = next();
            assert!(matches!(held, Poll::Ready(Some(Err(Error::Protocol(_))))));
        } else {
            assert!(matches!(next(), Poll::Ready(Some(Ok(close))) if close == normal()));
            assert_io(next().map(|told| told.expect("the failure follows")));
        }
        assert!(matches!(next(), Poll::Ready(None)));
        assert_eq!(stream.0.lock().unwrap().shutdowns, 0);
    }
}

struct Panics(AtomicUsize);

impl Wake for Panics {
    fn wake(self: Arc<Self>) {
        let _ = self.0.fetch_add(1, Ordering::SeqCst);
        panic_any("the waker");
    }
}

/// The stream wakes both halves at once and will not do so again. The receive was given
/// up, and its waker, the first to be called, is of no use to anybody.
#[test]
fn test_async_a_waker_that_panics_does_not_keep_the_other_half_asleep() {
    let stream = Eager::default();
    stream.set(|s| s.stuck_write = true);
    let (mut recv, mut send) = Brittle::new(false).split(&stream, Connection::server());
    let stale = Arc::new(Panics(AtomicUsize::new(0)));
    let waits = Arc::new(Count(AtomicUsize::new(0)));
    let (reader, writer) = (
        Waker::from(Arc::clone(&stale)),
        Waker::from(Arc::clone(&waits)),
    );
    let mut rx = Context::from_waker(&reader);
    let mut tx = Context::from_waker(&writer);
    assert!(pin!(recv.recv()).poll(&mut rx).is_pending());
    assert!(pin!(send.send("x")).poll(&mut tx).is_pending());
    let woken = stream.0.lock().unwrap().waker.take().unwrap();
    let panic = catch_unwind(AssertUnwindSafe(|| woken.wake())).unwrap_err();
    assert_eq!(panic.downcast_ref(), Some(&"the waker"));
    assert_eq!(stale.0.load(Ordering::SeqCst), 1);
    assert_eq!(waits.0.load(Ordering::SeqCst), 1);
}

/// The sleep goes when nobody needs it any more, which is after the poll had its
/// result. The waker of the sender panics as well, and is not the one heard of.
#[test]
fn test_async_a_sleep_that_panics_as_it_goes_wakes_the_other_half() {
    let stream = Eager::default();
    stream.set(|s| s.stuck_write = true);
    let conn = Connection::server().with_keepalive(
        Keepalive::new()
            .with_ping_interval(straumr_ws::NonZeroDuration::new(Duration::from_secs(2)).unwrap()),
    );
    let (mut recv, mut send) = Brittle::new(true).split(&stream, conn);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(pin!(recv.recv()).poll(&mut cx).is_pending());
    // Not through `set`, which would wake.
    stream.0.lock().unwrap().input = client_frame(0x1, true, b"hello");
    let woken = Arc::new(Panics(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&woken));
    assert!(
        pin!(send.send("x"))
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    let received = panic_of(|| pin!(recv.recv()).poll(&mut cx));
    assert_eq!(received, "the sleep");
    assert_eq!(woken.0.load(Ordering::SeqCst), 1);
    assert_io(pin!(send.flush()).poll(&mut cx));
}

/// No Tokio timer or runtime. The sender outlives the receiver's earlier
/// Ping timer, then both halves wait for one rounded close deadline.
#[test]
fn test_async_split_uses_one_injected_clock() {
    let origin = std::time::Instant::now() + Duration::from_secs(3600);
    let clock = ManualClock(Arc::new(Mutex::new(Time {
        now: origin,
        alarm: None,
    })));
    let stream = Eager::default();
    stream.set(|s| s.stuck_write = true);
    let conn = Connection::server().with_keepalive(
        Keepalive::new()
            .with_ping_interval(straumr_ws::NonZeroDuration::new(Duration::from_secs(2)).unwrap()),
    );
    let (mut recv, mut send) =
        WebSocket::from_upgraded_with_clock(stream.clone(), &[], conn, Arc::new(clock.clone()))
            .split();
    let reads = Arc::new(Count(AtomicUsize::new(0)));
    let writes = Arc::new(Count(AtomicUsize::new(0)));
    let reader = Waker::from(Arc::clone(&reads));
    let writer = Waker::from(Arc::clone(&writes));
    let mut rx = Context::from_waker(&reader);
    let mut tx = Context::from_waker(&writer);
    let mut receive = pin!(recv.recv());
    let mut close = pin!(send.close(CloseCode::NORMAL, ""));
    assert!(receive.as_mut().poll(&mut rx).is_pending());
    clock.advance_to(origin + Duration::from_micros(1500));
    assert!(close.as_mut().poll(&mut tx).is_pending());
    assert_eq!(reads.0.load(Ordering::SeqCst), 1);
    clock.advance_to(origin + Duration::from_secs(2));
    assert_eq!(writes.0.load(Ordering::SeqCst), 1);
    assert!(close.as_mut().poll(&mut tx).is_pending());
    assert!(receive.as_mut().poll(&mut rx).is_pending());
    clock.advance_to(origin + Duration::from_millis(5001));
    assert_eq!(writes.0.load(Ordering::SeqCst), 1);
    clock.advance_to(origin + Duration::from_millis(5002));
    assert_eq!(writes.0.load(Ordering::SeqCst), 2);
    assert_eq!(reads.0.load(Ordering::SeqCst), 2);
    stream.0.lock().unwrap().stuck_write = false;
    assert!(matches!(
        close.as_mut().poll(&mut tx),
        Poll::Ready(Err(Error::Protocol(WsError::CloseTimeout)))
    ));
    assert!(matches!(
        receive.as_mut().poll(&mut rx),
        Poll::Ready(Some(Err(Error::Protocol(WsError::CloseTimeout))))
    ));
    assert!(stream.output().is_empty());
}

/// The clock is never asked for more than one wait ahead. The wakes in
/// between are nobody's deadline: the connection ends when the close timeout
/// does, and a cancelled close does not take the other half's timer with it.
#[test]
fn test_async_distant_deadline_is_waited_for_in_steps() {
    const DAY: Duration = straumr_time::MAX_WAIT;
    let origin = std::time::Instant::now();
    let clock = ManualClock(Arc::new(Mutex::new(Time {
        now: origin,
        alarm: None,
    })));
    let armed = || clock.0.lock().unwrap().alarm.as_ref().map(|(at, _)| *at);
    let stream = Eager::default();
    stream.set(|s| s.stuck_write = true);
    let conn = Connection::server().with_keepalive(
        Keepalive::new()
            .with_ping_interval(
                straumr_ws::NonZeroDuration::new(DAY * 2 + Duration::from_secs(60)).unwrap(),
            )
            .with_close_timeout(DAY * 3),
    );
    let (mut recv, mut send) =
        WebSocket::from_upgraded_with_clock(stream.clone(), &[], conn, Arc::new(clock.clone()))
            .split();
    let count = Arc::new(Count(AtomicUsize::new(0)));
    let wake = Waker::from(Arc::clone(&count));
    let mut cx = Context::from_waker(&wake);
    let sender = Waker::from(Arc::new(Count(AtomicUsize::new(0))));
    let mut receive = pin!(recv.recv());
    assert!(receive.as_mut().poll(&mut cx).is_pending());
    assert_eq!(armed(), Some(origin + DAY));

    clock.advance_to(origin + DAY);
    assert_eq!(count.0.load(Ordering::SeqCst), 1);
    assert!(receive.as_mut().poll(&mut cx).is_pending());
    assert_eq!(armed(), Some(origin + DAY * 2));
    clock.advance_to(origin + DAY * 2);
    assert!(receive.as_mut().poll(&mut cx).is_pending());
    let ping = origin + DAY * 2 + Duration::from_secs(60);
    assert_eq!(armed(), Some(ping));
    {
        // The step of a half that then gives up is still the other's timer.
        let mut close = pin!(send.close(CloseCode::NORMAL, ""));
        let mut tx = Context::from_waker(&sender);
        assert!(close.as_mut().poll(&mut tx).is_pending());
    }
    // The Close woke the receiver, which now waits for its end: begun at two
    // days, three days long. Only the receiver's own waker counts from here.
    assert!(receive.as_mut().poll(&mut cx).is_pending());
    let mut woken = count.0.load(Ordering::SeqCst);
    for at in [ping, ping + DAY, ping + DAY * 2] {
        assert_eq!(armed(), Some(at));
        clock.advance_to(at);
        woken += 1;
        assert_eq!(count.0.load(Ordering::SeqCst), woken);
        assert!(receive.as_mut().poll(&mut cx).is_pending());
    }
    let end = armed().unwrap();
    assert!(end >= origin + DAY * 5 && end <= origin + DAY * 5 + Duration::from_millis(1));
    clock.advance_to(end);
    assert_eq!(count.0.load(Ordering::SeqCst), woken + 1);
    assert!(matches!(
        receive.as_mut().poll(&mut cx),
        Poll::Ready(Some(Err(Error::Protocol(WsError::CloseTimeout))))
    ));
}

/// A half that is gone, or whose call was cancelled, wants no more wakes: the
/// next poll of the other one lets its timer go.
#[test]
fn test_async_dropped_half_or_call_takes_its_timer_along() {
    /// Sleeps are ready at once and move the time.
    #[derive(Clone)]
    struct Leaping(Arc<Mutex<(std::time::Instant, usize)>>);
    impl Clock for Leaping {
        fn now(&self) -> std::time::Instant {
            self.0.lock().unwrap().0
        }
        fn sleep_until(&self, at: std::time::Instant) -> Sleep {
            let mut state = self.0.lock().unwrap();
            state.0 = at;
            state.1 += 1;
            Box::pin(std::future::ready(()))
        }
    }
    for keep_half in [false, true] {
        let clock = Leaping(Arc::new(Mutex::new((std::time::Instant::now(), 0))));
        let armed = || clock.0.lock().unwrap().1;
        let stream = Eager::default();
        stream.set(|s| s.stuck_write = true);
        let huge = Duration::MAX - Duration::from_nanos(1);
        let conn = Connection::server().with_keepalive(
            Keepalive::new().with_ping_interval(straumr_ws::NonZeroDuration::new(huge).unwrap()),
        );
        let (mut recv, mut send) =
            WebSocket::from_upgraded_with_clock(stream.clone(), &[], conn, Arc::new(clock.clone()))
                .split();
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let wake = Waker::from(Arc::clone(&count));
        let mut cx = Context::from_waker(&wake);
        // One poll takes only so many steps on such a clock, and asks for more.
        assert!(pin!(recv.recv()).poll(&mut cx).is_pending());
        let steps = armed();
        assert!((2..1000).contains(&steps), "{steps}");
        assert_eq!(count.0.load(Ordering::SeqCst), 1);
        let kept = keep_half.then_some(recv);
        let mut flush = pin!(send.send("held"));
        assert!(flush.as_mut().poll(&mut cx).is_pending());
        assert_eq!(armed(), steps);
        assert_eq!(count.0.load(Ordering::SeqCst), 1);
        drop(kept);
    }
}

/// The receiver takes over the shared timer for its earlier deadline and may
/// run out of budget at any point after. The sender still learns when its
/// close timeout ends: by a timer that is armed, or by a wake to arm one.
#[test]
fn test_async_a_used_up_timer_does_not_strand_the_other_half() {
    /// The idle timeout passes while its sleep is made. A later one pends.
    struct Passing {
        now: Mutex<std::time::Instant>,
        idle: std::time::Instant,
        armed: Arc<()>,
    }
    impl Clock for Passing {
        fn now(&self) -> std::time::Instant {
            *self.now.lock().unwrap()
        }
        fn sleep_until(&self, at: std::time::Instant) -> Sleep {
            if at <= self.idle {
                *self.now.lock().unwrap() = at;
                return Box::pin(std::future::ready(()));
            }
            let armed = Arc::clone(&self.armed);
            Box::pin(poll_fn(move |_| {
                let _ = &armed;
                Poll::Pending
            }))
        }
    }
    for interrupts in 0..100 {
        let start = std::time::Instant::now();
        let idle = Duration::from_secs(2);
        let armed = Arc::new(());
        let clock = Passing {
            now: Mutex::new(start),
            idle: start + idle,
            armed: Arc::clone(&armed),
        };
        let stream = Eager::default();
        stream.set(|s| {
            s.stuck_write = true;
            s.read_interrupts = interrupts;
        });
        let conn = Connection::server().with_keepalive(Keepalive::new().with_idle_timeout(idle));
        let (mut recv, mut send) =
            WebSocket::from_upgraded_with_clock(stream, &[], conn, Arc::new(clock)).split();
        let woken = Arc::new(Count(AtomicUsize::new(0)));
        let sender = Waker::from(Arc::clone(&woken));
        let mut close = pin!(send.close(CloseCode::NORMAL, ""));
        let mut tx = Context::from_waker(&sender);
        assert!(close.as_mut().poll(&mut tx).is_pending());
        assert_eq!(Arc::strong_count(&armed), 3);
        drop(pin!(recv.recv()).poll(&mut Context::from_waker(Waker::noop())));
        assert!(
            Arc::strong_count(&armed) == 3 || woken.0.load(Ordering::SeqCst) > 0,
            "{interrupts}"
        );
    }
}

/// Each half on a runtime of its own, whose clocks are far apart: the shared
/// state knows only the one the connection was made with.
#[test]
fn test_async_halves_on_two_runtimes_have_one_time() {
    let runtime = |paused| {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(paused)
            .build()
            .unwrap()
    };
    let (one, two) = (runtime(false), runtime(true));
    two.block_on(tokio::time::advance(Duration::from_secs(3600)));
    let stream = Eager::default();
    stream.set(|s| s.stuck_write = true);
    let idle = Duration::from_secs(60);
    let conn = Connection::server().with_keepalive(Keepalive::new().with_idle_timeout(idle));
    let (mut recv, mut send) =
        one.block_on(async { WebSocket::from_upgraded(stream, &[], conn).split() });
    let mut receive = pin!(recv.recv());
    let mut close = pin!(send.close(CloseCode::NORMAL, ""));
    // Whose hour ahead would be past the close timeout of the first poll.
    for runtime in [&one, &two] {
        assert!(runtime.block_on(once(close.as_mut())).is_pending());
        assert!(runtime.block_on(once(receive.as_mut())).is_pending());
    }
}

/// A clock's sleep only has to be `Send`.
#[test]
fn test_async_socket_is_send_and_sync() {
    fn both<T: Send + Sync>() {}
    both::<WebSocket<DuplexStream>>();
    both::<RecvHalf<DuplexStream>>();
    both::<SendHalf<DuplexStream>>();
}

#[test]
fn a_close_that_expires_while_arming_needs_no_timer_wake() {
    struct Slow(Mutex<std::time::Instant>);
    impl Clock for Slow {
        fn now(&self) -> std::time::Instant {
            *self.0.lock().unwrap()
        }
        fn sleep_until(&self, at: std::time::Instant) -> Sleep {
            *self.0.lock().unwrap() = at;
            Box::pin(std::future::pending())
        }
    }
    let stream = Eager::default();
    stream.set(|s| s.stuck_write = true);
    let clock = Arc::new(Slow(Mutex::new(std::time::Instant::now())));
    let mut ws = WebSocket::from_upgraded_with_clock(stream, &[], Connection::server(), clock);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        pin!(ws.close(CloseCode::NORMAL, "")).poll(&mut cx),
        Poll::Ready(Err(Error::Protocol(WsError::CloseTimeout)))
    ));
}

#[test]
fn a_finite_close_timeout_stops_at_the_end_of_the_clock() {
    let last = straumr_time::Deadline::after(
        std::time::Instant::now(),
        Duration::MAX - Duration::from_nanos(1),
    )
    .instant()
    .unwrap();
    let clock = ManualClock(Arc::new(Mutex::new(Time {
        now: last - Duration::from_secs(1),
        alarm: None,
    })));
    let stream = Eager::default();
    stream.set(|s| s.stuck_write = true);
    let conn = Connection::server()
        .with_keepalive(Keepalive::new().with_close_timeout(Duration::from_secs(2)));
    let mut ws = WebSocket::from_upgraded_with_clock(stream, &[], conn, Arc::new(clock.clone()));
    let mut close = pin!(ws.close(CloseCode::NORMAL, ""));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(close.as_mut().poll(&mut cx).is_pending());
    assert_eq!(clock.0.lock().unwrap().alarm.as_ref().unwrap().0, last);
    clock.advance_to(last);
    assert!(matches!(
        close.as_mut().poll(&mut cx),
        Poll::Ready(Err(Error::Protocol(WsError::CloseTimeout)))
    ));
}

/// The largest finite timers on Tokio's own clock.
#[tokio::test]
async fn test_async_huge_timers_neither_panic_nor_fire() {
    let huge = Duration::MAX - Duration::from_nanos(1);
    let conn = Connection::server().with_keepalive(
        Keepalive::new()
            .with_ping_interval(straumr_ws::NonZeroDuration::new(huge).unwrap())
            .with_idle_timeout(huge)
            .with_close_timeout(huge)
            .with_message_timeout(huge),
    );
    let stream = Eager::default();
    stream.set(|s| s.quiet = true);
    let mut ws = WebSocket::from_upgraded(stream, &[], conn);
    assert!(once(pin!(ws.recv())).await.is_pending());
    assert!(ws.connection().next_deadline().is_some());
}

/// A sender that drains a held echo must wake the receiver to shut
/// down and deliver the Close, even on a transport with no write wake.
#[tokio::test(start_paused = true)]
async fn test_async_sender_finishes_the_receivers_echo() {
    let stream = Eager::default();
    stream.set(|s| {
        s.quiet = true;
        s.stuck_flush = true;
        s.input = client_frame(0x8, true, b"");
    });
    let (mut recv, mut send) =
        WebSocket::from_upgraded(stream.clone(), &[], Connection::server()).split();
    let count = Arc::new(Count(AtomicUsize::new(0)));
    let wake = Waker::from(Arc::clone(&count));
    let mut cx = Context::from_waker(&wake);
    let mut receive = pin!(recv.recv());
    assert!(receive.as_mut().poll(&mut cx).is_pending());
    assert_eq!(count.0.load(Ordering::SeqCst), 0);
    stream.0.lock().unwrap().stuck_flush = false;
    send.flush().await.unwrap();
    assert_eq!(count.0.load(Ordering::SeqCst), 1);
    assert_eq!(stream.0.lock().unwrap().shutdowns, 0);
    assert!(matches!(
        receive.as_mut().poll(&mut cx),
        Poll::Ready(Some(Ok(Message::Close(None))))
    ));
    assert_eq!(stream.0.lock().unwrap().shutdowns, 1);
    assert_eq!(stream.output(), [0x88, 0]);
}

/// What one half does that the other waits for, when the stream has no wake
/// to give: the receiving half makes room, or ends the connection.
#[tokio::test]
async fn test_async_halves_tell_each_other() {
    for close in [false, true] {
        let stream = Eager::default();
        stream.set(|s| s.stuck_write = true);
        let ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server());
        let (mut recv, mut send) = ws.split();
        send.feed(vec![0u8; 70_000]).await.unwrap();
        let count = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&count));
        let mut feed = pin!(send.feed("next"));
        assert!(
            feed.as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        {
            // Changed behind the wakers' back.
            let mut s = stream.0.lock().unwrap();
            s.waker = None;
            if close {
                s.input = client_frame(0x8, true, b"");
            } else {
                s.stuck_write = false;
                s.write_at_most = 1 << 20;
            }
        }
        assert!(once(pin!(recv.recv())).await.is_pending());
        assert!(count.0.load(Ordering::SeqCst) > 0, "close: {close}");
        let fed = once(feed.as_mut()).await;
        if close {
            assert!(matches!(fed, Poll::Ready(Err(Error::Closed))));
        } else {
            assert!(matches!(fed, Poll::Ready(Ok(()))));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn test_async_cancelled_send_is_sent_once() {
    let (stream, mut peer) = duplex(10);
    let mut ws = server(stream);
    {
        // Queued, and the first ten bytes are gone.
        let mut send = pin!(ws.send("y".repeat(100)));
        assert!(once(send.as_mut()).await.is_pending());
    }
    let mut got = vec![0; 102];
    let (flushed, read) = tokio::join!(ws.flush(), peer.read_exact(&mut got));
    flushed.unwrap();
    let _ = read.unwrap();
    assert_eq!(got, server_frame(0x1, true, &[b'y'; 100]));
    // Nothing follows.
    let mut more = [0; 1];
    assert!(
        timeout(Duration::from_millis(20), peer.read(&mut more))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn test_async_cancelled_feed_queues_nothing() {
    let (stream, mut peer) = duplex(16);
    let mut ws = server(stream);
    ws.feed(vec![1u8; 70_000]).await.unwrap();
    assert_eq!(ws.connection().buffered_output(), 70_010);
    {
        let mut feed = pin!(ws.feed("never"));
        assert!(once(feed.as_mut()).await.is_pending());
    }
    drop(timeout(Duration::from_millis(1), ws.feed("nor this")).await);
    let mut all = vec![0; 70_010];
    let (flushed, _) = tokio::join!(ws.flush(), peer.read_exact(&mut all));
    flushed.unwrap();
    assert_eq!(ws.connection().buffered_output(), 0);
    assert_eq!(ws.connection().stats().messages_out, 1);
}

#[tokio::test]
async fn test_async_cancelled_recv_loses_nothing() {
    let (stream, mut peer) = duplex(4096);
    let mut ws = server(stream);
    let wire = client_frame(0x1, true, &[b'z'; 600]);
    let (last, start) = wire.split_last().unwrap();
    for piece in start.chunks(100) {
        peer.write_all(piece).await.unwrap();
        // Takes the piece in, and is dropped waiting for the next.
        assert!(once(pin!(ws.recv())).await.is_pending());
    }
    peer.write_all(&[*last]).await.unwrap();
    assert_eq!(next(&mut ws).await, Message::Text("z".repeat(600)));
}

#[tokio::test]
async fn test_async_queue_is_bounded_and_oversized_refused() {
    let (stream, _peer) = duplex(1);
    let conn = Connection::server().with_limits(Limits::new().with_max_output(200_000));
    let mut ws = WebSocket::from_upgraded(stream, &[], conn);
    let mut fed = 0;
    while once(pin!(ws.feed(vec![0u8; 1000]))).await.is_ready() {
        fed += 1;
    }
    assert!((60..=66).contains(&fed), "{fed}");
    assert!(ws.connection().buffered_output() <= 64 * 1024);
    let (stream, _peer) = duplex(1);
    let conn = Connection::server().with_limits(Limits::new().with_max_output(200_000));
    let mut ws = WebSocket::from_upgraded(stream, &[], conn);
    assert!(matches!(
        ws.feed(vec![0u8; 200_000]).await,
        Err(Error::Protocol(WsError::OutputFull))
    ));
    // Refused, not failed.
    ws.feed("small").await.unwrap();
}

/// The peer's Close is seen only once the echo is out: a task that returns on
/// it has nothing left to write.
#[tokio::test(start_paused = true)]
async fn test_async_close_is_held_until_the_echo_is_written() {
    let stream = Eager::default();
    stream.set(|s| {
        s.stuck_write = true;
        s.write_at_most = 64;
        s.input = client_frame(0x8, true, &close_payload(1000, ""));
    });
    let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server());
    let start = Instant::now();
    let free = async {
        sleep(Duration::from_secs(2)).await;
        stream.set(|s| s.stuck_write = false);
    };
    let receive = async { (ws.recv().await, start.elapsed()) };
    let ((message, at), ()) = tokio::join!(receive, free);
    assert_eq!(message.unwrap().unwrap(), normal());
    assert_eq!(at, Duration::from_secs(2));
    assert_eq!(stream.output(), [0x88, 2, 0x03, 0xE8]);
    assert_eq!(stream.0.lock().unwrap().shutdowns, 1);
    assert!(ws.recv().await.is_none());
}

/// Whatever the stream sticks on, the peer's Close comes out by the close
/// timeout, and then why the end was not clean.
#[tokio::test(start_paused = true)]
async fn test_async_stuck_stream_cannot_hold_a_close() {
    let stuck: [fn(&mut EagerState); 3] = [
        |s| s.stuck_write = true,
        |s| s.stuck_flush = true,
        |s| s.stuck_shutdown = true,
    ];
    for stick in stuck {
        let stream = Eager::default();
        stream.set(|s| {
            s.input = client_frame(0x8, true, &close_payload(1001, ""));
            stick(s);
        });
        let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server());
        let start = Instant::now();
        assert!(next(&mut ws).await.is_close());
        assert_eq!(start.elapsed(), Duration::from_secs(5));
        assert!(matches!(
            ws.recv().await,
            Some(Err(Error::Protocol(WsError::CloseTimeout)))
        ));
        assert!(ws.recv().await.is_none());
    }
}

/// The stream sticks on exactly the last call a poll may make, and on each
/// one around it: the close timeout still ends the wait, for both sides.
#[tokio::test(start_paused = true)]
async fn test_async_deadline_survives_every_budget_boundary() {
    for calls in 56..=72 {
        let stream = Eager::default();
        stream.set(|s| {
            s.quiet = true;
            s.write_at_most = 1;
            s.writes_left = Some(calls);
        });
        let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server());
        // With the echo's four bytes, `calls` writes; then the flush sticks.
        ws.feed(vec![0u8; calls - 6]).await.unwrap();
        stream.set(|s| s.input = client_frame(0x8, true, &close_payload(1000, "")));
        let start = Instant::now();
        assert!(next(&mut ws).await.is_close());
        assert_eq!(start.elapsed(), Duration::from_secs(5), "{calls}");

        let stream = Eager::default();
        stream.set(|s| {
            s.quiet = true;
            s.write_at_most = 1;
            s.writes_left = Some(calls);
        });
        let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server());
        ws.feed(vec![0u8; calls - 6]).await.unwrap();
        let start = Instant::now();
        assert!(matches!(
            ws.close(CloseCode::NORMAL, "").await,
            Err(Error::Protocol(WsError::CloseTimeout))
        ));
        assert_eq!(start.elapsed(), Duration::from_secs(5), "{calls}");
    }
}

/// Once the connection is over, a blocked flush ends, timeout or not, and
/// nothing more is written.
#[tokio::test]
async fn test_async_flush_ends_with_the_connection() {
    let stream = Eager::default();
    stream.set(|s| s.stuck_write = true);
    let conn =
        Connection::server().with_keepalive(Keepalive::new().with_close_timeout(Duration::MAX));
    let (mut recv, mut send) = WebSocket::from_upgraded(stream.clone(), &[], conn).split();
    let sender = tokio::spawn(async move { (send.send("stuck").await, send) });
    tokio::task::yield_now().await;
    stream.set(|s| s.eof = true);
    // An end of input is a failure whose outcome is held for the output:
    // without a close timeout that is for ever, so fail the writes as well.
    assert!(once(pin!(recv.recv())).await.is_pending());
    stream.set(|s| s.fail_write = true);
    assert!(matches!(
        recv.recv().await,
        Some(Err(Error::Protocol(WsError::UnexpectedEof)))
    ));
    let (result, mut send) = timeout(Duration::from_secs(5), sender)
        .await
        .expect("the sender is stranded")
        .unwrap();
    assert!(matches!(result, Err(Error::Io(_))));
    stream.set(|s| s.fail_write = false);
    assert!(send.flush().await.is_err());
    assert!(stream.output().is_empty());
}

#[tokio::test]
async fn test_async_finish_reports_a_failed_shutdown() {
    let stream = Eager::default();
    stream.set(|s| {
        s.input = server_frame(0x8, true, b"");
        s.write_at_most = 64;
        s.eof = true;
        s.fail_shutdown = Some(io::ErrorKind::ConnectionAborted);
    });
    let conn = common::masks::client([1; 32]);
    let mut ws = WebSocket::from_upgraded(stream.clone(), &[], conn);
    assert!(next(&mut ws).await.is_close());
    assert!(matches!(ws.finish().await, Err(Error::Io(_))));
    // It is told once and not tried again.
    ws.finish().await.unwrap();
    assert_eq!(stream.0.lock().unwrap().shutdowns, 1);
}

/// A server that cannot end its output waits for nobody, though the peer is silent.
#[tokio::test(start_paused = true)]
async fn test_async_finish_does_not_wait_behind_a_failed_shutdown() {
    let stream = Eager::default();
    stream.set(|s| {
        s.input = client_frame(0x8, true, b"");
        s.write_at_most = 64;
        s.fail_shutdown = Some(io::ErrorKind::ConnectionAborted);
    });
    let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server());
    let start = Instant::now();
    assert!(matches!(ws.finish().await, Err(Error::Io(_))));
    ws.finish().await.unwrap();
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert_eq!(stream.0.lock().unwrap().shutdowns, 1);
}

/// This end has begun to close when the peer breaks the protocol and goes on sending.
/// `finish` takes that in and waits for the peer's end before it tells the violation, or
/// leaves it to `recv` if it is given up.
#[tokio::test(start_paused = true)]
async fn test_async_finish_waits_for_the_peer_behind_a_violation() {
    let violation = |e: Error| matches!(e, Error::Protocol(WsError::UnmaskedFrame));
    for given_up in [false, true] {
        let stream = Eager::default();
        stream.set(|s| s.write_at_most = 64);
        let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server());
        {
            let mut finish = pin!(ws.finish());
            assert!(once(finish.as_mut()).await.is_pending());
            assert_eq!(
                stream.output(),
                server_frame(0x8, true, &close_payload(1000, ""))
            );
            for _ in 0..2 {
                stream.set(|s| {
                    s.input = server_frame(0x1, true, b"no");
                    s.input.extend([7; 9000]);
                });
                assert!(once(finish.as_mut()).await.is_pending());
                let s = stream.0.lock().unwrap();
                assert!(s.input.is_empty(), "left unread");
                assert_eq!(s.shutdowns, 1);
            }
            if !given_up {
                stream.set(|s| s.eof = true);
                assert!(violation(finish.await.unwrap_err()));
            }
        }
        if given_up {
            assert!(violation(ws.recv().await.unwrap().unwrap_err()));
            assert!(ws.recv().await.is_none());
            stream.set(|s| s.eof = true);
        }
        ws.finish().await.unwrap();
        assert_eq!(stream.0.lock().unwrap().shutdowns, 1);
    }
}

/// The same with a peer that never ends the stream, which costs the close timeout.
#[tokio::test(start_paused = true)]
async fn test_async_finish_behind_a_violation_is_bounded() {
    let stream = Eager::default();
    stream.set(|s| {
        s.write_at_most = 64;
        s.input = server_frame(0x1, true, b"no");
    });
    let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server());
    let start = Instant::now();
    assert!(matches!(
        ws.finish().await,
        Err(Error::Protocol(WsError::UnmaskedFrame))
    ));
    assert_eq!(start.elapsed(), Duration::from_secs(5));
    ws.finish().await.unwrap();
    assert_eq!(start.elapsed(), Duration::from_secs(5));
}

/// A read that the stream puts off is asked for once in a poll, though the
/// writes of that poll go on.
#[tokio::test]
async fn test_async_put_off_read_is_asked_once_per_poll() {
    let stream = Eager::default();
    stream.set(|s| {
        s.write_at_most = 1;
        s.quiet = true;
        s.yielding_reads = true;
    });
    let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server());
    ws.feed("twenty bytes of text").await.unwrap();
    assert!(once(pin!(ws.recv())).await.is_pending());
    let s = stream.0.lock().unwrap();
    assert_eq!((s.output.len(), s.put_off), (22, 1));
}

/// The stream is none of Tokio's and has looked, so it wakes nobody. Without another poll no
/// timer would be armed.
#[tokio::test]
async fn test_async_read_without_budget_is_made_again() {
    use tokio::task::coop;
    #[derive(Default)]
    struct Woken(AtomicBool);
    impl Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let mut ws = WebSocket::from_upgraded(Eager::default(), &[], Connection::server());
    let woken = Arc::<Woken>::default();
    let waker = Waker::from(Arc::clone(&woken));
    let mut receive = pin!(ws.recv());
    poll_fn(|cx| {
        while coop::has_budget_remaining() {
            assert!(pin!(coop::consume_budget()).poll(cx).is_ready());
        }
        let polled = receive.as_mut().poll(&mut Context::from_waker(&waker));
        assert!(polled.is_pending());
        Poll::Ready(())
    })
    .await;
    assert!(woken.0.load(Ordering::SeqCst));
}

/// As TLS does to let the reactor have a turn: the task is woken only after the poll.
#[tokio::test(start_paused = true)]
async fn test_async_read_that_says_it_was_put_off_is_no_silence() {
    struct Later(Eager, Arc<AtomicBool>);
    impl AsyncRead for Later {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.1.load(Ordering::SeqCst) {
                straumr_time::put_off();
                return pin!(tokio::task::yield_now()).poll(cx).map(Ok);
            }
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for Later {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, bytes)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }
    let (stream, later) = (Eager::default(), Arc::<AtomicBool>::default());
    let idle = Keepalive::new().with_idle_timeout(Duration::from_secs(1));
    let conn = Connection::server().with_keepalive(idle);
    let io = Later(stream.clone(), Arc::clone(&later));
    let mut ws = WebSocket::from_upgraded(io, &[], conn);
    let mut receive = pin!(ws.recv());
    assert!(once(receive.as_mut()).await.is_pending());
    later.store(true, Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(once(receive.as_mut()).await.is_pending());
    stream.set(|s| s.input = client_frame(0x1, true, b"here"));
    later.store(false, Ordering::SeqCst);
    let message = receive.await.unwrap().unwrap();
    assert_eq!(message, Message::text("here"));
}

/// Frames that never complete a message keep the reader busy without an
/// event; the message still times out.
#[tokio::test(start_paused = true)]
async fn test_async_endless_empty_continuations_time_out() {
    let stream = Eager::default();
    stream.set(|s| {
        s.input = client_frame(0x1, false, b"part");
        s.write_at_most = 64;
        s.endless = client_frame(0x0, false, b"").repeat(10);
    });
    let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server());
    let start = Instant::now();
    let mut receive = pin!(ws.recv());
    let error = loop {
        if let Poll::Ready(m) = once(receive.as_mut()).await {
            break m.unwrap().unwrap_err();
        }
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(start.elapsed() < Duration::from_secs(90));
    };
    assert!(matches!(error, Error::Protocol(WsError::MessageTimeout)));
    assert_eq!(start.elapsed(), Duration::from_secs(60));
}

/// A Pong queued between the sink's two steps does not take its room.
#[tokio::test]
async fn test_async_sink_readiness_survives_a_pong() {
    let stream = Eager::default();
    stream.set(|s| s.stuck_write = true);
    let conn = Connection::server().with_limits(Limits::new().with_max_output(4));
    let (mut recv, mut send) = WebSocket::from_upgraded(stream.clone(), &[], conn).split();
    SinkExt::<Message>::flush(&mut send).await.unwrap();
    poll_fn(|cx| SinkExt::poll_ready_unpin(&mut send, cx))
        .await
        .unwrap();
    stream.set(|s| s.input = client_frame(0x9, true, b"p"));
    assert_eq!(
        recv.recv().await.unwrap().unwrap(),
        Message::Ping(ControlPayload::new(b"p").unwrap())
    );
    SinkExt::start_send_unpin(&mut send, Message::text("ab")).unwrap();
}

/// Nor does one that is half written, with the next already behind it.
#[tokio::test]
async fn test_async_sink_readiness_survives_a_half_written_pong() {
    let stream = Eager::default();
    stream.set(|s| {
        s.quiet = true;
        s.write_at_most = 1;
        s.writes_left = Some(1);
        s.input = client_frame(0x9, true, &[b'p'; 125]);
    });
    let conn = Connection::server().with_limits(Limits::new().with_max_output(4));
    let (mut recv, mut send) = WebSocket::from_upgraded(stream.clone(), &[], conn).split();
    poll_fn(|cx| SinkExt::poll_ready_unpin(&mut send, cx))
        .await
        .unwrap();
    for _ in 0..2 {
        let ping = recv.recv().await.unwrap().unwrap();
        assert!(matches!(ping, Message::Ping(_)));
        stream.set(|s| s.input = client_frame(0x9, true, &[b'q'; 125]));
    }
    assert_eq!(stream.output().len(), 1);
    SinkExt::start_send_unpin(&mut send, Message::text("ab")).unwrap();
    // The exemption is the Pongs', not the next message's.
    assert!(matches!(
        SinkExt::start_send_unpin(&mut send, Message::text("cd")),
        Err(Error::Protocol(WsError::OutputFull))
    ));
}

/// A Close needs no room in the queue: one behind a large message that the
/// peer does not read is bounded like any other.
#[tokio::test(start_paused = true)]
async fn test_async_close_behind_a_full_queue_times_out() {
    let stream = Eager::default();
    stream.set(|s| s.stuck_write = true);
    let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server());
    ws.feed(vec![0u8; 1 << 20]).await.unwrap();
    let start = Instant::now();
    let closed = timeout(Duration::from_secs(60), ws.close(CloseCode::NORMAL, "")).await;
    assert!(matches!(
        closed.expect("the close waits for ever"),
        Err(Error::Protocol(WsError::CloseTimeout))
    ));
    assert_eq!(start.elapsed(), Duration::from_secs(5));
}

/// A stream that can no longer be written may still hold what the peer said
/// last, and why it left.
#[tokio::test]
async fn test_async_failed_send_does_not_hide_the_peers_close() {
    let stream = Eager::default();
    stream.set(|s| {
        s.fail_write = true;
        s.input = [
            client_frame(0x1, true, b"last words"),
            client_frame(0x8, true, &close_payload(1008, "no")),
        ]
        .concat();
    });
    let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server());
    assert!(matches!(ws.send("x").await, Err(Error::Io(_))));
    assert_eq!(next(&mut ws).await, Message::text("last words"));
    assert_eq!(
        next(&mut ws).await,
        Message::Close(Some(OwnedCloseFrame {
            code: CloseCode::POLICY_VIOLATION,
            reason: "no".into()
        }))
    );
    assert!(matches!(ws.recv().await, Some(Err(Error::Io(_)))));
    assert!(ws.recv().await.is_none());

    // With nothing there, exactly one reactor turn precedes the failure.
    let stream = Eager::default();
    stream.set(|s| s.fail_write = true);
    let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server());
    assert!(matches!(ws.send("x").await, Err(Error::Io(_))));
    assert!(once(pin!(ws.recv())).await.is_pending());
    let failed = once(pin!(ws.recv())).await;
    assert!(matches!(failed, Poll::Ready(Some(Err(Error::Io(_))))));
    assert!(ws.recv().await.is_none());

    // What came of a turn is followed by another one, for the rest of it.
    let stream = Eager::default();
    stream.set(|s| s.fail_write = true);
    let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server());
    assert!(matches!(ws.send("x").await, Err(Error::Io(_))));
    assert!(once(pin!(ws.recv())).await.is_pending());
    let mut close = client_frame(0x8, true, &close_payload(1000, ""));
    let rest = close.split_off(3);
    stream.set(|s| s.input = close);
    assert!(once(pin!(ws.recv())).await.is_pending());
    stream.set(|s| s.input = rest);
    assert_eq!(next(&mut ws).await, normal());
    assert!(matches!(ws.recv().await, Some(Err(Error::Io(_)))));
}

#[tokio::test]
async fn failed_send_finds_a_close_before_the_reactor_does() {
    use std::io::Write;
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let socket = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let mut peer = listener.accept().unwrap().0;
    peer.write_all(&client_frame(0x8, true, &close_payload(1000, "")))
        .unwrap();
    assert_ne!(socket.peek(&mut [0]).unwrap(), 0);
    socket.set_nonblocking(true).unwrap();
    let (reader, _writer) = tokio::io::split(TcpStream::from_std(socket).unwrap());
    let (writer, other) = duplex(1);
    drop(other);
    let stream = tokio::io::join(reader, writer);
    let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server());
    assert!(matches!(ws.send("x").await, Err(Error::Io(_))));
    assert_eq!(next(&mut ws).await, normal());
    assert!(matches!(ws.recv().await, Some(Err(Error::Io(_)))));
}

/// tokio makes a stream say "not now" when the task has used its share of the
/// turn. That is not a stream with nothing in it.
#[tokio::test(start_paused = true)]
async fn test_async_a_spent_task_is_not_an_idle_peer() {
    let (stream, mut peer) = duplex(4096);
    let conn = Connection::server()
        .with_keepalive(Keepalive::new().with_idle_timeout(Duration::from_secs(10)));
    let mut ws = WebSocket::from_upgraded(stream, &[], conn);
    sleep(Duration::from_secs(60)).await;
    peer.write_all(&client_frame(0x1, true, b"here"))
        .await
        .unwrap();
    let mut spent = false;
    let mut receive = pin!(ws.recv());
    let got = poll_fn(|cx| {
        if !spent {
            spent = true;
            // Uses up what the task may do in this poll.
            while pin!(tokio::task::consume_budget()).poll(cx).is_ready() {}
        }
        receive.as_mut().poll(cx)
    })
    .await;
    assert_eq!(got.unwrap().unwrap(), Message::text("here"));
}

/// Ending a connection that has already failed is bounded too.
#[tokio::test(start_paused = true)]
async fn test_async_finish_after_a_failure_is_bounded() {
    let stream = Eager::default();
    stream.set(|s| {
        s.fail_write = true;
        s.stuck_shutdown = true;
    });
    let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server());
    assert!(ws.send("x").await.is_err());
    let start = Instant::now();
    assert!(matches!(ws.recv().await, Some(Err(Error::Io(_)))));
    // The time runs from the failure, not from here.
    sleep(Duration::from_secs(3)).await;
    let finished = timeout(Duration::from_secs(60), ws.finish()).await;
    assert!(matches!(
        finished.expect("finish waits for ever"),
        Err(Error::Protocol(WsError::CloseTimeout))
    ));
    assert_eq!(start.elapsed(), Duration::from_secs(5));
    // Asked again, and no better: that is not a success.
    assert!(matches!(
        ws.finish().await,
        Err(Error::Protocol(WsError::CloseTimeout))
    ));
}

/// A stream that puts its reads off uses up the search once in each poll, not
/// all of it in the first.
#[tokio::test(start_paused = true)]
async fn test_async_late_search_waits_for_a_stream_that_yields() {
    let stream = Eager::default();
    stream.set(|s| s.write_at_most = 64);
    let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server());
    ws.close(CloseCode::NORMAL, "").await.unwrap();
    stream.set(|s| {
        s.yielding_reads = true;
        s.input = client_frame(0x8, true, &close_payload(1000, ""));
    });
    sleep(Duration::from_secs(6)).await;
    for _ in 0..500 {
        assert!(once(pin!(ws.recv())).await.is_pending());
    }
    stream.set(|s| s.yielding_reads = false);
    assert_eq!(next(&mut ws).await, normal());
}

/// A wake given before the read of the same poll is not lost to it.
#[tokio::test]
async fn test_async_wake_before_the_read_survives_it() {
    let stream = Eager::default();
    stream.set(|s| s.yielding_writes = true);
    let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server());
    ws.feed("x").await.unwrap();
    let count = Arc::new(Count(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&count));
    let mut receive = pin!(ws.recv());
    assert!(
        receive
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    assert_eq!(count.0.load(Ordering::SeqCst), 1);
}

/// A receive that was given up leaves its time behind: it passes once, and the
/// sender sleeps on to its own.
#[tokio::test(start_paused = true)]
async fn test_async_abandoned_receive_does_not_spin_the_sender() {
    let stream = Eager::default();
    stream.set(|s| s.stuck_write = true);
    let keepalive = Keepalive::new().with_idle_timeout(Duration::from_secs(2));
    let conn = Connection::server().with_keepalive(keepalive);
    let (mut recv, mut send) = WebSocket::from_upgraded(stream, &[], conn).split();
    assert!(once(pin!(recv.recv())).await.is_pending());
    let start = Instant::now();
    assert!(matches!(
        send.close(CloseCode::NORMAL, "").await,
        Err(Error::Protocol(WsError::CloseTimeout))
    ));
    assert_eq!(start.elapsed(), Duration::from_secs(5));
}

/// Both halves wait on one timer: a sender with no deadline of its own leaves
/// the receiver's alone.
#[tokio::test(start_paused = true)]
async fn test_async_sender_keeps_the_receivers_timer() {
    let stream = Eager::default();
    stream.set(|s| s.stuck_write = true);
    let keepalive = Keepalive::new()
        .with_close_timeout(Duration::MAX)
        .with_idle_timeout(Duration::from_secs(10));
    let conn = Connection::server().with_keepalive(keepalive);
    let (mut recv, mut send) = WebSocket::from_upgraded(stream, &[], conn).split();
    let mut close = pin!(send.close(CloseCode::NORMAL, ""));
    assert!(once(close.as_mut()).await.is_pending());
    let count = Arc::new(Count(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&count));
    let mut receive = pin!(recv.recv());
    let mut cx = Context::from_waker(&waker);
    assert!(receive.as_mut().poll(&mut cx).is_pending());
    assert!(once(close.as_mut()).await.is_pending());
    sleep(Duration::from_secs(11)).await;
    assert_eq!(count.0.load(Ordering::SeqCst), 1, "the idle timer is gone");
}

/// But not behind anything: a flood, or a stream that never says what it has,
/// ends with the search.
#[tokio::test(start_paused = true)]
async fn test_async_late_search_is_bounded() {
    let endless: [fn(&mut EagerState); 3] = [
        |s| s.endless = client_frame(0x1, true, b"more").repeat(1000),
        |s| s.interrupted_reads = true,
        |s| s.yielding_reads = true,
    ];
    for flood in endless {
        let stream = Eager::default();
        stream.set(|s| s.write_at_most = 64);
        let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server());
        ws.close(CloseCode::NORMAL, "").await.unwrap();
        stream.set(flood);
        sleep(Duration::from_secs(6)).await;
        assert!(matches!(
            ws.recv().await,
            Some(Err(Error::Protocol(WsError::CloseTimeout)))
        ));
        assert_eq!(ws.connection().state(), straumr_ws::State::Closed);
        assert!(ws.connection().should_close_transport());
        assert_eq!(ws.connection().next_deadline(), None);
        assert!(ws.recv().await.is_none());
    }
}

/// A keepalive Ping between the sink's two steps takes no room either, and a
/// Pong queued after it does not remove it.
#[tokio::test(start_paused = true)]
async fn test_async_sink_readiness_survives_a_keepalive_ping() {
    let stream = Eager::default();
    stream.set(|s| {
        s.stuck_write = true;
        s.write_at_most = 1 << 10;
        s.input = client_frame(0x9, true, b"a");
    });
    let conn =
        Connection::server()
            .with_limits(Limits::new().with_max_output(20))
            .with_keepalive(Keepalive::new().with_ping_interval(
                straumr_ws::NonZeroDuration::new(Duration::from_secs(1)).unwrap(),
            ));
    let (mut recv, mut send) = WebSocket::from_upgraded(stream.clone(), &[], conn).split();
    poll_fn(|cx| SinkExt::poll_ready_unpin(&mut send, cx))
        .await
        .unwrap();
    assert_eq!(
        recv.recv().await.unwrap().unwrap(),
        Message::Ping(ControlPayload::new(b"a").unwrap())
    );
    assert!(timeout(Duration::from_secs(2), recv.recv()).await.is_err());
    stream.set(|s| s.input = client_frame(0x9, true, b"b"));
    assert_eq!(
        recv.recv().await.unwrap().unwrap(),
        Message::Ping(ControlPayload::new(b"b").unwrap())
    );
    SinkExt::start_send_unpin(&mut send, Message::text("x".repeat(18))).unwrap();
    stream.set(|s| s.stuck_write = false);
    SinkExt::<Message>::flush(&mut send).await.unwrap();
    let frames = common::decode_frames(&stream.output());
    let codes: Vec<u8> = frames.iter().map(|f| f.0.as_u8()).collect();
    assert_eq!(codes, [0xA, 0x9, 0xA, 0x1]);
}

#[tokio::test]
async fn test_async_interrupted_flush_and_shutdown_go_on() {
    let stream = Eager::default();
    stream.set(|s| {
        s.write_at_most = 64;
        s.interrupts = 2;
    });
    let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server());
    ws.send("x").await.unwrap();
    stream.set(|s| {
        s.interrupts = 2;
        s.input = client_frame(0x8, true, b"");
    });
    assert!(next(&mut ws).await.is_close());
    assert!(ws.recv().await.is_none());
}

/// A stream that takes one byte per call and has the peer's Close ready: both
/// directions move, whatever the queue holds.
#[tokio::test]
async fn test_async_slow_writer_does_not_hide_a_close() {
    let stream = Eager::default();
    stream.set(|s| s.write_at_most = 1);
    let ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server());
    let (mut recv, mut send) = ws.split();
    send.feed(vec![0u8; 50_000]).await.unwrap();
    stream.set(|s| s.input = client_frame(0x8, true, b""));
    // The close starts its deadline, and stops admission, at once.
    drop(once(pin!(recv.recv())).await);
    assert!(matches!(send.feed("late").await, Err(Error::Closed)));
    let calls = stream.0.lock().unwrap().written_calls;
    assert!(calls <= 64, "{calls} writes in one poll");
    let mut polls = 1;
    let mut receive = pin!(recv.recv());
    let message = loop {
        polls += 1;
        if let Poll::Ready(m) = once(receive.as_mut()).await {
            break m;
        }
    };
    assert_eq!(message.unwrap().unwrap(), Message::Close(None));
    assert!(
        polls > 50_000 / 64,
        "{polls} polls: the budget did not hold"
    );
    assert_eq!(stream.output().len(), 50_004 + 2);
}

#[tokio::test(start_paused = true)]
async fn test_async_keepalive_pings_then_gives_up() {
    let (stream, mut peer) = duplex(4096);
    let keepalive = Keepalive::new()
        .with_ping_interval(straumr_ws::NonZeroDuration::new(Duration::from_secs(30)).unwrap())
        .with_idle_timeout(Duration::from_secs(75));
    let conn = Connection::server().with_keepalive(keepalive);
    let mut ws = WebSocket::from_upgraded(stream, &[], conn);
    let start = Instant::now();
    let watch = async {
        let mut ping = [0; 10];
        let _ = peer.read_exact(&mut ping).await.unwrap();
        assert_eq!((ping[0], ping[1]), (0x89, 8));
        assert_eq!(start.elapsed(), Duration::from_secs(30));
        // The answer starts the count again.
        peer.write_all(&client_frame(0xA, true, &ping[2..]))
            .await
            .unwrap();
        let _ = peer.read_exact(&mut ping).await.unwrap();
        assert_eq!(start.elapsed(), Duration::from_secs(60));
        let mut close = [0; 4];
        let _ = peer.read_exact(&mut close).await.unwrap();
        assert_eq!(close, [0x88, 2, 0x03, 0xE9]);
    };
    let gone = async {
        assert!(matches!(next(&mut ws).await, Message::Pong(_)));
        ws.recv().await
    };
    let (error, ()) = tokio::join!(gone, watch);
    assert!(matches!(
        error,
        Some(Err(Error::Protocol(WsError::IdleTimeout)))
    ));
    assert_eq!(start.elapsed(), Duration::from_secs(30 + 75));
}

/// A peer that never finishes its message times out, whatever else it sends.
#[tokio::test(start_paused = true)]
async fn test_async_unfinished_message_times_out_under_a_ping_flood() {
    let (stream, mut peer) = duplex(4096);
    let (mut recv, mut send) = server(stream).split();
    peer.write_all(&client_frame(0x1, false, b"part"))
        .await
        .unwrap();
    let start = Instant::now();
    let flood = tokio::spawn(async move {
        loop {
            let both = [client_frame(0x9, true, b"p"), client_frame(0x0, false, b"")].concat();
            if peer.write_all(&both).await.is_err() {
                return;
            }
            let mut pongs = [0; 512];
            drop(timeout(Duration::from_millis(1), peer.read(&mut pongs)).await);
            sleep(Duration::from_millis(250)).await;
        }
    });
    let error = loop {
        match recv.recv().await.unwrap() {
            Ok(Message::Ping(_)) => {}
            Ok(other) => panic!("{other:?}"),
            Err(e) => break e,
        }
        // Once the message is overdue nothing more is admitted, even while
        // the last Ping is still being delivered.
        if start.elapsed() >= Duration::from_secs(61) {
            assert!(matches!(send.feed("x").await, Err(Error::Closed)));
        }
    };
    assert!(matches!(error, Error::Protocol(WsError::MessageTimeout)));
    let took = start.elapsed().as_secs();
    assert!((60..=61).contains(&took), "{took} s");
    drop((recv, send));
    flood.await.unwrap();
}

/// Neither does a frame header, or a control frame, sent a byte at a time.
#[tokio::test(start_paused = true)]
async fn test_async_trickled_frames_time_out() {
    let ping = client_frame(0x9, true, &[0; 125]);
    let header = raw(0x82, true, &[0; 70_000]);
    for (wire, every) in [(&ping[..], 1), (&header[..14], 10)] {
        let (stream, mut peer) = duplex(4096);
        let conn = Connection::server().with_keepalive(
            Keepalive::new()
                .with_idle_timeout(Duration::from_secs(20))
                .with_message_timeout(Duration::from_secs(60)),
        );
        let mut ws = WebSocket::from_upgraded(stream, &[], conn);
        let start = Instant::now();
        let trickle = async {
            for byte in wire {
                if peer.write_all(&[*byte]).await.is_err() {
                    return;
                }
                sleep(Duration::from_secs(every)).await;
            }
        };
        let (error, ()) = tokio::join!(
            async {
                let e = ws.recv().await.unwrap().unwrap_err();
                let at = start.elapsed();
                drop(ws);
                (e, at)
            },
            trickle
        );
        assert!(
            matches!(error.0, Error::Protocol(WsError::MessageTimeout)),
            "{:?}",
            error.0
        );
        assert_eq!(error.1.as_secs(), 60);
    }
}

/// A client reads the 1009 and its reason, though it was still sending.
#[tokio::test]
async fn test_async_finish_lets_the_close_survive_unread_input() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let policy = AcceptPolicy::new().with_limits(Limits::new().with_max_message(1000));
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (mut ws, _) = ws::accept_with(stream, &policy).await.unwrap();
        let error = ws.recv().await.unwrap().unwrap_err();
        ws.finish().await.unwrap();
        error
    });
    let stream = TcpStream::connect(&addr).await.unwrap();
    let (mut recv, mut send) = ws::connect(stream, &addr, "/").await.unwrap().split();
    let sending = tokio::spawn(async move {
        drop(send.send(vec![0u8; 8 << 20]).await);
    });
    assert_eq!(
        recv.recv().await.unwrap().unwrap(),
        Message::Close(Some(OwnedCloseFrame {
            code: CloseCode::MESSAGE_TOO_BIG,
            reason: String::new()
        }))
    );
    sending.abort();
    drop(sending.await);
    drop(recv);
    assert!(matches!(
        server.await.unwrap(),
        Error::Protocol(WsError::FrameTooLarge | WsError::MessageTooLarge)
    ));
}

#[tokio::test(start_paused = true)]
async fn test_async_unanswered_close_times_out() {
    let (stream, mut peer) = duplex(1024);
    let (mut recv, mut send) = client(stream).split();
    let start = Instant::now();
    send.close(CloseCode::GOING_AWAY, "").await.unwrap();
    assert!(matches!(
        send.close(CloseCode::NORMAL, "").await,
        Err(Error::Closed)
    ));
    // What was on its way still arrives, and does not extend the wait.
    peer.write_all(&server_frame(0x1, true, b"crossed"))
        .await
        .unwrap();
    assert_eq!(
        recv.recv().await.unwrap().unwrap(),
        Message::text("crossed")
    );
    sleep(Duration::from_secs(3)).await;
    assert!(matches!(
        recv.finish().await,
        Err(Error::Protocol(WsError::CloseTimeout))
    ));
    assert_eq!(start.elapsed(), Duration::from_secs(5));
    recv.finish().await.unwrap();
}

/// A Close that cannot even be written is bounded too, with nobody receiving.
#[tokio::test(start_paused = true)]
async fn test_async_close_into_a_full_pipe_times_out() {
    let (stream, _peer) = duplex(1);
    let (recv, mut send) = server(stream).split();
    drop(recv);
    let start = Instant::now();
    assert!(matches!(
        send.close(CloseCode::NORMAL, "").await,
        Err(Error::Protocol(WsError::CloseTimeout))
    ));
    assert_eq!(start.elapsed(), Duration::from_secs(5));
}

#[tokio::test]
async fn test_async_prepared_broadcast_reaches_every_half() {
    let mut receivers = Vec::new();
    let mut senders = Vec::new();
    for _ in 0..50 {
        let (a, b) = duplex(64);
        let (recv, send) = server(a).split();
        senders.push((recv, send));
        receivers.push(client(b));
    }
    let update = PreparedMessage::text(&"tick ".repeat(100));
    let sending = tokio::spawn(async move {
        for (_, send) in &mut senders {
            send.send_prepared(&update).await.unwrap();
        }
        senders
    });
    for c in &mut receivers {
        assert_eq!(next(c).await, Message::Text("tick ".repeat(100)));
    }
    drop(sending.await.unwrap());
    // Only a server can send one: a client masks each frame.
    let (a, _b) = duplex(64);
    assert!(matches!(
        client(a).send_prepared(&PreparedMessage::text("x")).await,
        Err(Error::Protocol(WsError::Refused(
            straumr_ws::CallRefusal::ClientCannotSendPrepared
        )))
    ));
}

/// The traits the users' code is written against, with futures' own split.
#[tokio::test]
async fn test_async_stream_and_sink() {
    let (a, b) = duplex(32);
    let (mut sink, mut source) = client(a).split_futures();
    let echo = tokio::spawn(async move {
        let mut ws = server(b);
        while let Some(Ok(message)) = StreamExt::next(&mut ws).await {
            if message.is_data() {
                SinkExt::send(&mut ws, message).await.unwrap();
            }
        }
    });
    let mut items = stream::iter((0..20).map(|i| Ok(Message::Text("m".repeat(i * 10)))));
    let sending = tokio::spawn(async move {
        sink.send_all(&mut items).await.unwrap();
        sink
    });
    for i in 0..20 {
        assert_eq!(
            StreamExt::next(&mut source).await.unwrap().unwrap(),
            Message::Text("m".repeat(i * 10))
        );
    }
    let mut sink = sending.await.unwrap();
    SinkExt::close(&mut sink).await.unwrap();
    SinkExt::close(&mut sink).await.unwrap();
    assert!(matches!(
        SinkExt::send(&mut sink, Message::text("x")).await,
        Err(Error::Closed)
    ));
    assert_eq!(
        StreamExt::next(&mut source).await.unwrap().unwrap(),
        normal()
    );
    assert!(StreamExt::next(&mut source).await.is_none());
    echo.await.unwrap();
}

/// `futures_util`'s `split`, under a name that does not lose to the inherent
/// one.
trait SplitFutures: Sized {
    fn split_futures(self) -> (stream::SplitSink<Self, Message>, stream::SplitStream<Self>);
}

impl SplitFutures for WebSocket<DuplexStream> {
    fn split_futures(self) -> (stream::SplitSink<Self, Message>, stream::SplitStream<Self>) {
        StreamExt::split(self)
    }
}

/// Limits given to the handshake hold for bytes that came with the 101.
#[tokio::test]
async fn test_async_client_limits_hold_from_the_first_byte() {
    let (mut peer, stream) = duplex(4096);
    let hs = ClientHandshake::with_nonce(*b"the sample nonce")
        .with_limits(Limits::new().with_max_message(200));
    let answer = async {
        let mut head = [0; 1024];
        let _ = peer.read(&mut head).await.unwrap();
        let mut response = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
            Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
            .to_vec();
        response.extend(server_frame(0x1, true, b"first"));
        response.extend(server_frame(0x1, true, &[b'x'; 201]));
        peer.write_all(&response).await.unwrap();
    };
    let (connected, ()) = tokio::join!(ws::connect_with(stream, "a", "/", &hs), answer);
    let (mut ws, _) = connected.unwrap();
    assert_eq!(next(&mut ws).await, Message::text("first"));
    // The unset frame limit follows the message limit and is checked first.
    assert!(matches!(
        ws.recv().await,
        Some(Err(Error::Protocol(WsError::FrameTooLarge)))
    ));
}

/// The futures can move between threads, and the halves apart.
#[test]
fn test_async_types_are_send() {
    fn assert_send<T: Send>(_: T) {}
    fn assert<T: Send + Sync + Unpin>() {}
    assert::<WebSocket<TcpStream>>();
    assert::<RecvHalf<TcpStream>>();
    assert::<SendHalf<TcpStream>>();
    fn futures(ws: &mut WebSocket<TcpStream>) {
        assert_send(ws.recv());
        assert_send(ws.send("x"));
        assert_send(ws.finish());
    }
    let _ = futures;
}

#[tokio::test]
async fn feed_admits_exact_wire_size_without_writing() {
    for masked in [false, true] {
        let (stream, _peer) = duplex(1);
        let conn = if masked {
            common::masks::client([5; 32])
        } else {
            Connection::server()
        };
        // Empty data, two 125-byte pieces and an empty Pong, plus client masks.
        let limit = 2 + 2 * 127 + 2 + if masked { 4 * 4 } else { 0 };
        let limits = Limits::new()
            .try_with_send_frame(125)
            .unwrap()
            .with_send_ahead(limit);
        let mut ws = WebSocket::from_upgraded(stream, &[], conn.with_limits(limits));
        ws.feed("").await.unwrap();
        assert!(matches!(
            once(pin!(ws.feed(vec![7; 250]))).await,
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            once(pin!(ws.feed(Message::Pong(ControlPayload::default())))).await,
            Poll::Ready(Ok(()))
        ));
        assert!(once(pin!(ws.feed(""))).await.is_pending());
    }
}

#[tokio::test(start_paused = true)]
async fn test_driver_clock_final_fragment_arrives_during_wait() {
    let (stream, mut peer) = duplex(4096);
    let (mut recv, mut send) = client(stream).split();
    peer.write_all(&server_frame(1, false, b"a")).await.unwrap();
    assert!(once(pin!(recv.recv())).await.is_pending());
    sleep(Duration::from_secs(61)).await;
    let rest = [
        server_frame(9, true, b"ping"),
        server_frame(0, true, b"b"),
        server_frame(1, false, b"later"),
    ]
    .concat();
    peer.write_all(&rest).await.unwrap();
    assert!(matches!(recv.recv().await, Some(Ok(Message::Ping(_)))));
    send.feed("still open").await.unwrap();
    assert_eq!(recv.recv().await.unwrap().unwrap(), Message::text("ab"));
    assert!(matches!(
        recv.recv().await,
        Some(Err(Error::Protocol(WsError::MessageTimeout)))
    ));
}

#[tokio::test(start_paused = true)]
async fn test_driver_clock_lingering_read_error_reaches_finish() {
    let stream = Eager::default();
    let mut ws = WebSocket::from_upgraded(
        stream.clone(),
        &[0x88, 0],
        Connection::try_client().unwrap(),
    );
    assert_eq!(next(&mut ws).await, Message::Close(None));
    stream.set(|s| s.fail_read = true);
    // Both Closes are through, so the peer has only left, and nobody is there to say more to.
    ws.finish().await.unwrap();
    ws.finish().await.unwrap();
    assert_eq!(stream.0.lock().unwrap().shutdowns, 0);

    // This one has broken the protocol, and may not have heard so.
    let stream = Eager::default();
    stream.set(|s| {
        s.write_at_most = 64;
        s.input = server_frame(0x1, true, b"no");
    });
    let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server());
    assert!(matches!(ws.recv().await, Some(Err(Error::Protocol(_)))));
    stream.set(|s| s.fail_read = true);
    assert!(matches!(
        ws.finish().await,
        Err(Error::Io(e)) if e.kind() == io::ErrorKind::ConnectionReset
    ));
    ws.finish().await.unwrap();
}

/// The client has left before the server could end its output. A stream that says so may do
/// nothing with a flush but wait.
#[tokio::test(start_paused = true)]
async fn a_client_that_has_left_behind_the_close_is_no_failure() {
    use io::ErrorKind::{BrokenPipe, ConnectionReset, NotConnected};
    for kind in [ConnectionReset, BrokenPipe, NotConnected] {
        let stream = Eager::default();
        stream.set(|s| {
            s.input = client_frame(0x8, true, b"");
            s.write_at_most = 64;
            s.stick_after_flush = true;
            s.fail_shutdown = Some(kind);
        });
        let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server());
        let start = Instant::now();
        assert!(ws.recv().await.unwrap().unwrap().is_close(), "{kind:?}");
        assert!(ws.recv().await.is_none(), "{kind:?}");
        ws.finish().await.unwrap();
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert_eq!(stream.0.lock().unwrap().shutdowns, 1);
    }
}

#[tokio::test]
async fn test_driver_opening_yields_during_interrupted_reads() {
    let stream = Eager::default();
    stream.set(|s| s.read_interrupts = 256);
    let policy = AcceptPolicy::new();
    let mut accept = pin!(ws::accept_with(stream.clone(), &policy));
    assert!(once(accept.as_mut()).await.is_pending());
    assert!(stream.0.lock().unwrap().read_interrupts > 0);
    let mut request = Vec::new();
    ClientHandshake::with_nonce([0; 16])
        .write_request("example.com", "/", &mut request)
        .unwrap();
    stream.set(|s| s.input = request);
    accept.await.unwrap();
}

#[tokio::test]
async fn test_driver_opening_no_switch_after_deadline() {
    use straumr_test_support::HandClock;
    struct LateRead(Eager, Arc<HandClock>);
    impl AsyncRead for LateRead {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.1.advance(Duration::from_secs(1));
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for LateRead {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, bytes)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            unreachable!()
        }
    }
    let stream = Eager::default();
    stream.set(|s| {
        ClientHandshake::with_nonce([0; 16])
            .write_request("example.com", "/", &mut s.input)
            .unwrap();
    });
    let clock = HandClock::new();
    let deadline = straumr_ws::Cutoff::after(clock.handle(), Duration::from_secs(1));
    let result = ws::accept_until(
        LateRead(stream.clone(), clock),
        &AcceptPolicy::new(),
        &deadline,
    )
    .await;
    assert!(result.err().unwrap().is_timeout());
    assert!(stream.output().is_empty());
}

#[tokio::test(start_paused = true)]
async fn test_driver_clock_interrupted_shutdown_at_expiry() {
    let stream = Eager::default();
    let mut ws = WebSocket::from_upgraded(
        stream.clone(),
        &[0x88, 0],
        Connection::try_client().unwrap(),
    );
    assert_eq!(next(&mut ws).await, Message::Close(None));
    sleep(Duration::from_secs(6)).await;
    stream.set(|s| s.interrupts = 1);
    assert!(matches!(
        ws.finish().await,
        Err(Error::Protocol(WsError::CloseTimeout))
    ));
    ws.finish().await.unwrap();
}

/// A pipe that is full from the start. What the peer reads makes room.
async fn full() -> (DuplexStream, DuplexStream) {
    use tokio::io::AsyncWriteExt;
    let (mut near, far) = tokio::io::duplex(8);
    near.write_all(&[0; 8]).await.unwrap();
    (near, far)
}

fn is_write_timeout<T>(result: &Result<T, Error>) -> bool {
    matches!(result, Err(Error::Protocol(WsError::WriteTimeout)))
}

const WRITE: Duration = Duration::from_secs(10);

/// The peer reads nothing. The time counts from the last byte it took.
#[tokio::test(start_paused = true)]
async fn test_async_write_timeout_ends_a_send() {
    use tokio::io::AsyncReadExt;
    let (near, mut far) = full().await;
    let conn = Connection::server().with_write_timeout(WRITE);
    let mut ws = WebSocket::from_upgraded(near, &[], conn);
    let begun = tokio::time::Instant::now();
    let (sent, _far) = tokio::join!(ws.send("0123456789"), async {
        tokio::time::sleep(WRITE / 2).await;
        far.read_exact(&mut [0; 4]).await.unwrap();
        far
    });
    assert!(is_write_timeout(&sent), "{sent:?}");
    let took = begun.elapsed();
    assert!(took >= WRITE * 3 / 2 && took < WRITE * 2, "{took:?}");
    assert!(is_write_timeout(&ws.send("x").await));
    assert!(is_write_timeout(&ws.recv().await.unwrap()));
    assert!(ws.recv().await.is_none());
}

/// A send that is given up and made again does not start the time over, and one that
/// nobody has made for long loses no peer that has room by then.
#[tokio::test(start_paused = true)]
async fn test_async_write_timeout_survives_cancellation() {
    use tokio::io::AsyncReadExt;
    let conn = || Connection::server().with_write_timeout(WRITE);
    let (near, _far) = full().await;
    let mut ws = WebSocket::from_upgraded(near, &[], conn());
    ws.feed("0123456789").await.unwrap();
    let begun = tokio::time::Instant::now();
    let end = loop {
        if let Ok(end) = tokio::time::timeout(WRITE / 4, ws.flush()).await {
            break end;
        }
    };
    assert!(is_write_timeout(&end), "{end:?}");
    assert!(begun.elapsed() < WRITE * 5 / 4);

    let (near, mut far) = full().await;
    let mut ws = WebSocket::from_upgraded(near, &[], conn());
    ws.feed("0123").await.unwrap();
    assert!(once(pin!(ws.flush())).await.is_pending());
    tokio::time::sleep(WRITE * 3).await;
    far.read_exact(&mut [0; 8]).await.unwrap();
    ws.flush().await.unwrap();
}

/// It covers the Pong that a receive writes, and both halves hear of it.
#[tokio::test(start_paused = true)]
async fn test_async_write_timeout_covers_what_a_receive_writes() {
    use tokio::io::AsyncWriteExt;
    let (near, mut far) = full().await;
    let conn = Connection::server().with_write_timeout(WRITE);
    let (mut recv, mut send) = WebSocket::from_upgraded(near, &[], conn).split();
    far.write_all(&client_frame(9, true, b"")).await.unwrap();
    let begun = tokio::time::Instant::now();
    let receiver = async {
        assert!(matches!(recv.recv().await, Some(Ok(Message::Ping(_)))));
        recv.recv().await
    };
    let (end, sent) = tokio::join!(receiver, send.send("behind it"));
    assert!(is_write_timeout(&end.unwrap()) && is_write_timeout(&sent));
    assert!(begun.elapsed() >= WRITE && begun.elapsed() < WRITE * 5 / 4);
}

/// A receiver that waits without any timer gets one, from either half, and it counts from
/// then on.
#[tokio::test(start_paused = true)]
async fn test_async_keepalive_can_be_changed_while_a_receive_waits() {
    let second = Duration::from_secs(1);
    let idle = |n: u32| Keepalive::new().with_idle_timeout(second * n);
    let ends_at = |begun: tokio::time::Instant, seconds: u32| {
        let took = begun.elapsed();
        assert!(
            took >= second * seconds && took < second * (seconds + 1),
            "{took:?}"
        );
    };
    let (near, _far) = tokio::io::duplex(64);
    let (mut recv, mut send) = WebSocket::from_upgraded(near, &[], Connection::server()).split();
    let begun = tokio::time::Instant::now();
    let setter = async {
        tokio::time::sleep(second * 100).await;
        send.set_keepalive(idle(50));
        // And with a later one armed, then an earlier one.
        tokio::time::sleep(second * 20).await;
        send.set_keepalive(idle(60));
        tokio::time::sleep(second * 10).await;
        send.set_keepalive(idle(5));
    };
    let (end, ()) = tokio::join!(recv.recv(), setter);
    assert!(matches!(
        end,
        Some(Err(Error::Protocol(WsError::IdleTimeout)))
    ));
    ends_at(begun, 135);

    // Before the split, and by the receiving half, with a Ping.
    let (near, mut far) = tokio::io::duplex(64);
    let mut ws = WebSocket::from_upgraded(near, &[], Connection::server());
    ws.set_keepalive(idle(50));
    let (mut recv, _send) = ws.split();
    tokio::time::sleep(second * 100).await;
    let interval = straumr_ws::NonZeroDuration::new(second * 5).unwrap();
    recv.set_keepalive(idle(8).with_ping_interval(interval));
    let begun = tokio::time::Instant::now();
    assert!(matches!(
        recv.recv().await,
        Some(Err(Error::Protocol(WsError::IdleTimeout)))
    ));
    ends_at(begun, 8);
    let mut ping = [0; 2];
    tokio::io::AsyncReadExt::read_exact(&mut far, &mut ping)
        .await
        .unwrap();
    assert_eq!(ping, [0x89, 8]);
}

/// Nobody asked for a time limit, and a silent peer is let go all the same.
#[tokio::test(start_paused = true)]
async fn test_async_plain_openings_have_a_time_limit() {
    use straumr_ws::OPENING_TIMEOUT;
    let begun = tokio::time::Instant::now();
    let (near, _far) = tokio::io::duplex(4096);
    assert!(ws::accept(near).await.unwrap_err().is_timeout());
    assert!(begun.elapsed() >= OPENING_TIMEOUT);
    let (near, _far) = tokio::io::duplex(4096);
    let error = ws::connect(near, "a.example", "/").await.unwrap_err();
    assert!(error.is_timeout());
    let took = begun.elapsed();
    assert!(took >= OPENING_TIMEOUT * 2 && took < OPENING_TIMEOUT * 3);
}

#[tokio::test]
async fn test_async_split_observes_an_unfinished_flood_and_reunites() {
    let stream = Eager::default();
    let mut bytes = client_frame(0x9, true, b"");
    bytes.extend(client_frame(1, false, b""));
    for _ in 0..50 {
        bytes.extend(client_frame(0, false, b""));
    }
    stream.set(|s| s.input = bytes);
    let limits = Limits::new().with_max_output(200);
    let conn = Connection::server()
        .with_limits(limits)
        .with_keepalive(Keepalive::new().with_message_timeout(Duration::MAX));
    let (mut recv, send) = WebSocket::from_upgraded(stream.clone(), &[], conn).split();
    assert!(matches!(recv.recv().await, Some(Ok(Message::Ping(_)))));
    assert!(once(pin!(recv.recv())).await.is_pending());
    assert_eq!(send.stats().data_frames_in(), 51);
    assert_eq!(send.stats().pings_in, 1);
    assert_eq!(send.stats().messages_in, 0);
    assert_eq!(send.stats(), recv.stats());
    assert_eq!(send.state(), recv.state());
    assert_eq!(*recv.limits(), limits);
    assert_eq!(recv.limits(), send.limits());

    let (second, wrong_send) =
        WebSocket::from_upgraded(Eager::default(), &[], Connection::server()).split();
    let (recv, wrong_send) = recv.reunite(wrong_send).unwrap_err();
    second.reunite(wrong_send).unwrap();
    let mut ws = recv.reunite(send).unwrap();
    ws.get_ref()
        .set(|s| s.input = client_frame(0, true, b"end"));
    assert_eq!(next(&mut ws).await, Message::text("end"));
    assert_eq!(ws.connection().stats().data_frames_in(), 52);
}

#[tokio::test(start_paused = true)]
async fn test_async_a_contender_is_not_a_transport_wake() {
    for change in [false, true] {
        let stream = Eager::default();
        let conn = Connection::server()
            .with_keepalive(Keepalive::new().with_idle_timeout(Duration::from_secs(1)));
        let (mut recv, mut send) = WebSocket::from_upgraded(stream.clone(), &[], conn).split();
        assert!(once(pin!(recv.recv())).await.is_pending());
        sleep(Duration::from_secs(2)).await;
        let wakes = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wakes));
        let back = Arc::new(Mutex::new(None));
        let holder = Arc::clone(&back);
        stream.set(|s| {
            s.on_read = Some(Box::new(move || {
                if change {
                    send.set_keepalive(Keepalive::new());
                }
                assert!(
                    pin!(send.flush())
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending()
                );
                *holder.lock().unwrap() = Some(send);
            }));
        });
        let result = once(pin!(recv.recv())).await;
        assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
        if change {
            assert!(result.is_pending());
            assert_eq!(recv.state(), straumr_ws::State::Open);
        } else {
            assert!(matches!(
                result,
                Poll::Ready(Some(Err(Error::Protocol(WsError::IdleTimeout))))
            ));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn test_async_sink_contends_with_receive() {
    for peer_close in [false, true] {
        let stream = Eager::default();
        let conn = Connection::server().with_limits(Limits::new().with_max_output(4));
        let (mut recv, mut send) = WebSocket::from_upgraded(stream.clone(), &[], conn).split();
        poll_fn(|cx| send.poll_ready_unpin(cx)).await.unwrap();
        let back = Arc::new(Mutex::new(None));
        let holder = Arc::clone(&back);
        let wakes = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wakes));
        stream.set(|s| {
            if peer_close {
                s.input = client_frame(8, true, &close_payload(1000, ""));
            }
            s.on_read = Some(Box::new(move || {
                assert!(matches!(
                    send.start_send_unpin(Message::text("abc")),
                    Err(Error::Protocol(WsError::OutputFull))
                ));
                send.start_send_unpin(Message::text("ab")).unwrap();
                assert!(matches!(
                    send.start_send_unpin(Message::text("cd")),
                    Err(Error::Protocol(WsError::OutputFull))
                ));
                assert!(
                    pin!(send.flush())
                        .poll(&mut Context::from_waker(&waker))
                        .is_pending()
                );
                *holder.lock().unwrap() = Some(send);
            }));
        });
        let reader = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&reader));
        let result = pin!(recv.recv()).poll(&mut Context::from_waker(&waker));
        let mut send = back.lock().unwrap().take().unwrap();
        assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
        if peer_close {
            assert!(matches!(result, Poll::Ready(Some(Ok(Message::Close(_))))));
            let mut ws = recv.reunite(send).unwrap();
            assert!(matches!(ws.flush().await, Err(Error::Closed)));
            assert_eq!(ws.connection().stats().messages_out, 0);
        } else {
            assert!(result.is_pending());
            assert_eq!(reader.0.load(Ordering::SeqCst), 1);
            assert_eq!(send.stats().messages_out, 1);
            send.flush().await.unwrap();
            assert_eq!(stream.output(), b"\x81\x02ab");
        }
    }
}

/// The receiver waits for input alone, and no wake comes from the stream or a timer.
#[tokio::test]
async fn test_async_failed_sender_wakes_a_quiet_receiver() {
    type Fails = fn(&mut EagerState);
    let ways: [(&str, Fails); 3] = [
        ("write", |s| s.fail_write = true),
        ("zero", |s| s.zero_write = true),
        ("flush", |s| {
            (s.write_at_most, s.quiet, s.fail_flush) = (100, true, true);
        }),
    ];
    for (way, fails) in ways {
        let stream = Eager::default();
        stream.set(fails);
        let (mut recv, mut send) =
            WebSocket::from_upgraded(stream, &[], Connection::server()).split();
        let wakes = Arc::new(Count(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wakes));
        let mut receive = pin!(recv.recv());
        let mut cx = Context::from_waker(&waker);
        assert!(receive.as_mut().poll(&mut cx).is_pending(), "{way}");
        assert!(matches!(send.send("x").await, Err(Error::Io(_))), "{way}");
        assert_eq!(wakes.0.load(Ordering::SeqCst), 1, "{way}");
        assert!(matches!(receive.await, Some(Err(Error::Io(_)))), "{way}");
    }
}

/// The time moves on without a word to the sleeps, so only the sender can tell the receiver.
#[test]
fn test_async_sender_that_runs_out_of_time_wakes_the_receiver() {
    use straumr_ws::State;
    let second = Duration::from_secs(1);
    let split = |stuck: fn(&mut EagerState), conn: Connection| {
        let clock = ManualClock(Arc::new(Mutex::new(Time {
            now: std::time::Instant::now(),
            alarm: None,
        })));
        let stream = Eager::default();
        stream.set(stuck);
        let handle = Arc::new(clock.clone());
        let halves = WebSocket::from_upgraded_with_clock(stream, &[], conn, handle).split();
        (halves, clock)
    };
    let wakes = Arc::new(Count(AtomicUsize::new(0)));
    let waker = Waker::from(Arc::clone(&wakes));
    let mut cx = Context::from_waker(&waker);
    let mut idle = Context::from_waker(Waker::noop());

    let conn = Connection::server().with_write_timeout(second);
    let ((mut recv, mut send), clock) = split(|s| s.stuck_write = true, conn);
    assert!(pin!(recv.recv()).poll(&mut cx).is_pending());
    {
        let mut sending = pin!(send.send("x"));
        assert!(sending.as_mut().poll(&mut idle).is_pending());
        assert_eq!(wakes.0.load(Ordering::SeqCst), 0);
        clock.0.lock().unwrap().now += second;
        assert!(matches!(
            sending.as_mut().poll(&mut idle),
            Poll::Ready(Err(Error::Protocol(WsError::WriteTimeout)))
        ));
    }
    assert_eq!(wakes.0.swap(0, Ordering::SeqCst), 1);
    assert_eq!(recv.state(), State::Open);

    // The echo of the peer's Close is out, and the flush behind it finds no room. Nothing
    // is tried any more once the time to close is over, and the state was the last before.
    let conn = Connection::server().with_keepalive(Keepalive::new().with_close_timeout(second));
    let stuck: fn(&mut EagerState) = |s| {
        (s.quiet, s.stuck_flush) = (true, true);
        s.write_at_most = 100;
        s.input = client_frame(0x8, true, b"");
    };
    let ((mut recv, mut send), clock) = split(stuck, conn);
    assert!(pin!(recv.recv()).poll(&mut cx).is_pending());
    assert_eq!(recv.state(), State::Closed);
    clock.0.lock().unwrap().now += second;
    assert!(matches!(
        pin!(send.flush()).poll(&mut idle),
        Poll::Ready(Err(Error::Protocol(WsError::CloseTimeout)))
    ));
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
    assert_eq!(recv.state(), State::Closed);
    assert!(matches!(
        pin!(recv.recv()).poll(&mut cx),
        Poll::Ready(Some(Ok(Message::Close(None))))
    ));
    assert!(matches!(
        pin!(recv.recv()).poll(&mut cx),
        Poll::Ready(Some(Err(Error::Protocol(WsError::CloseTimeout))))
    ));
}

#[test]
fn test_async_reserved_close_starts_when_the_engine_accepts_it() {
    let origin = std::time::Instant::now();
    let clock = ManualClock(Arc::new(Mutex::new(Time {
        now: origin,
        alarm: None,
    })));
    let stream = Eager::default();
    let conn = Connection::server()
        .with_keepalive(Keepalive::new().with_close_timeout(Duration::from_secs(1)));
    let (mut recv, mut send) =
        WebSocket::from_upgraded_with_clock(stream.clone(), &[], conn, Arc::new(clock.clone()))
            .split();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        send.poll_ready_unpin(&mut cx),
        Poll::Ready(Ok(()))
    ));
    let during = clock.clone();
    stream.set(|s| {
        s.on_read = Some(Box::new(move || {
            send.start_send_unpin(normal()).unwrap();
            during.advance_to(origin + Duration::from_secs(10));
            send.set_keepalive(Keepalive::new().with_close_timeout(Duration::from_secs(3)));
        }));
    });
    assert!(pin!(recv.recv()).poll(&mut cx).is_pending());
    assert_eq!(recv.state(), straumr_ws::State::Closing);
    assert!(pin!(recv.recv()).poll(&mut cx).is_pending());
    assert_eq!(
        clock.0.lock().unwrap().alarm.as_ref().unwrap().0,
        origin + Duration::from_secs(13)
    );
    clock.advance_to(origin + Duration::from_secs(13));
    assert!(matches!(
        pin!(recv.recv()).poll(&mut cx),
        Poll::Ready(Some(Err(Error::Protocol(WsError::CloseTimeout))))
    ));
}
