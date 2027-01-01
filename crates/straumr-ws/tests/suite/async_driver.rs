//! The tokio driver: both roles over real and in-memory streams, the two
//! halves against each other, cancellation, the end of a connection, timers
//! on a paused clock, and peers that misbehave.

#![cfg(feature = "tokio")]

use crate::common;

#[path = "../async_driver/closing.rs"]
mod closing;
#[path = "../async_driver/halves.rs"]
mod halves;
#[path = "../async_driver/opening.rs"]
mod opening;
#[path = "../async_driver/panics.rs"]
mod panics;
#[path = "../async_driver/sink.rs"]
mod sink;
#[path = "../async_driver/timers.rs"]
mod timers;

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
use straumr_base::time::{Clock, Sleep};
use straumr_test_support::{join_woken, patience, paused, watched};
use straumr_ws::frame::ControlPayload;
use straumr_ws::{
    AcceptPolicy, ClientHandshake, CloseCode, Connection, ConnectionOptions, Error, Keepalive,
    Limits, Message, OwnedCloseFrame, PreparedMessage, RequestRefusal, WsError,
    tokio::{self as ws, RecvHalf, SendHalf, WebSocket},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex},
    net::{TcpListener, TcpStream},
    time::Instant,
};

fn server(stream: DuplexStream) -> WebSocket<DuplexStream> {
    WebSocket::from_upgraded(stream, &[], Connection::server()).unwrap()
}

fn client(stream: DuplexStream) -> WebSocket<DuplexStream> {
    WebSocket::from_upgraded(stream, &[], Connection::try_client().unwrap()).unwrap()
}

fn normal() -> Message {
    Message::Close(Some(OwnedCloseFrame::new(CloseCode::NORMAL, "").unwrap()))
}

async fn next<S: AsyncRead + AsyncWrite + Unpin>(ws: &mut WebSocket<S>) -> Message {
    ws.recv().await.expect("open").expect("no error")
}

/// Polls `future` once.
async fn once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
    let mut future = Some(future);
    poll_fn(|cx| Poll::Ready(future.take().unwrap().poll(cx))).await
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
        Message::Close(Some(
            OwnedCloseFrame::new(CloseCode::NORMAL, "bye").unwrap(),
        )),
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
                    straumr_test_ws::client([9; 32])
                };
                let (first, second) = wire.split_at(cut);
                let mut ws = if leftover {
                    WebSocket::from_upgraded(stream, first, conn).unwrap()
                } else {
                    let ws = WebSocket::from_upgraded(stream, &[], conn).unwrap();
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
    /// A read says that nothing can be sent any more, as TLS does.
    lost: bool,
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
        if s.lost {
            straumr_host::stream::say_loss(|| io::ErrorKind::WriteZero.into());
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

struct Count(AtomicUsize);

impl Wake for Count {
    fn wake(self: Arc<Self>) {
        let _ = self.0.fetch_add(1, Ordering::SeqCst);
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
    let mut ws = WebSocket::from_upgraded(stream.clone(), &[], Connection::server()).unwrap();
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
    let mut ws = WebSocket::from_upgraded(Eager::default(), &[], Connection::server()).unwrap();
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
                straumr_host::stream::put_off();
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
    let conn = ConnectionOptions::new().with_keepalive(idle).server();
    let io = Later(stream.clone(), Arc::clone(&later));
    let mut ws = WebSocket::from_upgraded(io, &[], conn).unwrap();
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
